"""S3 integrity ledger shared by every upgrade and expansion checkpoint."""

from collections import Counter
from contextlib import closing, contextmanager, nullcontext
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
import hashlib
from http.client import HTTPException
import json
import time
from urllib.parse import urlencode

from botocore.exceptions import BotoCoreError, ClientError

from .expansion_gate import BUCKET, require, wait_for, write_json

VERSIONED = "upgrade-history"
SUSPENDED = "upgrade-suspended"
LIFECYCLE = "upgrade-lifecycle"
METADATA = {"fixture": "upgrade-expansion"}
TAGS = [{"Key": "fixture", "Value": "retained"}]
WRITE_OPTIONS = {
    "ContentType": "application/octet-stream", "Metadata": METADATA,
    "Tagging": urlencode({row["Key"]: row["Value"] for row in TAGS}),
}
MPU_KEY = "multipart/pending"
MPU_ABORT_KEY = "multipart/pending-abort"
RANGE_START = 1
RANGE_LENGTH = 63
NIL_UUID = "00000000-0000-0000-0000-000000000000"


@dataclass(frozen=True)
class Object:
    size: int
    sha256: str
    range_sha256: str

    @classmethod
    def from_bytes(cls, data):
        return cls(
            len(data), hashlib.sha256(data).hexdigest(),
            hashlib.sha256(data[RANGE_START:RANGE_START + RANGE_LENGTH]).hexdigest(),
        )


def payload(key, size):
    return hashlib.shake_128(key.encode()).digest(size)


def put(s3, bucket, key, data):
    reply = s3.put_object(Bucket=bucket, Key=key, Body=data, **WRITE_OPTIONS)
    return reply, Object.from_bytes(data)


def stream_digest(reply):
    digest = hashlib.sha256()
    size = 0
    with closing(reply["Body"]) as body:
        for block in iter(lambda: body.read(1024 * 1024), b""):
            size += len(block)
            digest.update(block)
    return size, digest.hexdigest()


def verify_object(s3, bucket, key, expected, version=None, *, tags=True, tag_version=None, replica_properties=None):
    args = {"Bucket": bucket, "Key": key}
    if version is not None:
        args["VersionId"] = version
    size, digest = stream_digest(s3.get_object(**args))
    require(
        (size, digest) == (expected.size, expected.sha256),
        f"{bucket}/{key}@{version}: full GET differs, got {size} bytes and SHA-256 {digest}, "
        f"expected {expected.size} bytes and {expected.sha256}",
    )
    head = s3.head_object(**args)
    require(head["ContentLength"] == expected.size, f"{bucket}/{key}@{version}: HEAD length differs")
    if expected.size > RANGE_START:
        end = min(RANGE_START + RANGE_LENGTH, expected.size) - 1
        reply = s3.get_object(**args, Range=f"bytes={RANGE_START}-{end}")
        actual = stream_digest(reply)
        require(
            reply["ResponseMetadata"]["HTTPStatusCode"] == 206
            and reply.get("ContentRange") == f"bytes {RANGE_START}-{end}/{expected.size}",
            f"{bucket}/{key}@{version}: Range headers differ",
        )
        require(
            actual == (end - RANGE_START + 1, expected.range_sha256),
            f"{bucket}/{key}@{version}: Range GET differs",
        )
    user_metadata, content_type = head.get("Metadata"), head.get("ContentType")
    tag_args = args if tag_version is None else {**args, "VersionId": tag_version}
    observed_tags = s3.get_object_tagging(**tag_args).get("TagSet") if tags else TAGS
    if replica_properties is not None:
        if user_metadata != METADATA or content_type != "application/octet-stream":
            replica_properties.append({
                "key": key, "versionId": version, "property": "metadata",
                "metadataKeys": sorted(user_metadata or {}),
                "fixtureValueMatches": (user_metadata or {}).get("fixture") == METADATA["fixture"],
                "contentTypeMatches": content_type == "application/octet-stream",
            })
        if observed_tags != TAGS:
            replica_properties.append({
                "key": key, "versionId": version, "property": "tags",
                "tagKeys": sorted(row["Key"] for row in (observed_tags or [])),
            })
    else:
        require(
            user_metadata == METADATA and content_type == "application/octet-stream",
            f"{bucket}/{key}@{version}: metadata differs after body verification "
            f"(keys={sorted(user_metadata or {})!r}, fixture={(user_metadata or {}).get('fixture')!r}, "
            f"content_type={content_type!r})",
        )
        require(observed_tags == TAGS, f"{bucket}/{key}@{version}: tags differ")


@contextmanager
def local_object_reads(s3, *, include_tagging=False):
    # RustFS treats the presence of this signed header as a request to skip read proxying.
    def disable_proxy(request, **_):
        request.headers["x-rustfs-source-proxy-request"] = "false"

    events = ("before-sign.s3.HeadObject", "before-sign.s3.GetObject")
    if include_tagging:
        events += ("before-sign.s3.GetObjectTagging",)
    for event in events:
        s3.meta.events.register(event, disable_proxy)
    try:
        yield
    finally:
        for event in events:
            s3.meta.events.unregister(event, disable_proxy)


def list_pages(s3, operation, bucket, expected_count, **params):
    for ordinal, page in enumerate(
        s3.get_paginator(operation).paginate(Bucket=bucket, PaginationConfig={"PageSize": 2}, **params),
        start=1,
    ):
        require(ordinal <= expected_count + 1, f"{bucket}: excessive pages for {operation}")
        yield page


@contextmanager
def record_integrity_failure(failures, check, bucket, **identity):
    try:
        yield
    except Exception as error:
        if failures is None:
            raise
        result = {"check": check, "bucket": bucket, **identity, "error": str(error)}
        if isinstance(error, ClientError):
            metadata = error.response.get("ResponseMetadata", {})
            result.update(
                operation=error.operation_name, status=metadata.get("HTTPStatusCode"),
                requestId=metadata.get("RequestId"), code=error.response.get("Error", {}).get("Code"),
            )
        failures.append(result)


@dataclass(frozen=True)
class Version:
    key: str
    version_id: str
    latest: bool
    data: Object | None


@dataclass
class PendingUpload:
    upload_id: str
    parts: list[dict]

    def expected_parts(self):
        return [(part["PartNumber"], part["ETag"], part["Size"]) for part in self.parts]


@dataclass
class Ledger:
    plain: dict[str, dict[str, Object]] = field(default_factory=dict)
    versions: dict[str, list[Version]] = field(default_factory=dict)
    versioning: dict[str, str] = field(default_factory=dict)
    lifecycle: dict[str, list[dict]] = field(default_factory=dict)
    replication: dict[str, dict] = field(default_factory=dict)
    bucket_tags: dict[str, list[dict]] = field(default_factory=dict)
    expiry_pending: dict[str, dict[str, Object]] = field(default_factory=dict)
    uploads: dict[str, PendingUpload] = field(default_factory=dict)
    aborted_uploads: dict[str, str] = field(default_factory=dict)

    def verify_endpoint(self, s3, version_aliases=None, *, failures=None, null_tags_use_nil=False):
        verified = 0
        for bucket, records in self.plain.items():
            verified += verify_current(s3, bucket, records, optional=self.expiry_pending.get(bucket), failures=failures)
        for bucket, versions in self.versions.items():
            with record_integrity_failure(failures, "versioning", bucket):
                require(
                    s3.get_bucket_versioning(Bucket=bucket).get("Status") == self.versioning[bucket],
                    f"{bucket}: versioning status differs",
                )
            baseline = len(failures or ())
            with local_object_reads(s3, include_tagging=True) if bucket in self.replication else nullcontext():
                aliases = verify_versions(s3, bucket, versions, failures=failures, null_tags_use_nil=null_tags_use_nil)
            if aliases and version_aliases is not None:
                version_aliases[bucket] = aliases
            verified += sum(version.data is not None for version in versions)
            verified -= sum(row["check"] == "version" for row in (failures or ())[baseline:])
        for bucket, rules in self.lifecycle.items():
            with record_integrity_failure(failures, "lifecycle", bucket):
                require(
                    s3.get_bucket_lifecycle_configuration(Bucket=bucket).get("Rules") == rules,
                    f"{bucket}: lifecycle rules differ",
                )
        for bucket, config in self.replication.items():
            with record_integrity_failure(failures, "replication", bucket):
                require(
                    s3.get_bucket_replication(Bucket=bucket).get("ReplicationConfiguration") == config,
                    f"{bucket}: replication rules differ",
                )
        for bucket, tags in self.bucket_tags.items():
            with record_integrity_failure(failures, "bucket-tags", bucket):
                require(s3.get_bucket_tagging(Bucket=bucket).get("TagSet") == tags, f"{bucket}: bucket tags differ")
        return verified

    def verify_pending_upload(self, s3, *, failures=None):
        for key, upload in self.uploads.items():
            with record_integrity_failure(failures, "pending-upload", BUCKET, key=key, uploadId=upload.upload_id):
                actual = s3.list_parts(Bucket=BUCKET, Key=key, UploadId=upload.upload_id).get("Parts", [])
                require(
                    [(part["PartNumber"], part["ETag"], part["Size"]) for part in actual] == upload.expected_parts(),
                    f"{key}: pending multipart upload lost or changed parts",
                )
        for key, upload_id in self.aborted_uploads.items():
            with record_integrity_failure(failures, "aborted-upload", BUCKET, key=key, uploadId=upload_id):
                try:
                    s3.list_parts(Bucket=BUCKET, Key=key, UploadId=upload_id)
                except ClientError as error:
                    require(error.response["Error"]["Code"] == "NoSuchUpload", f"{key}: unexpected abort readback")
                else:
                    raise AssertionError(f"{key}: aborted upload is still visible")
            with record_integrity_failure(failures, "aborted-upload-object", BUCKET, key=key):
                expect_absent(s3, BUCKET, key)

    def checkpoint(self, cluster, nodes, label, *, null_tag_alias_nodes=()):
        receipts = {}
        report = cluster.evidence / f"{label}-integrity.json"
        expected = json.loads(json.dumps(asdict(self), default=lambda value: value.isoformat()))
        write_json(cluster.evidence / f"{label}-expected.json", expected)
        try:
            for node in nodes:
                receipt = receipts[node] = {}
                failures = []
                try:
                    aliases = {}
                    null_tags_use_nil = node in null_tag_alias_nodes
                    if null_tags_use_nil:
                        receipt["nullTaggingVersionSelector"] = NIL_UUID
                    with cluster.s3(node) as s3:
                        receipt["verifiedObjectsAndVersions"] = self.verify_endpoint(
                            s3, aliases, failures=failures, null_tags_use_nil=null_tags_use_nil,
                        )
                        if aliases:
                            receipt["versionWireAliases"] = aliases
                        self.verify_pending_upload(s3, failures=failures)
                except Exception as error:
                    receipt["error"] = str(error)
                if failures:
                    receipt["failures"] = failures
                    first = failures[0]
                    receipt.setdefault("error", f"{len(failures)} checks failed in {first['bucket']}: {first['error']}")
            errors = {node: row["error"] for node, row in receipts.items() if "error" in row}
            require(receipts and not errors, f"{label}: integrity failed: {errors}")
        finally:
            write_json(report, receipts)

    def record_checkpoint(self, cluster, nodes, label, phases):
        try:
            self.checkpoint(cluster, nodes, label)
        except Exception as error:
            phases[label] = {"pass": False, "error": str(error)}
        else:
            phases[label] = {"pass": True}


def verify_current(s3, bucket, records, *, read=True, optional=None, failures=None):
    possible = records | (optional or {})
    selected = possible
    with record_integrity_failure(failures, "current-inventory", bucket):
        observed = [
            (row["Key"], row["Size"])
            for page in list_pages(s3, "list_objects_v2", bucket, len(possible))
            for row in page.get("Contents", [])
        ]
        selected = records | {key: optional[key] for key, _ in observed if optional and key in optional}
        require(observed == sorted((key, data.size) for key, data in selected.items()), f"{bucket}: current listing differs")
    if not read:
        return len(selected)
    verified = 0
    for key, data in selected.items():
        baseline = len(failures or ())
        with record_integrity_failure(failures, "current-object", bucket, key=key):
            try:
                verify_object(s3, bucket, key, data)
            except ClientError as error:
                # An explicitly scheduled expiry may commit between LIST and GET.
                if not optional or key not in optional or error.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
                    raise
                expect_absent(s3, bucket, key)
        verified += len(failures or ()) == baseline
    return verified


def verify_version_inventory(s3, bucket, versions, *, key=None):
    actual = []
    aliases = {}
    selected = versions if key is None else [row for row in versions if row.key == key]
    params = {} if key is None else {"Prefix": key}
    for page in list_pages(s3, "list_object_versions", bucket, len(versions), **params):
        for field, marker in (("Versions", False), ("DeleteMarkers", True)):
            for row in page.get(field, []):
                name, version = row["Key"], row["VersionId"]
                if key is not None and name != key:
                    continue
                if version == NIL_UUID:
                    # Older servers serialize a null version as the nil UUID.
                    aliases[name] = version
                    version = "null"
                actual.append((name, version, row["IsLatest"], marker, row.get("Size")))
    expected = Counter(
        (row.key, row.version_id, row.latest, row.data is None, row.data.size if row.data else None)
        for row in selected
    )
    observed = Counter(actual)
    if observed != expected:
        missing = list((expected - observed).elements())[:12]
        unexpected = list((observed - expected).elements())[:12]
        raise AssertionError(f"{bucket}: version or delete-marker inventory differs. Missing {missing!r}. Unexpected {unexpected!r}.")
    return aliases


def verify_versions(s3, bucket, versions, *, replica_properties=None, failures=None, null_tags_use_nil=False):
    aliases = {}
    with record_integrity_failure(failures, "version-inventory", bucket):
        aliases = verify_version_inventory(s3, bucket, versions)
    current = {row.key: row.data for row in versions if row.latest and row.data is not None}
    verify_current(s3, bucket, current, read=False, failures=failures)
    for row in versions:
        if row.data is not None:
            legacy_alias = aliases.get(row.key) if row.version_id == "null" else None
            tag_version = NIL_UUID if null_tags_use_nil and row.version_id == "null" else None
            with record_integrity_failure(failures, "version", bucket, key=row.key, versionId=row.version_id):
                verify_object(s3, bucket, row.key, row.data, row.version_id, tags=legacy_alias is None, tag_version=tag_version,
                              replica_properties=replica_properties)
                if legacy_alias is not None:
                    verify_object(s3, bucket, row.key, row.data, legacy_alias, replica_properties=replica_properties)
        elif row.latest:
            with record_integrity_failure(failures, "delete-marker", bucket, key=row.key, versionId=row.version_id):
                expect_absent(s3, bucket, row.key)
    for key, data in current.items():
        with record_integrity_failure(failures, "current-version", bucket, key=key):
            verify_object(s3, bucket, key, data, replica_properties=replica_properties)
    return aliases


def expect_absent(s3, bucket, key):
    for operation in (s3.head_object, s3.get_object):
        try:
            result = operation(Bucket=bucket, Key=key)
        except ClientError as error:
            require(error.response["ResponseMetadata"]["HTTPStatusCode"] == 404, f"{bucket}/{key}: expected HTTP 404")
        else:
            if "Body" in result:
                result["Body"].close()
            raise AssertionError(f"{bucket}/{key}: a deleted object is visible")


def wait_fixture_write_quorum(cluster, nodes, label):
    path = "/minio/health/cluster"
    observations = {}
    data_plane = {}

    def record(probes, node, sample):
        previous = probes.setdefault(node, {"first": sample, "attempts": 0})
        previous["last"] = sample
        previous["attempts"] += 1

    def writable():
        for node in nodes:
            try:
                status, _ = cluster.request(cluster.endpoint(node), "GET", path)
            except (HTTPException, OSError) as error:
                sample = {"errorType": type(error).__name__}
            else:
                sample = {"status": status}
            record(observations, node, sample)
        if not all(
            row["last"].get("status") in (200, 404, 405, 501)
            for row in observations.values()
        ):
            return False
        # Health can report quorum before the startup gate admits S3 requests.
        for node in nodes:
            try:
                with cluster.s3(node) as s3:
                    s3.list_buckets()
            except ClientError as error:
                response = error.response["ResponseMetadata"]
                headers = response.get("HTTPHeaders", {})
                status = response["HTTPStatusCode"]
                record(data_plane, node, {
                    "status": status,
                    "code": error.response["Error"].get("Code"),
                    "readinessPending": headers.get("x-rustfs-readiness-pending"),
                    "requestId": response.get("RequestId") or headers.get("x-amz-request-id"),
                    "retryAfter": headers.get("retry-after"),
                })
                if status != 503:
                    raise
            except BotoCoreError as error:
                record(data_plane, node, {"errorType": type(error).__name__})
            else:
                record(data_plane, node, {"status": 200})
        return all(row["last"].get("status") == 200 for row in data_plane.values())

    try:
        wait_for(f"{label} write quorum and S3 readiness on nodes {nodes}", writable)
    finally:
        for row in observations.values():
            row["probeUnsupported"] = row["last"].get("status") in (404, 405, 501)
        write_json(cluster.evidence / f"{label}-write-readiness.json", {
            "probe": path, "nodes": observations, "dataPlaneProbe": "ListBuckets", "dataPlaneNodes": data_plane,
        })


def create_fixture_bucket(s3, bucket, phases, *, node):
    for attempt, wait in enumerate((1, 2, 4, 8, 0)):
        try:
            s3.create_bucket(Bucket=bucket)
        except ClientError as error:
            if attempt and error.response["Error"]["Code"] == "BucketAlreadyOwnedByYou":
                s3.head_bucket(Bucket=bucket)
                return
            if error.response["ResponseMetadata"]["HTTPStatusCode"] != 503:
                raise
            failure = phases.setdefault("fixture-create-bucket", {
                "pass": False, "error": "Fixture CreateBucket returned HTTP 503", "failures": [],
            })
            response = error.response["ResponseMetadata"]
            headers = response.get("HTTPHeaders", {})
            receipt = {
                "node": node, "bucket": bucket, "at": datetime.now(timezone.utc).isoformat(),
                "status": response["HTTPStatusCode"],
                "requestId": response.get("RequestId") or headers.get("x-amz-request-id"),
                "code": error.response["Error"].get("Code"), "message": error.response["Error"].get("Message"),
                "readinessPending": headers.get("x-rustfs-readiness-pending"),
                "retryAfter": headers.get("retry-after"), "contentType": headers.get("content-type"),
            }
            failure["failures"].append(receipt)
            try:
                head = s3.head_bucket(Bucket=bucket)["ResponseMetadata"]
            except ClientError as lookup_error:
                receipt["headBucketStatus"] = lookup_error.response["ResponseMetadata"]["HTTPStatusCode"]
            else:
                receipt["headBucketStatus"] = head["HTTPStatusCode"]
                if receipt["headBucketStatus"] == 200:
                    return
            if wait == 0:
                raise
            time.sleep(wait)
        else:
            return


def seed_versions(s3, ledger, bucket, *, suspended=False):
    rows = ledger.versions.setdefault(bucket, [])
    ledger.versioning[bucket] = "Suspended" if suspended else "Enabled"
    for index in range(3):
        key = f"history/{index}"
        for generation in range(2):
            reply, data = put(s3, bucket, key, payload(f"{key}-{generation}", 2049 + generation))
            version = reply.get("VersionId")
            require(version and version != "null", f"{bucket}/{key}: missing enabled version ID")
            rows.append(Version(key, version, generation == 1 and index != 0, data))
        if index == 0:
            reply = s3.delete_object(Bucket=bucket, Key=key)
            require(reply.get("DeleteMarker") is True and reply.get("VersionId"), "DELETE did not create a marker")
            rows.append(Version(key, reply["VersionId"], True, None))
    if suspended:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
        _, data = put(s3, bucket, "history/0", b"retained null version")
        rows[:] = [
            Version(row.key, row.version_id, False, row.data) if row.key == "history/0" else row for row in rows
        ]
        rows.append(Version("history/0", "null", True, data))


def seed(s3, count, object_bytes, phases, *, node, cover_abort=False):
    ledger = Ledger(plain={BUCKET: {}, LIFECYCLE: {}})
    create_fixture_bucket(s3, BUCKET, phases, node=node)
    sizes = [("inline", 128), ("nested/UTF-8-对象", 32771)]
    sizes.extend((f"before/{index:03d}", object_bytes) for index in range(count))
    for key, size in sizes:
        _, ledger.plain[BUCKET][key] = put(s3, BUCKET, key, payload(key, size))
    for bucket in (VERSIONED, SUSPENDED):
        create_fixture_bucket(s3, bucket, phases, node=node)
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        seed_versions(s3, ledger, bucket, suspended=bucket == SUSPENDED)
    create_fixture_bucket(s3, LIFECYCLE, phases, node=node)
    s3.put_bucket_lifecycle_configuration(Bucket=LIFECYCLE, LifecycleConfiguration={"Rules": [{
        "ID": "future-expiration", "Filter": {"Prefix": "retained/"},
        "Status": "Enabled", "Expiration": {"Days": 30},
    }]})
    ledger.lifecycle[LIFECYCLE] = s3.get_bucket_lifecycle_configuration(Bucket=LIFECYCLE)["Rules"]
    _, ledger.plain[LIFECYCLE]["retained/lifecycle-data"] = put(s3, LIFECYCLE, "retained/lifecycle-data", b"retained")
    seed_upload(s3, ledger, MPU_KEY)
    if cover_abort:
        seed_upload(s3, ledger, MPU_ABORT_KEY)
    # The caller closes this client after seeding. Older HTTP/1.1 servers can
    # leave the connection unusable for a subsequent request after a zero-byte PUT.
    _, ledger.plain[BUCKET]["empty"] = put(s3, BUCKET, "empty", b"")
    return ledger


def seed_upload(s3, ledger, key):
    upload_id = s3.create_multipart_upload(
        Bucket=BUCKET, Key=key, Metadata=METADATA, ContentType="application/octet-stream",
        Tagging=urlencode({row["Key"]: row["Value"] for row in TAGS}),
    )["UploadId"]
    data = payload(key, 5 * 1024 * 1024)
    part = s3.upload_part(Bucket=BUCKET, Key=key, UploadId=upload_id, PartNumber=1, Body=data)
    ledger.uploads[key] = PendingUpload(upload_id, [{"PartNumber": 1, "ETag": part["ETag"], "Size": len(data)}])


def complete_upload(s3, ledger):
    require(MPU_KEY in ledger.uploads, "Expected a source-created multipart upload")
    upload = ledger.uploads[MPU_KEY]
    data = payload(MPU_KEY + "/final", 333)
    part = s3.upload_part(Bucket=BUCKET, Key=MPU_KEY, UploadId=upload.upload_id, PartNumber=2, Body=data)
    s3.complete_multipart_upload(
        Bucket=BUCKET, Key=MPU_KEY, UploadId=upload.upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": upload.parts[0]["ETag"]},
            {"PartNumber": 2, "ETag": part["ETag"]},
        ]},
    )
    ledger.plain[BUCKET][MPU_KEY] = Object.from_bytes(payload(MPU_KEY, upload.parts[0]["Size"]) + data)
    del ledger.uploads[MPU_KEY]


def overwrite_version(s3, ledger, bucket, key):
    rows = ledger.versions[bucket]
    prior = [row for row in rows if row.key == key]
    reply, data = put(s3, bucket, key, payload(f"concurrent/{bucket}/{key}", 32775))
    version = reply.get("VersionId")
    require(version and version not in {row.version_id for row in prior}, "Concurrent overwrite omitted a distinct version")
    rows[:] = [replace(row, latest=False) if row.key == key else row for row in rows]
    rows.append(Version(key, version, True, data))


def delete_noncurrent_version(s3, ledger, bucket, key, version):
    rows = ledger.versions[bucket]
    row = next(row for row in rows if row.key == key and row.version_id == version and not row.latest)
    reply = s3.delete_object(Bucket=bucket, Key=key, VersionId=version)
    rows.remove(row)
    return reply


def delete_with_marker(s3, ledger, bucket, key):
    rows = ledger.versions[bucket]
    marker = s3.delete_object(Bucket=bucket, Key=key)
    require(marker.get("DeleteMarker") is True and marker.get("VersionId"), "Concurrent deletion omitted a marker")
    rows[:] = [replace(row, latest=False) if row.key == key else row for row in rows]
    rows.append(Version(key, marker["VersionId"], True, None))
    return marker
