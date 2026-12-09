"""Zero-dependency S3 SigV4 client and SHA-256 dataset verifier for staged Spot pool expansion."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import re
from urllib.parse import quote, urlsplit


STAGE_PAYLOAD_SIZES: tuple[int, ...] = (1024, 16384, 65536, 131072)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def deterministic_payload(seed: str, size: int) -> bytes:
    """Generate deterministic bytes of exact length ``size`` from ``seed``."""
    if size < 0:
        raise ValueError("Payload size must be non-negative.")
    buffer = bytearray()
    counter = 0
    while len(buffer) < size:
        buffer.extend(hashlib.sha256(f"{seed}:{counter}".encode("utf-8")).digest())
        counter += 1
    return bytes(buffer[:size])


def expansion_bucket_name(run_id: str) -> str:
    """Derive a valid S3 bucket name scoped to a Spot run ID."""
    cleaned = re.sub(r"[^a-z0-9-]+", "-", run_id.lower()).strip("-")
    suffix = cleaned[-24:] if cleaned else "run"
    return f"spot-exp-{suffix}".strip("-")


def stage_dataset(run_id: str, stage: int, count: int = 16) -> list[dict]:
    """Build deterministic SHA-256-tracked objects for expansion stage ``stage``."""
    if stage < 0:
        raise ValueError("Expansion stage must be non-negative.")
    if count < 1:
        raise ValueError("Expansion dataset count must be at least 1.")
    records: list[dict] = []
    for idx in range(count):
        size = STAGE_PAYLOAD_SIZES[idx % len(STAGE_PAYLOAD_SIZES)]
        key = f"stage-{stage}/obj-{idx:03d}.bin"
        payload = deterministic_payload(f"{run_id}:stage-{stage}:obj-{idx:03d}", size)
        records.append(
            {
                "stage": stage,
                "key": key,
                "size": size,
                "sha256": sha256_hex(payload),
                "payload": payload,
            }
        )
    return records


def sanitize_dataset_manifest(objects: list[dict]) -> list[dict]:
    """Strip raw payload bytes so dataset manifests are compact and JSON-serializable."""
    return [
        {
            "stage": item["stage"],
            "key": item["key"],
            "size": item["size"],
            "sha256": item["sha256"],
        }
        for item in objects
    ]


class SpotS3Client:
    """Minimal stdlib-only AWS SigV4 HTTP/HTTPS S3 client for staged pool expansion checks."""

    def __init__(
        self,
        access_key: str,
        secret_key: str,
        *,
        region: str = "us-east-1",
        timeout: float = 20.0,
    ) -> None:
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.timeout = timeout

    def _connect(self, endpoint: str) -> tuple[http.client.HTTPConnection, str]:
        parsed = urlsplit(endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid S3 endpoint URL: {endpoint!r}")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        host_header = parsed.hostname if (
            (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443)
        ) else f"{parsed.hostname}:{port}"
        if parsed.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                parsed.hostname, port, timeout=self.timeout
            )
        else:
            conn = http.client.HTTPConnection(parsed.hostname, port, timeout=self.timeout)
        return conn, host_header

    def _signed_request(self, endpoint: str, method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
        conn, host_header = self._connect(endpoint)
        now_utc = datetime.now(timezone.utc)
        amz_date = now_utc.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now_utc.strftime("%Y%m%d")
        payload_hash = sha256_hex(body)
        canonical_uri = quote(path, safe="/-_.~")
        canonical_headers = (
            f"host:{host_header}\n"
            f"x-amz-content-sha256:{payload_hash}\n"
            f"x-amz-date:{amz_date}\n"
        )
        signed_headers = "host;x-amz-content-sha256;x-amz-date"
        canonical_request = "\n".join(
            [method, canonical_uri, "", canonical_headers, signed_headers, payload_hash]
        )
        credential_scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                sha256_hex(canonical_request.encode("utf-8")),
            ]
        )
        k_date = _hmac_sha256(("AWS4" + self.secret_key).encode("utf-8"), date_stamp)
        k_region = _hmac_sha256(k_date, self.region)
        k_service = _hmac_sha256(k_region, "s3")
        k_signing = _hmac_sha256(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        authorization = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        headers = {
            "Host": host_header,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": authorization,
        }
        if body:
            headers["Content-Length"] = str(len(body))
        try:
            conn.request(method, canonical_uri, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def check_health_ready(self, endpoint: str) -> bool:
        """Probe RustFS's /health/ready endpoint without proxies."""
        try:
            conn, host_header = self._connect(endpoint)
        except ValueError:
            return False
        try:
            conn.request("GET", "/health/ready", headers={"Host": host_header})
            response = conn.getresponse()
            response.read()
            return response.status == 200
        except (OSError, http.client.HTTPException):
            return False
        finally:
            conn.close()

    def ensure_bucket(self, endpoint: str, bucket: str) -> None:
        status, body = self._signed_request(endpoint, "PUT", f"/{bucket}")
        if status not in (200, 204, 409):
            raise ValueError(
                f"Failed to create expansion bucket {bucket!r} on {endpoint}: HTTP {status} {body[:200]!r}"
            )

    def put_object(self, endpoint: str, bucket: str, key: str, payload: bytes) -> None:
        status, body = self._signed_request(endpoint, "PUT", f"/{bucket}/{key}", body=payload)
        if status not in (200, 204):
            raise ValueError(
                f"PutObject {bucket}/{key} failed on {endpoint}: HTTP {status} {body[:200]!r}"
            )

    def get_object(self, endpoint: str, bucket: str, key: str) -> tuple[int, bytes]:
        return self._signed_request(endpoint, "GET", f"/{bucket}/{key}")


def verify_dataset_integrity(
    client: SpotS3Client,
    endpoints: list[str],
    bucket: str,
    objects: list[dict],
    *,
    endpoint_offset: int = 0,
) -> dict:
    """Verify bit-exact SHA-256 integrity of every object in ``objects`` across ``endpoints``."""
    if not endpoints:
        raise ValueError("At least one active S3 endpoint is required for dataset verification.")
    verified = 0
    missing = 0
    corrupted = 0
    failures: list[dict] = []
    for idx, item in enumerate(objects):
        endpoint = endpoints[(idx + endpoint_offset) % len(endpoints)]
        status, body = client.get_object(endpoint, bucket, item["key"])
        if status != 200:
            missing += 1
            failures.append(
                {
                    "key": item["key"],
                    "stage": item["stage"],
                    "endpoint": endpoint,
                    "reason": f"http_status_{status}",
                }
            )
            continue
        actual_sha = sha256_hex(body)
        if len(body) != item["size"] or actual_sha != item["sha256"]:
            corrupted += 1
            failures.append(
                {
                    "key": item["key"],
                    "stage": item["stage"],
                    "endpoint": endpoint,
                    "reason": "sha256_mismatch",
                    "expected_size": item["size"],
                    "actual_size": len(body),
                    "expected_sha256": item["sha256"],
                    "actual_sha256": actual_sha,
                }
            )
            continue
        verified += 1
    return {
        "checked": len(objects),
        "verified": verified,
        "missing": missing,
        "corrupted": corrupted,
        "failures": failures,
    }


def write_and_verify_stage_batch(
    client: SpotS3Client,
    endpoints: list[str],
    bucket: str,
    stage_objects: list[dict],
) -> dict:
    """Write ``stage_objects`` round-robin across ``endpoints`` and verify bit-exact SHA-256 readback."""
    if not endpoints:
        raise ValueError("At least one active S3 endpoint is required to write a stage batch.")
    for idx, item in enumerate(stage_objects):
        endpoint = endpoints[idx % len(endpoints)]
        client.put_object(endpoint, bucket, item["key"], item["payload"])
    # Rotate read endpoints by +1 so reads cross nodes/pools relative to writers when len(endpoints) > 1.
    check = verify_dataset_integrity(client, endpoints, bucket, stage_objects, endpoint_offset=1)
    return {
        "written": len(stage_objects),
        **check,
    }
