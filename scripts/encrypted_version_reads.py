"""Write and verify two distinguishable SSE-KMS versions on the suites' S3 endpoint."""

import argparse
import os
import sys
from urllib.parse import urlencode

if __package__:
    from . import sse_contract_cases as sse
else:
    import sse_contract_cases as sse


START, END = 65519, 65568


def expect(actual, expected, what):
    if actual != expected:
        raise sse.CaseFailed(f"{what}: expected {expected!r}, observed {actual!r}")


def payload(sample):
    return sse.plain("versioned-" + sample, 131072 + (137 if sample == "v1" else 289))


def write(client, bucket, key_id, sample):
    status, headers, _ = sse.put(client, bucket, "object", payload(sample),
                                 {**sse.sse_kms(key_id), "x-amz-meta-sample": sample})
    expect(status, 200, "encrypted PUT status")
    expect(sse.projection(headers), sse.projection_kms(key_id), "PUT encryption headers")
    version = headers.get("x-amz-version-id")
    if not version or version == "null":
        raise sse.CaseFailed(f"PUT returned an unusable VersionId: {version!r}")
    return version


def verify(client, bucket, key_id, sample, version, storage_class, latest=False):
    expected = payload(sample)
    query = "" if latest else urlencode({"versionId": version})
    path = f"/{bucket}/object"
    for method, ranged in (("HEAD", False), ("GET", False), ("GET", True)):
        name = f"{sample} {'latest' if latest else version} {method}{' range' if ranged else ''}"
        status, headers, body = client.request(method, path, query,
                                              headers={"range": f"bytes={START}-{END}"} if ranged else None)
        expect(status, 206 if ranged else 200, name + " status")
        expect(headers.get("x-amz-version-id"), version, name + " VersionId")
        expect(sse.projection(headers), sse.projection_kms(key_id), name + " encryption headers")
        expect(headers.get("x-amz-meta-sample"), sample, name + " user metadata")
        if method == "HEAD":
            expect(headers.get("x-amz-storage-class", "STANDARD"), storage_class, name + " storage class")
        data = expected[START:END + 1] if ranged else expected
        expect(headers.get("content-length"), str(len(data)), name + " Content-Length")
        if ranged:
            expect(headers.get("content-range"), f"bytes {START}-{END}/{len(expected)}", name + " Content-Range")
        if method == "GET":
            expect(sse.sha256_hex(body), sse.sha256_hex(data), name + " plaintext SHA-256")
    print(f"Verified {sample} VersionId={version} class={storage_class} "
          f"bytes={len(expected)} sha256={sse.sha256_hex(expected)} range={START}-{END}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("put", "verify"))
    parser.add_argument("endpoint")
    parser.add_argument("bucket")
    parser.add_argument("key_id")
    parser.add_argument("sample", choices=("v1", "v2"))
    parser.add_argument("--version")
    parser.add_argument("--storage-class", default="STANDARD")
    parser.add_argument("--latest", action="store_true")
    args = parser.parse_args()
    if args.operation == "verify" and not args.version:
        parser.error("verify requires --version from the acknowledged PUT")
    client = sse.Client(args.endpoint, os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"])
    if args.operation == "put":
        print(write(client, args.bucket, args.key_id, args.sample))
    else:
        verify(client, args.bucket, args.key_id, args.sample, args.version, args.storage_class, args.latest)


if __name__ == "__main__":
    try:
        main()
    except (sse.CaseFailed, OSError, ValueError) as error:
        sys.exit(str(error))
