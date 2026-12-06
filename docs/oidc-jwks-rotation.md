# Keycloak signing-key rotation across RustFS nodes

`scripts/oidc_jwks_rotation.py` starts one native RustFS cluster with three processes and two temporary volumes per process. It runs two successive Keycloak instances on the same loopback address with the same imported realm, client and user. The second instance generates new signing keys in an empty database. The runner verifies that the original token's signing key has disappeared from the published JWKS.

Use a RustFS candidate executable, a clean unpacked Keycloak distribution, a compatible Java runtime, and Python with boto3. Keycloak 26.3.3 and Java 21 match the provider version used by the fleet fixture. The runner copies the distribution to a temporary directory and cleans up its processes and data on exit.

```sh
python3 scripts/oidc_jwks_rotation.py \
  --rustfs-binary /path/to/rustfs --keycloak-home /path/to/keycloak-26.3.3 \
  --report oidc-rotation.json
python3 -B -m unittest test_oidc_jwks_rotation.py
```

Every direct node must issue an STS session for the original ID token both before and during the confirmed provider outage. After recovery each node must issue a session for the replacement key, return HTTP 403 `AccessDenied` for the still-unexpired original token, and enforce the new session's readonly policy through a byte-checked S3 GET and a rejected PUT. The JSON records observations and the old token's remaining lifetime per node.

RustFS refreshes JWKS on verification failure and can reuse a previous refresh result for 60 seconds. The test allows up to 90 seconds for a replacement token at each node. It retries only an explicit STS identity denial. This short outage exercises a warmed cache and leaves the 24-hour periodic rediscovery path unmeasured. [RustFS provider refresh](https://github.com/rustfs/rustfs/blob/03c8a1733d57a6ffc3095f63f765d396f5d04a3a/crates/iam/src/oidc/provider.rs)

Exit 0 means the live checks passed. Exit 77 denotes a missing runtime prerequisite and records `SKIP`. A failed assertion, startup failure or transport error returns a nonzero test failure with the observations collected so far.
