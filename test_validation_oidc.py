"""Reject false OIDC validation success at authentication boundaries."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts.validation_oidc import aws, sts


class OidcBoundaryTest(unittest.TestCase):
    def test_allowlist_fixture_users_and_claim_mapper(self):
        import base64
        from scripts.validation_oidc import (
            VALIDATION_ALLOWED_GROUP,
            VALIDATION_ALLOWED_GROUPS_CLAIM,
            fixture_subject,
            realm_fixture,
            token,
        )

        state = {"subject": "main-subject", "issuer": "http://issuer.test", "password": "password",
                 "client_secret": "secret", "wrong_client_secret": "wrong"}
        realm = realm_fixture(state)
        users = {user["username"]: user for user in realm["users"]}
        self.assertEqual(users["validation-user"]["attributes"][VALIDATION_ALLOWED_GROUPS_CLAIM],
                         [VALIDATION_ALLOWED_GROUP])
        self.assertEqual(users["validation-child-user"]["attributes"][VALIDATION_ALLOWED_GROUPS_CLAIM],
                         [VALIDATION_ALLOWED_GROUP + "/child"])
        self.assertEqual(users["validation-sibling-user"]["attributes"][VALIDATION_ALLOWED_GROUPS_CLAIM],
                         ["/company/devops-tools"])
        self.assertNotIn("attributes", users["validation-nogroup-user"])
        client = next(item for item in realm["clients"] if item["clientId"] == "rustfs-validation")
        mapper = client["protocolMappers"][0]
        self.assertEqual(mapper["protocolMapper"], "oidc-usermodel-attribute-mapper")
        self.assertEqual(mapper["config"]["user.attribute"], VALIDATION_ALLOWED_GROUPS_CLAIM)
        self.assertEqual(mapper["config"]["claim.name"], VALIDATION_ALLOWED_GROUPS_CLAIM)

        username = "validation-child-user"
        payload = base64.urlsafe_b64encode(json.dumps({
            "iss": state["issuer"], "sub": fixture_subject(state, username),
            "aud": "rustfs-validation", "exp": 0, "preferred_username": username,
            VALIDATION_ALLOWED_GROUPS_CLAIM: [VALIDATION_ALLOWED_GROUP + "/child"],
        }).encode()).rstrip(b"=").decode()
        with patch("scripts.validation_oidc.http",
                   return_value=(200, json.dumps({"id_token": f"header.{payload}.signature"}).encode())):
            _, identity = token(state, "rustfs-validation", "client_secret", username)
        self.assertEqual(identity[VALIDATION_ALLOWED_GROUPS_CLAIM], [VALIDATION_ALLOWED_GROUP + "/child"])

    def test_failed_container_start_removes_owned_network_and_finalizes_receipt(self):
        root = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for name in ("aws", "rc"):
                command = directory / name
                command.write_text("#!/bin/sh\nexit 1\n")
                command.chmod(0o755)
            docker = directory / "docker"
            docker.write_text("""#!/usr/bin/env python3
import os, sys
from pathlib import Path
args = sys.argv[1:]
marker = Path(os.environ["OIDC_TEST_NETWORK"])
if args[:2] == ["network", "create"]:
    assert args[2:5] == ["--driver", "bridge", "--label"]
    marker.write_text(args[-1])
elif args[0] == "run":
    assert args[args.index("--network") + 1] == marker.read_text()
    sys.exit(12)
elif args[0] == "ps" or args[:2] == ["network", "ls"]:
    assert args[args.index("--filter") + 1].startswith("label=rustfs.validation.oidc.owner=")
    if args[0] == "network" and marker.exists(): print(marker.read_text())
elif args[:2] == ["network", "rm"]:
    assert args[-1] == marker.read_text()
    marker.unlink()
else:
    sys.exit(4)
""")
            docker.chmod(0o755)
            manifest = directory / "candidate.json"
            manifest.write_text(json.dumps({"package_url": "https://example.test/rustfs.deb",
                                            "package_sha256": "c" * 64, "source_sha": "a" * 40, "binary_sha256": "b" * 64}))
            artifacts = directory / "result"
            marker = directory / "network"
            commit = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
            env = {**os.environ, "PATH": str(directory) + os.pathsep + os.environ["PATH"],
                   "OIDC_TEST_NETWORK": str(marker), "TMPDIR": tmp}
            name = "oidc.login-and-session"
            run = subprocess.run(["bash", str(root / "scripts/validation_oidc/run_case.sh"), "--validation-case", name,
                                  "--candidate-manifest", str(manifest), "--testing-commit", commit,
                                  "--validation-artifacts-dir", str(artifacts)], env=env, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(run.returncode, 0)
            receipt = json.loads((artifacts / "cases" / (name + ".json")).read_text())
            self.assertEqual((receipt["verdict"], receipt["cleanup_status"]), ("INFRA_ERROR", "PASS"))
            self.assertIsNone(receipt["provenance"]["binary_sha256"])
            self.assertEqual(receipt["provenance"]["candidate_sha256"], "c" * 64)
            self.assertTrue(receipt["evidence"])
            self.assertTrue(all((artifacts / path).is_file() for path in receipt["evidence"]))
            self.assertFalse(marker.exists())

    def test_sts_requires_subject_and_bounded_expiration(self):
        def response(subject, seconds):
            expiration = (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()
            return ("<AssumeRoleWithWebIdentityResponse><Credentials>"
                    "<AccessKeyId>test-key</AccessKeyId><SecretAccessKey>test-secret</SecretAccessKey>"
                    "<SessionToken>test-token</SessionToken>"
                    f"<Expiration>{expiration}</Expiration></Credentials>"
                    f"<SubjectFromWebIdentityToken>{subject}</SubjectFromWebIdentityToken>"
                    "</AssumeRoleWithWebIdentityResponse>").encode()
        with patch("scripts.validation_oidc.http", return_value=(200, response("expected", 900))):
            credentials, observation = sts("http://fixture", "identity-token", "expected")
            self.assertEqual(credentials["AWS_SESSION_TOKEN"], "test-token")
            self.assertNotIn("test-secret", str(observation))
        for subject, seconds in (("different", 900), ("expected", -1), ("expected", 3600)):
            with self.subTest(subject=subject, seconds=seconds):
                with patch("scripts.validation_oidc.http", return_value=(200, response(subject, seconds))):
                    with self.assertRaises(RuntimeError):
                        sts("http://fixture", "identity-token", "expected")

    def test_transport_error_cannot_prove_access_denial(self):
        credentials = {"AWS_ACCESS_KEY_ID": "temporary-key", "AWS_SECRET_ACCESS_KEY": "temporary-secret"}
        network_error = subprocess.CompletedProcess([], 255, "", "Could not connect to endpoint")
        with patch("scripts.validation_oidc.subprocess.run", return_value=network_error):
            with self.assertRaisesRegex(RuntimeError, "expected access boundary rejection"):
                aws("http://fixture", credentials, "get-object", denied=True)
        access_denied = subprocess.CompletedProcess([], 255, "", "An error occurred (AccessDenied) when calling GetObject")
        with patch.dict(os.environ, {"AWS_SESSION_TOKEN": "ambient-token", "AWS_PROFILE": "ambient-profile"}):
            with patch("scripts.validation_oidc.subprocess.run", return_value=access_denied) as run:
                self.assertEqual(aws("http://fixture", credentials, "get-object", denied=True), "AccessDenied")
                environment = run.call_args.kwargs["env"]
                self.assertNotIn("AWS_SESSION_TOKEN", environment)
                self.assertNotIn("AWS_PROFILE", environment)

    def test_invalid_request_only_proves_the_session_token_boundary(self):
        rejected = subprocess.CompletedProcess([], 254, "", "An error occurred (InvalidRequest) when calling GetObject")
        credentials = {"AWS_ACCESS_KEY_ID": "temporary-key", "AWS_SECRET_ACCESS_KEY": "temporary-secret"}
        with patch("scripts.validation_oidc.subprocess.run", return_value=rejected):
            with self.assertRaisesRegex(RuntimeError, "expected access boundary rejection"):
                aws("http://fixture", credentials, "get-object", denied=True)
            self.assertEqual(aws("http://fixture", credentials, "get-object", denied=True,
                                 rejection_codes=frozenset({"InvalidRequest"})), "InvalidRequest")


if __name__ == "__main__":
    unittest.main()
