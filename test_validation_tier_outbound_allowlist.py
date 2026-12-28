"""Offline acceptance tests for the tier outbound allowlist runner (rustfs/rustfs#11006)."""

import contextlib
import json
import os
from pathlib import Path
import socket
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET

from scripts import tier_outbound_allowlist as case
from scripts.lib.s3_sigv4 import CaseFailed, Response


def response(status=200, body=b"", headers=None):
    return Response(status, "", headers or {}, [], body, 0.0)


class AllowlistTests(unittest.TestCase):
    def test_target_host_must_be_a_shared_ipv4_address(self):
        self.assertEqual(case.normalize_target_host("100.64.0.40"), "100.64.0.40")
        self.assertEqual(case.normalize_target_host("100.127.255.254"), "100.127.255.254")
        for invalid in ("10.0.0.40", "192.168.1.40", "100.63.255.255", "100.128.0.1", "::1", "cold.internal"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                case.normalize_target_host(invalid)

    def test_target_hostname_must_resolve_only_to_the_target_host(self):
        self.assertEqual(case.resolve_endpoint_host("100.64.0.40", None), "100.64.0.40")
        self.assertEqual(case.resolve_endpoint_host("100.64.0.40", "100.64.0.40"), "100.64.0.40")
        with patch.object(case.socket, "getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.0.40", 9000))]):
            self.assertEqual(case.resolve_endpoint_host("100.64.0.40", "cold.example.internal", 9000), "cold.example.internal")
        with patch.object(case.socket, "getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.0.41", 9000))]):
            with self.assertRaisesRegex(ValueError, "resolve only"):
                case.resolve_endpoint_host("100.64.0.40", "cold.example.internal", 9000)
        with patch.object(case.socket, "getaddrinfo", side_effect=socket.gaierror("missing")):
            with self.assertRaisesRegex(ValueError, "could not be resolved"):
                case.resolve_endpoint_host("100.64.0.40", "cold.example.internal", 9000)

    def test_allow_origins_keep_the_exact_target_and_blocked_probe_origins(self):
        origin = "http://cold.example.internal:9000"
        origins = case.build_allow_origins(origin)
        self.assertEqual(
            origins,
            "http://cold.example.internal:9000,http://169.254.169.254:80,http://[fe80::1]:80,http://127.0.0.1:1",
        )
        self.assertEqual(case.tier_origin("100.64.0.40", 9000), "http://100.64.0.40:9000")

    def test_tier_config_matches_rustfs_tier_payload(self):
        body = case.tier_config_body("COLD", "http://cold.example.internal:9000", "cold-bucket", "ak", "sk")
        self.assertEqual(body["type"], "rustfs")
        self.assertEqual(
            body["rustfs"],
            {
                "name": "COLD",
                "endpoint": "http://cold.example.internal:9000",
                "accessKey": "ak",
                "secretKey": "sk",
                "bucket": "cold-bucket",
                "prefix": "",
                "region": "us-east-1",
                "storageClass": "",
            },
        )

    def test_lifecycle_xml_transitions_to_the_named_tier(self):
        root = ET.fromstring(case.transition_lifecycle_xml("COLD"))
        self.assertTrue(root.tag.endswith("LifecycleConfiguration"))
        namespace = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
        rule = root.find("s3:Rule", namespace)
        self.assertIsNotNone(rule)
        self.assertEqual(rule.findtext("s3:Status", namespaces=namespace), "Enabled")
        transition = rule.find("s3:Transition", namespace)
        self.assertIsNotNone(transition)
        self.assertEqual(transition.findtext("s3:Days", namespaces=namespace), "0")
        self.assertEqual(transition.findtext("s3:StorageClass", namespaces=namespace), "COLD")

    def test_policy_refusal_requires_http_400_and_expected_reason(self):
        body = (
            b"<Error><Code>InvalidArgument</Code>"
            b"<Message>tier endpoint is not allowed: outbound URL host '169.254.169.254' is not allowed: metadata endpoint</Message></Error>"
        )
        case.verify_policy_refusal(response(400, body), "metadata endpoint")
        for bad_status, bad_body in (
            (200, b""),
            (500, b"<Error><Code>TierAddFailed</Code></Error>"),
            (400, b"<Error><Code>InvalidArgument</Code><Message>connect failed</Message></Error>"),
            (
                400,
                b"<Error><Code>InvalidArgument</Code><Message>tier endpoint is not allowed: link-local address</Message></Error>",
            ),
        ):
            with self.subTest(status=bad_status, body=bad_body), self.assertRaises(ValueError):
                case.verify_policy_refusal(response(bad_status, bad_body), "metadata endpoint")

    def test_transition_response_requires_an_enqueued_real_run(self):
        good_report = {
            "lifecycle_config_found": True,
            "dry_run": False,
            "tier_failure": 0,
            "transition_failed": 0,
            "eligible": 1,
            "enqueued": 1,
        }
        good = response(body=json.dumps({"state": "completed", "report": good_report}).encode())
        self.assertEqual(case.verify_transition_response(good)["state"], "completed")
        for change in (
            {"lifecycle_config_found": False},
            {"dry_run": True},
            {"tier_failure": 1},
            {"transition_failed": 1},
            {"eligible": 0},
            {"enqueued": 0},
        ):
            report = {**good_report, **change}
            with self.subTest(change=change), self.assertRaises(ValueError):
                case.verify_transition_response(response(body=json.dumps({"state": "partial", "report": report}).encode()))
        with self.assertRaises(ValueError):
            case.verify_transition_response(response(body=json.dumps({"state": "completed"}).encode()))
        with self.assertRaises(CaseFailed):
            case.verify_transition_response(response(500, b"<Error><Code>InternalError</Code></Error>"))

    def test_transitioned_get_requires_the_original_bytes(self):
        case.verify_transitioned_get(response(200, case.PAYLOAD), case.PAYLOAD)
        with self.assertRaises(ValueError):
            case.verify_transitioned_get(response(200, b"changed"), case.PAYLOAD)
        with self.assertRaises(CaseFailed):
            case.verify_transitioned_get(response(404, b""), case.PAYLOAD)

    def test_remote_keys_reads_complete_listing(self):
        client = Mock()
        client.request.return_value = response(
            body=(
                b"<ListBucketResult><IsTruncated>false</IsTruncated>"
                b"<Contents><Key>object-one</Key></Contents><Contents><Key>object-two</Key></Contents>"
                b"</ListBucketResult>"
            )
        )
        self.assertEqual(case.remote_keys(client, "cold"), ["object-one", "object-two"])
        client.request.return_value = response(
            body=b"<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>object-one</Key></Contents></ListBucketResult>"
        )
        with self.assertRaisesRegex(ValueError, "truncated"):
            case.remote_keys(client, "cold")

    def test_wait_for_transitioned_read_requires_cold_header_and_bytes(self):
        target = Mock()
        source = Mock()
        target.request.return_value = response(
            body=b"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>remote-key</Key></Contents></ListBucketResult>"
        )
        standard = response(200, headers={"x-amz-storage-class": "STANDARD"})
        cold = response(200, headers={"x-amz-storage-class": "COLD"})
        get = response(200, case.PAYLOAD)
        source.request.side_effect = [standard, cold, get]
        clock = 0.0

        def advance(_seconds):
            nonlocal clock
            clock += 1.0

        timer = Mock(monotonic=lambda: clock, sleep=advance)
        with patch.object(case, "time", timer):
            result = case.wait_for_transitioned_read(
                source, target, "hot", "cold", "key", case.PAYLOAD, timeout_secs=10
            )
        self.assertEqual(result["remote_key_count"], 1)
        self.assertEqual(result["storage_class"], "COLD")
        self.assertEqual(result["body"].body, case.PAYLOAD)
        self.assertEqual(source.request.call_args_list[0].args[:2], ("HEAD", "/hot/key"))

        source.request.side_effect = [standard]
        with patch.object(case, "time", Mock(monotonic=lambda: clock, sleep=advance)):
            with self.assertRaisesRegex(ValueError, "did not transition"):
                case.wait_for_transitioned_read(source, target, "hot", "cold", "key", case.PAYLOAD, timeout_secs=1)

    def test_exercise_wires_blocked_probes_and_reads_the_transitioned_object(self):
        class FakeSocket:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def bind(self, _address):
                return None

            def getsockname(self):
                return ("100.64.0.40", 9100)

            def close(self):
                return None

        target = Mock()
        source = Mock()

        def source_request(method, path, **kwargs):
            if method == "PUT" and path == case.ADMIN_TIER:
                tier = json.loads(kwargs["body"])["rustfs"]
                endpoint = tier["endpoint"]
                if tier["name"] == case.TIER_NAME:
                    self.assertTrue(endpoint.startswith("http://100.64.0.40:9001"))
                    return response(200)
                reason = next(
                    (
                        reason
                        for fragment, reason in (
                            ("169.254.169.254", "metadata endpoint"),
                            ("fe80::1", "link-local address"),
                            ("127.0.0.1:1", "loopback address"),
                            ("100.64.0.40:9100", "shared address"),
                        )
                        if fragment in endpoint
                    ),
                    None,
                )
                self.assertIsNotNone(reason, endpoint)
                return response(
                    400,
                    (
                        "<Error><Code>InvalidArgument</Code><Message>tier endpoint is not allowed: "
                        f"{reason}</Message></Error>"
                    ).encode(),
                )
            if method == "PUT" and path == f"/{case.HOT_BUCKET}" and "query" in kwargs:
                self.assertEqual(kwargs["query"], {"lifecycle": ""})
                return response(200)
            if method == "PUT" and path == f"/{case.HOT_BUCKET}/{case.OBJECT_KEY}":
                self.assertEqual(kwargs["body"], case.PAYLOAD)
                return response(200)
            if method == "POST" and path == case.TRANSITION_RUN:
                self.assertEqual(kwargs["query"]["tier"], case.TIER_NAME)
                report = {
                    "lifecycle_config_found": True,
                    "dry_run": False,
                    "tier_failure": 0,
                    "transition_failed": 0,
                    "eligible": 1,
                    "enqueued": 1,
                }
                return response(body=json.dumps({"state": "completed", "report": report}).encode())
            if method == "HEAD":
                return response(200, headers={"x-amz-storage-class": case.TIER_NAME})
            if method == "GET":
                return response(200, case.PAYLOAD)
            return response(200)

        source.request.side_effect = source_request
        target.request.side_effect = lambda method, path, **kwargs: (
            response(
                body=(
                    b"<ListBucketResult><IsTruncated>false</IsTruncated>"
                    b"<Contents><Key>remote-key</Key></Contents></ListBucketResult>"
                )
            )
            if method == "GET"
            else response(200)
        )
        with (
            patch.object(
                case,
                "rustfs_server",
                side_effect=[contextlib.nullcontext((9001, target)), contextlib.nullcontext((9002, source))],
            ),
            patch.object(case.socket, "socket", return_value=FakeSocket()),
        ):
            result = case.exercise(Path("/unused/rustfs"), "100.64.0.40")
        self.assertEqual(result["case_id"], case.CASE_ID)
        self.assertEqual(result["endpoint_host"], "100.64.0.40")
        self.assertEqual(result["transition_state"], "completed")
        self.assertEqual(result["remote_keys"], 1)
        self.assertEqual(result["transitioned_get_bytes"], len(case.PAYLOAD))
        self.assertEqual(
            [entry["name"] for entry in result["blocked_endpoints"]],
            ["DENYMETA", "DENYLINK", "DENYLOOP", "DENYSHARED"],
        )

    @unittest.skipUnless(
        os.environ.get("RUSTFS_BIN") and os.environ.get("RUSTFS_TIER_TARGET_HOST"),
        "set RUSTFS_BIN and RUSTFS_TIER_TARGET_HOST to test a local RustFS binary",
    )
    def test_tier_outbound_allowlist_on_local_binary(self):
        case.exercise(
            Path(os.environ["RUSTFS_BIN"]),
            os.environ["RUSTFS_TIER_TARGET_HOST"],
            os.environ.get("RUSTFS_TIER_TARGET_HOSTNAME"),
        )


if __name__ == "__main__":
    unittest.main()
