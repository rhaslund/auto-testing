"""Calibrate the direct-node signing-key rotation checks without running services."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch
from urllib.error import URLError
import xml.etree.ElementTree as ET

from scripts import oidc_jwks_rotation as rotation


DENIAL = b"<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>"


class RotationEvidenceTest(unittest.TestCase):
    def test_only_an_explicit_sts_denial_counts(self):
        self.assertTrue(rotation.access_denied(403, DENIAL))
        for status, body in ((503, DENIAL), (200, DENIAL), (403, b"<Error><Code>Forbidden</Code></Error>"),
                             (403, DENIAL.replace(b"</Error>", b"<AccessKeyId>x</AccessKeyId></Error>")),
                             (403, b"<Other><Code>AccessDenied</Code></Other>")):
            with self.subTest(status=status, body=body):
                self.assertFalse(rotation.access_denied(status, body))
        with self.assertRaises(ET.ParseError):
            rotation.access_denied(403, b"unavailable")

    def test_retired_identity_must_still_be_valid_at_completion(self):
        with patch.object(rotation.oidc, "exchange", return_value=(403, DENIAL)) as exchange:
            with patch.object(rotation.time, "time", return_value=101):
                with self.assertRaisesRegex(RuntimeError, "before"):
                    rotation.assert_retired("node", "old", 100)
                exchange.assert_not_called()
            with patch.object(rotation.time, "time", side_effect=[90, 101]):
                with self.assertRaisesRegex(RuntimeError, "during"):
                    rotation.assert_retired("node", "old", 100)
            with patch.object(rotation.time, "time", return_value=90):
                self.assertEqual(rotation.assert_retired("node", "old", 100), 10)

    def test_refresh_waits_for_denial_but_never_accepts_transport_as_a_verdict(self):
        expiration = (datetime.now(timezone.utc) + timedelta(seconds=900)).isoformat()
        issued = (f"<Response><AccessKeyId>fixture</AccessKeyId><SecretAccessKey>secret</SecretAccessKey>"
                  f"<SessionToken>test</SessionToken><Expiration>{expiration}</Expiration>"
                  "<SubjectFromWebIdentityToken>user</SubjectFromWebIdentityToken></Response>").encode()
        with patch.object(rotation.oidc, "exchange", side_effect=[(403, DENIAL), (200, issued)]):
            with patch.object(rotation.time, "sleep") as sleep:
                self.assertEqual(rotation.refreshed_session("node", "new", "user")["AWS_ACCESS_KEY_ID"], "fixture")
                sleep.assert_called_once()
        with patch.object(rotation.oidc, "exchange", return_value=(403, DENIAL)):
            with patch.object(rotation.time, "monotonic", side_effect=[0, 91]):
                with self.assertRaises(RuntimeError):
                    rotation.refreshed_session("node", "new", "user")
        with patch.object(rotation.oidc, "exchange", side_effect=URLError("connection refused")):
            with self.assertRaises(URLError):
                rotation.refreshed_session("node", "new", "user")

    def test_requires_complete_observations_from_three_nodes(self):
        nodes = ["node-a", "node-b", "node-c"]
        good = {"published_keys": {"old": "key1", "new": "key2"}, "nodes": {node: {
            "initial_session": True, "cached_session_during_outage": True, "replacement_session": True,
            "retired_denial": "403 AccessDenied", "retired_token_seconds_remaining": 100, "s3_readonly": True,
        } for node in nodes}}
        rotation.check_report(nodes, good)
        for key in good["nodes"]["node-b"]:
            incomplete = deepcopy(good)
            del incomplete["nodes"]["node-b"][key]
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                rotation.check_report(nodes, incomplete)
        for endpoints in (["node-a"] * 3, nodes[:2]):
            with self.assertRaises(RuntimeError):
                rotation.check_report(endpoints, good)
        good["published_keys"]["new"] = "key1"
        with self.assertRaises(RuntimeError):
            rotation.check_report(nodes, good)
