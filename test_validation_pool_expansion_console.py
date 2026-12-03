from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock

from scripts.validation_pool.expansion_console import (
    _check_decommission_page,
    _check_expand_geometry,
    _check_invalid_candidate,
    _check_rebalance_page,
    _open_login,
    _submit,
    _target,
    format_geometry_pattern,
)


class _RecordingExpect:
    def __init__(self):
        self.assertions = []

    def __call__(self, locator):
        recorder = self

        class Matcher:
            def to_have_count(self, count, **kwargs):
                recorder.assertions.append(("to_have_count", locator, count, kwargs))

            def to_be_visible(self, **kwargs):
                recorder.assertions.append(("to_be_visible", locator, kwargs))

            def to_be_disabled(self, **kwargs):
                recorder.assertions.append(("to_be_disabled", locator, kwargs))

            def to_be_enabled(self, **kwargs):
                recorder.assertions.append(("to_be_enabled", locator, kwargs))

        return Matcher()


class ExpansionConsoleTests(TestCase):
    def test_uses_only_the_disposable_local_console(self):
        self.assertEqual(_target("http://127.0.0.1:9001"), "http://127.0.0.1:9001/rustfs/console")
        with self.assertRaisesRegex(ValueError, "local fixture"):
            _target("https://test-console.example.com")
        with self.assertRaisesRegex(ValueError, "local fixture"):
            _target("http://user@127.0.0.1")

    def test_login_requires_the_packaged_html_before_waiting_for_credentials(self):
        page = MagicMock()
        base = "http://127.0.0.1:9001/rustfs/console"
        for response, message in (
            (None, "no HTTP response"),
            (SimpleNamespace(status=404, headers={"content-type": "text/plain"}), "HTTP 404"),
            (SimpleNamespace(status=200, headers={"content-type": "application/xml"}), "application/xml"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(RuntimeError, message):
                page.goto.return_value = response
                _open_login(page, base)
        page.goto.return_value = SimpleNamespace(status=200, headers={"content-type": "text/html; charset=utf-8"})
        _open_login(page, base)
        page.goto.assert_called_with(f"{base}/auth/login", wait_until="domcontentloaded")

    def test_requires_exact_real_console_submission(self):
        page = MagicMock(url="http://127.0.0.1:9001/rustfs/console/pool-expand")
        response = MagicMock(
            url="http://127.0.0.1:9001/rustfs/admin/v3/pools/preflight",
            request=SimpleNamespace(method="POST", post_data_json={"mode": "expand", "volumesSpec": "poolA poolB"}),
            ok=True,
            status=200,
        )
        response.json.return_value = {"readyForHotReload": True}
        page.expect_response.return_value.__enter__.return_value.value = response
        click = MagicMock()
        reply = _submit(page, "preflight", click, sent={"mode": "expand", "volumesSpec": "poolA poolB"})
        self.assertTrue(reply["readyForHotReload"])
        click.assert_called_once()
        matches = page.expect_response.call_args.args[0]
        self.assertTrue(matches(response))
        self.assertFalse(matches(SimpleNamespace(url=response.url.replace("127.0.0.1", "127.0.0.2"))))
        with self.assertRaisesRegex(ValueError, "different preflight"):
            _submit(page, "preflight", click, sent={"mode": "expand", "volumesSpec": "wrong"})

    def test_format_geometry_pattern_matches_single_and_multi_set_ec(self):
        self.assertIsNotNone(format_geometry_pattern(1, 4, 2).search("Pool 0: 1 x 4 (EC:2+2)"))
        self.assertIsNotNone(format_geometry_pattern(1, 4, 2).search("1×4 (EC:2+2)"))
        self.assertIsNotNone(format_geometry_pattern(2, 16, 4).search("2 x 16 (EC:12+4)"))
        self.assertIsNotNone(format_geometry_pattern(1, 1, 0).search("1 x 1 (EC:1+0)"))
        self.assertIsNone(format_geometry_pattern(2, 16, 4).search("1 x 32 (EC:28+4)"))
        with self.assertRaises(ValueError):
            format_geometry_pattern(1, 4, 4)

    def test_decommission_page_forbids_all_hot_expansion_ui(self):
        page = MagicMock()
        page.locator.side_effect = lambda selector: ("locator", selector)
        page.get_by_text.side_effect = lambda text, **kwargs: ("text", text, kwargs.get("exact"))
        expect = _RecordingExpect()

        result = _check_decommission_page(page, "http://127.0.0.1:9001/rustfs/console", 2, expect_fn=expect)
        self.assertEqual(result["poolCount"], 2)
        self.assertTrue(result["hotExpansionUiAbsent"])
        page.goto.assert_called_once_with(
            "http://127.0.0.1:9001/rustfs/console/pool-decommission", wait_until="domcontentloaded"
        )
        counts = {(loc, cnt) for op, loc, cnt, _ in expect.assertions if op == "to_have_count"}
        self.assertIn((("locator", "tbody tr"), 2), counts)
        self.assertIn((("locator", "#target-volumes-expand"), 0), counts)
        self.assertIn((("locator", "#target-volumes-decommission"), 0), counts)
        self.assertIn((("text", "Zero-Downtime Maintenance & Hot-Reload", False), 0), counts)
        self.assertIn((("text", "Pool Expansion Maintenance", True), 0), counts)

    def test_expand_page_checks_geometry_and_surfaces_invalid_candidate_alert(self):
        page = MagicMock(url="http://127.0.0.1:9001/rustfs/console/pool-expand")
        expect = _RecordingExpect()

        rendered = _check_expand_geometry(page, ((1, 16, 4), (2, 16, 4)), expect_fn=expect)
        self.assertEqual(rendered, ["1 x 16 (EC:12+4)", "2 x 16 (EC:12+4)"])
        self.assertEqual(len([a for a in expect.assertions if a[0] == "to_be_visible"]), 2)

        invalid = "http://node1:9000/data/rustfs{1...4} http://node99:9000/data/rustfs{1...2}"
        rejected_response = MagicMock(
            url="http://127.0.0.1:9001/rustfs/admin/v3/pools/config/check",
            request=SimpleNamespace(method="POST", post_data_json={"mode": "expand", "volumesSpec": invalid}),
            ok=True,
            status=200,
        )
        rejected_response.json.return_value = {"valid": False, "errors": ["stripe width mismatch: 2 != 4"]}
        page.expect_response.return_value.__enter__.return_value.value = rejected_response
        alert_locator = MagicMock()
        alert_locator.inner_text.return_value = "Stripe width mismatch: 2 != 4"
        page.locator.side_effect = lambda selector: SimpleNamespace(first=alert_locator) if "alert" in selector else MagicMock()

        expect_invalid = _RecordingExpect()
        report = _check_invalid_candidate(page, invalid, expect_fn=expect_invalid)
        self.assertEqual(report["alertText"], "Stripe width mismatch: 2 != 4")
        ops = [item[0] for item in expect_invalid.assertions]
        self.assertIn("to_be_visible", ops)
        self.assertIn("to_be_disabled", ops)

        # Must fail if the Console page fails to display alert text.
        alert_locator.inner_text.return_value = "   "
        with self.assertRaisesRegex(ValueError, "failure alert text"):
            _check_invalid_candidate(page, invalid, expect_fn=_RecordingExpect())

        # Must fail if the backend unexpectedly accepted the invalid candidate.
        rejected_response.json.return_value = {"valid": True}
        with self.assertRaisesRegex(ValueError, "accepted an invalid"):
            _check_invalid_candidate(page, invalid, expect_fn=_RecordingExpect())

    def test_rebalance_page_enforces_single_pool_maintenance_and_post_expand_boundaries(self):
        base = "http://127.0.0.1:9001/rustfs/console"
        for boundary, expect_disabled in (
            ("single-pool", True),
            ("maintenance", True),
            ("multi-pool-idle", False),
        ):
            with self.subTest(boundary=boundary):
                page = MagicMock()
                expect = _RecordingExpect()
                report = _check_rebalance_page(
                    page, base, expect_disabled=expect_disabled, boundary=boundary, expect_fn=expect
                )
                self.assertEqual(report["startDisabled"], expect_disabled)
                page.goto.assert_called_once_with(f"{base}/rebalance", wait_until="domcontentloaded")
                ops = [item[0] for item in expect.assertions]
                if expect_disabled:
                    self.assertIn("to_be_disabled", ops)
                    self.assertIn("to_be_visible", ops)
                else:
                    self.assertIn("to_be_enabled", ops)
                    self.assertIn("to_have_count", ops)
