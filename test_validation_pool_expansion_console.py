from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sys
import threading
from types import ModuleType, SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, patch

from scripts.validation_pool import expansion_console as console
from scripts.validation_pool.expansion_console import (
    CONSOLE_PREFLIGHT_FATAL,
    FAILURE_ALERT_SELECTOR,
    REBALANCE_ALERT_SELECTOR,
    SINGLE_POOL_GUARD_PATTERN,
    _check_decommission_page,
    _check_expand_geometry,
    _check_invalid_candidate,
    _check_rebalance_page,
    _open_login,
    _preflight_text,
    _submit,
    _target,
    _wait_for_console_preflight,
    apply_via_console,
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
        counts = {(item[1], item[2]) for item in expect.assertions if item[0] == "to_have_count"}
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

    def test_expand_geometry_requires_exact_row_count_and_distinct_matching_rows(self):
        class _RowTextLocator:
            def __init__(self, row_text: str, pattern):
                self._matched = bool(pattern.search(row_text))
                self.first = self

            @property
            def visible(self) -> bool:
                return self._matched

        class _RowLocator:
            def __init__(self, row_text: str):
                self._text = row_text

            def get_by_text(self, pattern):
                return _RowTextLocator(self._text, pattern)

        class _RowsLocator:
            def __init__(self, rows: list[str]):
                self._rows = rows

            @property
            def count_value(self) -> int:
                return len(self._rows)

            def nth(self, index: int):
                return _RowLocator(self._rows[index])

        def strict_expect(locator):
            class _Matcher:
                def to_have_count(self, expected_count, **_kwargs):
                    if locator.count_value != expected_count:
                        raise AssertionError(f"Expected {expected_count} rows, got {locator.count_value}")

                def to_be_visible(self, **_kwargs):
                    if not locator.visible:
                        raise AssertionError("Expected matching geometry cell to be visible in pool row")

            return _Matcher()

        def make_page(rows: list[str]):
            page = MagicMock()
            page.locator.side_effect = lambda selector: _RowsLocator(rows) if selector == "table tbody tr" else MagicMock()
            return page

        # Symmetric 1x4->+1x4 passes when BOTH rows display 1 x 4 (EC:2+2).
        symmetric_ok = make_page(["Pool 0 | 1 x 4 (EC:2+2)", "Pool 1 | 1 x 4 (EC:2+2)"])
        rendered = _check_expand_geometry(symmetric_ok, ((1, 4, 2), (1, 4, 2)), expect_fn=strict_expect)
        self.assertEqual(rendered, ["1 x 4 (EC:2+2)", "1 x 4 (EC:2+2)"])

        # Symmetric 1x4->+1x4 MUST FAIL if Pool 1 displays wrong geometry even though Pool 0 matches!
        symmetric_bad_pool1 = make_page(["Pool 0 | 1 x 4 (EC:2+2)", "Pool 1 | 1 x 2 (EC:1+1)"])
        with self.assertRaisesRegex(AssertionError, "visible in pool row"):
            _check_expand_geometry(symmetric_bad_pool1, ((1, 4, 2), (1, 4, 2)), expect_fn=strict_expect)

        # Missing row (only 1 row rendered for 2 pools) MUST FAIL!
        missing_row = make_page(["Pool 0 | 1 x 4 (EC:2+2)"])
        with self.assertRaisesRegex(AssertionError, "Expected 2 rows, got 1"):
            _check_expand_geometry(missing_row, ((1, 4, 2), (1, 4, 2)), expect_fn=strict_expect)

        # Extra row MUST FAIL!
        extra_row = make_page(["Pool 0 | 1 x 4 (EC:2+2)", "Pool 1 | 1 x 4 (EC:2+2)", "Pool 2 | 1 x 4 (EC:2+2)"])
        with self.assertRaisesRegex(AssertionError, "Expected 2 rows, got 3"):
            _check_expand_geometry(extra_row, ((1, 4, 2), (1, 4, 2)), expect_fn=strict_expect)

        # Empty expected pool sequence is rejected.
        with self.assertRaisesRegex(ValueError, "at least one pool"):
            _check_expand_geometry(symmetric_ok, (), expect_fn=strict_expect)

    def test_invalid_candidate_rejects_server_auth_errors_and_requires_geometry_diagnostic(self):
        invalid = "http://node1:9000/data/rustfs{1...4} http://198.51.100.99:9000/data/rustfs{1...2}"

        def make_page(status: int, payload: dict, alert_texts: list[str] | str):
            page = MagicMock(url="http://127.0.0.1:9001/rustfs/console/pool-expand")
            resp = MagicMock(
                url="http://127.0.0.1:9001/rustfs/admin/v3/pools/config/check",
                request=SimpleNamespace(method="POST", post_data_json={"mode": "expand", "volumesSpec": invalid}),
                ok=(200 <= status < 300),
                status=status,
            )
            resp.json.return_value = payload
            page.expect_response.return_value.__enter__.return_value.value = resp

            if isinstance(alert_texts, list):
                first_loc = MagicMock()
                first_loc.inner_text.return_value = alert_texts[0] if alert_texts else ""
                alerts_loc = SimpleNamespace(first=first_loc, all_inner_texts=lambda: list(alert_texts))
            else:
                first_loc = MagicMock()
                first_loc.inner_text.return_value = alert_texts
                alerts_loc = SimpleNamespace(first=first_loc)
            page.locator.side_effect = (
                lambda selector: alerts_loc if selector == FAILURE_ALERT_SELECTOR else MagicMock()
            )
            return page

        # Valid 4xx validation rejection statuses (400/409/412/422) with geometry diagnostic pass,
        # including multi-element alert text collected via all_inner_texts().
        for code in (400, 409, 412, 422):
            with self.subTest(valid_reject_status=code):
                page = make_page(
                    code,
                    {"error": "invalid set drive count: stripe width mismatch 2 != 4"},
                    ["Validation Failed", "Stripe width mismatch: 2 != 4"],
                )
                report = _check_invalid_candidate(page, invalid, expect_fn=_RecordingExpect())
                self.assertEqual(report["httpStatus"], code)
                self.assertIn("Stripe width mismatch", report["alertText"])

        # Server/auth/routing errors (401/403/404/500/502/503) MUST FAIL even if a generic alert is shown!
        for bad_status in (401, 403, 404, 500, 502, 503):
            with self.subTest(bad_status=bad_status), self.assertRaisesRegex(RuntimeError, f"HTTP {bad_status}"):
                page = make_page(
                    bad_status,
                    {"error": "stripe width mismatch (should still fail on server/auth status)"},
                    "Stripe width mismatch",
                )
                _check_invalid_candidate(page, invalid, expect_fn=_RecordingExpect())

        # Unrelated 400 error lacking geometry/width diagnostic MUST FAIL!
        with self.assertRaisesRegex(ValueError, "lacked expected diagnostic"):
            page = make_page(400, {"error": "malformed JSON payload"}, "Malformed JSON payload")
            _check_invalid_candidate(page, invalid, expect_fn=_RecordingExpect())

        # Backend returns geometry diagnostic, but Console alert hides it with generic text -> MUST FAIL!
        with self.assertRaisesRegex(ValueError, "did not surface the expected validation diagnostic"):
            page = make_page(200, {"valid": False, "errors": ["stripe width mismatch: 2 != 4"]}, "Unexpected error")
            _check_invalid_candidate(page, invalid, expect_fn=_RecordingExpect())

        # HTTP 200 with valid=False but canExitMaintenance=True MUST FAIL!
        with self.assertRaisesRegex(ValueError, "accepted an invalid"):
            page = make_page(
                200,
                {"valid": False, "canExitMaintenance": True, "errors": ["stripe width mismatch"]},
                "Stripe width mismatch",
            )
            _check_invalid_candidate(page, invalid, expect_fn=_RecordingExpect())

    def test_preflight_text_nested_envelopes_fatal_parity_and_no_http200_retry_loop(self):
        candidate = {"mode": "expand", "volumesSpec": "pool0 pool1"}

        # _preflight_text must inspect nested configCheck, diff, nodes (list & dict), and dict errors.
        nested_payload = {
            "readyForHotReload": False,
            "configCheck": {"valid": False, "errors": ["STANDARD parity mismatch: EC:2 != EC:4"]},
            "diff": {"message": "deployment_id mismatch detected"},
            "nodes": [
                {"node": "node5", "error": "cannot persist startup.env: permission denied"},
                {"node": "node6", "errors": [{"message": "invalid set drive count"}]},
            ],
        }
        extracted = _preflight_text(nested_payload)
        self.assertIn("STANDARD parity mismatch", extracted)
        self.assertIn("deployment_id mismatch", extracted)
        self.assertIn("permission denied", extracted)
        self.assertIn("invalid set drive count", extracted)

        # CONSOLE_PREFLIGHT_FATAL covers all expansion_gate.PREFLIGHT_FATAL_REJECTION categories.
        for fatal_msg in (
            "incorrect number of endpoints for pool 1",
            "invalid set drive count: 3",
            "STANDARD parity mismatch: EC:2 != EC:4",
            "EC:3 exceeds maximum parity for width 4",
            "cannot persist startup.env: permission denied",
            "startup.env is not writable (EROFS)",
            "deployment ID conflict between pool 0 and pool 1",
        ):
            with self.subTest(fatal_msg=fatal_msg):
                self.assertIsNotNone(CONSOLE_PREFLIGHT_FATAL.search(fatal_msg))

        def make_response(status: int, payload: dict):
            resp = MagicMock(
                url="http://127.0.0.1:9001/rustfs/admin/v3/pools/preflight",
                request=SimpleNamespace(method="POST", post_data_json=candidate),
                ok=(200 <= status < 300),
                status=status,
            )
            resp.json.return_value = payload
            return resp

        # 1. Nested configCheck parity mismatch on HTTP 200 AND HTTP 503 fails FAST on attempt 1!
        for code in (200, 503):
            with self.subTest(nested_fatal_status=code):
                page = MagicMock(url="http://127.0.0.1:9001/rustfs/console/pool-expand")
                calls = 0

                def _next_fatal(_code=code):
                    nonlocal calls
                    calls += 1
                    return SimpleNamespace(
                        value=make_response(
                            _code,
                            {
                                "readyForHotReload": False,
                                "configCheck": {"valid": False, "errors": ["STANDARD parity mismatch: EC:2 != EC:4"]},
                            },
                        )
                    )

                page.expect_response.return_value.__enter__.side_effect = _next_fatal
                with self.assertRaisesRegex(RuntimeError, r"rejected candidate fatally"):
                    _wait_for_console_preflight(page, candidate, deadline_seconds=5.0, poll_interval=0.001)
                self.assertEqual(calls, 1)

        # 2. Retryable mid-format-init inside nested nodes[] on HTTP 412 RETRIES instead of fatally aborting!
        page_retry = MagicMock(url="http://127.0.0.1:9001/rustfs/console/pool-expand")
        seq = iter([
            make_response(412, {"nodes": [{"node": "node5", "error": "standby candidate format.json initializing"}]}),
            make_response(200, {"nodes": {"node5": {"reason": "peer not ready"}}, "readyForHotReload": False}),
            make_response(200, {"readyForHotReload": True}),
        ])
        page_retry.expect_response.return_value.__enter__.side_effect = lambda: SimpleNamespace(value=next(seq))
        ok_reply = _wait_for_console_preflight(page_retry, candidate, deadline_seconds=5.0, poll_interval=0.001)
        self.assertTrue(ok_reply["readyForHotReload"])

        # 3. Non-retryable HTTP 200 fails FAST on attempt 1 (no `or status == 200` 45s poll loop!).
        for payload in (
            {"readyForHotReload": False, "errors": ["foreign cluster disk on node2"]},
            {"readyForHotReload": False},
        ):
            with self.subTest(non_retryable_200=payload):
                page_200 = MagicMock(url="http://127.0.0.1:9001/rustfs/console/pool-expand")
                calls = 0

                def _next_200(_payload=payload):
                    nonlocal calls
                    calls += 1
                    return SimpleNamespace(value=make_response(200, _payload))

                page_200.expect_response.return_value.__enter__.side_effect = _next_200
                with self.assertRaisesRegex(RuntimeError, r"Console preflight failed with HTTP 200"):
                    _wait_for_console_preflight(page_200, candidate, deadline_seconds=5.0, poll_interval=0.001)
                self.assertEqual(calls, 1)

        # 4. Auth/server status (401/403/500) fails fast even if payload sets retryable=True.
        for bad_code in (401, 403, 500):
            with self.subTest(non_retryable_status=bad_code):
                page_err = MagicMock(url="http://127.0.0.1:9001/rustfs/console/pool-expand")
                calls = 0

                def _next_err(_code=bad_code):
                    nonlocal calls
                    calls += 1
                    return SimpleNamespace(value=make_response(_code, {"retryable": True, "error": "auth/server error"}))

                page_err.expect_response.return_value.__enter__.side_effect = _next_err
                with self.assertRaisesRegex(RuntimeError, f"HTTP {bad_code}"):
                    _wait_for_console_preflight(page_err, candidate, deadline_seconds=5.0, poll_interval=0.001)
                self.assertEqual(calls, 1)

    def test_rebalance_page_single_pool_regex_and_post_expand_alert_selectors(self):
        # Bare 'pool' / navigation labels must NEVER satisfy the single-pool guard pattern.
        for unrelated in ("Pool", "Pools", "Pool 0", "Pool Expansion", "Pool Decommission", "Active pool list"):
            with self.subTest(unrelated=unrelated):
                self.assertIsNone(SINGLE_POOL_GUARD_PATTERN.search(unrelated))

        for guard_text in (
            "Rebalance requires at least 2 pools",
            "At least two pools are required",
            "Single-pool clusters cannot be rebalanced",
            "Multiple pools are required to start rebalance",
            "Only 1 pool is active",
            "More than one pool is needed",
            "Add another pool before rebalancing",
        ):
            with self.subTest(guard_text=guard_text):
                self.assertIsNotNone(SINGLE_POOL_GUARD_PATTERN.search(guard_text))

        base = "http://127.0.0.1:9001/rustfs/console"
        # Single-pool check scopes to <main> and uses SINGLE_POOL_GUARD_PATTERN.
        page_single = MagicMock()
        main_loc = MagicMock()
        page_single.locator.side_effect = lambda sel: main_loc if sel == "main" else MagicMock()
        _check_rebalance_page(page_single, base, expect_disabled=True, boundary="single-pool", expect_fn=_RecordingExpect())
        page_single.locator.assert_called_with("main")
        main_loc.get_by_text.assert_called_once_with(SINGLE_POOL_GUARD_PATTERN)

        # Unknown disabled boundary raises ValueError.
        with self.assertRaisesRegex(ValueError, "Unknown disabled rebalance boundary"):
            _check_rebalance_page(MagicMock(), base, expect_disabled=True, boundary="bogus", expect_fn=_RecordingExpect())

        # Post-expand check asserts count == 0 on REBALANCE_ALERT_SELECTOR covering all alert variants.
        page_enabled = MagicMock()
        page_enabled.locator.side_effect = lambda sel: ("locator", sel)
        expect = _RecordingExpect()
        _check_rebalance_page(page_enabled, base, expect_disabled=False, boundary="multi-pool-idle", expect_fn=expect)
        counts = {(item[1], item[2]) for item in expect.assertions if item[0] == "to_have_count"}
        self.assertIn((("locator", REBALANCE_ALERT_SELECTOR), 0), counts)
        for required_part in (
            'main [role="alert"]:visible',
            'main [data-slot="alert"]:visible',
            'main .alert-error:visible',
            'main .text-destructive:visible',
            '[role="alert"][data-variant="destructive"]:visible',
        ):
            self.assertIn(required_part, REBALANCE_ALERT_SELECTOR)

    def test_apply_via_console_aborts_maintenance_on_post_enter_failures_and_skips_otherwise(self):
        recorded_aborts: list[dict] = []

        class _AbortHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length).decode("utf-8") if length else ""
                recorded_aborts.append({
                    "path": self.path,
                    "auth": self.headers.get("Authorization", ""),
                    "body": json.loads(raw_body) if raw_body else None,
                })
                reply = json.dumps({"aborted": True, "maintenanceExited": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, _format, *_args):
                return

        server = HTTPServer(("127.0.0.1", 0), _AbortHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join(timeout=2.0)))
        console_url = f"http://127.0.0.1:{port}"

        def make_fake_playwright_module():
            browser = MagicMock()
            page = MagicMock(url=f"{console_url}/rustfs/console/pool-expand")
            browser.new_page.return_value = page
            pw = MagicMock()
            pw.chromium.launch.return_value = browser
            ctx = MagicMock()
            ctx.__enter__.return_value = pw
            ctx.__exit__.return_value = False
            mod = ModuleType("playwright.sync_api")
            mod.sync_playwright = lambda: ctx
            parent_mod = ModuleType("playwright")
            parent_mod.sync_api = mod
            return {"playwright": parent_mod, "playwright.sync_api": mod}, browser

        # 1. Fatal preflight rejection after maintenance/enter MUST submit SigV4 maintenance/exit {apply: false}!
        recorded_aborts.clear()
        fake_mods, browser = make_fake_playwright_module()
        with patch.dict(sys.modules, fake_mods), \
             patch.object(console, "_open_login"), \
             patch.object(console, "_check_decommission_page", return_value={"ok": True}), \
             patch.object(console, "_check_rebalance_page", return_value={"ok": True}), \
             patch.object(console, "_check_expand_geometry", return_value=["1 x 4 (EC:2+2)"]), \
             patch.object(
                 console, "_submit",
                 side_effect=[
                     {"active": True, "configLocked": True},
                     {"valid": True, "canExitMaintenance": True},
                 ],
             ), \
             patch.object(
                 console, "_wait_for_console_preflight",
                 side_effect=RuntimeError("Console preflight rejected candidate fatally"),
             ), \
             self.assertRaisesRegex(RuntimeError, "rejected candidate fatally"):
            apply_via_console(
                console_url, "test-ak", "test-sk", "pool0 pool1", lambda: None,
                initial_pools=((1, 4, 2),), expanded_pools=((1, 4, 2), (1, 4, 2)),
            )
        browser.close.assert_called_once()
        self.assertEqual(len(recorded_aborts), 1)
        self.assertEqual(recorded_aborts[0]["path"], "/rustfs/admin/v3/pools/maintenance/exit")
        self.assertEqual(recorded_aborts[0]["body"], {"mode": "expand", "apply": False})
        self.assertIn("AWS4-HMAC-SHA256", recorded_aborts[0]["auth"])

        # 2. Failure during invalid-candidate check or config/check after maintenance/enter ALSO aborts maintenance!
        recorded_aborts.clear()
        fake_mods, browser = make_fake_playwright_module()
        with patch.dict(sys.modules, fake_mods), \
             patch.object(console, "_open_login"), \
             patch.object(console, "_check_decommission_page", return_value={"ok": True}), \
             patch.object(console, "_check_rebalance_page", return_value={"ok": True}), \
             patch.object(console, "_check_expand_geometry", return_value=["1 x 4 (EC:2+2)"]), \
             patch.object(console, "_submit", return_value={"active": True, "configLocked": True}), \
             patch.object(
                 console, "_check_invalid_candidate",
                 side_effect=RuntimeError("Console invalid-candidate check failed with unexpected HTTP 500"),
             ), \
             self.assertRaisesRegex(RuntimeError, "HTTP 500"):
            apply_via_console(
                console_url, "test-ak", "test-sk", "pool0 pool1", lambda: None,
                initial_pools=((1, 4, 2),), invalid_volumes="pool0 bad",
            )
        browser.close.assert_called_once()
        self.assertEqual(len(recorded_aborts), 1)
        self.assertEqual(recorded_aborts[0]["body"], {"mode": "expand", "apply": False})

        # 3. Failure BEFORE maintenance/enter MUST NOT submit maintenance/exit.
        recorded_aborts.clear()
        fake_mods, browser = make_fake_playwright_module()
        with patch.dict(sys.modules, fake_mods), \
             patch.object(console, "_open_login"), \
             patch.object(console, "_check_decommission_page", return_value={"ok": True}), \
             patch.object(console, "_check_rebalance_page", return_value={"ok": True}), \
             patch.object(console, "_check_expand_geometry", side_effect=AssertionError("bad pre-enter geometry")), \
             self.assertRaisesRegex(AssertionError, "bad pre-enter geometry"):
            apply_via_console(
                console_url, "test-ak", "test-sk", "pool0 pool1", lambda: None,
                initial_pools=((1, 4, 2),),
            )
        browser.close.assert_called_once()
        self.assertEqual(recorded_aborts, [])

        # 4. Failure AFTER maintenance/exit (apply=true, maintenanceExited=true) MUST NOT call abort again.
        recorded_aborts.clear()
        fake_mods, browser = make_fake_playwright_module()
        with patch.dict(sys.modules, fake_mods), \
             patch.object(console, "_open_login"), \
             patch.object(console, "_check_decommission_page", return_value={"ok": True}), \
             patch.object(console, "_check_rebalance_page", return_value={"ok": True}), \
             patch.object(
                 console, "_check_expand_geometry",
                 side_effect=[["1 x 4 (EC:2+2)"], AssertionError("post-expand geometry mismatch")],
             ), \
             patch.object(
                 console, "_submit",
                 side_effect=[
                     {"active": True, "configLocked": True},
                     {"valid": True, "canExitMaintenance": True},
                     {"reloaded": True, "maintenanceExited": True, "newPoolCount": 2},
                 ],
             ), \
             patch.object(console, "_wait_for_console_preflight", return_value={"readyForHotReload": True}), \
             self.assertRaisesRegex(AssertionError, "post-expand geometry mismatch"):
            apply_via_console(
                console_url, "test-ak", "test-sk", "pool0 pool1", lambda: None,
                initial_pools=((1, 4, 2),), expanded_pools=((1, 4, 2), (1, 4, 2)),
            )
        browser.close.assert_called_once()
        self.assertEqual(recorded_aborts, [])

        # 5. Secondary abort error MUST NEVER mask the original failure exception.
        fake_mods, browser = make_fake_playwright_module()
        with patch.dict(sys.modules, fake_mods), \
             patch.object(console, "_open_login"), \
             patch.object(console, "_check_decommission_page", return_value={"ok": True}), \
             patch.object(console, "_check_rebalance_page", return_value={"ok": True}), \
             patch.object(console, "_check_expand_geometry", return_value=["1 x 4 (EC:2+2)"]), \
             patch.object(
                 console, "_submit",
                 side_effect=[
                     {"active": True, "configLocked": True},
                     {"valid": False, "canExitMaintenance": False},
                 ],
             ), \
             patch.object(console, "_abort_maintenance_request", side_effect=OSError("connection refused")), \
             self.assertRaisesRegex(ValueError, "did not pass the configuration check"):
            apply_via_console(
                console_url, "test-ak", "test-sk", "pool0 pool1", lambda: None,
                initial_pools=((1, 4, 2),),
            )
        browser.close.assert_called_once()
