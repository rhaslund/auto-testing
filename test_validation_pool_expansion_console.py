from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock

from scripts.validation_pool.expansion_console import _open_login, _submit, _target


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
