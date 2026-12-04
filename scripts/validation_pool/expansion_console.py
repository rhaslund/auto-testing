"""Drive the Console hot-expansion form against the disposable candidate."""

from collections.abc import Callable
import time
from urllib.parse import urlsplit


def _origin(url: str) -> tuple[str, str]:
    value = urlsplit(url)
    return value.scheme, value.netloc


def _target(url: str) -> str:
    value = urlsplit(url)
    if (
        value.scheme not in ("http", "https")
        or value.hostname not in ("127.0.0.1", "::1", "localhost")
        or value.username is not None
        or value.password is not None
        or value.query
        or value.fragment
        or value.path.rstrip("/") not in ("", "/rustfs/console")
    ):
        raise ValueError("Console driver requires the local fixture's Console URL")
    return f"{value.scheme}://{value.netloc}/rustfs/console"


def _open_login(page, base):
    response = page.goto(f"{base}/auth/login", wait_until="domcontentloaded")
    if response is None:
        raise RuntimeError("Console login page returned no HTTP response")
    media_type = response.headers.get("content-type", "").partition(";")[0].strip().lower()
    if response.status != 200 or media_type != "text/html":
        raise RuntimeError(f"Console login page returned HTTP {response.status} ({media_type or 'no content type'})")


def _button(page, name):
    return page.get_by_role("button", name=name, exact=True)


def _dialog_button(page, name):
    dialog = page.locator('[role="dialog"]:visible, [role="alertdialog"]:visible')
    return _button(dialog, name)


def _submit(page, path: str, click: Callable[[], None], *, sent: dict) -> dict:
    def matching(response):
        return (
            _origin(response.url) == _origin(page.url)
            and urlsplit(response.url).path == f"/rustfs/admin/v3/pools/{path}"
            and response.request.method == "POST"
        )

    with page.expect_response(matching, timeout=90_000) as pending:
        click()
    response = pending.value
    submitted = response.request.post_data_json
    if not isinstance(submitted, dict) or any(submitted.get(key) != value for key, value in sent.items()):
        raise ValueError(f"Console submitted a different {path} request")
    result = response.json()
    if not response.ok or not isinstance(result, dict):
        raise RuntimeError(f"Console {path} request failed with HTTP {response.status}")
    return result


def _check_decommission_page(page, base, pool_count):
    from playwright.sync_api import expect

    page.goto(f"{base}/pool-decommission", wait_until="domcontentloaded")
    page.get_by_role("heading", name="Pool Decommission", exact=True).wait_for()
    expect(page.locator("tbody tr")).to_have_count(pool_count, timeout=30_000)
    expect(page.locator("#target-volumes-expand")).to_have_count(0)
    expect(page.get_by_text("Pool Expansion Maintenance", exact=True)).to_have_count(0)


def apply_via_console(
    url: str,
    access_key: str,
    secret_key: str,
    target_volumes: str,
    prepare: Callable[[], None],
) -> dict:
    """Submit the literal expansion candidate through the shipped Console."""
    from playwright.sync_api import sync_playwright

    base = _target(url)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(locale="en-US", service_workers="block")
            page.set_default_timeout(30_000)
            _open_login(page, base)
            page.locator('input[name="accessKey"]').fill(access_key)
            page.locator('input[name="secretKey"]').fill(secret_key)
            _button(page, "Login").click()
            page.wait_for_url(
                lambda target: not urlsplit(target).path.rstrip("/").endswith("/auth/login")
            )

            _check_decommission_page(page, base, 1)
            page.goto(f"{base}/pool-expand", wait_until="domcontentloaded")
            page.locator("#target-volumes-expand").wait_for()
            _button(page, "Enter Maintenance Mode").click()
            entered = _submit(
                page, "maintenance/enter", _dialog_button(page, "Enter Maintenance Mode").click,
                sent={"mode": "expand"},
            )
            if entered.get("active") is not True or entered.get("configLocked") is not True:
                raise ValueError("Console did not enter expansion maintenance with the topology locked")

            prepare()
            page.locator("#target-volumes-expand").fill(target_volumes)
            candidate = {"mode": "expand", "volumesSpec": target_volumes}
            config = _submit(page, "config/check", _button(page, "Check Configuration").click, sent=candidate)
            if config.get("valid") is not True or config.get("canExitMaintenance") is not True:
                raise ValueError("Console candidate did not pass the configuration check")
            deadline = time.monotonic() + 45
            while True:
                preflight = _submit(page, "preflight", _button(page, "Run Preflight Check").click, sent=candidate)
                if preflight.get("readyForHotReload") is True:
                    break
                if time.monotonic() >= deadline:
                    raise ValueError("Console candidate did not pass live preflight")
                time.sleep(1)
            _button(page, "Exit Maintenance & Hot-Reload").click()
            cutover_started = time.monotonic()
            result = _submit(
                page, "maintenance/exit", _dialog_button(page, "Hot-Reload Now").click,
                sent={**candidate, "apply": True},
            )
            cutover_finished = time.monotonic()
            if result.get("reloaded") is not True or result.get("maintenanceExited") is not True:
                raise ValueError("Console did not commit the expansion and exit maintenance")
            _check_decommission_page(page, base, result["newPoolCount"])
            return {
                **result,
                "cutoverStartedMonotonic": cutover_started,
                "cutoverFinishedMonotonic": cutover_finished,
            }
        finally:
            browser.close()
