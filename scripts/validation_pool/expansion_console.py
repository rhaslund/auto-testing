"""Drive the Console expansion, decommission, and rebalance pages against the disposable candidate."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import re
import time
from urllib.parse import urlsplit

FORBIDDEN_DECOMMISSION_TEXTS = (
    ("Zero-Downtime Maintenance & Hot-Reload", False),
    ("Pool Expansion Maintenance", True),
)
FORBIDDEN_DECOMMISSION_SELECTORS = (
    "#target-volumes-expand",
    "#target-volumes-decommission",
)
FAILURE_ALERT_SELECTOR = 'main [role="alert"]:visible, main [data-slot="alert"]:visible, main .alert-error:visible, main .text-destructive:visible'
CONSOLE_PREFLIGHT_RETRYABLE = re.compile(
    r"format(?:\.json)?.*(?:init|initializing|missing|not\s+(?:found|ready|initialized)|pending|in\s+progress)|"
    r"(?:standby|candidate|joining).*(?:init|initializing|starting|not\s+ready|format|warming|booting)|"
    r"unformatted|disk\s+(?:not\s+ready|initializing)|"
    r"connection\s+refused|temporarily\s+unavailable|service\s+unavailable|retryable|"
    r"peer.*(?:not\s+ready|unreachable|connecting|starting)",
    re.IGNORECASE,
)
CONSOLE_PREFLIGHT_FATAL = re.compile(
    r"(?:stripe|erasure|set).{0,60}(?:width|drives?.per.set).{0,60}(?:mismatch|incompatible|differ)|"
    r"(?:parity|storage.class|\bEC[:= ]+\d).{0,80}(?:mismatch|differ|incompatible|conflict)|"
    r"read.only|EROFS|deployment.?id.{0,60}(?:mismatch|differ)",
    re.IGNORECASE,
)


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


def format_geometry_pattern(set_count: int, drives_per_set: int, parity: int) -> re.Pattern[str]:
    """Build a regex matching the Console stripe geometry string 'sets x drivesPerSet (EC:data+parity)'."""
    data = drives_per_set - parity
    if set_count < 1 or drives_per_set < 1 or parity < 0 or data < 1:
        raise ValueError(
            f"invalid stripe geometry: set_count={set_count}, drives_per_set={drives_per_set}, parity={parity}"
        )
    return re.compile(
        rf"\b{set_count}\s*[x×]\s*{drives_per_set}\s*\(\s*EC\s*:\s*{data}\s*\+\s*{parity}\s*\)",
        re.IGNORECASE,
    )


def _playwright_expect():
    from playwright.sync_api import expect

    return expect


def _button(page, name):
    return page.get_by_role("button", name=name, exact=True)


def _dialog_button(page, name):
    dialog = page.locator('[role="dialog"]:visible, [role="alertdialog"]:visible')
    return _button(dialog, name)


def _submit_response(
    page,
    path: str,
    click: Callable[[], None],
    *,
    sent: dict,
    require_ok: bool = True,
) -> tuple[int, dict]:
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
    try:
        result = response.json()
    except Exception:
        result = {"message": response.text()} if not require_ok else None
    if require_ok and (not response.ok or not isinstance(result, dict)):
        raise RuntimeError(f"Console {path} request failed with HTTP {response.status}")
    return getattr(response, "status", 200 if response.ok else 400), result if isinstance(result, dict) else {}


def _submit(page, path: str, click: Callable[[], None], *, sent: dict) -> dict:
    _, result = _submit_response(page, path, click, sent=sent, require_ok=True)
    return result


def _check_decommission_page(page, base: str, pool_count: int, *, expect_fn=None) -> dict:
    expect = _playwright_expect() if expect_fn is None else expect_fn

    page.goto(f"{base}/pool-decommission", wait_until="domcontentloaded")
    page.get_by_role("heading", name="Pool Decommission", exact=True).wait_for()
    expect(page.locator("tbody tr")).to_have_count(pool_count, timeout=30_000)
    for selector in FORBIDDEN_DECOMMISSION_SELECTORS:
        expect(page.locator(selector)).to_have_count(0)
    for text, exact in FORBIDDEN_DECOMMISSION_TEXTS:
        expect(page.get_by_text(text, exact=exact)).to_have_count(0)
    return {
        "page": "/pool-decommission",
        "poolCount": pool_count,
        "hotExpansionUiAbsent": True,
    }


def _check_expand_geometry(
    page,
    pools: Sequence[tuple[int, int, int]],
    *,
    expect_fn=None,
) -> list[str]:
    expect = _playwright_expect() if expect_fn is None else expect_fn
    verified = []
    for set_count, drives_per_set, parity in pools:
        pattern = format_geometry_pattern(set_count, drives_per_set, parity)
        expect(page.locator("table").get_by_text(pattern).first).to_be_visible(timeout=30_000)
        verified.append(f"{set_count} x {drives_per_set} (EC:{drives_per_set - parity}+{parity})")
    return verified


def _check_invalid_candidate(page, invalid_volumes: str, *, expect_fn=None) -> dict:
    expect = _playwright_expect() if expect_fn is None else expect_fn
    page.locator("#target-volumes-expand").fill(invalid_volumes)
    status, reply = _submit_response(
        page,
        "config/check",
        _button(page, "Check Configuration").click,
        sent={"mode": "expand", "volumesSpec": invalid_volumes},
        require_ok=False,
    )
    if status < 400 and reply.get("valid") is not False:
        raise ValueError(f"Console accepted an invalid expansion candidate: {reply}")
    alert = page.locator(FAILURE_ALERT_SELECTOR).first
    expect(alert).to_be_visible(timeout=15_000)
    alert_text = (alert.inner_text() or "").strip()
    if not alert_text:
        raise ValueError("Console did not surface failure alert text for invalid candidate")
    expect(_button(page, "Exit Maintenance & Hot-Reload")).to_be_disabled(timeout=15_000)
    return {
        "candidate": invalid_volumes,
        "httpStatus": status,
        "alertText": alert_text,
    }


def _check_rebalance_page(
    page,
    base: str,
    *,
    expect_disabled: bool,
    boundary: str,
    expect_fn=None,
) -> dict:
    expect = _playwright_expect() if expect_fn is None else expect_fn
    page.goto(f"{base}/rebalance", wait_until="domcontentloaded")
    page.get_by_role("heading", name=re.compile(r"rebalance", re.I)).first.wait_for()
    start_button = page.get_by_role("button", name=re.compile(r"start\s+rebalance", re.I)).first
    if expect_disabled:
        expect(start_button).to_be_disabled(timeout=30_000)
        if boundary == "maintenance":
            expect(page.get_by_text(re.compile(r"maintenance", re.I)).first).to_be_visible(timeout=15_000)
        elif boundary == "single-pool":
            expect(
                page.get_by_text(re.compile(r"(?:at least\s*(?:2|two)|single.pool|multiple pools|pool)", re.I)).first
            ).to_be_visible(timeout=15_000)
    else:
        expect(start_button).to_be_enabled(timeout=30_000)
        expect(page.locator('[role="alert"][data-variant="destructive"], .alert-error')).to_have_count(0)
    return {
        "page": "/rebalance",
        "boundary": boundary,
        "startDisabled": expect_disabled,
    }


def _preflight_text(payload: dict) -> str:
    parts = [payload[k] for k in ("message", "Message", "error") if isinstance(payload.get(k), str)]
    errors = payload.get("errors")
    if isinstance(errors, list):
        parts.extend(item for item in errors if isinstance(item, str))
    return "\n".join(parts)


def _wait_for_console_preflight(
    page,
    candidate: dict,
    *,
    deadline_seconds: float = 45.0,
    poll_interval: float = 1.0,
) -> dict:
    """Retry transient standby mid-format-init preflight responses (Bug #17) and fail fast on fatal rejections."""
    deadline = time.monotonic() + deadline_seconds
    while True:
        status, preflight = _submit_response(
            page,
            "preflight",
            _button(page, "Run Preflight Check").click,
            sent=candidate,
            require_ok=False,
        )
        if status == 200 and preflight.get("readyForHotReload") is True:
            return preflight
        text = _preflight_text(preflight)
        if CONSOLE_PREFLIGHT_FATAL.search(text):
            raise RuntimeError(f"Console preflight rejected candidate fatally (HTTP {status}): {preflight}")
        is_retryable = (
            status == 503
            or preflight.get("retryable") is True
            or (status in (200, 409, 412, 503) and bool(CONSOLE_PREFLIGHT_RETRYABLE.search(text)))
            or status == 200
        )
        if not is_retryable:
            raise RuntimeError(f"Console preflight failed with HTTP {status}: {preflight}")
        if time.monotonic() >= deadline:
            raise ValueError(f"Console candidate did not pass live preflight: HTTP {status}: {preflight}")
        time.sleep(poll_interval)


def apply_via_console(
    url: str,
    access_key: str,
    secret_key: str,
    target_volumes: str,
    prepare: Callable[[], None],
    *,
    initial_pools: Sequence[tuple[int, int, int]] | None = None,
    expanded_pools: Sequence[tuple[int, int, int]] | None = None,
    invalid_volumes: str | None = None,
) -> dict:
    """Submit the literal expansion candidate through the shipped Console and verify all 3 pool pages."""
    from playwright.sync_api import sync_playwright

    base = _target(url)
    initial_count = len(initial_pools) if initial_pools else 1
    checks: dict[str, object] = {}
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

            checks["decommissionBefore"] = _check_decommission_page(page, base, initial_count)
            checks["rebalanceSinglePool"] = _check_rebalance_page(
                page, base, expect_disabled=True, boundary="single-pool"
            )

            page.goto(f"{base}/pool-expand", wait_until="domcontentloaded")
            page.locator("#target-volumes-expand").wait_for()
            if initial_pools:
                checks["expandGeometryBefore"] = _check_expand_geometry(page, initial_pools)

            _button(page, "Enter Maintenance Mode").click()
            entered = _submit(
                page, "maintenance/enter", _dialog_button(page, "Enter Maintenance Mode").click,
                sent={"mode": "expand"},
            )
            if entered.get("active") is not True or entered.get("configLocked") is not True:
                raise ValueError("Console did not enter expansion maintenance with the topology locked")

            checks["rebalanceMaintenance"] = _check_rebalance_page(
                page, base, expect_disabled=True, boundary="maintenance"
            )
            page.goto(f"{base}/pool-expand", wait_until="domcontentloaded")
            page.locator("#target-volumes-expand").wait_for()

            if invalid_volumes:
                checks["invalidCandidateAlert"] = _check_invalid_candidate(page, invalid_volumes)

            prepare()
            page.locator("#target-volumes-expand").fill(target_volumes)
            candidate = {"mode": "expand", "volumesSpec": target_volumes}
            config = _submit(page, "config/check", _button(page, "Check Configuration").click, sent=candidate)
            if config.get("valid") is not True or config.get("canExitMaintenance") is not True:
                raise ValueError("Console candidate did not pass the configuration check")
            _wait_for_console_preflight(page, candidate)
            _button(page, "Exit Maintenance & Hot-Reload").click()
            cutover_started = time.monotonic()
            result = _submit(
                page, "maintenance/exit", _dialog_button(page, "Hot-Reload Now").click,
                sent={**candidate, "apply": True},
            )
            cutover_finished = time.monotonic()
            if result.get("reloaded") is not True or result.get("maintenanceExited") is not True:
                raise ValueError("Console did not commit the expansion and exit maintenance")

            if expanded_pools:
                page.goto(f"{base}/pool-expand", wait_until="domcontentloaded")
                checks["expandGeometryAfter"] = _check_expand_geometry(page, expanded_pools)
            checks["decommissionAfter"] = _check_decommission_page(page, base, result["newPoolCount"])
            checks["rebalancePostExpand"] = _check_rebalance_page(
                page, base, expect_disabled=False, boundary="multi-pool-idle"
            )
            return {
                **result,
                "cutoverStartedMonotonic": cutover_started,
                "cutoverFinishedMonotonic": cutover_finished,
                "consoleChecks": checks,
            }
        finally:
            browser.close()
