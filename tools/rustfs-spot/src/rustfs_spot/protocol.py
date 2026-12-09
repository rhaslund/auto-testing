"""Run a small s3chaos suite against a dedicated loopback endpoint."""

from __future__ import annotations

from importlib.resources import as_file, files
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit

import yaml

from .process import bounded


SUITE = files("rustfs_spot") / "protocol-smoke.yaml"
ACCESS_ENV = "RUSTFS_SPOT_PROTOCOL_ACCESS_KEY"
SECRET_ENV = "RUSTFS_SPOT_PROTOCOL_SECRET_KEY"


def check_protocol(executable):
    path = shutil.which(executable)
    if not path:
        raise ValueError(f"Required executable is unavailable: {executable}")
    binary = str(Path(path).resolve())
    version = subprocess.check_output([binary, "--version"], text=True, timeout=12).strip()
    with tempfile.TemporaryDirectory(prefix="rustfs-spot-protocol-") as validation, as_file(SUITE) as suite:
        command = [binary, "--config", str(Path(validation) / "targets.json"), "--data-dir", validation,
                   "validate", "protocol", str(suite)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise ValueError(f"s3chaos rejected the packaged Protocol suite: {result.stderr.strip()}")
    return {"s3chaos": binary, "s3chaos_version": version}


def protocol_report(state: Path) -> dict:
    reports = list(state.glob("runs/*/artifacts/protocol-suite-summary.json"))
    if len(reports) != 1:
        raise ValueError(f"Expected one s3chaos Protocol summary under {state}.")
    report, = reports
    summary = json.loads(report.read_text())
    cleanup = json.loads(report.with_name("cleanup-report.json").read_text())
    selected = set(yaml.safe_load(SUITE.read_text())["selector"]["cases"])
    cases = summary.get("caseResults", [])
    if (summary.get("status") != "passed" or len(cases) != len(selected)
            or {row.get("caseId") for row in cases} != selected
            or any(row.get("outcome") != "passed" or row.get("cleanupSucceeded") is not True for row in cases)
            or cleanup.get("succeeded") is not True or cleanup.get("leftovers") != []):
        raise ValueError(f"The Protocol suite or its cleanup failed. See {report}.")
    return {"status": "passed", "cases": sorted(selected), "cleanup_verified": True, "summary": str(report)}


def run_protocol(executable, endpoint, access, secret, directory: Path, remaining):
    url = urlsplit(endpoint)
    if (url.scheme != "http" or url.hostname not in ("127.0.0.1", "::1") or not url.port
            or url.username is not None or url.password is not None
            or url.path not in ("", "/") or url.query or url.fragment):
        raise ValueError("Use a dedicated RustFS endpoint at http://127.0.0.1:<port> or http://[::1]:<port>.")
    if not access or not secret:
        raise ValueError("Provide non-empty test administrator credentials in RUSTFS_ACCESS_KEY and RUSTFS_SECRET_KEY.")
    directory.mkdir(parents=True, mode=0o700)
    state = directory / "state"
    target = "rustfs-spot"
    command = [executable, "--config", str(directory / "targets.json"), "--data-dir", str(state)]
    environment = {**os.environ, ACCESS_ENV: access, SECRET_ENV: secret, "NO_PROXY": "127.0.0.1,::1",
                   "no_proxy": "127.0.0.1,::1"}
    with as_file(SUITE) as suite:
        bounded([*command, "init", "--kind", "protocol", "--target", target, "--endpoint", endpoint,
                 "--access-key-env", ACCESS_ENV, "--secret-key-env", SECRET_ENV, "--dedicated"],
                directory / "init.log", remaining(30), env=environment)
        bounded([*command, "doctor", "--kind", "protocol", "--target", target, "--suite", str(suite)],
                directory / "doctor.log", remaining(45), env=environment)
        bounded([*command, "run", "protocol", "--target", target, "--suite", str(suite)],
                directory / "run.log", remaining(180), env=environment)
    return protocol_report(state)
