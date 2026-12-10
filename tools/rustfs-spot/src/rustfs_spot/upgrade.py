"""Execute the shared upgrade plan on a disposable ECS host."""

import json
from pathlib import Path
import tarfile
import time
from urllib.parse import urlsplit

from .lifecycle import wait_for


def package_inputs(settings):
    plan = json.loads(settings.upgrade_plan.read_text(encoding="utf-8"))
    files = [(settings.upgrade_plan, "plan.json")]
    for role in ("source", "target", "rc"):
        if role not in plan and role == "rc":
            continue
        artifact = plan[role]
        if "nightly_manifest" in artifact:
            name = artifact["nightly_manifest"]
            if Path(name).name != name or name == "plan.json":
                raise ValueError("Nightly manifests must be adjacent to the plan.")
            path = settings.upgrade_plan.parent / name
            files.append((path, name))
            url = json.loads(path.read_text(encoding="utf-8"))["package_url"]
        else:
            url = artifact.get("url", "")
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query:
            raise ValueError(f"{role} must use an immutable public HTTPS artifact URL.")
    directory = settings.testing_repo / "scripts/validation_pool"
    if not (directory / "upgrade_expansion.py").is_file():
        raise ValueError("The testing checkout does not include the upgrade suite.")
    files.extend((path, f"scripts/validation_pool/{path.name}") for path in sorted(directory.glob("*.py")))
    return files


def collect_evidence(runner, ssh, scp, target, base):
    report = runner.logs / "upgrade-report.json"
    runner.run_command([*scp, f"{target}:{base}/evidence/report.json", str(report)], "upgrade-report-download.log", 20)
    runner.run_command([*ssh, f"tar -czf {base}/evidence.tar.gz -C {base} evidence"], "upgrade-evidence-pack.log", 45)
    runner.run_command(
        [*scp, f"{target}:{base}/evidence.tar.gz", str(runner.logs / "upgrade-evidence.tar.gz")],
        "upgrade-evidence-download.log", 100,
    )
    return report


def run_upgrade(runner, ssh, scp, target):
    """Separate time-bounded public bootstrap from private test execution."""
    archive = runner.private / "upgrade-suite.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        for path, relative in package_inputs(runner.settings):
            bundle.add(path, arcname=relative, recursive=False)
    runner.run_command([*scp, str(archive), f"{target}:/home/spotrun/upgrade-suite.tar.gz"],
                       "upgrade-upload.log", 60)
    base = "/home/spotrun/upgrade"
    entry = f"cd {base}; sudo -n python3 -B -m scripts.validation_pool.upgrade_expansion --config plan.json"
    runner.life.state["public_download_pending"] = True
    runner.life.journal.save()
    started = time.monotonic()
    try:
        runner.change_public(1, True)
        bootstrap = (
            "set -eu; sudo -n cloud-init status --wait; "
            "sudo -n systemctl stop apt-daily.timer apt-daily-upgrade.timer; "
            "timeout 180 sh -c 'while systemctl show -p ActiveState --value apt-daily.service apt-daily-upgrade.service "
            "| grep -Eq \"^(active|activating|deactivating|reloading)$\"; do sleep 2; done'; "
            "sudo -n apt-get -q update; "
            "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -qy install "
            "docker.io python3-boto3 curl e2fsprogs; "
            "sudo -n systemctl start docker; "
            f"mkdir -m 700 {base}; tar -xzf /home/spotrun/upgrade-suite.tar.gz -C {base}; "
            f"{entry} --prefetch --artifact-cache cache"
        )
        runner.run_command([*ssh, bootstrap], "upgrade-bootstrap.log", runner.settings.download_seconds)
    finally:
        if not runner.zero_public():
            runner.change_public(0, False)
            wait_for(runner.zero_public, 30, "removal of temporary public access")
        runner.life.state.update(
            public_download_pending=False, public_bandwidth_restored=True,
            temporary_public_seconds=round(time.monotonic() - started, 3),
        )
        runner.life.journal.save()

    runner.life.state["test"] = "running"
    runner.life.journal.save()
    try:
        command = f"set -eu; {entry} --artifact-cache cache --scratch {base} --evidence-dir evidence"
        runner.run_command([*ssh, command], "upgrade-suite.log", runner.remaining(14400) - 180)
    except Exception:
        try:
            collect_evidence(runner, ssh, scp, target, base)
        except Exception as error:
            runner.life.state["upgrade_evidence_error"] = str(error)
            runner.life.journal.save()
        raise
    report_path = collect_evidence(runner, ssh, scp, target, base)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report.get("pass") is not True or not report.get("cases"):
        raise ValueError("The ECS upgrade suite did not produce passing case evidence.")
    runner.life.state.update(test="passed", upgrade_report=report_path.name)
    runner.life.journal.save()
