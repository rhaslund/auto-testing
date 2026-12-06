"""Deployment settings and preflight checks for 1x4 test runs."""

from dataclasses import dataclass
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
from urllib.parse import urlsplit

from .config import Budget, Search, money, names, positive_integer, section
from .protocol import check_protocol


PROFILE_CONFIG = Path.home() / ".aliyun/config.json"


def session_profile(name):
    profiles = json.loads(PROFILE_CONFIG.read_text()).get("profiles", [])
    matches = [profile for profile in profiles if profile.get("name") == name]
    if len(matches) != 1:
        raise ValueError("Session Manager requires a named profile in the local Alibaba Cloud CLI configuration.")
    return matches[0]


@dataclass(frozen=True)
class RunSettings:
    region: str
    zone: str
    budget: Budget
    bid: Decimal
    cleanup_minutes: int
    assistant_regions: tuple[str, ...]
    manage_assistant: bool
    bootstrap: str
    download_seconds: int
    suite: str
    s3chaos: str
    aws: str
    rc: str
    session_cli: str
    testing_repo: Path
    manifest: Path
    artifact: Path
    results: Path

    @classmethod
    def load(cls, config: dict, search: Search, args) -> "RunSettings":
        run = section(config, "run")
        if len(search.regions) != 1:
            raise ValueError("Select one configured region for run with --region.")
        region, = search.regions
        zone = args.zone or run.get("zone")
        if not isinstance(zone, str) or not re.fullmatch(re.escape(region) + r"-?[a-z][a-z0-9]*", zone):
            raise ValueError("Select a run availability zone within the requested region.")
        budget = Budget.load(config)
        if budget.hourly is None or budget.run is None or not budget.lifetime_minutes or budget.lifetime_minutes < 31:
            raise ValueError("Set hourly and per-run budgets and a lifetime of at least 31 minutes for ECS auto-release.")
        reserve = positive_integer(run.get("cleanup_reserve_minutes", 15), "run.cleanup_reserve_minutes")
        if reserve is None or reserve >= budget.lifetime_minutes:
            raise ValueError("The cleanup reserve must fit within the run lifetime.")
        spot = section(section(config, "cloud"), "spot")
        bid = money(section(spot, "price_limit_per_type").get(search.instance_types[0]), "cloud.spot.price_limit_per_type")
        if (len(search.instance_types) != 1 or search.strategy != "SpotWithPriceLimit" or bid is None
                or bid != bid.quantize(Decimal("0.001"))):
            raise ValueError("Run requires one selected instance type and a SpotWithPriceLimit bid with up to three decimals.")
        transport = run.get("artifact_transport", "ssh-upload")
        if transport not in ("ssh-upload", "public-download"):
            raise ValueError("run.artifact_transport must be ssh-upload or public-download.")
        timeout = positive_integer(run.get("download_seconds", 190), "run.download_seconds")
        if timeout is None:
            raise ValueError("Set run.download_seconds to a positive timeout.")
        assist = tuple(dict.fromkeys((region, *names(run.get("assistant_readback_regions", [region]),
                                                  "run.assistant_readback_regions", r"[a-z][a-z0-9-]+"))))
        manage = run.get("manage_cloud_assistant", False)
        if type(manage) is not bool:
            raise ValueError("run.manage_cloud_assistant must be a boolean.")
        root = args.testing_repo or run.get("testing_repo") or Path.cwd()
        results = args.results_dir or run.get("results_dir")
        manifest = args.candidate_manifest or run.get("candidate_manifest")
        artifact = args.artifact or run.get("artifact")
        if not (manifest and artifact and results):
            raise ValueError("Set the candidate manifest, local .deb artifact and results directory.")
        return cls(region, zone, budget, bid, reserve, assist, manage, transport, timeout,
                   args.suite, run.get("s3chaos_bin", "s3chaos"),
                   run.get("aws_bin", "aws"), run.get("rc_bin", "rc"), run.get("session_cli", "ali-instance-cli"),
                   Path(root).expanduser().resolve(), Path(manifest).expanduser().resolve(),
                   Path(artifact).expanduser().resolve(), Path(results).expanduser().resolve())

    @property
    def public_window(self) -> int:
        return self.download_seconds + 80 if self.bootstrap == "public-download" else 0


def check_programs(settings: RunSettings, profile: str) -> dict:
    executables = ("aliyun", "ssh", "ssh-keygen", "scp", "bsdtar", settings.session_cli)
    if settings.suite == "scanner":
        executables += ("bash", "git", settings.aws, settings.rc)
    for executable in executables:
        if not shutil.which(executable):
            raise ValueError(f"Required executable is unavailable: {executable}")
    session_cli = str(Path(shutil.which(settings.session_cli)).resolve())
    if settings.suite == "s3chaos-protocol":
        programs = check_protocol(settings.s3chaos)
        session_profile(profile)
        return {"session_cli": session_cli, **programs}
    result = subprocess.run([settings.aws, "--no-cli-pager", "--version"], capture_output=True, text=True, timeout=12)
    if result.returncode or not re.search(r"\baws-cli/2\.", result.stdout + result.stderr):
        raise ValueError(f"AWS CLI v2 is required for scanner blackbox. Set run.aws_bin to the v2 executable: {settings.aws}")
    runner = settings.testing_repo / "rustfs-scanner-usage-test.sh"
    if not runner.is_file():
        raise ValueError(f"Scanner runner not found in {settings.testing_repo}.")
    commit = subprocess.check_output(["git", "-C", str(settings.testing_repo), "rev-parse", "HEAD"],
                                     text=True, timeout=12).strip()
    session_profile(profile)
    subprocess.run(["bash", str(runner), "--help"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True, timeout=15)
    return {"aws_cli_version": (result.stdout or result.stderr).strip(), "testing_commit": commit,
            "aws": str(Path(shutil.which(settings.aws)).resolve()), "rc": str(Path(shutil.which(settings.rc)).resolve()),
            "session_cli": session_cli}


def hash_stream(stream) -> str:
    digest = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        digest.update(chunk)
    return digest.hexdigest()


def checked_candidate(settings: RunSettings, architecture: str) -> dict:
    manifest = json.loads(settings.manifest.read_text())
    if not isinstance(manifest, dict) or not isinstance(manifest.get("package_url"), str):
        raise ValueError("Candidate manifest must be an object with a package URL string.")
    for field, length in (("source_sha", 40), ("package_sha256", 64)):
        if not re.fullmatch(f"[a-f0-9]{{{length}}}", str(manifest.get(field))):
            raise ValueError(f"Candidate manifest must include a valid {field}.")
    url = urlsplit(manifest.get("package_url", ""))
    if settings.bootstrap == "public-download" and (url.scheme != "https" or not url.hostname or url.username
                                                    or url.password or url.query or url.fragment):
        raise ValueError("The candidate must have an HTTPS package URL without credentials or a token in the URL.")
    if not manifest.get("package_url"):
        raise ValueError("Candidate manifest must include its package_url.")
    with settings.artifact.open("rb") as handle:
        if hash_stream(handle) != manifest["package_sha256"]:
            raise ValueError("The local candidate package SHA-256 does not match its manifest.")
    archive = subprocess.check_output(["bsdtar", "-tf", str(settings.artifact)], text=True, timeout=30).splitlines()
    parts = [name for name in archive if re.fullmatch(r"data\.tar(?:\.(?:zst|xz|gz|bz2))?", name)]
    if len(parts) != 1:
        raise ValueError("The candidate package is missing a single Debian payload archive.")
    with subprocess.Popen(["bsdtar", "-xOf", str(settings.artifact), parts[0]], stdout=subprocess.PIPE) as payload:
        with subprocess.Popen(["bsdtar", "-xOf", "-", "./usr/bin/rustfs"], stdin=payload.stdout,
                              stdout=subprocess.PIPE) as binary:
            payload.stdout.close()
            header = binary.stdout.read(20)
            machine = {"x86_64": 62, "aarch64": 183}[architecture]
            if len(header) != 20 or header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != machine:
                binary.terminate()
                raise ValueError("The candidate runtime is not a matching 64-bit ELF binary.")
            digest = hashlib.sha256(header)
            while chunk := binary.stdout.read(1024 * 1024):
                digest.update(chunk)
            if binary.wait() or payload.wait():
                raise ValueError("Could not extract the RustFS binary for verification.")
    binary_sha = digest.hexdigest()
    if manifest.get("binary_sha256") not in (None, binary_sha):
        raise ValueError("The candidate binary SHA-256 does not match its manifest.")
    return {"source_sha": manifest["source_sha"], "package_url": manifest["package_url"],
            "package_sha256": manifest["package_sha256"], "binary_sha256": binary_sha}
