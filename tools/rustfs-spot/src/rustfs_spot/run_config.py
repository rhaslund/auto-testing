"""Deployment settings and preflight checks for ephemeral Spot cluster test runs."""

from __future__ import annotations

from dataclasses import dataclass, field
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

SUPPORTED_SUITES: tuple[str, ...] = (
    "scanner",
    "s3chaos-protocol",
    "jepsen",
    "soak",
    "crash-consistency",
    "ecosystem",
    "release-cert",
    "pool-expansion",
    "upgrade-expansion",
)


def session_profile(name: str) -> dict:
    profiles = json.loads(PROFILE_CONFIG.read_text(encoding="utf-8")).get("profiles", [])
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
    manifest: Path | None
    artifact: Path | None
    results: Path
    jepsen_repo: Path | None = None
    python_bin: str = "python3"
    soak_duration_hours: float = 0.25
    cert_profile: str = "custom"
    price_limits: dict[str, Decimal] = field(default_factory=dict)
    staged_expansion: bool = False
    allow_mixed_stripe_width: bool = False
    expansion_objects_per_stage: int = 16
    upgrade_plan: Path | None = None

    def bid_for(self, instance_type: str | None) -> Decimal:
        if instance_type and instance_type in self.price_limits:
            return self.price_limits[instance_type]
        return self.bid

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
        configured_limits = section(spot, "price_limit_per_type")
        if search.strategy != "SpotWithPriceLimit" or not search.instance_types:
            raise ValueError(
                "Run requires SpotWithPriceLimit and at least one instance type with a bid of up to three decimals."
            )
        price_limits: dict[str, Decimal] = {}
        for instance_type in search.instance_types:
            type_bid = money(configured_limits.get(instance_type), f"cloud.spot.price_limit_per_type.{instance_type}")
            if type_bid is None or type_bid != type_bid.quantize(Decimal("0.001")):
                raise ValueError(
                    f"Run requires a SpotWithPriceLimit bid with up to three decimals for {instance_type}."
                )
            price_limits[instance_type] = type_bid
        bid = price_limits[search.instance_types[0]]
        transport = run.get("artifact_transport", "ssh-upload")
        if transport not in ("ssh-upload", "public-download"):
            raise ValueError("run.artifact_transport must be ssh-upload or public-download.")
        timeout = positive_integer(run.get("download_seconds", 190), "run.download_seconds")
        if timeout is None:
            raise ValueError("Set run.download_seconds to a positive timeout.")
        assist = tuple(
            dict.fromkeys(
                (
                    region,
                    *names(
                        run.get("assistant_readback_regions", [region]),
                        "run.assistant_readback_regions",
                        r"[a-z][a-z0-9-]+",
                    ),
                )
            )
        )
        manage = run.get("manage_cloud_assistant", False)
        if type(manage) is not bool:
            raise ValueError("run.manage_cloud_assistant must be a boolean.")
        suite = getattr(args, "suite", "scanner")
        if suite not in SUPPORTED_SUITES:
            raise ValueError(f"Unsupported suite {suite!r}. Expected one of: {', '.join(SUPPORTED_SUITES)}.")
        root = args.testing_repo or run.get("testing_repo") or Path.cwd()
        results = args.results_dir or run.get("results_dir")
        manifest = args.candidate_manifest or run.get("candidate_manifest")
        artifact = args.artifact or run.get("artifact")
        upgrade_plan = getattr(args, "upgrade_plan", None)
        if suite == "upgrade-expansion":
            if not (upgrade_plan and results and transport == "public-download"):
                raise ValueError("The upgrade suite requires --upgrade-plan, results and public-download bootstrap.")
        elif not (manifest and artifact and results):
            raise ValueError("Set the candidate manifest, local .deb artifact and results directory.")
        raw_jepsen = getattr(args, "jepsen_repo", None) or run.get("jepsen_repo")
        jepsen_repo = Path(raw_jepsen).expanduser().resolve() if raw_jepsen else None
        python_bin = str(run.get("python_bin", "python3"))
        raw_soak_hours = run.get("soak_duration_hours", 0.25)
        try:
            soak_hours = float(raw_soak_hours)
        except (TypeError, ValueError) as error:
            raise ValueError("run.soak_duration_hours must be a positive number.") from error
        if soak_hours <= 0:
            raise ValueError("run.soak_duration_hours must be a positive number.")
        cert_profile = str(run.get("cert_profile", "custom"))
        raw_staged = run.get("staged_expansion", False)
        if type(raw_staged) is not bool:
            raise ValueError("run.staged_expansion must be a boolean.")
        staged_expansion = bool(getattr(args, "staged_expansion", False) or raw_staged or suite == "pool-expansion")
        raw_allow_mixed = run.get("allow_mixed_stripe_width", False)
        if type(raw_allow_mixed) is not bool:
            raise ValueError("run.allow_mixed_stripe_width must be a boolean.")
        allow_mixed_stripe_width = bool(getattr(args, "allow_mixed_stripe_width", False) or raw_allow_mixed)
        expansion_objects = positive_integer(
            run.get("expansion_objects_per_stage", 16),
            "run.expansion_objects_per_stage",
        )
        if expansion_objects is None:
            raise ValueError("run.expansion_objects_per_stage must be a positive integer.")
        return cls(
            region,
            zone,
            budget,
            bid,
            reserve,
            assist,
            manage,
            transport,
            timeout,
            suite,
            run.get("s3chaos_bin", "s3chaos"),
            run.get("aws_bin", "aws"),
            run.get("rc_bin", "rc"),
            run.get("session_cli", "ali-instance-cli"),
            Path(root).expanduser().resolve(),
            Path(manifest).expanduser().resolve() if manifest else None,
            Path(artifact).expanduser().resolve() if artifact else None,
            Path(results).expanduser().resolve(),
            jepsen_repo=jepsen_repo,
            python_bin=python_bin,
            soak_duration_hours=soak_hours,
            cert_profile=cert_profile,
            price_limits=price_limits,
            staged_expansion=staged_expansion,
            allow_mixed_stripe_width=allow_mixed_stripe_width,
            expansion_objects_per_stage=expansion_objects,
            upgrade_plan=Path(upgrade_plan).expanduser().resolve(strict=True) if upgrade_plan else None,
        )

    @property
    def public_window(self) -> int:
        return self.download_seconds + 80 if self.bootstrap == "public-download" else 0


def check_programs(settings: RunSettings, profile: str) -> dict:
    if settings.suite not in SUPPORTED_SUITES:
        raise ValueError(f"Unsupported suite {settings.suite!r}. Expected one of: {', '.join(SUPPORTED_SUITES)}.")
    python_bin = getattr(settings, "python_bin", "python3")
    executables: tuple[str, ...] = ("aliyun", "ssh", "ssh-keygen", "scp", "bsdtar", settings.session_cli)
    if settings.suite == "scanner":
        executables += ("bash", "git", settings.aws, settings.rc)
    elif settings.suite == "jepsen":
        executables += ("bash",)
    elif settings.suite in ("soak", "crash-consistency", "ecosystem", "release-cert"):
        executables += (python_bin,)

    for executable in executables:
        if not shutil.which(executable):
            raise ValueError(f"Required executable is unavailable: {executable}")
    session_cli = str(Path(shutil.which(settings.session_cli)).resolve())
    if settings.suite == "upgrade-expansion":
        from .upgrade import package_inputs

        package_inputs(settings)
        session_profile(profile)
        return {"session_cli": session_cli}

    if settings.suite == "s3chaos-protocol":
        programs = check_protocol(settings.s3chaos)
        session_profile(profile)
        return {"session_cli": session_cli, **programs}

    if settings.suite == "pool-expansion":
        session_profile(profile)
        return {
            "session_cli": session_cli,
            "suite": "pool-expansion",
            "staged_expansion": True,
        }

    if settings.suite == "scanner":
        result = subprocess.run([settings.aws, "--no-cli-pager", "--version"], capture_output=True, text=True, timeout=12)
        if result.returncode or not re.search(r"\baws-cli/2\.", result.stdout + result.stderr):
            raise ValueError(
                f"AWS CLI v2 is required for scanner blackbox. Set run.aws_bin to the v2 executable: {settings.aws}"
            )
        runner = settings.testing_repo / "rustfs-scanner-usage-test.sh"
        if not runner.is_file():
            raise ValueError(f"Scanner runner not found in {settings.testing_repo}.")
        commit = subprocess.check_output(
            ["git", "-C", str(settings.testing_repo), "rev-parse", "HEAD"],
            text=True,
            timeout=12,
        ).strip()
        session_profile(profile)
        subprocess.run(
            ["bash", str(runner), "--help"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=15,
        )
        return {
            "aws_cli_version": (result.stdout or result.stderr).strip(),
            "testing_commit": commit,
            "aws": str(Path(shutil.which(settings.aws)).resolve()),
            "rc": str(Path(shutil.which(settings.rc)).resolve()),
            "session_cli": session_cli,
        }

    if settings.suite == "jepsen":
        jepsen_repo = getattr(settings, "jepsen_repo", None)
        if jepsen_repo is None:
            candidate_sibling = settings.testing_repo.parent / "Jepsen"
            if (candidate_sibling / "scripts/run-spot-jepsen.sh").is_file():
                jepsen_repo = candidate_sibling
        if jepsen_repo is None or not (jepsen_repo / "scripts/run-spot-jepsen.sh").is_file():
            raise ValueError(
                "Jepsen Spot runner scripts/run-spot-jepsen.sh not found. Pass --jepsen-repo or set run.jepsen_repo."
            )
        session_profile(profile)
        return {
            "session_cli": session_cli,
            "jepsen_runner": str((jepsen_repo / "scripts/run-spot-jepsen.sh").resolve()),
        }

    resolved_python = str(Path(shutil.which(python_bin)).resolve())
    gate_dir = settings.testing_repo / "scripts/release_gate"
    suite_scripts: dict[str, tuple[str, ...]] = {
        "soak": ("soak_runner.py",),
        "crash-consistency": ("crash_consistency_runner.py",),
        "ecosystem": ("ecosystem_cert_runner.py",),
        "release-cert": (
            "cert_gate.py",
            "soak_runner.py",
            "crash_consistency_runner.py",
            "ecosystem_cert_runner.py",
        ),
    }
    resolved_scripts: dict[str, str] = {}
    for script_name in suite_scripts[settings.suite]:
        script_path = gate_dir / script_name
        if not script_path.is_file():
            raise ValueError(f"Required release-gate runner not found: {script_path}")
        resolved_scripts[script_name] = str(script_path.resolve())
    session_profile(profile)
    return {
        "session_cli": session_cli,
        "python": resolved_python,
        "scripts": resolved_scripts,
    }


def hash_stream(stream) -> str:
    digest = hashlib.sha256()
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def checked_candidate(settings: RunSettings, architecture: str) -> dict:
    manifest = json.loads(settings.manifest.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or not isinstance(manifest.get("package_url"), str):
        raise ValueError("Candidate manifest must be an object with a package URL string.")
    for field, length in (("source_sha", 40), ("package_sha256", 64)):
        if not re.fullmatch(f"[a-f0-9]{{{length}}}", str(manifest.get(field))):
            raise ValueError(f"Candidate manifest must include a valid {field}.")
    url = urlsplit(manifest.get("package_url", ""))
    if settings.bootstrap == "public-download" and (
        url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment
    ):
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
        with subprocess.Popen(
            ["bsdtar", "-xOf", "-", "./usr/bin/rustfs"],
            stdin=payload.stdout,
            stdout=subprocess.PIPE,
        ) as binary:
            payload.stdout.close()
            header = binary.stdout.read(20)
            machine = {"x86_64": 62, "aarch64": 183}[architecture]
            if (
                len(header) != 20
                or header[:6] != b"\x7fELF\x02\x01"
                or int.from_bytes(header[18:20], "little") != machine
            ):
                binary.terminate()
                raise ValueError("The candidate runtime is not a matching 64-bit ELF binary.")
            digest = hashlib.sha256(header)
            while True:
                chunk = binary.stdout.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
            if binary.wait() or payload.wait():
                raise ValueError("Could not extract the RustFS binary for verification.")
    binary_sha = digest.hexdigest()
    if manifest.get("binary_sha256") not in (None, binary_sha):
        raise ValueError("The candidate binary SHA-256 does not match its manifest.")
    result = {
        "source_sha": manifest["source_sha"],
        "package_url": manifest["package_url"],
        "package_sha256": manifest["package_sha256"],
        "binary_sha256": binary_sha,
    }
    if isinstance(manifest.get("version"), str) and manifest["version"]:
        result["version"] = manifest["version"]
    return result
