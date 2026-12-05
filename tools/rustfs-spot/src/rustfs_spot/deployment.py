"""Deploy the verified candidate over Session Manager and run scanner blackbox."""

import base64
from contextlib import ExitStack, contextmanager
from datetime import datetime
from importlib.resources import as_file, files
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import socket
import subprocess
import tempfile
import time
from urllib.request import ProxyHandler, build_opener

from .journal import write_json
from .lifecycle import wait_for
from .plan import entries
from .run_config import session_profile


SCANNER_CASES = {"scanner.usage-01-static-accounting", "scanner.usage-20-versions-and-prefix-keys"}


def local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def user_data(key: Path) -> str:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, timeout=15)
    public = key.with_suffix(".pub").read_text().split()[:2]
    body = (
        "#cloud-config\nusers:\n  - default\n  - name: spotrun\n    shell: /bin/bash\n"
        '    sudo: ["ALL=(ALL) NOPASSWD:ALL"]\n    lock_passwd: true\n'
        f"    ssh_authorized_keys:\n      - {' '.join(public)}\n"
    )
    return base64.b64encode(body.encode()).decode()


def bounded(command, logfile, seconds, *, stdin=None, env=None):
    with logfile.open("w") as log:
        child = subprocess.Popen(command, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT, text=True, env=env, start_new_session=True)
        try:
            child.communicate(stdin, timeout=seconds)
        except BaseException:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            child.wait()
            raise
    if child.returncode:
        raise ValueError(f"Process exited {child.returncode}. See {logfile}.")


@contextmanager
def background(command, logfile, *, cwd=None, append=False):
    with logfile.open("a" if append else "w") as log:
        child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, cwd=cwd,
                                 stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            yield child
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(5)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()


class DeploymentRunner:
    def __init__(self, lifecycle, settings, disks, private, candidate, preflight, deadline):
        self.life = lifecycle
        self.settings = settings
        self.disk_config = disks
        self.private = private
        self.candidate = candidate
        self.preflight = preflight
        self.deadline = deadline
        self.logs = lifecycle.journal.directory
        self.instance = lifecycle.resources["instance"]

    def remaining(self, maximum):
        available = int(self.deadline - time.monotonic())
        if available <= 0:
            raise TimeoutError("The active run deadline has elapsed.")
        return min(available, maximum)

    def run_command(self, command, logfile, seconds, **extra):
        bounded(command, self.logs / logfile, self.remaining(seconds), **extra)

    def available_disks(self):
        rows = self.life.disks(InstanceId=self.instance)
        self.life.record_disks(rows)
        system = [disk for disk in rows if disk.get("Type") == "system"]
        data = [disk for disk in rows if disk.get("Type") == "data"]
        if len(system) != 1 or len(data) != 4 or any(not disk.get("Device") for disk in data):
            return None
        if {disk.get("DiskName") for disk in rows} != set(self.life.disk_names()):
            raise ValueError("The attached disks do not match this run's named disks.")
        if not all(disk.get("DeleteWithInstance") is True for disk in rows):
            raise ValueError("All five ECS disks must be set to release with the instance.")
        mapping = [f"{disk['DiskId']}:{disk['Device']}" for disk in sorted(data, key=lambda row: row["Device"])]
        if not all(re.fullmatch(r"d-[a-z0-9]+:/dev/[a-z0-9]+", entry) for entry in mapping):
            raise ValueError("ECS returned an unexpected disk device mapping.")
        return mapping

    def cloud_assistant_ready(self):
        response = self.life.query("ecs", "DescribeCloudAssistantStatus", **{"InstanceId.1": self.instance})
        return any(item.get("CloudAssistantStatus") in (True, "true") and item.get("SupportSessionManager") is True
                   for item in entries(response, "InstanceCloudAssistantStatusSet", "InstanceCloudAssistantStatus"))

    def instance_status(self):
        rows = self.life.rows("instance", self.instance)
        return rows[0] if rows else {}

    def zero_public(self):
        row = self.instance_status()
        if not row:
            raise ValueError("The managed instance is unavailable.")
        return row.get("InternetMaxBandwidthOut") == 0 and not row.get("PublicIpAddress", {}).get("IpAddress", [])

    def change_public(self, bandwidth, allocate):
        self.life.query("ecs", "ModifyInstanceNetworkSpec", InstanceId=self.instance, NetworkChargeType="PayByTraffic",
                        InternetMaxBandwidthOut=bandwidth, AllocatePublicIp=str(allocate).lower())

    def download(self, ssh):
        security = self.life.query("ecs", "DescribeSecurityGroupAttribute",
                                   SecurityGroupId=self.life.resources["security_group"])
        rules = entries(security, "Permissions", "Permission")
        if any(rule.get("Direction", "").lower() == "ingress" and rule.get("Policy", "").lower() == "accept"
               for rule in rules):
            raise ValueError("Temporary artifact download requires a security group without inbound allow rules.")
        if not self.zero_public():
            raise ValueError("Expected zero public bandwidth before downloading the candidate.")
        if self.remaining(self.settings.public_window) < self.settings.public_window:
            raise TimeoutError("The remaining time is too short for the approved public download window.")
        self.life.state["public_download_pending"] = True
        self.life.journal.save()
        started = time.monotonic()
        try:
            self.change_public(1, True)
            wait_for(lambda: self.instance_status().get("PublicIpAddress", {}).get("IpAddress"), 22, "public IP assignment")
            url = shlex.quote(self.candidate["package_url"])
            command = (f"umask 077; curl --proto =https --tlsv1.2 -fLsS --connect-timeout 12 "
                       f"--max-time {self.settings.download_seconds} -o rustfs.deb {url}")
            self.run_command([*ssh, command], "public-download.log", self.settings.download_seconds + 15)
        finally:
            if not self.zero_public():
                self.change_public(0, False)
                wait_for(self.zero_public, 30, "removal of the temporary public IP and bandwidth")
            self.life.state.update(public_download_pending=False, public_bandwidth_restored=True,
                                   temporary_public_seconds=round(time.monotonic() - started, 3))
            self.life.journal.save()

    def run(self):
        mapping = wait_for(self.available_disks, self.remaining(120), "four data disks and their release flags")
        wait_for(lambda: self.instance_status().get("Status") == "Running", self.remaining(180), "running instance")
        release = self.instance_status().get("AutoReleaseTime")
        expected = self.life.state["automatic_release_utc"]
        if not release or datetime.fromisoformat(release.replace("Z", "+00:00")) > datetime.fromisoformat(
            expected.replace("Z", "+00:00")
        ):
            raise ValueError("ECS did not confirm the configured auto-release deadline.")
        self.life.state["automatic_release_observed_utc"] = release
        self.life.journal.save()
        wait_for(self.cloud_assistant_ready, self.remaining(240), "Cloud Assistant agent readiness")
        profile_name = self.life.api.profile
        profile = session_profile(profile_name)
        auth = self.private / "session-profile.json"
        write_json(auth, {"current": profile_name, "profiles": [profile]})
        port, endpoint_port = local_port(), local_port()
        tunnel_command = [self.preflight["session_cli"], "portforward", "-i", self.instance, "-r", "22", "-l", str(port),
                          "--config-path", str(auth), "--profile", profile_name, "--region", self.settings.region]
        options = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "-o", "ServerAliveInterval=10",
                   "-o", "ServerAliveCountMax=2", "-o", "StrictHostKeyChecking=accept-new",
                   "-o", f"UserKnownHostsFile={self.private / 'known_hosts'}", "-i", str(self.private / "ssh-key")]
        target = "spotrun@127.0.0.1"
        with ExitStack() as stack:
            # OpenSSH requires a short Unix socket path, even when the evidence path is long.
            socket_dir = stack.enter_context(tempfile.TemporaryDirectory(prefix="rustfs-spot-", dir="/tmp"))
            control = str(Path(socket_dir) / "ssh")
            master_command = ["ssh", *options, "-M", "-S", control, "-p", str(port), "-N",
                              "-o", "ExitOnForwardFailure=yes", "-L",
                              f"127.0.0.1:{endpoint_port}:127.0.0.1:9000", target]
            mux_options = ["-o", f"ControlPath={control}", "-o", "ControlMaster=no", "-o", "ProxyCommand=false"]
            ssh = ["ssh", *mux_options, "-p", str(port), target]
            scp = ["scp", *mux_options, "-P", str(port)]
            tunnel = stack.enter_context(background(tunnel_command, self.logs / "session-tunnel.log", cwd=self.private))
            master = None

            def ready():
                nonlocal master
                if tunnel.poll() is not None:
                    raise ValueError(f"Session Manager tunnel exited. See {self.logs / 'session-tunnel.log'}.")
                # Use one physical SSH connection across the Session Manager port-forward.
                if master is None or master.poll() is not None:
                    master = stack.enter_context(background(master_command, self.logs / "ssh-forward.log", append=True))
                result = subprocess.run(["ssh", "-S", control, "-O", "check", target],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                return result.returncode == 0

            wait_for(ready, self.remaining(150), "shared SSH connection over Session Manager")
            try:
                if self.settings.bootstrap == "public-download":
                    self.download(ssh)
                else:
                    self.run_command([*scp, str(self.settings.artifact), f"{target}:/home/spotrun/rustfs.deb"],
                                     "package-upload.log", self.settings.download_seconds)
                script = stack.enter_context(as_file(files("rustfs_spot") / "deploy.sh"))
                self.run_command([*scp, str(script), f"{target}:/home/spotrun/deploy.sh"], "script-upload.log", 35)
                endpoint = f"http://127.0.0.1:{endpoint_port}"
                self.launch_and_test(ssh, master, endpoint, mapping)
            finally:
                try:
                    bounded([*ssh, "sudo journalctl -u rustfs-spot-test -n 250 --no-pager"],
                            self.logs / "rustfs-journal.log", 12)
                except (ValueError, OSError, subprocess.SubprocessError):
                    pass

    def launch_and_test(self, ssh, master, endpoint, mapping):
        access, secret = "rustfs" + secrets.token_hex(8), secrets.token_hex(22)
        service_env = (f"RUSTFS_ACCESS_KEY={access}\nRUSTFS_SECRET_KEY={secret}\nRUSTFS_ADDRESS=127.0.0.1:9000\n"
                       "RUSTFS_CONSOLE_ENABLE=false\nRUSTFS_VOLUMES=/mnt/rustfs-spot/disk{1...4}\n"
                       "RUSTFS_OBS_LOGGER_LEVEL=warn\n")
        self.run_command([*ssh, "umask 077; cat > service.env"], "service-config.log", 30, stdin=service_env)
        arguments = (self.candidate["package_sha256"], self.candidate["binary_sha256"],
                     str(self.disk_config.size_gib * 1024**3), *mapping)
        self.run_command([*ssh, "sudo bash /home/spotrun/deploy.sh " + shlex.join(arguments)], "deploy.log", 240)
        opener = build_opener(ProxyHandler({}))
        def healthy():
            if master.poll() is not None:
                raise ValueError(f"The shared SSH connection exited. See {self.logs / 'ssh-forward.log'}.")
            try:
                with opener.open(endpoint + "/minio/health/live", timeout=3) as response:
                    return response.status == 200
            except OSError:
                return False
        wait_for(healthy, self.remaining(90), "RustFS health")
        write_json(self.logs / "deployed-candidate.json", self.candidate)
        runner = self.settings.testing_repo / "rustfs-scanner-usage-test.sh"
        command = ["bash", str(runner), "--endpoint", endpoint, "--admin-endpoint", endpoint,
                   "--candidate-manifest", str(self.logs / "deployed-candidate.json"), "--artifacts-dir",
                   str(self.logs / "scanner"), "--cases", "blackbox", "--testing-commit", self.preflight["testing_commit"],
                   "--aws-bin", self.preflight["aws"], "--rc-bin", self.preflight["rc"], "--yes"]
        self.life.state["test"] = "running"
        self.life.journal.save()
        self.run_command(command, "scanner.log", self.remaining(3600),
                         env={**os.environ, "RUSTFS_ACCESS_KEY": access, "RUSTFS_SECRET_KEY": secret})
        cases = {row["case_id"]: row for path in (self.logs / "scanner/cases").glob("*.json")
                 for row in [json.loads(path.read_text())]}
        if set(cases) != SCANNER_CASES or any(
            row.get("verdict") != "PASS" or row.get("cleanup_status") != "PASS" for row in cases.values()
        ):
            raise ValueError("Scanner did not produce passing results and cleanup for both blackbox cases.")
        self.life.state["test"] = "passed"
        self.life.journal.save()
