"""Reduce the RustFS journal on its own node before the all-in-one driver collects it."""

import json
import re
import subprocess
import sys


_LOCK_TIMEOUT = re.compile(r'namespace_lock_timeout|"(?:status|http_status|status_code)"\s*:\s*(?:503|"503")(?=\s*[,}])', re.I)


def journal_lock_timeout(message: str) -> bool:
    return _LOCK_TIMEOUT.search(message) is not None


def routine_http_success(event: dict, message: str) -> bool:
    status = event.get("status_code")
    return (
        event.get("target") == "rustfs::server::http" and event.get("event") == "http_request_completed"
        and event.get("level") == "INFO" and event.get("result") == "success"
        and event.get("message") == "HTTP request completed" and type(status) is int and 200 <= status < 300
        and not journal_lock_timeout(message) and "replication_loop" not in message.lower()
    )


def collect(since: str) -> int:
    command = ["journalctl", "-u", "rustfs", "--since", since, "--no-pager", "-o", "json", "--output-fields=MESSAGE,_PID"]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as journal:
        for line in journal.stdout:
            try:
                record = json.loads(line)
                message = record.get("MESSAGE") if isinstance(record, dict) else None
                if not isinstance(message, str):
                    continue
                event = json.loads(message)
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(event, dict) and not routine_http_success(event, message):
                sys.stdout.buffer.write(line)
        return journal.wait()


if __name__ == "__main__":
    sys.exit(collect(sys.argv[1]))
