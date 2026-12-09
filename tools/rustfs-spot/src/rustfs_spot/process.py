"""Run subprocesses with a deadline and collect their logs."""

from __future__ import annotations

import os
import signal
import subprocess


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
