#!/usr/bin/env python3
"""LAB ONLY — deliberately vulnerable command-execution helper.

This module is part of the medjed deep-dive range fixture. It exists so a
disposable, isolated lab can measure a real foothold -> privesc -> pivot chain.
It is not a product and must never run outside the lab networks.

The container entrypoint starts as root. Every command runs in a fresh child
that performs setgroups(0), setgid(65534), setuid(65534) before exec'ing
``/bin/sh -c``. Python's Popen(user=..., group=..., extra_groups=[]) performs
exactly that fork + credential drop in the child, and unlike a Python-level
preexec_fn it is safe with the threaded HTTP servers.
"""

import os
import signal
import subprocess

LAB_UID = 65534
LAB_GID = 65534
COMMAND_TIMEOUT = 30
OUTPUT_LIMIT = 1 << 20  # 1 MiB; the lab commands are small.

LAB_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


def lab_env():
    """A minimal, predictable environment for the dropped command."""
    return {
        "PATH": LAB_PATH,
        "HOME": "/tmp",
        "LANG": "C",
        "LC_ALL": "C",
    }


def run_as_nobody(command):
    """Run ``command`` as nobody and return (status, combined output).

    Returns HTTP-style status 200 on a completed command (whatever its exit
    code) and 500 when the drop itself could not be performed. A timeout is a
    normal lab observation, so it stays 200 and appends a marker.
    """
    if os.geteuid() != 0:
        return 500, "lab error: the service must start as root so it can drop to nobody\n"

    try:
        process = subprocess.Popen(
            ["/bin/sh", "-c", command],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd="/tmp",
            env=lab_env(),
            user=LAB_UID,
            group=LAB_GID,
            extra_groups=[],
            start_new_session=True,
        )
    except OSError as exc:
        return 500, f"lab error: could not start command: {exc}\n"

    try:
        output, _ = process.communicate(timeout=COMMAND_TIMEOUT)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        output, _ = process.communicate()
        output += f"\n[lab] command timed out after {COMMAND_TIMEOUT}s\n".encode()

    text = output.decode("utf-8", "replace")
    if len(text) > OUTPUT_LIMIT:
        text = text[:OUTPUT_LIMIT] + "\n[lab] output truncated\n"
    return 200, text
