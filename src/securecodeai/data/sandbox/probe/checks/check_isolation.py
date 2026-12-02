"""Run by `securecodeai sandbox check` INSIDE the sandbox container.

Each check passes only if the protection is really in place.
"""

import os
import socket
from pathlib import Path


def test_no_internet():
    try:
        socket.create_connection(("1.1.1.1", 53), timeout=3).close()
    except OSError:
        return
    raise AssertionError("a network connection succeeded")


def test_no_dns():
    try:
        socket.getaddrinfo("pypi.org", 443)
    except OSError:
        return
    raise AssertionError("DNS lookups work")


def test_app_folder_is_read_only():
    target = Path(os.environ["SCAI_APP_DIR"]) / "scai-write-test"
    try:
        target.write_text("x")
    except OSError:
        return
    raise AssertionError("the app folder is writable")


def test_system_files_are_read_only():
    try:
        Path("/usr/scai-write-test").write_text("x")
    except OSError:
        return
    raise AssertionError("system folders are writable")


def test_not_running_as_root():
    assert os.getuid() != 0, "running as root"


def test_no_special_privileges():
    status = Path("/proc/self/status").read_text()
    effective = next(line.split()[1] for line in status.splitlines() if line.startswith("CapEff:"))
    assert int(effective, 16) == 0, f"process has capabilities {effective}"


def test_scratch_space_works():
    scratch = Path("/tmp/scai-scratch-test")
    scratch.write_text("ok")
    assert scratch.read_text() == "ok"
