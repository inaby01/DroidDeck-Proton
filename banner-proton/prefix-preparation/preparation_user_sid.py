"""The Windows user SID a prefix keeps for DroidDeck's run without proot (design: app update 7), read only.

Wine's wineserver makes the user SID ``S-1-5-21-<a>-<b>-<uid>-1000`` from the first 16 characters of
/etc/machine-id and getuid(). Without proot getuid() is 0, so the SID of a prefix made under proot would
change; the preparation Proton (r2 and later) uses the SID kept in ``pfx/.softdenchi-user-sid`` instead,
and marks a prefix it made without proot (``.softdenchi-created-without-proot``). 2.0.0 no longer writes
the value (1.x did, under proot); status.sh reads both to tell whether the Proton's SID step would stop a
launch (design 7.3).
"""

import os
import re
import stat
from pathlib import Path

from preparation_common import Invalid, require, safe_path, without_proot

SID_FILE = ".softdenchi-user-sid"
MARKER = ".softdenchi-created-without-proot"
MACHINE_ID = Path("/etc/machine-id")
SID_LIMIT = 64
_NUMBER = r"(0|[1-9][0-9]{0,9})"
_SID = re.compile(r"S-1-5-21-" + _NUMBER + "-" + _NUMBER + "-" + _NUMBER + r"-1000\n?")
_HEX16 = re.compile(r"[0-9A-Fa-f]{16}")


def parse_sid(data):
    """The SID text of a valid file's bytes, or None. The same rule as the wineserver patch."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    match = _SID.fullmatch(text)
    if match is None or any(int(part) > 0xFFFFFFFF for part in match.groups()):
        return None
    return text.removesuffix("\n")


def machine_prefix(path=None):
    """The first 16 characters of /etc/machine-id when they are hexadecimal, else None."""
    path = MACHINE_ID if path is None else path
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        data = os.read(descriptor, 16)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if _HEX16.fullmatch(text) else None


def sid_from(machine, uid):
    """The SID the wineserver computes (``init_user_sid`` of Wine 303894db) for ``machine`` and ``uid``."""
    require(type(machine) is str and _HEX16.fullmatch(machine) and type(uid) is int and 0 <= uid <= 0xFFFFFFFF,
            "invalid SID inputs")
    return f"S-1-5-21-{int(machine[:8], 16)}-{int(machine[8:], 16)}-{uid}-1000"


def computable(environment=None):
    """None when the current SID can be computed here, else the fixed reason it cannot."""
    import preparation_common
    if without_proot(environment):
        return "without-proot"
    if preparation_common.root_user():
        return "root-user"
    return None


def current_sid(environment=None, machine_id=None):
    """(SID, None) under proot as an ordinary user, else (None, reason)."""
    reason = computable(environment)
    if reason is not None:
        return None, reason
    machine = machine_prefix(machine_id)
    if machine is None:
        return None, "machine-id-unreadable"
    return sid_from(machine, os.getuid()), None


def _open_directory(path, identity=None):
    descriptor = os.open(safe_path(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if identity is not None:
            info = os.fstat(descriptor)
            require((info.st_dev, info.st_ino) == (identity["device"], identity["inode"]), "prefix folder changed")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _read_small(directory_fd, name, limit, owned):
    """("absent" | "invalid" | "ok", bytes): a single-link regular file, not followed, never waited on."""
    try:
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory_fd)
    except FileNotFoundError:
        return "absent", b""
    except OSError:
        return "invalid", b""
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit or \
                owned and info.st_uid != os.getuid():
            return "invalid", b""
        data = os.read(descriptor, limit + 1)
        return ("ok", data) if len(data) <= limit else ("invalid", b"")
    except OSError:
        return "invalid", b""
    finally:
        os.close(descriptor)


def read_value(directory_fd):
    """("absent" | "invalid" | "valid", SID or None) for the opened prefix folder's value file. The file
    must be the user's own, as the wineserver requires."""
    state, data = _read_small(directory_fd, SID_FILE, SID_LIMIT, True)
    if state != "ok":
        return state, None
    sid = parse_sid(data)
    return ("valid", sid) if sid is not None else ("invalid", None)


def read_marker(directory_fd, machine):
    """"absent", "current" (made for this machine-id) or "other" (anything else at the name)."""
    state, data = _read_small(directory_fd, MARKER, 64, False)
    if state == "absent":
        return "absent"
    if state == "ok" and machine is not None and data == (machine + "\n").encode("ascii"):
        return "current"
    return "other"


def prefix_view(pfx, environment=None, machine_id=None):
    """Read-only view of one prefix for status: the value, how it compares with the current SID, and
    the marker. Nothing is written."""
    machine = machine_prefix(machine_id)
    current, reason = current_sid(environment, machine_id)
    view = {"value": "absent", "comparison": None, "marker": "absent", "current": "computed" if current else reason}
    try:
        directory_fd = _open_directory(pfx)
    except FileNotFoundError:
        view["value"] = "no-prefix"
        return view
    except (OSError, Invalid):
        view["value"] = "unreadable"
        return view
    try:
        state, kept = read_value(directory_fd)
        view["value"] = state
        if state == "valid":
            view["comparison"] = "uncomputable" if current is None else "same" if kept == current else "different"
        view["marker"] = read_marker(directory_fd, machine)
    finally:
        os.close(directory_fd)
    return view
