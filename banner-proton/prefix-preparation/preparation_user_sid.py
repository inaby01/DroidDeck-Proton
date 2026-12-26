"""The Windows user SID a prefix keeps for DroidDeck's run without proot (design: app update 7).

Wine's wineserver makes the user SID ``S-1-5-21-<a>-<b>-<uid>-1000`` from the first 16 characters of
/etc/machine-id and getuid(). Without proot getuid() is 0, so the SID of a prefix made under proot would
change; the preparation Proton (since 11-12.8-softdenchi-r2) uses the SID kept in ``pfx/.softdenchi-user-sid`` instead,
and marks a prefix it made without proot (``.softdenchi-created-without-proot``). status.sh reads both to
tell whether the Proton's SID step would stop a launch (design 7.3).

The marker holds the 16 characters of /etc/machine-id the prefix was made with, and getuid() was 0 then
(the marker is only put without proot): together they are all the wineserver made the SID from. So
recovery.sh 4 (2.0.5) writes the value from the marker, before or after a new Linux runtime changed
/etc/machine-id; the current machine-id is not used. (1.x computed the value under proot instead.)
"""

import os
import re
import secrets
import stat
from pathlib import Path

from preparation_common import Invalid, require, safe_path, without_proot

SID_FILE = ".softdenchi-user-sid"
MARKER = ".softdenchi-created-without-proot"
MACHINE_ID = Path("/etc/machine-id")
SID_LIMIT = 64
TEMPORARY = SID_FILE + ".tmp-"
MARKED_UID = 0  # What getuid() answers without proot, where alone the marker is put.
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


def _open_directory(path):
    return os.open(safe_path(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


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


def marker_sid(directory_fd):
    """The SID the prefix was made with, from its marker, or None when there is no marker in the form the
    preparation Proton writes (16 hexadecimal characters and a newline)."""
    state, data = _read_small(directory_fd, MARKER, 64, False)
    if state != "ok" or len(data) != 17 or data[16:] != b"\n":
        return None
    try:
        machine = data[:16].decode("ascii")
    except UnicodeDecodeError:
        return None
    return sid_from(machine, MARKED_UID) if _HEX16.fullmatch(machine) else None


def runs_as_marked(environment=None):
    """Whether this process has what the marker stands for: no proot and getuid() 0. Not under proot, and not
    in DroidDeck's desktop run as the app's own user (DDNATV_USER=app), where games could have another uid."""
    return without_proot(environment) and os.getuid() == MARKED_UID


def keep_from_marker(pfx):
    """Write the value of the SID ``pfx`` was made with, taken from the marker in the same opened folder:
    "written", or "present" when that value is there already. Anything else at the name stops, and nothing is
    replaced: a temporary file of its own name is written, read back, then renamed without replacing."""
    from preparation_publication import _rename_function, rename_noreplace
    directory_fd = _open_directory(pfx)
    temporary = None
    try:
        sid = marker_sid(directory_fd)
        require(sid is not None, "no readable marker in this prefix")
        state, kept = read_value(directory_fd)
        if state == "absent":
            name = TEMPORARY + secrets.token_hex(8)
            raw = (sid + "\n").encode("ascii")
            descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                                 dir_fd=directory_fd)
            temporary = name  # This run's own from here on: removed below unless it was renamed.
            try:
                os.write(descriptor, raw)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            require(_read_small(directory_fd, temporary, SID_LIMIT, True) == ("ok", raw), "user SID file did not read back")
            rename_noreplace(_rename_function(), directory_fd, temporary, directory_fd, SID_FILE)
            temporary = None
            os.fsync(directory_fd)
            require(read_value(directory_fd) == ("valid", sid), "user SID file did not read back")
            return "written"
        require(state == "valid", "something other than a valid user SID file is at " + SID_FILE)
        require(kept == sid, "a different user SID is kept in this prefix")
        return "present"
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except OSError:
                pass
        os.close(directory_fd)


def prefix_view(pfx, environment=None, machine_id=None):
    """Read-only view of one prefix for status: the value, how it compares with the current SID, the
    marker, and whether the SID can be taken from the marker. Nothing is written."""
    machine = machine_prefix(machine_id)
    current, reason = current_sid(environment, machine_id)
    view = {"value": "absent", "comparison": None, "marker": "absent", "from_marker": False,
            "current": "computed" if current else reason}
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
        view["from_marker"] = marker_sid(directory_fd) is not None
    finally:
        os.close(directory_fd)
    return view
