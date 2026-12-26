"""Keep a prefix's Windows user SID when DroidDeck runs games without proot.

Wine's wineserver makes the user SID from /etc/machine-id and getuid(). DroidDeck's run without
proot ("NativeGuest", DDNATV_ROOT in the environment) reports getuid() as 0, so an existing
prefix would get another SID. This Proton's wineserver uses the SID kept in the prefix's
.softdenchi-user-sid when the file is there (and stops when it is there but not valid). The
prefix preparation tool writes it from the marker without proot (recovery.sh option 4 in
2.0.5). The older 1.x tool computed it under proot.

This module stops a launch without proot that would silently use another SID: an existing prefix
(system.reg is there) with neither a valid SID file nor a "created without proot" marker made for
the current /etc/machine-id. The marker is put in a new prefix before this Proton creates it
without proot, and removed by the first launch under proot (where the SID is the app user's).
"""

import os
import re
import stat

SID_FILE = ".softdenchi-user-sid"
MARKER = ".softdenchi-created-without-proot"
MACHINE_ID = "/etc/machine-id"
KEEP_PREFIX = ("Keep this prefix. Check bash status.sh and ask for help before making changes. "
               "Do not reset or redo.")
# The verbs that start Wine (proton's main). Others never reach the checks.
WINE_VERBS = frozenset({"run", "waitforexitandrun", "runinprefix", "getcompatpath", "getnativepath"})
SID_LIMIT = 64
_NUMBER = r"(0|[1-9][0-9]{0,9})"
_SID = re.compile(r"S-1-5-21-" + _NUMBER + "-" + _NUMBER + "-" + _NUMBER + r"-1000\n?")
_HEX16 = re.compile(r"[0-9A-Fa-f]{16}")


class Stop(Exception):
    """A reason to stop the launch before Wine starts."""


def without_proot(env):
    return "DDNATV_ROOT" in env


def parse_sid(data):
    """The SID text of a valid file's bytes, or None. Same rule as the wineserver patch."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    match = _SID.fullmatch(text)
    if match is None or any(int(part) > 0xFFFFFFFF for part in match.groups()):
        return None
    return text.removesuffix("\n")


def _open_in(directory, name):
    """Open name in directory without following a link or waiting on a FIFO; None if absent."""
    try:
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory_fd)
    except FileNotFoundError:
        return None
    finally:
        os.close(directory_fd)


def _read_regular(directory, name, limit):
    """(state, bytes): state is "absent", "invalid" or "ok"."""
    try:
        descriptor = _open_in(directory, name)
    except OSError:
        return "invalid", b""
    if descriptor is None:
        return "absent", b""
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            return "invalid", b""
        data = os.read(descriptor, limit + 1)
        return ("ok", data) if len(data) <= limit else ("invalid", b"")
    except OSError:
        return "invalid", b""
    finally:
        os.close(descriptor)


def sid_state(prefix):
    """"absent", "invalid" or "valid" for the prefix's SID file. The wineserver checks the owner;
    here a file that is valid in every other way counts as valid (it then stops or uses it)."""
    state, data = _read_regular(prefix, SID_FILE, SID_LIMIT)
    if state != "ok":
        return state
    return "valid" if parse_sid(data) is not None else "invalid"


def machine_prefix(path=MACHINE_ID):
    """The first 16 characters of /etc/machine-id when they are hex, else None."""
    try:
        with open(path, "rb") as source:
            data = source.read(16)
    except OSError:
        return None
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if _HEX16.fullmatch(text) else None


def marker_state(prefix, machine):
    """Return "absent", "invalid", "current" or "other" (valid but the machine ID differs or is unavailable)."""
    state, data = _read_regular(prefix, MARKER, 64)
    if state == "absent":
        return "absent"
    if state == "ok" and machine is not None and data == (machine + "\n").encode("ascii"):
        return "current"
    if state == "ok" and re.fullmatch(rb"[0-9A-Fa-f]{16}\n", data):
        return "other"
    return "invalid"


def _place_marker(prefix, machine):
    os.makedirs(prefix, exist_ok=True)
    directory_fd = os.open(prefix, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        try:
            info = os.stat(MARKER, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            info = None
        if info is not None and not stat.S_ISREG(info.st_mode):
            raise Stop("something other than a file is at " + MARKER)
        temporary = MARKER + ".tmp-" + os.urandom(8).hex()
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=directory_fd)
        try:
            try:
                os.write(descriptor, (machine + "\n").encode("ascii"))
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, MARKER, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        except BaseException:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except OSError:
                pass
            raise
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def before_session(prefix, env, verb, machine_id=MACHINE_ID):
    """Run before proton's init_session. Raises Stop to stop the launch; never changes anything
    under proot, and without proot only puts the marker in a prefix that has no system.reg yet."""
    if verb not in WINE_VERBS or not without_proot(env):
        return None
    sid = sid_state(prefix)
    machine = machine_prefix(machine_id)
    try:
        has_registry = os.path.lexists(os.path.join(prefix, "system.reg"))
    except OSError:
        has_registry = True
    if not has_registry:
        if machine is None:
            if sid == "valid":
                return None
            raise Stop("/etc/machine-id does not start with 16 hex digits; cannot mark a new prefix")
        try:
            _place_marker(prefix, machine)
        except (OSError, Stop) as exc:
            if sid == "valid":
                return None
            raise Stop("cannot put " + MARKER + " in the new prefix: " + str(exc)) from exc
        return "marked"
    if sid == "valid":
        return None
    marker = marker_state(prefix, machine)
    if marker == "current":
        return None
    if sid == "invalid":
        raise Stop(SID_FILE + " is not a valid user SID file. " + KEEP_PREFIX)
    if marker == "other":
        reason = ("/etc/machine-id is unavailable or invalid" if machine is None
                  else MARKER + " does not match /etc/machine-id")
        raise Stop(reason + " (the SID would change). Keep this prefix. "
                   "After closing Wine, use bash recovery.sh option 4 in tool 2.0.5 if this game is listed.")
    raise Stop("no usable " + MARKER + " or " + SID_FILE + " (the SID would change). " + KEEP_PREFIX)


def before_prefix_write(prefix, env, verb):
    """Run right before the first write to the prefix (setup_prefix, or Wine for runinprefix).
    Under proot, removes the marker: from now on the prefix holds the app user's SID."""
    if verb not in WINE_VERBS or without_proot(env):
        return None
    try:
        directory_fd = os.open(prefix, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Stop("cannot open the prefix to remove " + MARKER + ": " + str(exc)) from exc
    try:
        try:
            info = os.stat(MARKER, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        if stat.S_ISREG(info.st_mode):
            try:
                os.unlink(MARKER, dir_fd=directory_fd)
                os.fsync(directory_fd)
                return "removed"
            except OSError as exc:
                problem = str(exc)
        else:
            problem = "something other than a file is at " + MARKER
    except OSError as exc:
        problem = str(exc)
    finally:
        os.close(directory_fd)
    # A prefix with a valid SID file keeps its SID either way; the marker is not used then.
    if sid_state(prefix) == "valid":
        return None
    raise Stop("cannot remove " + MARKER + ": " + problem)
