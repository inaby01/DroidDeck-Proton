"""Read-only Linux proc observations, scoped to the proc directory owner of self.

Owners are compared by the kernel's fstat of the /proc entries (never the adjusted view, see
preparation_common.adjust_owner_view).

Absence in this view is not proof about other UIDs/namespaces or Android/proot.
No signals are sent. Only prefix-related environment values are interpreted.
"""

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from preparation_common import (
    proc_entry_owner,
    require,
    safe_path,
)

MAX_PROCESSES = 32768
MAX_ENVIRON = 1024 * 1024


def _read(directory, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "invalid proc field")
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "excessive proc field")
    return raw


def _identity(raw, pid):
    """(state, start time, number of threads) from /proc/<pid>/stat."""
    text = raw.decode("utf-8")
    require(text.startswith(str(pid) + " ("), "proc PID changed")
    _, sep, tail = text.rpartition(")")
    parts = tail.split()
    require(sep and len(parts) >= 20 and parts[17].isdecimal() and parts[19].isdecimal(), "invalid proc stat")
    return parts[0], int(parts[19]), int(parts[17])


def _dead(identity):
    """A zombie (or dead) process none of whose threads runs. A thread-group leader whose own thread ended while
    others still run also says Z (its environment and links cannot be read then); its number of threads counts
    those others, so it is not dead."""
    return identity[0] in ("Z", "X") and identity[2] <= 1


def _require_alive(identity):
    """A zombie leader whose other threads run cannot be read through its own entry (its environment may even
    read as empty on some kernels), so it is unknown, never passed over (Codex review)."""
    require(identity[0] not in ("Z", "X"), "thread-group leader exited while other threads run")


def _exited(root_fd, descriptor, name):
    """Whether a process one of whose fields could not be read has exited: its PID is no longer listed, or it is a
    dead zombie (exited, not yet reaped; its environment then gives ESRCH or EACCES and its links ENOENT, see
    ``_dead``). Through the held folder a reaped process gives ESRCH, not ENOENT."""
    if descriptor is not None:
        try:
            if _dead(_identity(_read(descriptor, "stat", 8192), name)):
                return True
        except (OSError, ValueError, UnicodeError):
            pass
    try:
        os.stat(name, dir_fd=root_fd, follow_symlinks=False)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _matches(raw, compatdata):
    return _prefix_fields(raw, compatdata)[0]


def _prefix_fields(raw, compatdata):
    """(any field matches, every present field matches) for STEAM_COMPAT_DATA_PATH and WINEPREFIX."""
    require(not raw or raw.endswith(b"\0"), "truncated process environment")
    wanted = {b"STEAM_COMPAT_DATA_PATH": str(compatdata), b"WINEPREFIX": str(compatdata / "pfx")}
    selected = {}
    for part in raw.split(b"\0"):
        key, sep, value = part.partition(b"=")
        if sep and key in wanted:
            require(key not in selected, "duplicate process prefix field")
            selected[key] = os.fsdecode(value)
    results = [os.path.isabs(value) and os.path.realpath(value) == wanted[key] for key, value in selected.items()]
    return any(results), bool(results) and all(results)


def observe_processes(compatdata, proc_root=Path("/proc")):
    compatdata, proc_root = safe_path(compatdata), safe_path(proc_root)
    active, unknown, inspected = 0, 0, 0
    failures = {}

    def failed(stage):
        failures[stage] = failures.get(stage, 0) + 1
    root_fd = os.open(proc_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        own_fd = os.open(str(os.getpid()), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        try:
            owner = proc_entry_owner(own_fd)
        finally:
            os.close(own_fd)
        with os.scandir(root_fd) as entries:
            for index, entry in enumerate(entries):
                require(index < MAX_PROCESSES, "too many proc entries")
                if not entry.name.isascii() or not entry.name.isdecimal() or int(entry.name) == os.getpid():
                    continue
                descriptor = None
                stage = "open-pid"
                try:
                    descriptor = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
                    stage = "pid-owner"
                    if proc_entry_owner(descriptor) != owner:
                        continue
                    inspected += 1
                    stage = "stat-before"
                    before = _identity(_read(descriptor, "stat", 8192), entry.name)
                    if _dead(before):
                        continue
                    stage = "zombie-leader"
                    _require_alive(before)
                    stage = "prefix-environment"
                    matches = _matches(_read(descriptor, "environ", MAX_ENVIRON), compatdata)
                    stage = "stat-after"
                    after = _identity(_read(descriptor, "stat", 8192), entry.name)
                    stage = "identity-recheck"
                    require(before[1] == after[1], "proc identity changed")
                    if _dead(after):
                        continue
                    stage = "zombie-leader"
                    _require_alive(after)
                    if matches:
                        active += 1
                except OSError:
                    # Missing or unreadable fields of a process that still runs are not proof of exit.
                    if _exited(root_fd, descriptor, entry.name):
                        continue
                    unknown += 1
                    failed(stage)
                except (ValueError, UnicodeError):
                    unknown += 1
                    failed(stage)
                finally:
                    if descriptor is not None:
                        os.close(descriptor)
    finally:
        os.close(root_fd)
    return {"scope": "same-proc-directory-owner-as-self", "active_count": active, "unknown_count": unknown,
            "inspected_count": inspected, "clear_in_view": active == 0 and unknown == 0,
            "device_namespace_verified": False, "failure_stages": failures}


def _under(path, root):
    """Path-component containment of a resolved path (``...beta1`` is not under ``...beta10``)."""
    return path == root or path.startswith(root.rstrip("/") + "/")


def observe_slot_users(slot_root, proc_root=Path("/proc")):
    """Own-uid processes that use a preparation slot (design: Proton update 4.7).

    A process uses the slot when its executable, its working directory or a path argument
    (relative ones resolved from its working directory) resolves inside the slot. ``proton``
    is a Python script started by ``env python3``, so its executable is outside the slot and
    only the argument shows it. Processes of other owners are not counted (as in the prefix
    observation); a process of the same owner that cannot be read is ``unknown``. Arguments
    are never returned, only counts.
    """
    root = os.path.realpath(safe_path(slot_root))
    proc_root = safe_path(proc_root)
    users, unknown, inspected = 0, 0, 0
    root_fd = os.open(proc_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        own_fd = os.open(str(os.getpid()), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        try:
            owner = proc_entry_owner(own_fd)
        finally:
            os.close(own_fd)
        with os.scandir(root_fd) as entries:
            for index, entry in enumerate(entries):
                require(index < MAX_PROCESSES, "too many proc entries")
                if not entry.name.isascii() or not entry.name.isdecimal() or int(entry.name) == os.getpid():
                    continue
                descriptor = None
                try:
                    descriptor = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
                    if proc_entry_owner(descriptor) != owner:
                        continue
                    inspected += 1
                    found = _identity(_read(descriptor, "stat", 8192), entry.name)
                    if _dead(found):
                        continue
                    _require_alive(found)
                    cwd = os.readlink("cwd", dir_fd=descriptor)
                    exe = os.readlink("exe", dir_fd=descriptor)
                    argv = [os.fsdecode(item) for item in _read(descriptor, "cmdline", MAX_ENVIRON).split(b"\0") if item]
                    paths = [exe, cwd] + [arg if arg.startswith("/") else os.path.join(cwd, arg)
                                          for arg in argv if "/" in arg]
                    if any(_under(os.path.realpath(path), root) for path in paths):
                        users += 1
                except OSError:  # As in observe_processes.
                    if _exited(root_fd, descriptor, entry.name):
                        continue
                    unknown += 1
                except (ValueError, UnicodeError):
                    unknown += 1
                finally:
                    if descriptor is not None:
                        os.close(descriptor)
    finally:
        os.close(root_fd)
    return {"scope": "same-proc-directory-owner-as-self", "users": users, "unknown": unknown, "inspected": inspected,
            "clear": users == 0 and unknown == 0}


@dataclass(frozen=True)
class ProcessStopCheck:
    compatdata: object = field(repr=False)
    proc_root: object = field(default=Path("/proc"), repr=False)

    def check(self):
        # Two observations reduce races; they do not serialize outside launchers.
        first = observe_processes(self.compatdata, self.proc_root)
        second = observe_processes(self.compatdata, self.proc_root)
        return {"clear_in_view": first["clear_in_view"] and second["clear_in_view"],
                "active_count": max(first["active_count"], second["active_count"]),
                "unknown_count": max(first["unknown_count"], second["unknown_count"]),
                "scope": first["scope"], "device_namespace_verified": False, "observations": 2,
                "inspected_count": max(first["inspected_count"], second["inspected_count"]),
                "failure_stages": {stage: max(first["failure_stages"].get(stage, 0), second["failure_stages"].get(stage, 0))
                                   for stage in first["failure_stages"].keys() | second["failure_stages"].keys()}}
