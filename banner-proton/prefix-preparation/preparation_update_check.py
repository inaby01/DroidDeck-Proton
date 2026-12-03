"""The read-only check before DroidDeck is updated (design: app update 4, step 2). Part of diagnose.sh.

Nothing is written and no permission is changed: what DroidDeck 0.7.11 would do when the app is
opened or a game is launched is predicted from the files it reads. Each part is independent; one
that cannot be read is reported as such and the others still run. What cannot be read counts as
not decided, never as absent.
"""

import errno
import json
import os
import re
import stat
import struct
from pathlib import Path

from preparation_common import Invalid

WINE_SD = "user.wine.sd"
SHARED_DATA = "pfx/drive_c/ProgramData"
FOREIGN = ".foreign-arch"
FOREIGN_FOLDERS = ("system32", "syswow64")
JOURNAL = re.compile(r"\.droiddeck-pkg-.*\.installing\Z", re.DOTALL)
LAUNCH_NAMES = ("DD_LAUNCH_DIR", "BL_LAUNCH_DIR")
MAX_ENTRIES = 100000  # Per prefix; more is reported as not decided.
_TRIMMED = "".join(chr(code) for code in range(0x21))
FAILURES = (Invalid, OSError, ValueError, KeyError, TypeError, AttributeError, UnicodeError)


def _word(value, limit=64):
    return value if type(value) is str and 0 < len(value) <= limit and re.fullmatch(r"[A-Za-z0-9._+-]+", value) else None


def runtime_version(runtime_root):
    """The runtime's ``/.version`` (DroidDeck writes the catalog's version there, no newline)."""
    path = Path(runtime_root) / ".version"
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            return {"status": "not-a-file"}
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            raw = stream.read(257)
    except FileNotFoundError:
        return {"status": "missing"}
    except OSError as error:
        return {"status": "unreadable", "errno": error.errno}
    try:
        # DroidDeck compares String.trim() of the file: only characters up to U+0020 are dropped.
        value = _word(raw.decode("utf-8").strip(_TRIMMED)) if len(raw) <= 256 else None
    except UnicodeError:
        value = None
    return {"status": "read", "version": value} if value else {"status": "unsupported-format"}


def interrupted_installs(runtime_root):
    """``.droiddeck-pkg-<id>.installing`` in the runtime root: DroidDeck resumes them when the app is
    opened, without network (DesktopCatalog.resumeInterrupted)."""
    try:
        with os.scandir(runtime_root) as entries:
            names = sorted(entry.name for entry in entries if JOURNAL.fullmatch(entry.name))
    except OSError as error:
        return {"status": "unknown", "errno": error.errno}
    return {"status": "present" if names else "none", "count": len(names),
            "names": [name for name in names if _word(name, 160)][:32]}


def _files_directory(environment):
    """The app's files folder: the parent of the session folder DroidDeck names in the environment."""
    values = {environment.get(name) for name in LAUNCH_NAMES if environment.get(name)}
    if len(values) != 1:
        return None, "launch-folder-unnamed" if not values else "launch-folder-named-twice"
    path = Path(next(iter(values)))
    if not path.is_absolute() or ".." in path.parts or path.name != "session":
        return None, "launch-folder-unsupported"
    return path.parent, None


def _read_private(directory_fd, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Invalid("not a regular file")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise Invalid("file too large")
    return raw


def queued_components(environment):
    """Swaps of Windows components DroidDeck applies when the app is opened, without network
    (ComponentsManager.applyQueued): ``queued`` of ``components/state.json`` and an unfinished save
    (``components/state.pending.json``). A broken ``state.json`` is not decided."""
    files, reason = _files_directory(environment)
    if files is None:
        return {"status": "unknown", "reason": reason}
    try:
        directory = os.open(files / "components", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        # The app makes the folder whenever it touches components, so its absence is not "none".
        return {"status": "unknown", "reason": "components-missing"}
    except OSError as error:
        return {"status": "unknown", "reason": "components-unreadable", "errno": error.errno}
    result = {}
    try:
        try:
            os.stat("state.pending.json", dir_fd=directory, follow_symlinks=False)
            result["pending_save"] = "present"
        except FileNotFoundError:
            result["pending_save"] = "none"
        except OSError as error:
            result.update(pending_save="unknown", pending_errno=error.errno)
        try:
            state = json.loads(_read_private(directory, "state.json", 4 * 1024 * 1024))
            queued = state.get("queued", {}) if type(state) is dict else None
            if type(queued) is not dict or any(type(parts) is not dict for parts in queued.values()):
                result["queued"] = "unknown"
            else:
                # Cancelling a swap removes the part and can leave its Proton empty (cancelQueued). On
                # open the app drops such an entry and saves its state again (desired.tsv, state.json)
                # without swapping anything (applyQueued): only a Proton with a part queued is a swap.
                waiting = [parts for parts in queued.values() if parts]
                result["queued"] = "present" if waiting else "none"
                result["queued_protons"] = len(waiting)
                result["queued_empty_protons"] = len(queued) - len(waiting)
        except FileNotFoundError:
            result["queued"] = "none"
        except (OSError, ValueError, RecursionError) as error:
            result.update(queued="unknown", queued_error=type(error).__name__)
    finally:
        os.close(directory)
    parts = (result["pending_save"], result["queued"])
    result["status"] = "present" if "present" in parts else "unknown" if "unknown" in parts else "none"
    return result


FALLBACK_SID = (21, 0, 0, 0, 1000)


def wine_user_sid(runtime_root):
    """The user SID DroidDeck's droiddeck-game-env computes (wine_user_sid): from ``/etc/machine-id``
    and the user ID, with the same fallback when the file cannot be read."""
    return _wine_user_sid(runtime_root)[0]


def _wine_user_sid(runtime_root):
    """(SID, "read" or "fallback")."""
    try:
        with open(Path(runtime_root) / "etc/machine-id", "rb") as handle:
            text = handle.read(16)
    except OSError:
        return FALLBACK_SID, "fallback"
    if len(text) != 16:
        return FALLBACK_SID, "fallback"
    sign, digits = re.match(rb"\s*([+-]?)(?:0[xX])?([0-9a-fA-F]*)", text).groups()
    machine = int(digits, 16) if digits else 0
    if sign == b"-":
        machine = -machine % (1 << 64)
    return (21, machine >> 32, machine & 0xffffffff, os.getuid(), 1000), "read"


def sd_owner(data):
    """The owner SID of a Wine security descriptor as droiddeck-game-env reads it (wine_sd_owner)."""
    if len(data) < 22:
        return None
    sid = data[22:22 + struct.unpack_from("<I", data, 6)[0]]
    if len(sid) < 8 or len(sid) < 8 + 4 * sid[1]:
        return None
    return sid[0], int.from_bytes(sid[2:8], "big"), struct.unpack_from(f"<{sid[1]}I", sid, 8)


def is_stale_owner(owner, user):
    """Whether droiddeck-game-env removes the descriptor (is_stale_owner)."""
    if owner is None:
        return False
    revision, authority, subs = owner
    return revision == 1 and authority == 5 and len(subs) == 5 and subs[0] == 21 and subs[4] == 1000 \
        and tuple(subs) != tuple(user)


def _sid_text(owner):
    revision, authority, subs = owner
    return "S-" + str(revision) + "-" + str(authority) + "".join("-" + str(part) for part in subs)


def shared_data(prefix, user):
    """The descriptors of ``ProgramData`` in the range droiddeck-game-env's heal_shared_data examines,
    without the permissions it adds first. Counts per kind, owners and how many it would remove."""
    root = Path(prefix) / SHARED_DATA
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        return {"status": "missing"}
    except OSError as error:
        return {"status": "unreadable", "errno": error.errno}
    if stat.S_ISLNK(info.st_mode):
        return {"status": "link"}  # The app does not examine it either.
    if not stat.S_ISDIR(info.st_mode):
        return {"status": "not-a-directory"}
    counts = dict.fromkeys(("no-descriptor", "owner-current", "owner-other", "descriptor-unparsed", "removed-by-app",
                            "unreadable", "not-examined-by-app", "folder-not-entered-by-app", "folder-unreadable"), 0)
    owners = {}
    pending, seen = [(str(root), True)], 0
    while pending:
        path, is_dir = pending.pop()
        seen += 1
        if seen > MAX_ENTRIES:
            return {"status": "too-many-entries", "limit": MAX_ENTRIES}
        try:
            mode = stat.S_IMODE(os.lstat(path).st_mode)
            data = os.getxattr(path, WINE_SD, follow_symlinks=False)
        except OSError as error:
            data = None
            kind = "no-descriptor" if error.errno == errno.ENODATA else "unreadable"
            if kind == "unreadable":
                counts[kind] += 1
                continue
        stale = False
        if data is not None:
            try:
                owner = sd_owner(data)
            except struct.error:
                owner = None
            if owner is None:
                kind = "descriptor-unparsed"  # The app reads no owner and keeps it.
            else:
                stale = is_stale_owner(owner, user)
                kind = "removed-by-app" if stale else "owner-current" if owner == (1, 5, tuple(user)) else "owner-other"
                text = _sid_text(owner)
                owners[text] = owners.get(text, 0) + 1
        counts[kind] += 1
        if not is_dir:
            continue
        # The app puts the original mode back on a folder it does not clear and enters only one whose
        # owner can read and enter it; a folder it clears gets both first (heal_wine_entry).
        if not stale and mode & (stat.S_IRUSR | stat.S_IXUSR) != stat.S_IRUSR | stat.S_IXUSR:
            counts["folder-not-entered-by-app"] += 1
            continue
        try:
            with os.scandir(path) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            pending.append((entry.path, True))
                        elif entry.is_file(follow_symlinks=False):
                            pending.append((entry.path, False))
                        else:
                            counts["not-examined-by-app"] += 1
                    except OSError:
                        counts["not-examined-by-app"] += 1
        except OSError:
            counts["folder-unreadable"] += 1  # The app would add read and look inside.
    undecided = counts["unreadable"] + counts["folder-unreadable"]
    return {"status": "examined", "counts": counts, "owners": dict(sorted(owners.items())),
            "removed_by_app": counts["removed-by-app"], "undecided": undecided}


def foreign_dlls(prefix):
    """DLLs moved aside as ``<name>.dll.foreign-arch[.<n>]``; 0.7.11 may move them back on launch with an
    ARM64 Proton (droiddeck-game-env restore_compatible_system_dlls)."""
    found = {}
    for folder in FOREIGN_FOLDERS:
        try:
            with os.scandir(Path(prefix) / "pfx/drive_c/windows" / folder) as entries:
                names = []
                for entry in entries:
                    stem, marker, suffix = entry.name.partition(FOREIGN)
                    if marker and stem.lower().endswith(".dll") and (not suffix or suffix[:1] == "." and suffix[1:].isdigit()):
                        names.append(entry.name)
            found[folder] = {"status": "read", "names": [name for name in sorted(names) if _word(name, 160)][:64],
                             "count": len(names)}
        except FileNotFoundError:
            found[folder] = {"status": "missing"}
        except OSError as error:
            found[folder] = {"status": "unreadable", "errno": error.errno}
    return found


def _is_folder(path):
    """True for a folder (a link to one counts, as os.path.isdir), False for anything else or nothing,
    None when it cannot be told."""
    try:
        return stat.S_ISDIR(os.stat(path).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return None


def prefixes(steam, games):
    """{app ID: [(folder name, compatdata, folder or None)]} of the registered games' prefixes, or None
    when ``compatdata`` cannot be listed. Every name DroidDeck's droiddeck-proton-run could pick for the
    ID is kept (prefix_folder: a folder whose decimal name equals the ID modulo 2**32, such as -1 or
    0007); a name that may or may not be a folder is kept as not decided."""
    base = Path(steam) / "steamapps/compatdata"
    try:
        names = sorted(os.listdir(base))
    except FileNotFoundError:
        names = []
    except OSError:
        return None
    found = {}
    for key in sorted(games, key=int):
        matches = [(name, base / name) for name in names
                   if re.fullmatch(r"-?[0-9]+", name, re.ASCII) and int(name) % 2**32 == int(key) % 2**32]
        found[key] = [(name, path, folder) for name, path in matches
                      for folder in [_is_folder(path)] if folder is not False]
    return found


def inspect_update_readiness(runtime_root, environment, steam, games):
    """The whole check. ``games`` is the registration list ({app ID: entry}) or None when unreadable."""
    report = {"runtime_version": runtime_version(runtime_root),
              "interrupted_installs": interrupted_installs(runtime_root),
              "queued_components": queued_components(environment)}
    user, report["machine_id"] = _wine_user_sid(runtime_root)
    report["user_sid"] = _sid_text((1, 5, user))
    listed = None if games is None else prefixes(steam, games)
    if games is None:
        report["prefixes"] = None
    else:
        report["prefixes"] = []
        for key in sorted(games, key=int):
            for form, path, folder in (listed or {}).get(key) or [(None, None, None)]:
                entry = {"app_id": key, "form": form}
                if listed is None or (form is not None and folder is None):
                    entry["status"] = "unknown"  # compatdata could not be listed, or the name not looked at.
                elif form is None:
                    entry["status"] = "no-prefix"
                else:
                    entry.update(shared_data=shared_data(path, user), foreign_dlls=foreign_dlls(path))
                report["prefixes"].append(entry)
    report["stop_reasons"] = stop_reasons(report)
    return report


def stop_reasons(report):
    """Why DroidDeck should not be updated yet (design: app update 4, the stop conditions of step 2)."""
    reasons = []
    if report["runtime_version"]["status"] != "read":
        reasons.append("runtime-version-unknown")
    for part, name in (("interrupted_installs", "interrupted-install"), ("queued_components", "queued-component-swap")):
        status = report[part]["status"]
        if status != "none":
            reasons.append(name + ("-present" if status == "present" else "-unknown"))
    if report["prefixes"] is None:
        reasons.append("registrations-unreadable")
    else:
        for entry in report["prefixes"]:
            if entry.get("status") == "unknown":
                reasons.append("prefix-unknown:" + entry["app_id"])
            data = entry.get("shared_data")
            if data is None:
                continue
            if data["status"] == "examined":
                if data["removed_by_app"]:
                    reasons.append("descriptor-removed-by-app:" + entry["app_id"])
                if data["undecided"]:
                    reasons.append("descriptor-undecided:" + entry["app_id"])
            elif data["status"] not in ("missing", "link", "not-a-directory"):
                reasons.append("descriptor-undecided:" + entry["app_id"])
    return list(dict.fromkeys(reasons))  # Once per reason, even when an ID has several folders.
