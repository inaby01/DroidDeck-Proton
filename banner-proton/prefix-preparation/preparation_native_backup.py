"""Backups taken before "run without proot" is turned on, and the operations that put back what it
changes (design: app update 10, P5).

The backup is made only by diagnose.sh's own choice, under proot as an ordinary user, never with
DDNATV_ROOT. It is the state to come back to, and it may be one DroidDeck already prepared for the
option (its markers present): turned on again with the same runtime version, DroidDeck rewrites
almost nothing then, so the backup keeps the markers it found, and the links' operation leaves a
marker the backup had in place. Each backup is a new folder in the script folder (shared storage, so the
file app can read the copies); an earlier one is never replaced. Shared storage is open to other
writers, so the SHA-256 of each manifest is also kept in a private folder below home, and a backup is
used only when its manifest still has that digest. The operations that put things back
(recovery.sh 12 and 13) use only the backup the operator names, under proot as an ordinary user, while
no game of the affected prefixes runs. They follow no link, create no file or folder, and change an
item only when it is still what the backup describes or what DroidDeck makes of it.
"""

import base64
import errno
import hashlib
import json
import os
import posixpath
import re
import secrets
import stat
import time
from pathlib import Path

from preparation_common import Invalid, require, safe_path, without_proot

BACKUP_ROOT = "native-backups"
PRIVATE_RECORDS = (".local", "state", "droiddeck-prefix-preparation", "native-backups")
NAME_PREFIX = "native-backup-"
MANIFEST = "manifest.json"
COPIES = "copies"
SCHEMA = 2
MODE = "native-backup-result"
NATIVE_LINKS = "etc/droiddeck/native-symlinks"
NATIVE_CONF = "etc/ld.so.conf.d/zz-droiddeck-native.conf"
NATIVE_SIGNATURE = "etc/droiddeck/native-runpath-signature"
# What DroidDeck's preparation for the option leaves (NativeGuest.kt at 0.7.11): the relink marker
# (relinkAbsoluteSymlinks), the library folders' list and its signature (syncLibraryDirs).
NATIVE_STATE = {"native_symlinks": NATIVE_LINKS, "runpath_signature": NATIVE_SIGNATURE, "native_conf": NATIVE_CONF}
MAX_STATE = 64 * 1024
ZENITY = "protonfixes/files/bin/zenity"
WINE_SD = "user.wine.sd"
SHARED_DATA = "pfx/drive_c/ProgramData"
MAX_ENTRIES = 100000
MAX_MANIFEST = 64 * 1024 * 1024
MAX_COPY = 64 * 1024 * 1024
MAX_SD = 65536
_NAME = re.compile(NAME_PREFIX + r"[0-9]{8}T[0-9]{6}-[0-9a-f]{8}\Z")
FAILURES = (Invalid, OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError)


def _relative(path):
    """A runtime path as the backup keeps it: relative, normalized, without ``..``."""
    text = posixpath.normpath("/" + str(path)).lstrip("/")
    require(text and text != "." and ".." not in text.split("/") and "\0" not in text, "invalid backup path")
    return text


def _descend(start_fd, parts):
    """A new descriptor of ``start_fd``/``parts``, each folder opened without following a link."""
    fd = os.dup(start_fd)
    try:
        for part in parts:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_parent(root_fd, relative):
    """(parent descriptor, last name): every folder on the way is opened without following a link, so a
    folder replaced by a link stops the item ("parent" in the error)."""
    parts = _relative(relative).split("/")
    return _descend(root_fd, parts[:-1]), parts[-1]


def refusal(environment=None):
    """Why a backup cannot be made now, or None (design: app update 10, step 0 and its review of
    2026-12-06: DroidDeck's markers no longer refuse it, they are kept in the backup)."""
    if without_proot(environment):
        return "without-proot"
    import preparation_common
    if preparation_common.root_user():
        return "root-user"
    return None


# --- user.wine.sd -----------------------------------------------------------------------------------


def descriptors(prefix):
    """The ``user.wine.sd`` values and modes in ``ProgramData`` of one prefix, links not followed:
    {"status", "items": [{"path", "kind", "value", "mode"}], "unread": n}. Only entries holding the
    attribute are kept; a folder that cannot be entered is counted in ``unread``."""
    root = Path(prefix) / SHARED_DATA
    # As 13 opens it: no folder on the way may be a link (else another place's values would be kept).
    for folder in [Path(prefix)] + [Path(prefix).joinpath(*SHARED_DATA.split("/")[:end]) for end in (1, 2)]:
        try:
            if stat.S_ISLNK(os.lstat(folder).st_mode):
                return {"status": "parent-link", "items": [], "unread": 0}
        except FileNotFoundError:
            return {"status": "missing", "items": [], "unread": 0}
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        return {"status": "missing", "items": [], "unread": 0}
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return {"status": "not-a-folder", "items": [], "unread": 0}
    items, unread, pending, seen = [], 0, [""], 0
    while pending:
        relative = pending.pop()
        path = root / relative if relative else root
        seen += 1
        if seen > MAX_ENTRIES:
            return {"status": "too-many-entries", "items": [], "unread": 0}
        try:
            info = os.lstat(path)
        except OSError:
            unread += 1
            continue
        kind = "directory" if stat.S_ISDIR(info.st_mode) else "file" if stat.S_ISREG(info.st_mode) else None
        if kind is None:
            continue
        failed = False  # Counted once per entry.
        try:
            value = os.getxattr(path, WINE_SD, follow_symlinks=False)
        except OSError as error:
            failed = error.errno != errno.ENODATA
            value = None
        if value is not None:
            require(len(value) <= MAX_SD, "descriptor too large")
            items.append({"path": relative, "kind": kind, "value": base64.b64encode(value).decode("ascii"),
                          "mode": stat.S_IMODE(info.st_mode)})
        if kind == "directory":
            try:
                with os.scandir(path) as entries:
                    pending.extend((relative + "/" if relative else "") + entry.name for entry in entries)
            except OSError:
                failed = True
        unread += failed
    items.sort(key=lambda item: item["path"])
    return {"status": "read", "items": items, "unread": unread}


def _open_folders(base, relative):
    """``base``/``relative`` opened one folder at a time, no link followed on the way."""
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return _descend(fd, relative.split("/"))
    finally:
        os.close(fd)


def put_back_descriptors(prefix, items, apply=True):
    """Put back the attribute and mode of each backed-up item of one prefix (design: app update 10).
    Per item: "same" (nothing to do), "restored" (attribute added and/or mode put back), "different"
    (another value: nothing changed, the game is not launched), "missing", "other-kind" (a link or
    another kind of file now), "parent" (a folder on the way is a link or not a folder), "unreadable"
    or "not-writable" (nothing changed), "failed" (an error part way; the item is named and the rest
    goes on). Nothing is created and no link is followed."""
    results = []
    try:
        root_fd = _open_folders(prefix, SHARED_DATA)
    except OSError:
        return [{"path": item["path"], "result": "parent"} for item in items]
    try:
        for item in items:
            results.append(_each(item["path"], _put_back, root_fd, item, apply))
    finally:
        os.close(root_fd)
    return results


def _each(path, function, *arguments):
    """One item's result; an error stops only that item (design: app update 10)."""
    try:
        return {"path": path, "result": function(*arguments)}
    except (OSError, Invalid) as error:
        return {"path": path, "result": "failed", "error": errno.errorcode.get(getattr(error, "errno", None) or 0,
                                                                                type(error).__name__)}


def _put_back(root_fd, item, apply):
    value = base64.b64decode(item["value"], validate=True)
    try:
        if item["path"]:
            parent, name = _open_parent(root_fd, item["path"])
        else:
            parent, name = os.dup(root_fd), None
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "parent"
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        if item["kind"] == "directory":
            flags |= os.O_DIRECTORY
        try:
            fd = os.dup(parent) if name is None else os.open(name, flags, dir_fd=parent)
        except FileNotFoundError:
            return "missing"
        except OSError as error:
            return "other-kind" if error.errno in (errno.ELOOP, errno.ENOTDIR) else "unreadable"
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        kind = "directory" if stat.S_ISDIR(info.st_mode) else "file" if stat.S_ISREG(info.st_mode) else None
        if kind != item["kind"]:
            return "other-kind"
        try:
            current = os.getxattr(fd, WINE_SD)
        except OSError as error:
            if error.errno != errno.ENODATA:
                return "unreadable"
            current = None
        if current is not None and current != value:
            return "different"
        mode = stat.S_IMODE(info.st_mode)
        if current == value and mode == item["mode"]:
            return "same"
        if not apply:
            return "restored"
        if current is None:
            # Changing a user attribute needs write permission: like DroidDeck's heal_wine_entry, the
            # owner's write bit is added for the write and the backup's mode set right after.
            widened = mode | stat.S_IWUSR
            try:
                if widened != mode:
                    os.fchmod(fd, widened)
                os.setxattr(fd, WINE_SD, value, os.XATTR_CREATE)
            except OSError as error:
                if widened != mode:
                    try:
                        os.fchmod(fd, mode)
                    except OSError:
                        pass
                return "not-writable" if error.errno in (errno.EACCES, errno.EPERM) else "unreadable"
        if stat.S_IMODE(os.fstat(fd).st_mode) != item["mode"]:
            os.fchmod(fd, item["mode"])
        require(os.getxattr(fd, WINE_SD) == value and stat.S_IMODE(os.fstat(fd).st_mode) == item["mode"],
                "descriptor did not read back")
        return "restored"
    finally:
        os.close(fd)


# --- backup folders ---------------------------------------------------------------------------------


def _write_new(directory_fd, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory_fd)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_regular(path, limit):
    """(bytes, mode) of a regular file reached without following its last component."""
    data, info = _read_regular_info(path, limit)
    return data, stat.S_IMODE(info.st_mode)


def _read_regular_info(path, limit):
    """(bytes, stat) of a regular file reached without following its last component."""
    return _read_open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), limit)


def _read_open(fd, limit):
    """(bytes, stat) of the regular file open as ``fd`` (closed here)."""
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "not a regular file of the expected size")
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            size += len(chunk)
            require(size <= limit, "file grew while reading")
            chunks.append(chunk)
        return b"".join(chunks), info
    finally:
        os.close(fd)


def _backup_root(directory, create):
    """The backups' folder in the script folder. Shared storage shows other owners and modes; what
    is used from it is checked against the private records instead (``_private_records``)."""
    directory = safe_path(directory)
    path = directory / BACKUP_ROOT
    if create:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def _private_records(home, create):
    """The private folder below home that keeps each backup's manifest SHA-256: every folder on the
    way owned by this user, writable by no one else, links not followed."""
    fd = os.open(safe_path(home), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for name in (None, *PRIVATE_RECORDS):
            if name is not None:
                if create:
                    try:
                        os.mkdir(name, 0o700, dir_fd=fd)
                    except FileExistsError:
                        pass
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd)
                fd = child
            info = os.fstat(fd)
            require(info.st_uid == os.getuid() and not info.st_mode & 0o022, "private backup records unsafe")
        return fd
    except BaseException:
        os.close(fd)
        raise


def save(directory, home, manifest, copies):
    """A new backup folder: the copies, then the manifest, then the manifest's SHA-256 in the private
    records. Returns (name, SHA-256 of the manifest). ``copies`` maps a file name under ``copies/`` to
    its bytes."""
    records_fd = _private_records(home, True)
    try:
        root_fd = _backup_root(directory, True)
    except BaseException:
        os.close(records_fd)
        raise
    try:
        for _ in range(8):
            name = NAME_PREFIX + time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
            try:
                os.mkdir(name, 0o700, dir_fd=root_fd)
                break
            except FileExistsError:
                continue
        else:
            raise Invalid("backup name collisions")
        os.fsync(root_fd)
        folder = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
        try:
            if copies:
                os.mkdir(COPIES, 0o700, dir_fd=folder)
                copies_fd = os.open(COPIES, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
                try:
                    for copy_name, data in sorted(copies.items()):
                        _write_new(copies_fd, copy_name, data)
                    os.fsync(copies_fd)
                finally:
                    os.close(copies_fd)
            raw = (json.dumps({**manifest, "name": name}, ensure_ascii=True, indent=1, sort_keys=True) + "\n").encode()
            require(len(raw) <= MAX_MANIFEST, "backup manifest too large")
            _write_new(folder, MANIFEST, raw)
            os.fsync(folder)
        finally:
            os.close(folder)
        digest = hashlib.sha256(raw).hexdigest()
        _write_new(records_fd, name + ".sha256", (digest + "\n").encode())
        os.fsync(records_fd)
        return name, digest
    finally:
        os.close(root_fd)
        os.close(records_fd)


def listed(directory):
    """The names of the backups in the script folder, oldest first."""
    try:
        root_fd = _backup_root(directory, False)
    except FileNotFoundError:
        return []
    try:
        names = sorted(name for name in os.listdir(root_fd) if _NAME.fullmatch(name))
    finally:
        os.close(root_fd)
    return names


def load(directory, home, name):
    """(manifest, SHA-256) of one named backup: its manifest must have the digest the private records
    keep for that name, and the shape this tool writes."""
    require(_NAME.fullmatch(name) is not None, "invalid backup name")
    records_fd = _private_records(home, False)
    try:
        try:
            fd = os.open(name + ".sha256", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=records_fd)
        except FileNotFoundError:
            raise Invalid("backup not recorded by this tool here") from None
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_size == 65, "invalid backup record")
            kept = os.read(fd, 65).decode("ascii").rstrip("\n")
        finally:
            os.close(fd)
    finally:
        os.close(records_fd)
    root_fd = _backup_root(directory, False)
    try:
        folder = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
    finally:
        os.close(root_fd)
    try:
        fd = os.open(MANIFEST, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_MANIFEST, "invalid backup manifest")
            raw = b""
            while chunk := os.read(fd, 1 << 20):
                raw += chunk
                require(len(raw) <= MAX_MANIFEST, "invalid backup manifest")
        finally:
            os.close(fd)
    finally:
        os.close(folder)
    digest = hashlib.sha256(raw).hexdigest()
    require(digest == kept, "backup manifest differs from the private record")
    manifest = json.loads(raw)
    validate(manifest, name)
    return manifest, digest


def copy_checks(directory, name, manifest):
    """Each copy in the backup's ``copies/`` against the SHA-256 its manifest (checked against the private
    record) keeps: "same", "different", "missing" or "unreadable". Shared storage is open to other
    writers, and the loaders and zenity are put back by hand from these copies (Codex review of 1.4.1,
    medium 2). Read only; a copy can still be changed after this check."""
    wanted = [(item["copy"], item["real_path"], item["sha256"]) for item in manifest["loader_files"]]
    wanted += [(item["copy"], item["slot"] + "/" + item["path"], item["sha256"])
               for item in manifest["zenity"] if item.get("status") == "read"]
    if not wanted:
        return []
    root_fd = _backup_root(directory, False)
    try:
        copies_fd = _descend(root_fd, [name, COPIES])
    except FileNotFoundError:
        return [{"copy": copy, "path": path, "result": "missing"} for copy, path, _ in wanted]
    except FAILURES:
        return [{"copy": copy, "path": path, "result": "unreadable"} for copy, path, _ in wanted]
    finally:
        os.close(root_fd)
    found = []
    try:
        for copy, path, sha256 in wanted:
            try:
                fd = os.open(copy, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=copies_fd)
                data, _ = _read_open(fd, MAX_COPY)
            except FileNotFoundError:
                result = "missing"
            except FAILURES:
                result = "unreadable"
            else:
                result = "same" if hashlib.sha256(data).hexdigest() == sha256 else "different"
            found.append({"copy": copy, "path": path, "result": result})
    finally:
        os.close(copies_fd)
    return found


COPY_TEXT = {"different": "控えと違います", "missing": "ありません", "unreadable": "読めません"}


def copy_lines(checks):
    """The screen lines of ``copy_checks``."""
    if not checks:
        return ["写し: 対象なし"]
    odd = [item for item in checks if item["result"] != "same"]
    if not odd:
        return [f"写し: {len(checks)}件とも控えと同じ（ld.so・libc.so.6・zenity を手で上書きするときに使えます）"]
    return [f"写し: {len(checks)}件のうち{len(odd)}件が控えと合いません。合わない写しは上書きに使わないでください"] + [
        "  " + COPY_TEXT[item["result"]] + ": " + COPIES + "/" + item["copy"] + "（" + item["path"] + "）" for item in odd]


def _mode(value):
    return type(value) is int and 0 <= value <= 0o7777


def validate(manifest, name):
    """The shape of a manifest this tool wrote (anything else: nothing is put back)."""
    require(type(manifest) is dict and manifest.get("schema_version") == SCHEMA and manifest.get("mode") == MODE
            and manifest.get("name") == name, "unsupported backup")
    for key in ("runtime_version", "links", "loader_files", "loader_unchecked", "zenity", "descriptors",
                "dosdevices", "native_state"):
        require(key in manifest, "backup part missing: " + key)
    require(type(manifest["loader_unchecked"]) is list and
            all(path in LOADER_PATHS for path in manifest["loader_unchecked"]), "invalid backup loader files")
    require(type(manifest["native_state"]) is dict and set(manifest["native_state"]) == set(NATIVE_STATE),
            "invalid backup native state")
    for entry in manifest["native_state"].values():
        require(type(entry) is dict and entry.get("status") in ("absent", "read", "unreadable"), "invalid backup native state")
        if entry["status"] == "read":
            require(set(entry) == {"status", "sha256", "size", "text"} and
                    re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) is not None and type(entry["size"]) is int and
                    type(entry["text"]) is str, "invalid backup native state")
        else:
            require(set(entry) == {"status"}, "invalid backup native state")
    require(type(manifest["links"]) is dict and type(manifest["links"].get("items")) is list, "invalid backup links")
    for item in manifest["links"]["items"]:
        require(type(item) is dict and set(item) == {"path", "target"} and _relative(item["path"]) == item["path"]
                and type(item["target"]) is str and item["target"].startswith("/") and "\0" not in item["target"],
                "invalid backup link")
    require(type(manifest["loader_files"]) is list, "invalid backup loader files")
    for item in manifest["loader_files"]:
        require(type(item) is dict and set(item) == {"path", "real_path", "sha256", "mode", "copy", "mtime_ns"} and
                _relative(item["real_path"]) == item["real_path"] and _mode(item["mode"]) and
                type(item["mtime_ns"]) is int and
                re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is not None, "invalid backup loader file")
    require(type(manifest["descriptors"]) is dict, "invalid backup descriptors")
    for folder, entry in manifest["descriptors"].items():
        require(re.fullmatch(r"-?[0-9]+", folder, re.ASCII) is not None and type(entry) is dict and
                type(entry.get("items")) is list, "invalid backup descriptors")
        for item in entry["items"]:
            require(type(item) is dict and set(item) == {"path", "kind", "value", "mode"} and
                    item["kind"] in ("file", "directory") and _mode(item["mode"]) and type(item["value"]) is str and
                    (item["path"] == "" or _relative(item["path"]) == item["path"]), "invalid backup descriptor")
            base64.b64decode(item["value"], validate=True)


# --- links and loader files (DroidDeck 0.7.11 NativeGuest) ------------------------------------------------

# Targets relinkAbsoluteSymlinks leaves alone (NativeGuest.kt:172-173 at 0.7.11): equal to one of these
# or below it. It also skips targets under the host path of the runtime, which is below /data.
KEPT_TARGETS = ("/proc", "/dev", "/sys", "/sdcard", "/storage", "/data", "/system", "/vendor", "/apex",
                "/system_ext", "/product", "/odm", "/linkerconfig", "/mnt")
# The files ElfSeccompPatch rewrites when they exist (NativeGuest.kt:161-163), real files reached by links.
LOADER_PATHS = ("usr/lib/ld-linux-aarch64.so.1", "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
                "usr/lib/aarch64-linux-gnu/libc.so.6", "usr/lib/libc.so.6")
MAX_WALK = 5000000


def rewritten_by_app(target):
    """Whether relinkAbsoluteSymlinks makes this link target relative."""
    return target.startswith("/") and not any(target == kept or target.startswith(kept + "/") for kept in KEPT_TARGETS)


def relinked_links(runtime_root):
    """The absolute links the option makes relative: the whole runtime (its /root, Steam and the prefixes
    included), links not followed. Inside proot the top folders bound from Android (/proc, /sdcard...)
    and any folder on another file system are not entered: DroidDeck walks the runtime folder itself,
    where they are empty or absent."""
    root = Path(runtime_root)
    device = os.lstat(root).st_dev
    items, skipped, unread, pending, seen = [], [], 0, [""], 0
    while pending:
        relative = pending.pop()
        try:
            with os.scandir(root / relative if relative else root) as entries:
                listing = list(entries)
        except OSError:
            unread += 1
            continue
        for entry in listing:
            seen += 1
            if seen > MAX_WALK:
                return {"status": "too-many-entries", "items": [], "unread": unread, "skipped": skipped}
            child = relative + "/" + entry.name if relative else entry.name
            try:
                if entry.is_symlink():
                    target = os.readlink(entry.path)
                    if rewritten_by_app(target):
                        items.append({"path": child, "target": target})
                elif entry.is_dir(follow_symlinks=False):
                    if not relative and "/" + entry.name in KEPT_TARGETS or \
                            entry.stat(follow_symlinks=False).st_dev != device:
                        skipped.append(child)
                        continue
                    pending.append(child)
            except OSError:
                unread += 1
    items.sort(key=lambda item: item["path"])
    return {"status": "read" if not unread else "incomplete", "items": items, "unread": unread,
            "skipped": sorted(skipped)}


def loader_files(runtime_root):
    """(items, copies, unchecked) of the files the seccomp patch rewrites, once per real file. A candidate
    is left out only when it is not there; one that cannot be checked (no access to a folder on the way, a
    loop of links) is named in unchecked, which makes the backup incomplete (Codex review of 1.4.1, 4)."""
    root = Path(runtime_root)
    items, copies, seen, unchecked = [], {}, set(), []
    for index, path in enumerate(LOADER_PATHS):
        try:
            os.stat(root / path)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            unchecked.append(path)
            continue
        real = os.path.realpath(root / path)
        relative = _relative(os.path.relpath(real, os.path.realpath(root)))
        if relative in seen:
            continue
        seen.add(relative)
        data, info = _read_regular_info(root / relative, MAX_COPY)
        copy = str(index) + "-" + posixpath.basename(relative)
        copies[copy] = data
        # The time tells whether DroidDeck's seccomp patch replaced the file (it writes a new file).
        items.append({"path": path, "real_path": relative, "sha256": hashlib.sha256(data).hexdigest(),
                      "mode": stat.S_IMODE(info.st_mode), "copy": copy, "mtime_ns": info.st_mtime_ns})
    return items, copies, unchecked


def _state_entry(root_fd, relative):
    """One of DroidDeck's markers: absent, read (with its SHA-256, size and text) or unreadable (a link,
    also as a folder on the way, another kind, too large, an error). Every folder on the way and the file
    are opened without following a link, as the links and loader files are (Fable review of 1.4.1, L5)."""
    try:
        parent, name = _open_parent(root_fd, relative)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        finally:
            os.close(parent)
        data, _ = _read_open(fd, MAX_STATE)
    except FileNotFoundError:
        return {"status": "absent"}
    except FAILURES:
        return {"status": "unreadable"}
    return {"status": "read", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            "text": data.decode("utf-8", "replace")}


def native_state(runtime_root):
    """What DroidDeck's preparation for the option left in the runtime (``_state_entry`` for each)."""
    try:
        root_fd = os.open(runtime_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except FAILURES:
        return {key: {"status": "unreadable"} for key in NATIVE_STATE}
    try:
        return {key: _state_entry(root_fd, relative) for key, relative in NATIVE_STATE.items()}
    finally:
        os.close(root_fd)

# --- what the backup reads besides the descriptors ----------------------------------------------------


def library_folders(steam):
    """Steam's own folder and the libraries ``libraryfolders.vdf`` names (SD cards included): (folders,
    whether the list could be read)."""
    from preparation_vdf import Document
    folders = [Path(steam)]
    try:
        raw, _ = _read_regular(Path(steam) / "steamapps/libraryfolders.vdf", 1 << 20)
    except FileNotFoundError:
        return folders, True
    except FAILURES:
        return folders, False
    try:
        entries = Document(raw).node(("libraryfolders",)).value
        require(type(entries) is dict, "library list not a block")
        for key, entry in entries.items():
            if not key.isdecimal():
                continue  # Other keys (such as contentstatsid) name no library.
            value = entry.value.get("path") if type(entry.value) is dict else None
            path = value.value if value is not None else None
            # A library whose path cannot be used is not left out silently: the list is unreadable then.
            require(type(path) is str and path.startswith("/"), "library path unusable")
            if Path(path) not in folders:
                folders.append(Path(path))
    except FAILURES:
        return folders, False
    return folders, True


def dosdevices(steam):
    """{pfx/dosdevices path: {"status", "links": {name: target}}} of every compatdata folder of every
    library, links not followed (read only, for comparison)."""
    found = {}
    folders, readable = library_folders(steam)
    if not readable:
        found["libraryfolders.vdf"] = {"status": "unreadable", "links": {}}
    for library in folders:
        base = library / "steamapps/compatdata"
        try:
            names = sorted(os.listdir(base))
        except FileNotFoundError:
            continue
        except OSError:
            found[str(base)] = {"status": "unreadable", "links": {}}
            continue
        for name in names:
            folder = base / name / "pfx/dosdevices"
            try:
                entries = sorted(os.listdir(folder))
            except FileNotFoundError:
                continue
            except OSError:
                found[str(folder)] = {"status": "unreadable", "links": {}}
                continue
            links = {}
            for entry in entries:
                try:
                    links[entry] = os.readlink(folder / entry)
                except OSError:
                    continue  # Not a link.
            found[str(folder)] = {"status": "read", "links": links}
    return found


def zenity_files(steam):
    """(items, copies): the static ``zenity`` of every preparation slot, with a copy each (the hook
    rewrites a static program the first time it starts; design: app update 9)."""
    from preparation_slots import listed_folders
    items, copies = [], {}
    for index, name in enumerate(listed_folders(steam)):
        path = Path(steam) / "compatibilitytools.d" / name / ZENITY
        try:
            data, mode = _read_regular(path, MAX_COPY)
        except FileNotFoundError:
            items.append({"slot": name, "status": "missing"})
            continue
        except FAILURES:
            items.append({"slot": name, "status": "unreadable"})
            continue
        copy = "zenity-" + str(index)
        copies[copy] = data
        items.append({"slot": name, "status": "read", "path": ZENITY, "sha256": hashlib.sha256(data).hexdigest(),
                      "mode": mode, "copy": copy})
    return items, copies


# --- making a backup (diagnose.sh) ----------------------------------------------------------------------


BACKUP_WORD = "b"
REFUSAL_TEXT = {"without-proot": "「proot なしで実行」がオンです",
                "root-user": "利用者番号が0（root）です"}


def collect(runtime_root, steam, games):
    """(manifest, copies) of everything the option rewrites that can be read now (read only)."""
    from preparation_update_check import prefixes, runtime_version
    links = relinked_links(runtime_root)
    loaders, copies, unchecked = loader_files(runtime_root)
    zenity, zenity_copies = zenity_files(steam)
    copies.update(zenity_copies)
    found = {}
    listed_prefixes = prefixes(steam, games) if games is not None else None
    for key in sorted(games or (), key=int):
        for form, path, folder in (listed_prefixes or {}).get(key) or ():
            if folder:
                found[form] = {"app_id": key, **descriptors(path)}
    manifest = {"schema_version": SCHEMA, "mode": MODE, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "runtime_version": runtime_version(runtime_root), "links": links, "loader_files": loaders,
                "loader_unchecked": unchecked,
                "native_state": native_state(runtime_root), "zenity": zenity, "descriptors": found,
                "descriptors_scope": "unreadable-registrations" if games is None else
                "unlisted-compatdata" if listed_prefixes is None else "registered-games",
                "dosdevices": dosdevices(steam)}
    manifest["incomplete"] = incomplete(manifest)
    return manifest, copies


def incomplete(manifest):
    """What this backup could not read: such a backup does not cover everything the option rewrites."""
    found = []
    if manifest["runtime_version"].get("status") != "read":
        found.append("runtime-version-" + str(manifest["runtime_version"].get("status")))
    if manifest["links"]["status"] != "read":
        found.append("links-" + manifest["links"]["status"])
    # Whether the marker was there decides what the links' operation does with it.
    found += ["loader-" + path for path in manifest.get("loader_unchecked", ())]
    found += ["native-state-" + key for key, entry in sorted(manifest["native_state"].items())
              if entry["status"] == "unreadable"]
    if manifest.get("descriptors_scope", "registered-games") != "registered-games":
        found.append("descriptors-" + manifest["descriptors_scope"])
    found += ["descriptors-" + folder for folder, entry in sorted(manifest["descriptors"].items())
              if entry.get("status") not in ("read", "missing") or entry.get("unread")]
    found += ["zenity-" + item["slot"] for item in manifest["zenity"] if item.get("status") not in ("read", "missing")]
    found += ["dosdevices-" + path for path, entry in sorted(manifest["dosdevices"].items())
              if entry.get("status") != "read"]
    return found


def offer_backup(report, *, stream, output, directory, home, runtime_root, environment, steam, games):
    """diagnose.sh's own choice: a backup only when its letter is typed (design: app update 10)."""
    print(file=output)
    print("「proot なしで実行」をオンにする前の控えを作る場合は " + BACKUP_WORD + " と入力してください"
          "（それ以外は作りません）: ", end="", file=output, flush=True)
    try:
        answer = stream.readline(32).strip()
    except FAILURES as error:
        report["native_backup"] = {"status": "input-unreadable", "error_class": type(error).__name__}
        print("入力を読めませんでした。控えは作りません。", file=output)
        return
    if answer != BACKUP_WORD:
        return
    reason = refusal(environment)
    if reason is not None:
        report["native_backup"] = {"status": "refused", "reason": reason}
        print("控えは作りません：" + REFUSAL_TEXT[reason] + "。", file=output)
        return
    try:
        manifest, copies = collect(runtime_root, steam, games)
        name, digest = save(directory, home, manifest, copies)
    except FAILURES as error:
        report["native_backup"] = {"status": "stopped", "error_class": type(error).__name__,
                                   "reason": str(error) if isinstance(error, Invalid) else None}
        print("控えを作れませんでした（" + type(error).__name__ + "）。前の控えは変えていません。", file=output)
        return
    report["native_backup"] = {"status": "saved", "name": name, "manifest_sha256": digest,
                               "summary": summary(manifest)}
    print("控えを作りました: " + BACKUP_ROOT + "/" + name, file=output)
    print("控えの確認用のハッシュ（manifest.json の SHA-256）: " + digest, file=output)
    for line in summary_lines(manifest):
        print("  " + line, file=output)
    print("この名前とハッシュを記録してください。戻す操作では、この控えを選びます。", file=output)


def summary(manifest):
    descriptors_count = {folder: len(entry["items"]) for folder, entry in manifest["descriptors"].items()}
    return {"runtime_version": manifest["runtime_version"].get("version"), "links": len(manifest["links"]["items"]),
            "links_status": manifest["links"]["status"], "loader_files": len(manifest["loader_files"]),
            "zenity": len([item for item in manifest["zenity"] if item["status"] == "read"]),
            "descriptors": descriptors_count,
            "descriptors_scope": manifest.get("descriptors_scope"), "incomplete": incomplete(manifest),
            # In NATIVE_STATE's order: a manifest read back has its keys sorted.
            "native_state": {key: manifest["native_state"][key]["status"] for key in NATIVE_STATE},
            "loader_times": [{"real_path": item["real_path"], "mtime_ns": item["mtime_ns"]}
                             for item in manifest["loader_files"]]}


STATE_TEXT = {"absent": "なし", "read": "あり", "unreadable": "読めません"}


def _local_time(nanoseconds):
    return time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(nanoseconds // 1_000_000_000))


def summary_lines(manifest):
    found = summary(manifest)
    lines = ["ランタイムの版: " + str(found["runtime_version"] or "読めません"),
             f"ランタイム内の絶対パスのリンク: {found['links']}件" +
             ("" if found["links_status"] == "read" else "（一部を読めません）"),
             f"ld.so・libc.so.6: {found['loader_files']}件 / zenity: {found['zenity']}件",
             *("  " + item["real_path"] + " の更新日時: " + _local_time(item["mtime_ns"])
               for item in found["loader_times"]),
             "本体の「proot なし」の準備の印: " + "、".join(
                 posixpath.basename(NATIVE_STATE[key]) + " " + STATE_TEXT[status]
                 for key, status in found["native_state"].items()),
             "ProgramData の記述子: " + ("、".join(f"{folder} {count}件" for folder, count in found["descriptors"].items())
                                       or "対象なし")]
    scope = manifest.get("descriptors_scope")
    if scope == "unreadable-registrations":
        lines[-1] = "ProgramData の記述子: 登録の一覧を読めないため、控えていません"
    gaps = incomplete(manifest)
    if gaps:
        lines.append("不完全な控えです。読めなかったもの: " + "、".join(gaps))
        lines.append("この控えでは「proot なしで実行」をオンにしないでください（読めない理由を直してから控え直します）。")
    return lines


# --- putting links and loader modes back (recovery.sh 12) ------------------------------------------------


def _put_back_link(root_fd, item, apply):
    try:
        parent, name = _open_parent(root_fd, item["path"])
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "parent"
    try:
        try:
            current = os.readlink(name, dir_fd=parent)
        except FileNotFoundError:
            return "missing"
        except OSError:
            return "not-a-link"
        if current == item["target"]:
            return "same"
        # Only what DroidDeck made of it: a relative target that names, as text, the same place.
        where = posixpath.dirname("/" + item["path"])
        if current.startswith("/") or \
                posixpath.normpath(posixpath.join(where, current)) != posixpath.normpath(item["target"]):
            return "other-target"
        if not apply:
            return "restored"
        temporary = ".restore-" + secrets.token_hex(8)
        os.symlink(item["target"], temporary, dir_fd=parent)
        try:
            os.rename(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        except BaseException:
            os.unlink(temporary, dir_fd=parent)
            raise
        require(os.readlink(name, dir_fd=parent) == item["target"], "link did not read back")
        return "restored"
    finally:
        os.close(parent)


def _put_back_loader(root_fd, item, apply):
    """The mode only, when the content is the backed-up one (the content is put back by hand)."""
    try:
        parent, name = _open_parent(root_fd, item["real_path"])
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "parent"
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unreadable"
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return "other-kind"
        digest = hashlib.sha256()
        while chunk := os.read(fd, 1 << 20):
            digest.update(chunk)
        if digest.hexdigest() != item["sha256"]:
            return "different"
        if stat.S_IMODE(info.st_mode) == item["mode"]:
            return "same"
        if apply:
            os.fchmod(fd, item["mode"])
            require(stat.S_IMODE(os.fstat(fd).st_mode) == item["mode"], "mode did not read back")
        return "restored"
    finally:
        os.close(fd)


def _state_now(root_fd, relative, kept):
    """A marker now against the backup's entry: "absent", "unreadable", "same" or "different" (the
    backup read it), "present" (the backup had none or could not read it). Read only."""
    now = _state_entry(root_fd, relative)
    if now["status"] != "read":
        return now["status"]
    if kept["status"] != "read":
        return "present"
    return "same" if now["sha256"] == kept["sha256"] else "different"


def _take_marker(root_fd, result, apply):
    """Remove the relink marker the backup did not have (a check only says it would): "stop" when it
    cannot be removed, so nothing is put back."""
    try:
        parent, name = _open_parent(root_fd, NATIVE_LINKS)
    except FileNotFoundError:
        result["marker"] = "absent"
        return None
    except OSError:  # A folder on the way is a link or another kind: the marker cannot be reached.
        result["marker"] = "not-removable"
        return "stop"
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        # A link is removed itself, never what it names (Codex review of 1.4.1, medium 1).
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
            result["marker"] = "not-removable"
            return "stop"
        if apply:
            os.unlink(name, dir_fd=parent)
            os.fsync(parent)
        result["marker"] = "removed"
    except FileNotFoundError:
        result["marker"] = "absent"
    except OSError:
        result["marker"] = "not-removable"
        return "stop"
    finally:
        os.close(parent)
    return None


def put_back_links(runtime_root, manifest, apply=True):
    """Remove DroidDeck's relink marker first (or stop), then put back the links and the loader files'
    modes. With another runtime version only the links in ``root/`` are put back (design: app update 10).
    A marker the backup kept, still with the same content, is part of the state to come back to: it is
    left in place (design: app update 10, review of 2026-12-06). With other content (DroidDeck relinked
    for another runtime version) it is removed like one the backup did not have: left, it would keep
    DroidDeck from relinking the links put back here."""
    from preparation_update_check import runtime_version
    now = runtime_version(runtime_root)
    same = now["status"] == "read" and now == manifest["runtime_version"]
    state = manifest.get("native_state") or {}
    kept = state.get("native_symlinks") or {"status": "absent"}
    conf = state.get("native_conf") or {"status": "absent"}
    result = {"runtime_version": now.get("version"), "same_version": same, "native_conf_backup": conf["status"],
              "links": [], "loader_files": []}
    root_fd = os.open(runtime_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        # Shown only: the conf is not changed here (design: app update 10, order of putting back 1).
        result["native_conf"] = _state_now(root_fd, NATIVE_CONF, conf)
        if kept["status"] == "read":
            result["marker_now"] = _state_now(root_fd, NATIVE_LINKS, kept)
        if result.get("marker_now") == "same":
            result["marker"] = "kept"
        elif _take_marker(root_fd, result, apply) == "stop":
            return result  # Left, it would keep DroidDeck from relinking: nothing is put back.
        for item in manifest["links"]["items"]:
            if same or item["path"].startswith("root/"):
                result["links"].append(_each(item["path"], _put_back_link, root_fd, item, apply))
            else:
                result["links"].append({"path": item["path"], "result": "other-version"})
        for item in manifest["loader_files"]:
            if same:
                result["loader_files"].append(_each(item["real_path"], _put_back_loader, root_fd, item, apply))
            else:
                result["loader_files"].append({"path": item["real_path"], "result": "other-version"})
    finally:
        os.close(root_fd)
    return result


# --- recovery.sh 12 and 13 -----------------------------------------------------------------------------------


RESULT_TEXT = {"restored": "戻した", "same": "同じ", "different": "違う", "missing": "ない", "other-kind": "種類が違う",
               "parent": "途中がリンク", "unreadable": "読めない", "not-writable": "書けない", "not-a-link": "リンクでない",
               "other-target": "ほかの先", "other-version": "版が違うので触れない", "failed": "失敗"}
NORMAL = ("same", "restored", "other-version")
CONF_TEXT = {"absent": "ありません", "unreadable": "読めません", "same": "あります（控えと同じ中身）",
             "different": "あります（控えと中身が違います）", "present": "あります"}
CONF_BACKUP_TEXT = {("absent", "read"): "（控えにはありました）", ("present", "absent"): "（控えにはありませんでした）",
                    ("present", "unreadable"): "（控えでは読めませんでした）"}
MARKER_NOW_TEXT = {"different": "控えと違います", "unreadable": "読めません"}
MAX_LISTED = 1000


def _counts(results):
    counts = {}
    for item in results:
        counts[item["result"]] = counts.get(item["result"], 0) + 1
    return "、".join(RESULT_TEXT[key] + " " + str(value) + "件" for key, value in sorted(counts.items())) or "なし"


def _compact(kind, found):
    """What the result JSON keeps (its size is limited): the counts per result and the items that are
    not as expected, at most MAX_LISTED of them; the screen lists them all."""
    def part(results):
        counts = {}
        for item in results:
            counts[item["result"]] = counts.get(item["result"], 0) + 1
        odd = [item for item in results if item["result"] not in NORMAL]
        return {"counts": counts, "items": odd[:MAX_LISTED], "items_not_listed": max(0, len(odd) - MAX_LISTED)}
    if kind == "links":
        return {**{key: value for key, value in found.items() if key not in ("links", "loader_files")},
                "links": part(found["links"]), "loader_files": part(found["loader_files"])}
    return {folder: part(results) for folder, results in found.items()}


def _fit(report):
    """Keep the result JSON under its limit (with room for what saving adds): when it would not fit, the
    listed items are left out and only their counts stay (the screen listed them all)."""
    import json

    from preparation_common import MAX_REPORT
    if len(json.dumps(report, ensure_ascii=True, indent=2).encode()) <= MAX_REPORT - (64 << 10):
        return
    for key in ("preview", "result"):
        for part in (report.get(key) or {}).values():
            if type(part) is dict and "items" in part:
                part["items_not_listed"] += len(part["items"])
                part["items"] = []
    report["items_left_out_for_size"] = True


def _choose(directory, home, stream, output):
    names = listed(directory)
    if not names:
        print("控えがありません（diagnose.sh で作ります）。何も変更していません。", file=output)
        return None
    for number, name in enumerate(names, 1):
        print(f"{number}. {name}", file=output)
    print("使う控えの番号（qで取消）: ", end="", file=output, flush=True)
    answer = stream.readline(32).strip()
    if answer == "q":
        return None
    require(answer.isascii() and answer.isdecimal() and 1 <= int(answer) <= len(names), "invalid backup selection")
    name = names[int(answer) - 1]
    manifest, digest = load(directory, home, name)
    print("控え: " + name + " / ハッシュ: " + digest + "（記録したものと同じかを確かめてください）", file=output)
    checks = copy_checks(directory, name, manifest)
    for line in summary_lines(manifest) + copy_lines(checks):
        print("  " + line, file=output)
    return name, manifest, digest, checks


def refusal_here(environment):
    """Why 12 and 13 cannot run here, or None: without proot, or as user ID 0."""
    if without_proot(environment):
        return "without-proot"
    import preparation_common
    return "root-user" if preparation_common.root_user() else None


def _all_compatdata(steam):
    """Every game folder under ``steamapps/compatdata`` of every library; a list that cannot be read stops."""
    libraries, readable = library_folders(steam)
    require(readable, "library folders unreadable")
    found = []
    for library in libraries:
        base = library / "steamapps/compatdata"
        try:
            names = sorted(os.listdir(base))
        except FileNotFoundError:
            continue
        found += [base / name for name in names]
    return found


def _hold_prefix(compatdata, held):
    """Lock ``pfx`` as DroidDeck's ``heal_shared_data`` does (flock, exclusive) without waiting; the
    descriptor is added to ``held``. False when another holds it; True when locked or not opened."""
    import fcntl
    try:
        fd = os.open(Path(compatdata) / "pfx", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        # Absent, a link or unreadable: nothing is written there (each item is "parent" or "unreadable"
        # when it is opened folder by folder), and the other games go on.
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return False
    except BaseException:
        os.close(fd)
        raise
    held.append(fd)
    return True


def _clear(compatdata, proc_root):
    from preparation_processes import ProcessStopCheck
    stop = ProcessStopCheck(compatdata) if proc_root is None else ProcessStopCheck(compatdata, proc_root)
    return stop.check()["clear_in_view"]


def _operation(kind, directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
               steam=None, settings=None, home=None, runtime_root=None, proc_root=None):
    import hashlib as _hashlib
    import sys

    import preparation_selection as selection
    from preparation_common import VERSION
    from preparation_store import PrivateStore
    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    environment = os.environ if environment is None else environment
    runtime_root = Path("/") if runtime_root is None else Path(runtime_root)
    home = safe_path(home if home is not None else Path.home())
    steam = safe_path(steam if steam is not None else home / ".local/share/Steam")
    settings = safe_path(settings if settings is not None else home / ".local/share/droiddeck-compat")
    directory = safe_path(directory)
    management = home / ".local/state/droiddeck-prefix-preparation/tool-store"
    mode = "native-links-result" if kind == "links" else "native-descriptors-result"
    report, stage, started = {"mode": mode, "tool_version": VERSION, "writes": []}, "native-backup-choice", False
    # Also refused here, not only by the menu (design: app update 10): under proot as an ordinary user.
    reason = refusal_here(environment)
    if reason is not None:
        print("この操作はできません：" + REFUSAL_TEXT[reason] + "。何も変更していません。", file=output)
        return 1, None
    try:
        selection.validate_selection_config(config)
        chosen = _choose(directory, home, stream, output)
        if chosen is None:
            return 0, None
        name, manifest, digest, checks = chosen
        report.update(backup=name, backup_sha256=digest,
                      copies={"counts": {result: sum(item["result"] == result for item in checks)
                                         for result in sorted({item["result"] for item in checks})},
                              "items": [item for item in checks if item["result"] != "same"][:MAX_LISTED]})
        base = steam / "steamapps/compatdata"
        if kind == "links":
            stage = "native-links-check"
            preview = put_back_links(runtime_root, manifest, apply=False)
            folders = _all_compatdata(steam)  # Links are put back in every library (SD cards included).
        else:
            stage = "native-descriptors-check"
            preview = {folder: put_back_descriptors(base / folder, entry["items"], apply=False)
                       for folder, entry in manifest["descriptors"].items()}
            folders = [base / folder for folder in sorted(manifest["descriptors"])]
        report["preview"] = _compact(kind, preview)
        _print(kind, preview, output)
        if kind == "links" and preview["marker"] == "not-removable":
            print("本体の印 " + NATIVE_LINKS + " を消せないため、何も戻しません。", file=output)
            report["status"] = "stopped"
        else:
            print("ゲームとWineをすべて終了してから続けてください。戻す場合は1、取消はq: ", end="", file=output, flush=True)
            if stream.readline(32).strip() != "1":
                print("取り消しました。", file=output)
                return 0, None
            stage, started = "native-" + kind + "-write", True
            selection._private_report_directory(home, [steam, settings])
            lock = _hashlib.sha256(("native-backup:" + kind).encode()).hexdigest()
            with PrivateStore(management, create=True) as store, store.locked(lock):
                if kind == "links":
                    folders = _all_compatdata(steam)  # Listed again: a library or game may have been added.
                held = []
                try:
                    busy = [folder.name for folder in folders if not _clear(folder, proc_root)]
                    if kind != "links":
                        # DroidDeck's heal_shared_data holds this lock while it changes ProgramData.
                        busy += [folder.name for folder in folders if not _hold_prefix(folder, held)]
                    require(not busy, "game prefix in use: " + ",".join(sorted(set(busy))))
                    if kind == "links":
                        done = put_back_links(runtime_root, manifest)
                    else:
                        done = {folder: put_back_descriptors(base / folder, entry["items"])
                                for folder, entry in manifest["descriptors"].items()}
                finally:
                    for fd in held:
                        os.close(fd)
            report.update(status="done", result=_compact(kind, done), writes=[{"scope": "native-" + kind + "-put-back"}])
            if kind == "links" and done["marker"] == "not-removable":
                # The marker could not be removed now: nothing was put back.
                report.update(status="stopped", writes=[])
            print("結果:", file=output)
            _print(kind, done, output, done=True)
            if report["status"] == "stopped":
                print("本体の印 " + NATIVE_LINKS + " を消せなかったため、何も戻していません。", file=output)
    except FAILURES as error:
        from preparation_dependency_install import describe_error
        report.update(status="stopped", stage=stage, **describe_error(error, stage))
        if started:
            report["writes"] = [{"scope": "native-" + kind + "-partial-preserve-and-inspect"}]
        print("検査停止: " + selection._text(report["check"]) + " / " +
              selection._text(str(report["reason"] or report["error_class"])), file=output)
    _fit(report)
    try:
        saved, _ = selection.save_selection_result(directory, home, report, [steam, settings])
    except (OSError, ValueError):
        print("結果JSONを保存できませんでした。", file=output)
        return 1, None
    print("結果を保存しました: " + selection._text(str(saved)), file=output)
    return 2, str(saved)


def _print(kind, found, output, done=False):
    if kind == "links":
        print("ランタイムの版: " + str(found["runtime_version"] or "読めません") +
              ("（控えと同じ）" if found["same_version"] else "（控えと違います。root/ の中のリンクだけを戻し、"
                                                       "ld.so・libc.so.6 には触れません）"), file=output)
        print(NATIVE_CONF + ": " + CONF_TEXT[found["native_conf"]] +
              CONF_BACKUP_TEXT.get((found["native_conf"], found["native_conf_backup"]), ""), file=output)
        if found["marker"] == "kept":
            print("本体の印 " + NATIVE_LINKS + ": 控えと同じ中身なので" + ("残しました" if done else "残します"), file=output)
        else:
            print("本体の印 " + NATIVE_LINKS + ": " + {"absent": "ありません", "removed": "消しました" if done else "消します",
                                                      "not-removable": "消せません"}[found["marker"]] +
                  ("（控えにありましたが、今の中身は" + MARKER_NOW_TEXT[found["marker_now"]] + "）"
                   if found.get("marker_now") not in (None, "absent") else ""), file=output)
        print("リンク: " + _counts(found["links"]), file=output)
        print("ld.so・libc.so.6 の権限: " + _counts(found["loader_files"]), file=output)
        for item in found["links"] + found["loader_files"]:
            if item["result"] not in ("same", "restored", "other-version"):
                print("  " + RESULT_TEXT[item["result"]] + ": " + item["path"], file=output)
        return
    for folder, results in found.items():
        print("ID " + folder + " の記述子: " + _counts(results), file=output)
        for item in results:
            if item["result"] not in ("same", "restored"):
                print("  " + RESULT_TEXT[item["result"]] + ": " + (item["path"] or "ProgramData"), file=output)
        if any(item["result"] not in ("same", "restored") for item in results):
            print("  控えと一致しない項目があります。このゲームは起動しないでください。", file=output)


def interactive_put_back_links(directory, renderer, config, **options):
    """recovery.sh 12: links and the loader files' modes from a named backup."""
    return _operation("links", directory, renderer, config, **options)


def interactive_put_back_descriptors(directory, renderer, config, **options):
    """recovery.sh 13: ``user.wine.sd`` and modes from a named backup."""
    return _operation("descriptors", directory, renderer, config, **options)
