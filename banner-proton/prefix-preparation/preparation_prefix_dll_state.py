"""The state of one x86 DLL in a prefix's syswow64, and placing it there.

Shared by the tool (``preparation_prefix_dll``) and the preparation Proton (``softdenchi_prep``):
no records, no payload inventory, no Wine. A placed file is new (``O_EXCL``), written, synced and
read back through the same descriptor; nothing is ever overwritten, renamed or removed.
"""

import os
import re
import signal
import stat

from preparation_assets import measure_stream, pe_machine
from preparation_common import Invalid, require

DESTINATION = "syswow64"
# Wine places this x86 builtin in every 64-bit prefix's syswow64.
REFERENCE = "kernel32.dll"
NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,59}\.(?i:dll)\Z", re.ASCII)
LIMIT = 64 * 1024 * 1024
WINE_MARKERS = (b"Wine builtin DLL", b"Wine placeholder DLL")


def _identity(info):
    return {"device": info.st_dev, "inode": info.st_ino}


def _matches(fd, name):
    return sorted(entry for entry in os.listdir(fd) if entry.isascii() and entry.lower() == name)


def _pe_of(path_or_fd, dir_fd=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(path_or_fd, flags, dir_fd=dir_fd)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= LIMIT, "reference is not a bounded regular file")
        return pe_machine(stream, info.st_size)


def reference_layout(fd, own_builtin):
    """syswow64 (opened) of a 64-bit prefix: its kernel32.dll is a link to ``own_builtin`` (this
    Proton's files/lib/wine/i386-windows/kernel32.dll, compared by identity) or an x86 regular file.
    Returns "payload-link" or "regular-file"; raises Invalid or OSError otherwise."""
    info = os.stat(REFERENCE, dir_fd=fd, follow_symlinks=False)
    if stat.S_ISLNK(info.st_mode):
        resolved = os.stat(REFERENCE, dir_fd=fd, follow_symlinks=True)
        own = os.stat(own_builtin, follow_symlinks=False)
        require(stat.S_ISREG(resolved.st_mode) and stat.S_ISREG(own.st_mode) and
                _identity(resolved) == _identity(own), "reference builtin links outside this Proton")
        require(_pe_of(own_builtin) == "x86", "reference builtin is not x86")
        return "payload-link"
    require(stat.S_ISREG(info.st_mode), "reference builtin is not a regular file or payload link")
    require(_pe_of(REFERENCE, fd) == "x86", "reference builtin is not x86")
    return "regular-file"


def examine(fd, name):
    """Raw facts about the destination name in an opened directory (read-only)."""
    matches = _matches(fd, name)
    if not matches:
        return {"kind": "none"}
    if len(matches) > 1:
        return {"kind": "multiple", "names": matches}
    info = os.stat(matches[0], dir_fd=fd, follow_symlinks=False)
    if stat.S_ISLNK(info.st_mode):
        return {"kind": "symlink", "name": matches[0]}
    if not stat.S_ISREG(info.st_mode):
        return {"kind": "other", "name": matches[0]}
    if info.st_size > LIMIT:
        return {"kind": "file", "name": matches[0], "identity": _identity(info), "links": info.st_nlink, "measured": None}
    descriptor = os.open(matches[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require((opened.st_dev, opened.st_ino) == (info.st_dev, info.st_ino), "destination changed during inspection")
        head = stream.read(0x80)
        try:
            measured = measure_stream(stream, LIMIT, "pe")
        except Invalid:
            measured = None
    marker = any(mark in head[0x40:0x80] for mark in WINE_MARKERS)
    return {"kind": "file", "name": matches[0], "identity": _identity(opened), "links": opened.st_nlink,
            "size": opened.st_size, "measured": measured, "wine_marker": marker}


def _read_all(fd, size):
    data = bytearray()
    while len(data) < size:
        chunk = os.pread(fd, min(1024 * 1024, size - len(data)), len(data))
        require(chunk, "file shrank while reading")
        data += chunk
    require(not os.pread(fd, 1, size), "file grew while reading")
    return bytes(data)


def _write_all(fd, data):
    offset = 0
    while offset < len(data):
        written = os.pwrite(fd, data[offset:offset + 1024 * 1024], offset)
        require(written > 0, "short write")
        offset += written


def matches_asset(facts, spec):
    measured = facts.get("measured")
    return (measured is not None and not facts.get("wine_marker") and
            (measured["size"], measured["sha256"], measured["pe_machine"]) ==
            (spec["expected_size"], spec["expected_sha256"], spec["pe_machine"]))


def state_of(facts, spec):
    """absent / present-verified / incompatible from the destination facts (``spec`` has
    expected_size, expected_sha256 and pe_machine)."""
    if facts["kind"] == "none":
        return {"state": "absent"}
    reasons = {"multiple": "several files differ only in case", "symlink": "symbolic link", "other": "not a regular file"}
    if facts["kind"] in reasons:
        return {"state": "incompatible", "reason": reasons[facts["kind"]]}
    if facts.get("wine_marker"):
        return {"state": "incompatible", "reason": "Wine builtin or placeholder file"}
    if not matches_asset(facts, spec):
        return {"state": "incompatible", "reason": "size, hash or architecture differs"}
    if facts["links"] != 1:
        return {"state": "incompatible", "reason": "several links"}
    return {"state": "present-verified"}


def place_new(fd, name, data, on_created=None):
    """Create ``name`` (lower case) in the opened directory with O_EXCL, write ``data``, sync, read it
    back and sync the directory. ``on_created(identity)`` runs right after the creation, before any
    byte is written. Returns the file's identity. Raises OSError or Invalid; nothing is removed."""
    require(NAME.fullmatch(name) is not None and name == name.lower(), "invalid DLL name")
    require(not _matches(fd, name), "destination appeared")
    blocked = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT})
    try:
        created = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=fd)
        identity = _identity(os.fstat(created))
        if on_created is not None:
            on_created(identity)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, blocked)
    try:
        info = os.fstat(created)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == 0, "created file is not a new file")
        _write_all(created, data)
        os.fsync(created)
        info = os.fstat(created)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and _identity(info) == identity,
                "written file is not the created file")
        require(info.st_size == len(data) and _read_all(created, info.st_size) == data, "written file differs from the asset")
    finally:
        os.close(created)
    os.fsync(fd)
    return identity
