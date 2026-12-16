"""Read-only archive/installed-tree identity. Never extracts, imports or executes.

An operator-provided checksum establishes identity, not authenticity. Runtime
and external link targets remain separate from this inventory.
"""

import gzip
import hashlib
import importlib.util
import os
import posixpath
import re
import stat
import struct
import sys
import tarfile
import zlib
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from preparation_assets import digest_json
from preparation_binding import inspect_registration
from preparation_common import (
    Invalid,
    fields,
    regular_open,
    require,
    safe_path,
    unchanged,
)

MAX_ARCHIVE = 2 * 1024**3
MAX_MEMBER = 1024**3
MAX_EXPANDED = 8 * 1024**3
MAX_MEMBERS = 100000
CHUNK = 1024**2
OVERLAY_NAMES = frozenset(("compatibilitytool.vdf", "toolmanifest.vdf", "user_settings.py",
                           "softdenchi-install.json", "droiddeck-proton-wrap", "toolmanifest.vdf.droiddeck-orig"))


def _relative(name):
    require(type(name) is str and 0 < len(name.encode()) <= 1024 and
            not any(c in name for c in "\0\\\r\n"), "invalid payload path")
    parts = name.rstrip("/").split("/")
    require(all(part and part not in (".", "..") and part != ".env" and not part.startswith(".env.")
                for part in parts), "noncanonical or environment payload path")
    return "/".join(parts)


class _Reader:
    """Bound both streamed bytes and single parser read requests before allocating."""

    def __init__(self, stream, limit, digest=None):
        self.stream, self.limit, self.digest = stream, limit, digest
        self.count = 0

    def read(self, size):
        require(type(size) is int and 0 <= size <= CHUNK, "excessive archive parser request")
        raw = self.stream.read(size)
        self.count += len(raw)
        require(self.count <= self.limit, "archive stream limit exceeded")
        if self.digest is not None:
            self.digest.update(raw)
        return raw


class _TarInfo(tarfile.TarInfo):
    def _proc_member(self, archive):
        # Extended headers are consumed by tarfile before iteration yields them.
        # Bound them before its parser can request a large in-memory allocation.
        if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            require(self.size <= 64 * 1024, "excessive extended payload header")
        require(self.type != tarfile.GNUTYPE_SPARSE, "sparse payload forbidden")
        return super()._proc_member(archive)


def _hash(stream, expected):
    digest, total = hashlib.sha256(), 0
    while chunk := stream.read(CHUNK):
        total += len(chunk)
        require(total <= expected, "payload file grew")
        digest.update(chunk)
    require(total == expected, "truncated payload file")
    return digest.hexdigest()


def _link(name, target, hard=False):
    require(type(target) is str and 0 < len(target.encode()) <= 1024 and not any(c in target for c in "\0\\\r\n"),
            "invalid payload link")
    joined = posixpath.normpath(target if hard else posixpath.join(posixpath.dirname(name), target))
    return joined if not joined.startswith(("/", "../")) and joined != ".." else None


@dataclass(frozen=True)
class PayloadInventory:
    root: str
    archive_sha512: str
    root_mode: int
    entries: dict = field(repr=False)
    digest: str
    expanded_bytes: int
    external_links: int
    captured: dict = field(default_factory=dict, repr=False)

    def summary(self):
        kinds = {kind: sum(item["kind"] == kind for item in self.entries.values())
                 for kind in ("file", "directory", "symlink", "hardlink")}
        blockers = ["payload-provenance-unreviewed", "runtime-equivalence-unverified", "execution-not-exposed"]
        if self.external_links:
            blockers.append("external-link-targets-unverified")
        return {"archive_sha512": self.archive_sha512, "checksum_matches": True, "checksum_source": "operator-declared",
                "archive_root": self.root, "root_mode": self.root_mode, "inventory_digest": self.digest, "members": len(self.entries),
                "kinds": kinds, "expanded_file_bytes": self.expanded_bytes, "external_links": self.external_links,
                "blockers": blockers, "preparation_complete": False, "writes": []}


def inspect_archive_from_folder(path, expected_sha512, root, capture=()):
    """The operator's asset folder (shared storage): timestamps are not compared; every byte is hashed."""
    return inspect_archive(path, expected_sha512, root, capture, timestamps=False)


def inspect_archive(path, expected_sha512, root, capture=(), timestamps=True):
    require(type(expected_sha512) is str and len(expected_sha512) == 128 and
            all(c in "0123456789abcdef" for c in expected_sha512), "expected SHA-512 required")
    require(path is not None, "payload archive required")
    require(_relative(root) == root and "/" not in root, "single archive root required")
    require(type(capture) in (tuple, list) and len(capture) <= 16 and len(set(capture)) == len(capture), "invalid capture selection")
    for name in capture:
        require(_relative(name) == name, "invalid capture path")
    captured, capture_bytes = {}, 0
    entries, expanded, root_seen, root_mode = {}, 0, False, None
    digest = hashlib.sha512()
    try:
        with regular_open(path, MAX_ARCHIVE) as source:
            before = os.fstat(source.fileno())
            compressed = _Reader(source, MAX_ARCHIVE, digest)
            with gzip.GzipFile(fileobj=compressed, mode="rb") as unpacked:
                reader = _Reader(unpacked, MAX_EXPANDED + 128 * CHUNK)
                with tarfile.open(fileobj=reader, mode="r|", tarinfo=_TarInfo) as package:
                    for member in package:
                        require(len(entries) < MAX_MEMBERS, "too many payload entries")
                        name = _relative(member.name)
                        require(name == root or name.startswith(root + "/"), "unexpected archive root")
                        name = name[len(root) + 1:] if name != root else ""
                        if not name:
                            require(not root_seen and member.isdir(), "invalid archive root entry")
                            require(not member.mode & 0o7000, "privileged archive root mode")
                            root_mode = member.mode & 0o777
                            root_seen = True
                            continue
                        require(name not in entries, "duplicate payload path")
                        require(0 <= member.size <= MAX_MEMBER and not member.issparse(), "excessive or sparse payload member")
                        entry = {"kind": "directory", "mode": member.mode & 0o777}
                        require(not member.mode & 0o7000, "privileged payload mode")
                        if member.isfile():
                            expanded += member.size
                            require(expanded <= MAX_EXPANDED, "expanded payload too large")
                            stream = package.extractfile(member)
                            with stream:
                                if name in capture:
                                    capture_bytes += member.size
                                    require(capture_bytes <= CHUNK, "captured metadata too large")
                                    raw = stream.read(member.size + 1)
                                    require(len(raw) == member.size, "truncated captured member")
                                    captured[name] = raw
                                    measured = hashlib.sha256(raw).hexdigest()
                                else:
                                    measured = _hash(stream, member.size)
                                entry.update(kind="file", size=member.size, sha256=measured)
                        elif member.issym() or member.islnk():
                            require(member.size == 0, "nonempty payload link")
                            target = member.linkname
                            if member.islnk():
                                require(target.startswith(root + "/"), "hardlink outside payload")
                                target = _relative(target[len(root) + 1:])
                            _link(name, target, member.islnk())
                            entry.update(kind="hardlink" if member.islnk() else "symlink", target=target)
                            if member.issym():
                                entry.pop("mode")  # Link text/type are compared; no target is followed.
                        else:
                            require(member.isdir(), "special payload file forbidden")
                        entries[name] = entry
                # Validate gzip trailer, account for trailing data and bound decompression.
                while reader.read(CHUNK):
                    pass
            while compressed.read(CHUNK):
                pass
            unchanged(before, os.fstat(source.fileno()), timestamps)
            require(compressed.count == before.st_size and digest.hexdigest() == expected_sha512,
                    "payload archive checksum mismatch")
    except (tarfile.TarError, EOFError, gzip.BadGzipFile, zlib.error) as error:
        raise Invalid("invalid payload archive") from error
    require(root_seen and entries, "empty payload archive")
    for name, entry in entries.items():
        parent = str(PurePosixPath(name).parent)
        require(parent == "." or parent in entries and entries[parent]["kind"] == "directory", "missing or linked payload parent")
        if entry["kind"] == "hardlink":
            require(entry["target"] in entries and entries[entry["target"]]["kind"] == "file", "hardlink must target a regular member")
            target = entries[entry["target"]]
            entry.update(size=target["size"], sha256=target["sha256"], mode=target["mode"])
    external = sum(entry["kind"] == "symlink" and _link(name, entry["target"]) is None
                   for name, entry in entries.items())
    return PayloadInventory(root, expected_sha512, root_mode, entries,
                            digest_json({"root_mode": root_mode, "entries": entries}), expanded, external, captured)


class TreeMismatch(Invalid):
    """Fixed metadata-only discrepancy; no raw settings, link text or file bytes."""

    def __init__(self, check, relative_path=None, differing_fields=(), expected_mode=None, actual_mode=None):
        super().__init__("installed payload differs from archive/overlay")
        self.tree_diagnostic = {"check": check, "relative_path": relative_path, "differing_fields": list(differing_fields)}
        if expected_mode is not None:
            self.tree_diagnostic["expected_mode"] = format(expected_mode, "04o")
        if actual_mode is not None:
            self.tree_diagnostic["actual_mode"] = format(actual_mode, "04o")


def verify_tree(root, inventory, overlays=None):
    """Every object exactly as expected: only for a staged tree before it is published (no hook
    rewrite accepted, stops at the first difference)."""
    return _verify_tree(root, inventory, overlays)


# DroidDeck rewrites these in a published tool (each session start). After publication their shape
# and the registration are checked instead of their bytes (design: lifecycle 3.3).
REWRITTEN = ("compatibilitytool.vdf", "toolmanifest.vdf", "droiddeck-proton-wrap")
# 2.0.0 places neither the wrapper nor DroidDeck's manifest (design 7.1). DroidDeck adopts the folder on a
# Steam start: it copies the archive's manifest to ORIGINAL, writes WRAPPER and rewrites ADOPTION_REWRITES.
WRAPPER = "droiddeck-proton-wrap"
ORIGINAL = "toolmanifest.vdf.droiddeck-orig"
ADOPTION_REWRITES = ("compatibilitytool.vdf", "toolmanifest.vdf")


# Running without proot, DroidDeck's hook (libddnatv-hook.so, static_programs.c; the same in 0.7.11
# and 0.8.0) rewrites a static AArch64 program of the slot in place before it first runs: some
# ``svc #0`` become ``nop``, ``mov x0, #0`` or ``mov x0, #-38``, and size, mode and inode stay. The result
# depends on the file's bytes only, so for the archive's file it is one known file. Accepted here, per
# (path, the archive's sha256), is exactly that result, computed from the archive's file with the
# hook's rules (prefix preparation 1.4.3).
HOOK_REWRITES = {
    # 11-12.8-softdenchi-r2 and r3.
    ("protonfixes/files/bin/zenity", "a75c846e9461aef13120686cdf62750025e8fa2f234d71cd6b9846cace50c561"):
        "ec98ca5b1fd60e8f9b1b73ed05a91b2729f6d9c9b9d81953fd315ceef817aba1",
    # 11-14.8-softdenchi-r4, r5 and r6 (2.0.0 to 2.0.2; the hook's rules are the same in DroidDeck 0.8.0085).
    ("protonfixes/files/bin/zenity", "bcb842a9ecdd0c105e9a5629477a620ac5391099e26a764ea7682d6285b9fc6a"):
        "61bf6241478baeab7712554865d177f7649047f81149453dad8d58ef8b183667",
}
# How many more differing objects a TreeMismatch lists beside the first (diagnostics only).
MORE_DIFFERENCES = 31


def _hook_rewrite(name, entry, want):
    """True when ``entry`` is the hook's rewrite of the archive's file ``want`` (HOOK_REWRITES)."""
    return (entry.get("kind") == "file" and want.get("kind") == "file"
            and entry["mode"] == want["mode"] and entry["size"] == want["size"]
            and HOOK_REWRITES.get((name, want.get("sha256"))) == entry["sha256"])


def _rewritable(overlays):
    return overlays is not None and set(REWRITTEN) <= set(overlays)


def _adoptable(overlays):
    """A 2.0.0 placement: the tool wrote neither the wrapper nor the manifest."""
    return overlays is not None and not set(overlays) & {WRAPPER, ORIGINAL, "toolmanifest.vdf"}


def _owned_small(info, mode):
    return info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_size <= CHUNK and not mode & 0o022


def _finish_adoption(adopted, differs):
    """After the walk of a 2.0.0 placement: the rewrites count only when DroidDeck adopted the folder (its wrapper
    or its copy of the manifest is there); otherwise they are differences."""
    if adopted is None:
        return
    adopted["adopted"] = bool(adopted["wrapper"] or adopted["original"])
    if not adopted["adopted"]:
        for name in sorted(adopted["rewritten"]):
            differs(TreeMismatch("entry-differs", name, ("sha256", "size")))
        adopted["rewritten"] = {}


def _adopted_file(directory_fd, entry_name, name, inventory, adopted, differs):
    """DroidDeck's wrapper (any bytes, executable) or its copy of the archive's manifest (the same bytes)."""
    info = os.stat(entry_name, dir_fd=directory_fd, follow_symlinks=False)
    mode = stat.S_IMODE(info.st_mode)
    if not stat.S_ISREG(info.st_mode) or not _owned_small(info, mode):
        differs(TreeMismatch("adopted-file", name, ("kind", "mode", "size"), actual_mode=mode))
        return
    fd = os.open(entry_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as stream:
        unchanged(info, os.fstat(stream.fileno()))
        digest = _hash(stream, info.st_size)
        unchanged(info, os.fstat(stream.fileno()))
    if name == ORIGINAL:
        want = inventory.entries.get("toolmanifest.vdf", {})
        if (info.st_size, digest) != (want.get("size"), want.get("sha256")):
            differs(TreeMismatch("adopted-file", name, ("sha256", "size")))
            return
        adopted["original"] = True
    else:
        if not mode & 0o100:
            differs(TreeMismatch("adopted-file", name, ("mode",), actual_mode=mode))
            return
        adopted["wrapper"] = True
        adopted["wrapper_sha256"] = digest


def _require_adopted_registration(root, adopted):
    """Files DroidDeck rewrote are accepted by their shape only when they register this folder's tool as
    DroidDeck uses it (its wrapper, windows, the folder's tool ID): rewrites that do not are a difference the
    replacement (recovery.sh 3) can repair (Codex review, medium 3)."""
    if not (adopted["adopted"] and adopted["rewritten"]):
        return
    try:
        _require_registration(root)
    except (OSError, Invalid) as error:
        raise TreeMismatch("adopted-registration", "compatibilitytool.vdf", ("registration",)) from error


def _require_registration(root):
    tool_id, _ = inspect_registration(root)
    require(tool_id == root.name.replace(" ", "-", 1), "tool registers another name")


def verify_published_tree(root, inventory, overlays=None, collect=False):
    """``verify_tree`` for a published tool: DroidDeck's rewritable files are judged by their shape, and
    its hook's rewrite of a static program (``HOOK_REWRITES``) is accepted. ``collect`` lists every
    difference instead of stopping at the first (diagnostics: ``status.sh``)."""
    if _adoptable(overlays):
        adopted = {"wrapper": False, "original": False, "rewritten": {}}
        result = _verify_tree(root, inventory, overlays, hook=True, collect=collect, adopted=adopted)
        _require_adopted_registration(safe_path(root), adopted)
        result["adopted"] = adopted
        return result
    if not _rewritable(overlays):
        return _verify_tree(root, inventory, overlays, hook=True, collect=collect)
    rewritten = {}
    result = _verify_tree(root, inventory, overlays, rewritten=rewritten, hook=True, collect=collect)
    _require_registration(safe_path(root))
    result["rewritten"] = rewritten
    return result


DROIDDECK_REDIST_CONTRACT = "droiddeck-redist-markers-v1"
PYTHON_CACHE_CONTRACT = "cpython-timestamp-pyc-beside-reviewed-source-v1"
REDIST_TEMPLATE = "files/share/default_pfx_arm64"
REDIST_REGISTRY = REDIST_TEMPLATE + "/system.reg"
REDIST_MARKERS = (REDIST_TEMPLATE + "/.droiddeck-redists", REDIST_TEMPLATE + "/.droiddeck-redists-checked")
REDIST_TAIL_LIMIT = 8 * 1024
REDIST_MARKER_LIMIT = 64 * 1024
# DroidDeck appends these keys once per compatibility tool: Steam CommonRedist "installed" flags
# (two path parts below CommonRedist, dword values) and VC++ runtime version keys (Bld, Installed,
# Major, Minor, Rbld as dword, Version as "v<digits>"). Registry text doubles its backslashes.
# Nothing else may be appended, every section needs a value, and the archive bytes stay a prefix.
_REDIST_COMMON = re.compile(
    rb"\[Software\\\\(?:Wow6432Node\\\\)?Valve\\\\Steam\\\\Apps\\\\CommonRedist"
    rb"\\\\[A-Za-z0-9 ._-]{1,64}\\\\[A-Za-z0-9 ._-]{1,64}\] [0-9]{1,20}")
_REDIST_RUNTIMES = re.compile(
    rb"\[Software\\\\(?:Wow6432Node\\\\)?Microsoft\\\\VisualStudio\\\\14\.0\\\\VC\\\\Runtimes\\\\(?:x86|x64|arm64)\] [0-9]{1,20}")
_REDIST_COMMON_VALUE = re.compile(rb'"[A-Za-z0-9 ._-]{1,64}"=dword:[0-9a-f]{8}')
_REDIST_RUNTIME_VALUE = re.compile(rb'"(?:Bld|Installed|Major|Minor|Rbld)"=dword:[0-9a-f]{8}|"Version"="v[0-9.]{1,32}"')


def _redist_tail_error():
    return TreeMismatch("redist-registry-tail", REDIST_REGISTRY, ("sha256", "size"))


def _redist_registry_tail(stream, expected, size):
    """Archive bytes unchanged, then only DroidDeck's redist sections; returns the section count and tail hash."""
    if not (expected["kind"] == "file" and expected["size"] < size <= expected["size"] + REDIST_TAIL_LIMIT):
        raise _redist_tail_error()
    stream.seek(0)
    if _hash(_Bounded(stream, expected["size"]), expected["size"]) != expected["sha256"]:
        raise _redist_tail_error()
    stream.seek(expected["size"])
    tail = stream.read(size - expected["size"] + 1)
    # A leading newline keeps the first appended line from joining the archive's last line.
    if len(tail) != size - expected["size"] or not tail.startswith(b"\n") or not tail.endswith(b"\n"):
        raise _redist_tail_error()
    sections, values, kind = 0, 0, None
    for line in tail[1:-1].split(b"\n"):
        if not line:
            continue
        if _REDIST_COMMON.fullmatch(line) or _REDIST_RUNTIMES.fullmatch(line):
            if kind is not None and values == 0:
                raise _redist_tail_error()
            sections, values = sections + 1, 0
            kind = _REDIST_COMMON_VALUE if _REDIST_COMMON.fullmatch(line) else _REDIST_RUNTIME_VALUE
        elif kind is not None and kind.fullmatch(line):
            values += 1
        else:
            raise _redist_tail_error()
    if sections == 0 or values == 0:
        raise _redist_tail_error()
    return sections, hashlib.sha256(tail).hexdigest()


class _Bounded:
    """Read at most ``limit`` bytes of a stream (for hashing the unchanged archive prefix)."""

    def __init__(self, stream, limit):
        self.stream, self.left = stream, limit

    def read(self, size=-1):
        size = self.left if size is None or size < 0 else min(size, self.left)
        data = self.stream.read(size)
        self.left -= len(data)
        return data


def check_overlay(entry):
    """The shape of one generated file's expected entry."""
    fields(entry, ("kind", "mode", "size", "sha256"))
    require(entry["kind"] == "file" and type(entry["mode"]) is int and 0 <= entry["mode"] <= 0o777
            and type(entry["size"]) is int and 0 <= entry["size"] <= CHUNK
            and type(entry["sha256"]) is str and len(entry["sha256"]) == 64
            and all(c in "0123456789abcdef" for c in entry["sha256"]), "invalid generated overlay")


def _verify_tree(root, inventory, overlays=None, runtime_entry=None, redist=None, rewritten=None, hook=False,
                 collect=False, adopted=None, caches=True):
    """Compare every installed object, including extras and hardlink topology.

    Allowed overlays must be generated by trusted installation/registration code;
    reading modified files and declaring those same hashes is not verification.
    No CLI overlay override exists. External symlink destinations are never read.
    """
    require(isinstance(inventory, PayloadInventory) and inventory.digest ==
            digest_json({"root_mode": inventory.root_mode, "entries": inventory.entries}), "payload inventory changed")
    root = safe_path(root)
    require(root.is_dir(), "installed payload absent")
    expected = {key: dict(value) for key, value in inventory.entries.items()}
    overlays = {} if overlays is None else overlays
    require(type(overlays) is dict and overlays.keys() <= OVERLAY_NAMES, "unsupported payload overlay")
    for name, entry in overlays.items():
        check_overlay(entry)
        expected[name] = dict(entry)
    if runtime_entry is not None:
        expected["files/share/fex-emu/AppConfig"] = runtime_entry
    seen, identities, total = {}, {}, 0
    # Objects that differ are all listed (the first raises after the walk); other checks raise at once.
    # With ``collect``, objects that differ are all listed (the first raises after the walk; other checks
    # raise at once), and a directory that differs is not entered (its mode may not let it be read):
    # what is under it is neither compared nor counted as missing. Without it the first difference raises.
    differing, hook_rewritten, not_entered = [], [], []

    def differs(error):
        if not collect:
            raise error
        differing.append(error.tree_diagnostic)

    def walk(directory_fd, relative=""):
        nonlocal total
        before = os.fstat(directory_fd)
        with os.scandir(directory_fd) as children:
            for child in children:
                require(len(seen) < MAX_MEMBERS, "too many installed payload objects")
                name = _relative(relative + child.name)
                if redist is not None and caches and child.name == PYCACHE and name not in expected and name not in seen:
                    cache = _python_cache(directory_fd, relative, expected)
                    total += cache.pop("bytes")
                    require(total <= MAX_EXPANDED, "installed payload too large")
                    redist.setdefault("python_caches", {})[name] = cache
                    seen[name] = None
                    continue
                if redist is not None and name in REDIST_MARKERS and name not in expected and name not in seen:
                    redist["markers"][name.rsplit("/", 1)[1]] = _redist_marker(directory_fd, child.name)
                    seen[name] = None
                    continue
                if name in seen:
                    raise TreeMismatch("unexpected-object")
                if adopted is not None and name in (WRAPPER, ORIGINAL) and name not in expected:
                    _adopted_file(directory_fd, child.name, name, inventory, adopted, differs)
                    seen[name] = None
                    continue
                if name not in expected:
                    differs(TreeMismatch("unexpected-object"))
                    seen[name] = None
                    continue
                info = os.stat(child.name, dir_fd=directory_fd, follow_symlinks=False)
                entry = {"kind": "directory", "mode": stat.S_IMODE(info.st_mode)}
                require(not info.st_mode & 0o7000, "privileged installed payload mode")
                identities[name] = (info.st_dev, info.st_ino, info.st_nlink)
                if stat.S_ISREG(info.st_mode):
                    require(info.st_size <= MAX_MEMBER, "installed payload file too large")
                    total += info.st_size
                    require(total <= MAX_EXPANDED, "installed payload too large")
                    fd = os.open(child.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
                    with os.fdopen(fd, "rb") as stream:
                        unchanged(info, os.fstat(stream.fileno()))
                        entry.update(kind="file", size=info.st_size, sha256=_hash(stream, info.st_size))
                        want = expected[name]
                        if (redist is not None and name == REDIST_REGISTRY and want.get("kind") == "file" and
                                entry["mode"] == want["mode"] and entry["sha256"] != want["sha256"]):
                            redist["registry_sections"], redist["registry_tail_sha256"] = _redist_registry_tail(
                                stream, want, info.st_size)
                            redist["registry_appended_bytes"] = info.st_size - want["size"]
                            entry.update(size=want["size"], sha256=want["sha256"])
                        unchanged(info, os.fstat(stream.fileno()))
                        if adopted is not None and name in ADOPTION_REWRITES and \
                                entry["sha256"] != expected[name].get("sha256"):
                            # DroidDeck's bytes: judged after the walk, by whether it adopted the folder.
                            if not _owned_small(info, entry["mode"]):
                                raise TreeMismatch("rewritten-file", name, ("mode", "size"), actual_mode=entry["mode"])
                            adopted["rewritten"][name] = {"sha256": entry["sha256"], "size": entry["size"],
                                                          "mode": format(entry["mode"], "04o")}
                            entry = {key: expected[name][key] for key in ("kind", "mode", "size", "sha256")}
                        if rewritten is not None and name in REWRITTEN:
                            # Any bytes DroidDeck wrote, in our own single-link file others cannot write.
                            if not (info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_size <= CHUNK and
                                    not entry["mode"] & 0o022):
                                raise TreeMismatch("rewritten-file", name, ("mode", "size"), actual_mode=entry["mode"])
                            rewritten[name] = {"sha256": entry["sha256"], "size": entry["size"],
                                               "mode": format(entry["mode"], "04o")}
                            entry = {key: expected[name][key] for key in ("kind", "mode", "size", "sha256")}
                elif stat.S_ISLNK(info.st_mode):
                    entry.update(kind="symlink", target=os.readlink(child.name, dir_fd=directory_fd))
                    entry.pop("mode")
                else:
                    require(stat.S_ISDIR(info.st_mode), "special installed payload object")
                unchanged(info, os.stat(child.name, dir_fd=directory_fd, follow_symlinks=False))
                want = dict(expected[name])
                if want["kind"] == "hardlink":
                    want.pop("target")
                    want["kind"] = "file"
                if hook and entry != want and _hook_rewrite(name, entry, want):
                    hook_rewritten.append(name)
                    entry = dict(want)
                if entry != want:
                    changed = sorted(key for key in entry.keys() | want.keys() if entry.get(key) != want.get(key))
                    differs(TreeMismatch("entry-differs", name, changed, want.get("mode"), entry.get("mode")))
                    seen[name] = entry
                    if entry["kind"] == "directory":
                        not_entered.append(name + "/")
                    continue
                seen[name] = entry
                if entry["kind"] == "directory":
                    fd = os.open(child.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory_fd)
                    try:
                        unchanged(info, os.fstat(fd))
                        walk(fd, name + "/")
                    finally:
                        os.close(fd)
                    unchanged(info, os.stat(child.name, dir_fd=directory_fd, follow_symlinks=False))
        unchanged(before, os.fstat(directory_fd))

    before = root.lstat()
    if stat.S_IMODE(before.st_mode) != inventory.root_mode:
        raise TreeMismatch("root-mode", expected_mode=inventory.root_mode, actual_mode=stat.S_IMODE(before.st_mode))
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        unchanged(before, os.fstat(fd))
        walk(fd)
        safe_path(root)
        unchanged(before, root.lstat())
    finally:
        os.close(fd)
    _finish_adoption(adopted, differs)
    missing = len([name for name in expected.keys() - {name for name, entry in seen.items() if entry is not None}
                   if not name.startswith(tuple(not_entered))])
    if differing:
        error = TreeMismatch(differing[0]["check"], differing[0]["relative_path"], differing[0]["differing_fields"])
        error.tree_diagnostic = dict(differing[0])
        if len(differing) > 1 or missing or not_entered:
            # Every differing object up to a limit, and how many there are; no bytes, link text or settings.
            error.tree_diagnostic.update(differing_objects=len(differing), missing_objects=missing,
                                         directories_not_entered=len(not_entered),
                                         more=differing[1:1 + MORE_DIFFERENCES])
        raise error
    if missing:
        error = TreeMismatch("missing-objects")
        if collect:
            # Codex review of 1.4.3 (2nd), low 1: the count also when only objects are missing.
            error.tree_diagnostic.update(differing_objects=0, missing_objects=missing, directories_not_entered=0,
                                         more=[])
        raise error
    # The markers come with the appended registry; never a tail without DroidDeck's marker file.
    if redist is not None and "registry_sections" in redist and ".droiddeck-redists" not in redist["markers"]:
        raise TreeMismatch("redist-marker-missing", REDIST_MARKERS[0])
    groups = {}
    for name, entry in expected.items():
        if entry["kind"] == "file":
            groups.setdefault(name, [name])
        elif entry["kind"] == "hardlink":
            groups.setdefault(entry["target"], [entry["target"]]).append(name)
    for names in groups.values():
        actual = [identities[name] for name in names]
        if len(set(actual)) != 1 or actual[0][2] != len(names):
            raise TreeMismatch("hardlink-topology", names[0])
    return {"tree_matches": True, "inventory_digest": inventory.digest, "overlay_digest": digest_json(overlays),
            "hook_rewritten": sorted(hook_rewritten),
            "checked_members": sum(entry is not None for entry in seen.values()), "external_link_targets_checked": False,
            "payload_trust": "not-established-by-identity-check", "preparation_complete": False, "writes": []}


PYCACHE = "__pycache__"
MAX_PYCACHE_FILES = 256
PYC_LIMIT = 16 * 1024 * 1024
# Module file stems may start with a digit or contain '-' (for example per-game fix modules).
_PYC_NAME = re.compile(r"([A-Za-z0-9_-]{1,128})\.(cpython-3[0-9]{1,2})\.pyc")


def _python_cache(parent_fd, relative, expected):
    """A ``__pycache__`` that CPython wrote beside reviewed sources while the tool ran.

    Only ``<stem>.cpython-3NN.pyc`` for a ``<stem>.py`` of the archive in the same directory,
    single-link regular files without execute or group/other write bits, timestamp-based
    (flags 0) with the source mtime and size of the installed, verified source. The bytecode
    itself is hashed and reported, not compared with the source.
    """
    location = relative + PYCACHE
    # Only beside reviewed sources: a directory of the archive that holds at least one .py file.
    if not any(name.startswith(relative) and name.endswith(".py") and "/" not in name[len(relative):] and
               entry.get("kind") in ("file", "hardlink") for name, entry in expected.items()):
        raise TreeMismatch("python-cache", location)
    info = os.stat(PYCACHE, dir_fd=parent_fd, follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o7022:
        raise TreeMismatch("python-cache", location, ("kind", "mode"), actual_mode=stat.S_IMODE(info.st_mode))
    fd = os.open(PYCACHE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    files = {}
    try:
        unchanged(info, os.fstat(fd))
        with os.scandir(fd) as entries:
            for entry in entries:
                match = _PYC_NAME.fullmatch(entry.name)
                source = match and expected.get(relative + match.group(1) + ".py")
                if len(files) >= MAX_PYCACHE_FILES or not source or source.get("kind") not in ("file", "hardlink"):
                    raise TreeMismatch("python-cache", location)
                files[entry.name] = _pyc(fd, entry.name, parent_fd, match.group(1) + ".py", match.group(2), location)
        unchanged(info, os.fstat(fd))
    finally:
        os.close(fd)
    return {"files": len(files), "digest": digest_json(files), "bytes": sum(item["size"] for item in files.values())}


def _pyc(cache_fd, name, parent_fd, source_name, tag, location):
    path = location + "/" + name
    info = os.stat(name, dir_fd=cache_fd, follow_symlinks=False)
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 16 <= info.st_size <= PYC_LIMIT and
            not stat.S_IMODE(info.st_mode) & 0o7133):
        raise TreeMismatch("python-cache", path, ("kind", "mode", "size"), actual_mode=stat.S_IMODE(info.st_mode))
    try:
        source = os.stat(source_name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        raise TreeMismatch("python-cache", path, ("source-missing",)) from None
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=cache_fd)
    with os.fdopen(fd, "rb") as stream:
        unchanged(info, os.fstat(stream.fileno()))
        header = stream.read(16)
        stream.seek(0)
        digest = _hash(stream, info.st_size)
        unchanged(info, os.fstat(stream.fileno()))
    # A CPython magic ends with \r\n; for this interpreter's own tag it must be its magic number.
    if header[2:4] != b"\r\n" or (tag == sys.implementation.cache_tag and header[:4] != importlib.util.MAGIC_NUMBER):
        raise TreeMismatch("python-cache", path, ("pyc-magic",))
    flags, mtime, size = struct.unpack("<III", header[4:16])
    if flags != 0:
        raise TreeMismatch("python-cache", path, ("pyc-flags",))
    if mtime != int(source.st_mtime) & 0xFFFFFFFF or size != source.st_size & 0xFFFFFFFF:
        raise TreeMismatch("python-cache", path, ("source-mtime-or-size",))
    return {"size": info.st_size, "sha256": digest, "magic": header[:4].hex()}


def _redist_marker(directory_fd, name):
    """A small single-link regular file without execute or group/other write bits; content is only hashed."""
    info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= REDIST_MARKER_LIMIT and
            not stat.S_IMODE(info.st_mode) & 0o7133):
        raise TreeMismatch("redist-marker", REDIST_TEMPLATE + "/" + name, ("kind", "mode", "size"),
                           actual_mode=stat.S_IMODE(info.st_mode))
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as stream:
        unchanged(info, os.fstat(stream.fileno()))
        digest = _hash(stream, info.st_size)
        unchanged(info, os.fstat(stream.fileno()))
    return {"size": info.st_size, "sha256": digest, "mode": format(stat.S_IMODE(info.st_mode), "04o")}


FEX_RUNTIME_CONTRACT = "fex-appconfig-empty-owned-0700-v1"
FEX_FOLDER = "files/share/fex-emu"
FEX_RUNTIME_DIRECTORY = FEX_FOLDER + "/AppConfig"


def fex_runtime_layout(inventory):
    """The payload has FEX's folder but not its AppConfig (FEX creates that on the slot's first game launch)."""
    return (inventory.entries.get(FEX_FOLDER, {}).get("kind") == "directory" and
            FEX_RUNTIME_DIRECTORY not in inventory.entries)


def verify_fex_runtime_tree(root, inventory, overlays=None, collect=False):
    """One source-reviewed empty directory and DroidDeck's redist markers; ordinary verify_tree stays strict.

    No configuration file, symlink, other mode/owner or arbitrary ignore-list can
    enter this envelope. The only other tolerated changes are DroidDeck's one-time
    redist step in the default prefix template (a bounded registry tail of two key
    families and two marker files), reported as ``droiddeck_redist``, and CPython's
    ``__pycache__`` beside reviewed sources (timestamp pycs matching each source),
    reported as ``python_caches``, and DroidDeck's hook's rewrite of a static program
    (``HOOK_REWRITES``), reported as ``hook_rewritten``. Nothing is created, removed,
    chmodded or adopted. ``collect`` lists every difference (``verify_published_tree``).
    """
    root = safe_path(root)
    require(fex_runtime_layout(inventory), "unsupported FEX runtime layout")
    parent = safe_path(root.parent)

    def observe():
        try:
            directory = safe_path(root / FEX_RUNTIME_DIRECTORY, root)
            present = directory.exists()
        except OSError:
            # A folder on the way cannot be searched or is no folder: it differs from the payload, which the
            # walk reports (a difference, as in 2.0.0), so no AppConfig is accepted here.
            return None
        if not present:
            # No AppConfig is accepted then, so the parent's mode is not needed (2.0.0 checked such a slot
            # without this contract). Only DroidDeck's redist step, which runs on the Steam start before the
            # first launch, is accepted then; Python caches only with AppConfig, as in 2.0.0.
            return None
        info = parent.stat()
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "private 0700 tool parent required for FEX runtime contract")
        before = directory.lstat()
        require(stat.S_ISDIR(before.st_mode) and before.st_uid == os.getuid() and
                stat.S_IMODE(before.st_mode) == 0o700, "FEX AppConfig must be owned empty 0700 directory")
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            unchanged(before, os.fstat(fd))
            with os.scandir(fd) as entries:
                require(next(entries, None) is None, "FEX AppConfig is not empty; configuration not permitted")
            unchanged(before, os.fstat(fd))
        finally:
            os.close(fd)
        unchanged(before, safe_path(directory).stat())
        return (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns)

    before = observe()
    redist = {"markers": {}}
    rewritten = {} if _rewritable(overlays) else None
    adopted = {"wrapper": False, "original": False, "rewritten": {}} if _adoptable(overlays) else None
    result = _verify_tree(root, inventory, overlays, None if before is None else {"kind": "directory", "mode": 0o700}, redist,
                          rewritten, hook=True, collect=collect, adopted=adopted, caches=before is not None)
    if adopted is not None:
        _require_adopted_registration(root, adopted)
        result["adopted"] = adopted
    if rewritten is not None:
        _require_registration(root)
        result["rewritten"] = rewritten
    require(observe() == before, "FEX runtime directory changed during verification")
    caches = redist.pop("python_caches", None)
    result.update(runtime_contract=FEX_RUNTIME_CONTRACT, runtime_directory_present=before is not None,
                  runtime_directory_empty=before is not None, execution_authorized=False,
                  droiddeck_redist={"contract": DROIDDECK_REDIST_CONTRACT, **redist}
                  if redist["markers"] or "registry_sections" in redist else None,
                  python_caches=None if caches is None else {"contract": PYTHON_CACHE_CONTRACT, "directories": caches})
    return result


def runtime_writes(result):
    """What the runtime contract accepted beyond the archive (None when nothing), for plans and records."""
    writes = {key: result.get(key) for key in ("droiddeck_redist", "python_caches", "rewritten", "adopted")
              if result.get(key) is not None}
    return writes or None
