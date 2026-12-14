"""Internal Linux tool installation: private staging, full verification, no replacement.

No Wine/helper/user_settings execution. The caller supplies trusted readiness and
refresh functions, holds private global/target locks, and owns the DroidDeck roots.
Snapshot writes are confined to that snapshot; they never authorize a live launch.
"""

import contextlib
import gzip
import hashlib
import os
import secrets
import stat
import tarfile
import time
from dataclasses import dataclass

from preparation_binding import droiddeck_lock
from preparation_common import (
    VERSION,
    fields,
    regular_open,
    require,
    safe_path,
    unchanged,
)
from preparation_installation import InstallationPlan
from preparation_payload import (
    CHUNK,
    MAX_ARCHIVE,
    MAX_EXPANDED,
    _Reader,
    _relative,
    _TarInfo,
    verify_published_tree,
    verify_tree,
)
from preparation_publication import _publish, _rename_function


@contextlib.contextmanager
def _parent(root_fd, name):
    require(_relative(name) == name, "noncanonical extraction path")
    parts = name.split("/")
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd, parts[-1]
    finally:
        os.close(fd)


def _owned_directory(fd):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022,
            "installation directory must be owned and not writable by others")
    return info.st_dev, info.st_ino


@dataclass(frozen=True)
class _PrivateXaliaModes:
    inventory_digest: str
    paths: frozenset
    parent: object

    def guard(self):
        info = safe_path(self.parent).stat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "reviewed Xalia modes require a private 0700 tool parent")

    def check_entry(self, name, entry):
        self.guard()
        require(name in self.paths and entry["kind"] == "file" and entry["mode"] == 0o666,
                "payload mode is outside reviewed private Xalia files")


def _stream_tree(archive, inventory, root_fd, guard, private_xalia=None, timestamps=True):
    """Materialize only pinned entries through directory FDs, never extractall."""
    entries = inventory.entries
    require(not inventory.root_mode & 0o022 and inventory.root_mode & 0o500 == 0o500,
            "unsupported payload root permissions")
    if private_xalia is not None:
        require(isinstance(private_xalia, _PrivateXaliaModes) and private_xalia.inventory_digest == inventory.digest,
                "reviewed Xalia inventory context required")
        private_xalia.guard()
    for name, entry in entries.items():
        if entry["kind"] in ("file", "directory", "hardlink"):
            supported = not entry["mode"] & 0o022 and entry["mode"] & 0o400
            if not supported:
                require(private_xalia is not None, "unsupported payload permissions")
                private_xalia.check_entry(name, entry)
        if entry["kind"] == "directory":
            require(entry["mode"] & 0o100, "unsearchable payload directory")
    directories = sorted((name for name in entries if entries[name]["kind"] == "directory"), key=lambda name: (name.count("/"), name))
    for name in directories:
        guard()
        with _parent(root_fd, name) as (fd, leaf):
            os.mkdir(leaf, 0o700, dir_fd=fd)
    seen, root_seen = set(), False
    digest = hashlib.sha512()
    with regular_open(archive, MAX_ARCHIVE) as source:
        before = os.fstat(source.fileno())
        compressed = _Reader(source, MAX_ARCHIVE, digest)
        with gzip.GzipFile(fileobj=compressed, mode="rb") as unpacked:
            reader = _Reader(unpacked, MAX_EXPANDED + 128 * CHUNK)
            with tarfile.open(fileobj=reader, mode="r|", tarinfo=_TarInfo) as package:
                for member in package:
                    guard()
                    name = _relative(member.name)
                    require(not member.mode & 0o7000 and not member.issparse(), "unsafe archive member")
                    if name == inventory.root:
                        require(not root_seen and member.isdir() and member.mode & 0o777 == inventory.root_mode,
                                "archive root changed")
                        root_seen = True
                        continue
                    require(name.startswith(inventory.root + "/"), "archive root changed")
                    name = name[len(inventory.root) + 1:]
                    require(name in entries and name not in seen, "archive entry changed")
                    seen.add(name)
                    expected = entries[name]
                    if expected["kind"] == "file":
                        require(member.isfile() and member.size == expected["size"] and member.mode & 0o777 == expected["mode"],
                                "archive regular member changed")
                        measured, remaining = hashlib.sha256(), member.size
                        with _parent(root_fd, name) as (fd, leaf), package.extractfile(member) as data:
                            output_fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
                            with os.fdopen(output_fd, "wb") as output:
                                while remaining:
                                    raw = data.read(min(CHUNK, remaining))
                                    require(raw and len(raw) <= remaining, "truncated archive member")
                                    output.write(raw)
                                    measured.update(raw)
                                    remaining -= len(raw)
                                require(measured.hexdigest() == expected["sha256"], "archive bytes changed")
                                output.flush()
                                os.fchmod(output.fileno(), expected["mode"])
                                os.fsync(output.fileno())
                    elif expected["kind"] == "directory":
                        require(member.isdir() and member.size == 0 and member.mode & 0o777 == expected["mode"], "archive directory changed")
                    else:
                        hard = expected["kind"] == "hardlink"
                        require((member.islnk() if hard else member.issym()) and member.size == 0 and
                                member.linkname == (inventory.root + "/" if hard else "") + expected["target"], "archive link changed")
            while reader.read(CHUNK):
                pass
        while compressed.read(CHUNK):
            pass
        unchanged(before, os.fstat(source.fileno()), timestamps)
        require(root_seen and seen == entries.keys() and compressed.count == before.st_size and
                digest.hexdigest() == inventory.archive_sha512, "archive changed during staging")
    # Defer all links until every regular member is present. Payload parents are
    # prevalidated directories; no archived link is ever traversed while writing.
    for name, entry in entries.items():
        if entry["kind"] not in ("hardlink", "symlink"):
            continue
        guard()
        with _parent(root_fd, name) as (fd, leaf):
            if entry["kind"] == "symlink":
                os.symlink(entry["target"], leaf, dir_fd=fd)
            else:
                with _parent(root_fd, entry["target"]) as (source_fd, source_leaf):
                    os.link(source_leaf, leaf, src_dir_fd=source_fd, dst_dir_fd=fd, follow_symlinks=False)
    return directories


def _customize(root_fd, plan, directories):
    for name, raw in plan.customization.files.items():
        with _parent(root_fd, name) as (fd, leaf):
            if name in plan.inventory.entries:
                os.unlink(leaf, dir_fd=fd)  # Only the pinned member inside our new private tree.
            output_fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            with os.fdopen(output_fd, "wb") as output:
                output.write(raw)
                output.flush()
                os.fchmod(output.fileno(), plan.customization.overlays[name]["mode"])
                os.fsync(output.fileno())
    for name in reversed(directories):
        with _parent(root_fd, name + "/placeholder") as (fd, _):
            os.fchmod(fd, plan.inventory.entries[name]["mode"])
            os.fsync(fd)
    os.fchmod(root_fd, plan.inventory.root_mode)
    os.fsync(root_fd)


def validate_installation_record(record, any_version=False):
    """Shape of an installation record. Writers require this version; ``any_version`` reads
    records of earlier tool versions (design: Proton update 4.7). ``created_ns`` exists from 0.31.0."""
    fields(record, ("schema_version", "tool_version", "installation_id", "app_id", "input_digest", "status",
                    "phase", "staging_name", "directory", "published", "preparation_complete"), ("created_ns",))
    require(type(record["schema_version"]) is int and record["schema_version"] == 1 and
            (record["tool_version"] == VERSION if not any_version else
             type(record["tool_version"]) is str and 0 < len(record["tool_version"]) <= 64), "unknown installation record version")
    require("created_ns" not in record or type(record["created_ns"]) is int and record["created_ns"] > 0,
            "invalid installation time")
    token = record["installation_id"]
    require(type(token) is str and token.startswith("installation-") and len(token) == 45 and
            all(c in "0123456789abcdef" for c in token[13:]), "invalid installation ID")
    from preparation_common import SHA256, app_id
    # 2.0.0 places without a confirmation registration: no app_id (earlier versions named one).
    require((record["app_id"] is None and (any_version or record["tool_version"] == VERSION)) or
            type(record["app_id"]) is str and app_id(record["app_id"]) == record["app_id"], "invalid installation identity")
    require(type(record["input_digest"]) is str and SHA256.fullmatch(record["input_digest"]), "invalid installation identity")
    require(record["staging_name"] == ".prefix-preparation-staging-" + token[13:] and
            type(record["directory"]) is str and _relative(record["directory"]) == record["directory"] and
            "/" not in record["directory"], "invalid installation names")
    require(record["status"] in ("running", "failed", "needs-inspection", "installed-tree-verified", "reused-tree-verified") and
            record["phase"] in ("planned", "staging", "tree-verified", "publish-intent", "published", "post-verified") and
            type(record["published"]) is bool and record["preparation_complete"] is False, "invalid installation status")

    status, phase, published = record["status"], record["phase"], record["published"]
    require(not published or phase in ("published", "post-verified"), "inconsistent publication phase")
    require(phase != "published" or published, "publication outcome missing")
    if status == "installed-tree-verified":
        require(phase == "post-verified" and published, "installation verification incomplete")
    elif status == "reused-tree-verified":
        require(phase == "post-verified" and not published, "reuse cannot publish")
    elif status == "failed":
        require(not published and phase in ("planned", "staging", "tree-verified"), "uncertain publication requires inspection")
    elif status == "running":
        require(phase != "post-verified", "running record cannot claim completion")


def _write_installation_tree(plan, refresh, store, settings, check_ready, private_xalia=None, replacing=None):
    """The filesystem transaction of a slot placement; the caller enforces its scope.

    The caller (apply_static_placement) requires an explicitly approved, absent preparation
    slot and a confirmation registration; it never authorizes a launch, prefix write or binding.

    ``replacing`` (recovery.sh 3, preparation_slot_cleanup) publishes over a slot that does not
    match the payload, which must stay in place: it names the installation record in advance,
    and its ``staged``, ``exchange`` and ``set_aside`` steps run in place of the non-replacing
    publication. The record then follows the same states.
    """
    steam = safe_path(plan.steam)
    if private_xalia is not None:
        require(isinstance(private_xalia, _PrivateXaliaModes) and private_xalia.inventory_digest == plan.inventory.digest and
                safe_path(private_xalia.parent) == safe_path(steam / "compatibilitytools.d", steam), "invalid private Xalia context")
    def refreshed():
        current = refresh()
        require(isinstance(current, InstallationPlan) and current.digest == plan.digest and current.steam == plan.steam and
                current.inventory == plan.inventory and current.customization == plan.customization, "installation plan changed")
        return current

    check_ready()
    with droiddeck_lock(settings) as check_lock:
        current = refreshed()
        check_ready()
        token = secrets.token_hex(16) if replacing is None else replacing.token
        record = {"schema_version": 1, "tool_version": VERSION, "installation_id": "installation-" + token,
                  "app_id": None, "input_digest": plan.digest, "status": "running", "phase": "planned",
                  "staging_name": ".prefix-preparation-staging-" + token, "directory": current.customization.directory,
                  "published": False, "preparation_complete": False, "created_ns": time.time_ns()}
        validate_installation_record(record)
        record_hash = store.write_record("installations", record["installation_id"] + ".json", record)

        def save():
            nonlocal record_hash
            record_hash = store.write_record("installations", record["installation_id"] + ".json", record, record_hash)

        try:
            if current.summary()["action"] == "reuse-verified-tree":
                check_lock()
                check_ready()
                record.update(status="reused-tree-verified", phase="post-verified")
                save()
                return dict(record)
            rename = _rename_function()  # No platform fallback, before installation writes.
            require(current.summary()["capacity"]["estimate_fits"], "insufficient estimated installation space")
            with contextlib.ExitStack() as stack:
                steam_fd = os.open(steam, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                stack.callback(os.close, steam_fd)
                steam_identity = _owned_directory(steam_fd)
                try:
                    os.mkdir("compatibilitytools.d", 0o700, dir_fd=steam_fd)
                    os.fsync(steam_fd)
                except FileExistsError:
                    pass
                tools = safe_path(steam / "compatibilitytools.d", steam)
                tools_fd = os.open("compatibilitytools.d", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=steam_fd)
                stack.callback(os.close, tools_fd)
                tools_identity = _owned_directory(tools_fd)

                def anchor():
                    store._guard()
                    if private_xalia is not None:
                        private_xalia.guard()
                    check_lock()
                    for path, identity in ((steam, steam_identity), (tools, tools_identity)):
                        info = safe_path(path).stat()
                        require((info.st_dev, info.st_ino) == identity and info.st_uid == os.getuid() and not info.st_mode & 0o022,
                                "installation parent changed")

                anchor()
                os.mkdir(record["staging_name"], 0o700, dir_fd=tools_fd)
                stage_fd = os.open(record["staging_name"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=tools_fd)
                stack.callback(os.close, stage_fd)
                os.fchmod(stage_fd, 0o700)
                stage_identity = _owned_directory(stage_fd)
                os.fsync(tools_fd)
                os.mkdir("tree", 0o700, dir_fd=stage_fd)
                tree_fd = os.open("tree", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=stage_fd)
                stack.callback(os.close, tree_fd)
                tree_identity = _owned_directory(tree_fd)

                def guard():
                    anchor()
                    info = os.stat(record["staging_name"], dir_fd=tools_fd, follow_symlinks=False)
                    require((info.st_dev, info.st_ino) == stage_identity and stat.S_IMODE(info.st_mode) == 0o700,
                            "staging directory changed")
                    info = os.stat("tree", dir_fd=stage_fd, follow_symlinks=False)
                    require((info.st_dev, info.st_ino) == tree_identity, "staging tree changed")

                record["phase"] = "staging"
                save()
                # Refresh source archive path is caller-bound by the same inventory.
                # The plan carries the exact original path privately.
                # An archive read from the operator's asset folder: member bytes are hashed, timestamps are not compared.
                timestamps = not getattr(current, "archive_from_folder", False)
                directories = _stream_tree(current.archive, current.inventory, tree_fd, guard, private_xalia, timestamps)
                _customize(tree_fd, current, directories)
                stage = tools / record["staging_name"]
                verify_tree(stage / "tree", current.inventory, current.customization.overlays)
                os.fsync(stage_fd)
                record["phase"] = "tree-verified"
                save()
                if replacing is not None:
                    replacing.staged(current)
                refreshed()
                check_ready()
                guard()
                record["phase"] = "publish-intent"
                save()
                guard()
                if replacing is None:
                    _publish(rename, stage_fd, tools_fd, current.customization.directory)
                else:
                    replacing.exchange(rename, stage_fd, tools_fd, current.customization.directory)
                record.update(published=True, phase="published")
                os.fsync(tools_fd)
                os.fsync(stage_fd)
                save()
                anchor()
                check_ready(published=True)
                verify_published_tree(tools / current.customization.directory, current.inventory,
                                      current.customization.overlays)
                info = os.stat(record["staging_name"], dir_fd=tools_fd, follow_symlinks=False)
                require((info.st_dev, info.st_ino) == stage_identity, "staging directory replaced after publication")
                if replacing is None:
                    os.rmdir(record["staging_name"], dir_fd=tools_fd)  # Only our own empty wrapper; no recursive deletion.
                else:
                    replacing.set_aside(rename, tools_fd, record["staging_name"])  # With the old tree still inside.
                os.fsync(tools_fd)
                record.update(status="installed-tree-verified", phase="post-verified")
                save()
                return dict(record)
        except BaseException:
            if replacing is not None and not replacing.exchanged and record["phase"] == "publish-intent":
                # A refused or unreached exchange certainly published nothing.
                record["phase"] = "tree-verified"
            elif replacing is not None and replacing.exchanged and not record["published"]:
                record.update(published=True, phase="published")
            record["status"] = "needs-inspection" if record["published"] or record["phase"] == "publish-intent" else "failed"
            try:
                save()
            except (OSError, ValueError):
                pass  # Preserve the original error; last durable phase requires reinspection.
            raise
