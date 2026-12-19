"""Removing a prefix out of view and retiring the tool's records of a game (design 7.4), and the journal
records of these runs (``redos``).

A run renames the game's compatdata folder to a hidden name first, so DroidDeck no longer finds it,
moves the tool's records of that ID to the private ``retired`` folder (removed once the run is over, 2.0.3) and then
removes the hidden folder without following links. What a run is going to move is recorded before it
moves anything (``targets``), so that an interrupted one goes on the next time the tool opens. The runs
of this version (schema 2: requests, redos, withdrawals) are carried by preparation_launch_write. An
unfinished schema 1 record of 1.x is no longer continued (2.0.3); it still makes its game wait.
"""

import hashlib
import os
import re
import shutil
import stat

from preparation_common import (
    Invalid,
    folder_pin,
    require,
    safe_path,
    same_folder,
)

REDOS = "redos"
BINDINGS = "bindings"
IDENTITIES = "game-identities"
# What a redo's record may name to move, in the order they move: 1.x's records (2.0.2 still moved them, and
# 2.0.3 goes on with such a run) and this version's request record.
RETIRED = ("game-prefixes", "dependency-installs", "prefix-dlls", "installer-logs", "binding-notes", BINDINGS,
           IDENTITIES, "launch-requests")
REMOVING = ".prefix-preparation-removing-"
WORK_ROOT = ".local/share/droiddeck-preparation-work"  # The per-game private work folder (preparation_installer_log).
FAILURES = (OSError, Invalid, ValueError, TypeError, KeyError, UnicodeError)
# What a redo's record says became of the prefix once nothing more is done with it.
FINISHED_PREFIX = ("removed", "absent", "kept")

def _compatdata(ctx):
    return safe_path(ctx.steam / "steamapps/compatdata", ctx.steam)


def _redo_records(store):
    """Readable redo records as (name, record)."""
    try:
        with store.directory((REDOS,)) as fd:
            names = sorted(store._names(fd))
    except FileNotFoundError:
        return []
    found = []
    for name in names:
        if name.startswith("tmp-") or not name.endswith(".json"):
            continue
        try:
            record = store.read_record(REDOS, name)[0]
            key = record["app_id"]
            require(type(key) is str and key.isdigit(), "redo record unexpected")
            _moving_name(record["redo_id"])
        except FAILURES:
            continue
        found.append((name, record))
    return found


def _unfinished(record):
    """A run that is not over: a schema 2 journal still "running", or a 1.x redo that recorded its targets and
    has not finished moving the records."""
    if record.get("schema_version") == 2:
        return record.get("status") == "running"
    return "targets" in record and record.get("status") != "stopped" and record.get("records") != "retired"


def _leftover_pending(record, parent):
    """A finished (or earlier version's) redo whose hidden prefix folder is still to be removed."""
    return not _unfinished(record) and record.get("status") != "stopped" and \
        record.get("prefix") not in FINISHED_PREFIX and os.path.lexists(parent / _moving_name(record["redo_id"]))


def unfinished_redo(store, key):
    """Whether preparing or assigning this ID must wait for 7 (design 7.5). A record of an earlier
    version (no targets) or one that cannot be read does not make a game wait."""
    return any(record["app_id"] == key and _unfinished(record) for _, record in _redo_records(store))


def _fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prefix_names(key):
    """The folder names a registration's prefix can have: its ID, and for a large ID also the signed form."""
    number = int(key)
    return [key] + ([str(number - 2**32)] if number >= 2**31 else [])


def _own_directory(path):
    info = os.lstat(path)
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()


def _moving_name(redo_id):
    require(type(redo_id) is str and re.fullmatch(r"redo-[0-9a-f]{32}", redo_id) is not None, "redo ID unexpected")
    return REMOVING + redo_id.removeprefix("redo-")


def _kept_work_name(redo_id):
    return "retired-" + redo_id.removeprefix("redo-")


def _remove_tree(path):
    """Delete a directory tree without following links. A directory of our own missing write or search
    permission is given it once so its entries can go. Returns whether the tree is gone."""
    def onexc(function, failed, error):
        if function in (os.unlink, os.rmdir, os.remove, os.open, os.scandir, os.lstat):
            for target in (failed, os.path.dirname(failed)):
                try:
                    info = os.lstat(target)
                    if stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and \
                            (info.st_mode & 0o700) != 0o700:
                        os.chmod(target, stat.S_IMODE(info.st_mode) | 0o700)
                        raise _Retry
                except OSError:
                    continue
        raise error

    class _Retry(Exception):
        pass

    require(not os.path.islink(path) and os.path.isdir(path), "removal target must be a directory")
    for _ in range(64):  # Each retry opened at least one more of our own directories.
        try:
            shutil.rmtree(path, onexc=onexc)
            break
        except _Retry:
            continue
        except OSError:
            return False
    return not os.path.lexists(path)


# ---- moving what a redo recorded --------------------------------------------------------------


def _stopped_view(ctx, names):
    """Whether no game or Wine runs under any of these prefix paths."""
    from preparation_processes import ProcessStopCheck
    base = _compatdata(ctx)
    return all(ProcessStopCheck(base / name).check()["clear_in_view"] for name in names)


def _record_state(store, redo_id, item):
    """"moved" (at its destination), "pending" (still the recorded one), "changed" or "gone"."""
    directory, name = item["directory"], item["name"]
    require(directory in RETIRED, "redo record unexpected")
    if store.record_hash(("retired", redo_id, directory), name) == item["sha256"]:
        return "moved"
    found = store.record_hash((directory,), name)
    return "gone" if found is None else "pending" if found == item["sha256"] else "changed"


def _folder_state(pin, original, destination, pfx=False):
    """The same four states for a folder: only one whose identity and times are all the recorded
    ones is moved (design 13.2)."""
    if same_folder(pin, destination):
        return "moved"
    found = folder_pin(original)
    if found is None:
        return "gone"
    if found != pin or (pfx is not False and folder_pin(original / "pfx") != pfx):
        return "changed"
    return "pending"


def _states(ctx, store, record):
    """The state of every target of a recorded redo."""
    redo_id, targets = record["redo_id"], record["targets"]
    states = {"records": [(item, _record_state(store, redo_id, item)) for item in targets["records"]],
              "prefix": None, "work": None}
    prefix, work = targets.get("prefix"), targets.get("work")
    if prefix is not None:
        require(prefix["name"] in prefix_names(record["app_id"]), "redo record unexpected")
        base = _compatdata(ctx)
        states["prefix"] = _folder_state(prefix["folder"], base / prefix["name"], base / _moving_name(redo_id),
                                         prefix["pfx"])
    if work is not None:
        root = safe_path(ctx.home / WORK_ROOT, ctx.home)
        states["work"] = _folder_state(work, root / record["app_id"], root / _kept_work_name(redo_id))
    return states


def _move_records(ctx, store, record, states):
    """Move the pending records and work folder; returns the names left because they changed."""
    redo_id, skipped = record["redo_id"], []
    for item, state in states["records"]:
        if state == "pending":
            store.retire_record(item["directory"], item["name"], redo_id)
            record["retired"][item["directory"]] = record["retired"].get(item["directory"], 0) + 1
        elif state == "changed":
            skipped.append(item["directory"] + "/" + item["name"])
    # The private work folder of this ID (its private home, logs and installer inputs) is kept, renamed:
    # a new initialization requires it absent (preparation_game_prefix).
    if states["work"] == "pending":
        work = safe_path(ctx.home / WORK_ROOT, ctx.home) / record["app_id"]
        kept = _kept_work_name(redo_id)
        os.rename(work, work.parent / kept)
        _fsync_directory(work.parent)
        record["work"] = kept
    elif states["work"] == "moved":
        record["work"] = _kept_work_name(redo_id)
    elif states["work"] == "changed":
        skipped.append("work")
    return skipped


def _remove_prefix(ctx, record):
    """Remove the hidden prefix of a redo whose records are out of the way, and say how it went."""
    hidden = _compatdata(ctx) / _moving_name(record["redo_id"])
    target = record["targets"].get("prefix")
    if target is None or not os.path.lexists(hidden):
        return
    if not same_folder(target["folder"], hidden):
        record["prefix"] = "kept"  # Not the folder this redo moved: never removed.
    elif not _stopped_view(ctx, [target["name"]]):
        # Started right before the rename: it keeps running from the hidden folder, removed later.
        record.update(prefix="in-use", leftover=hidden.name)
    elif _remove_tree(hidden):
        record["prefix"] = "removed"
        record.pop("leftover", None)
    else:
        record.update(prefix="removal-incomplete", leftover=hidden.name)


def _carry_out(ctx, store, record, digest, states):
    """Move what is pending (the prefix first), mark the records retired and remove the hidden
    prefix. The record is saved after the prefix moved and after the records moved; returns its
    latest hash. ``record`` keeps how far it got when a step raises."""
    name = record["redo_id"] + ".json"
    base = _compatdata(ctx)
    target = record["targets"].get("prefix")
    skipped = []
    if target is not None:
        # The prefix first, right after the process check: a game started later gets no prefix of the old
        # setup, and an interruption leaves the records and a hidden folder this record names.
        if states["prefix"] == "pending":
            hidden = base / _moving_name(record["redo_id"])
            os.rename(base / target["name"], hidden)
            record["prefix"] = "moved"  # Before the sync: a failed sync still reports the hidden folder.
        if states["prefix"] in ("pending", "moved"):
            record["prefix"] = "moved"
            _fsync_directory(base)  # Before the records move: a rolled-back rename would leave them gone.
        elif states["prefix"] == "changed":
            record["prefix"] = "kept"
            skipped.append("prefix")
        else:
            record["prefix"] = "removed"
        digest[0] = store.write_record(REDOS, name, record, digest[0])
    skipped += _move_records(ctx, store, record, states)
    record["records"] = "retired"  # Every record and the work folder of this ID are out of the way.
    if skipped:
        record["skipped"] = skipped
    digest[0] = store.write_record(REDOS, name, record, digest[0])
    _remove_prefix(ctx, record)
    record["status"] = "done" if record["prefix"] in ("removed", "absent") and not skipped else "partial"


def pending_leftovers(ctx):
    """The hidden folder names remove_leftovers() would look at (read-only)."""
    from preparation_store import PrivateStore
    parent = safe_path(ctx.steam / "steamapps/compatdata", ctx.steam)
    if not os.path.lexists(ctx.management):
        return []
    with PrivateStore(ctx.management) as store:
        return [_moving_name(record["redo_id"]) for _, record in _redo_records(store) if _leftover_pending(record, parent)]


def remove_leftovers(ctx, accepted=None):
    """Prefixes an earlier redo renamed out of view but did not remove (power loss, a failure, a game still
    running, an incomplete removal). Only the hidden folder named after a ``redos`` record's ID is removed,
    under that game's lock, when no game or Wine of that prefix runs and no registered game lies inside. A
    store an earlier version wrote last is skipped (``shut_out``) unless that version is ``accepted`` (the
    operator confirmed shutting it out): removing writes to the store. Returns (removed, remaining) names."""
    import preparation_selection as selection
    from preparation_processes import ProcessStopCheck
    from preparation_store import PrivateStore, shut_out
    from preparation_target import registered_inside
    parent = safe_path(ctx.steam / "steamapps/compatdata", ctx.steam)
    removed, remaining = [], []
    if not os.path.lexists(ctx.management):
        return removed, remaining
    with PrivateStore(ctx.management) as store:
        for name, found in _redo_records(store):
            key = found["app_id"]
            moving = None
            try:
                with store.locked(hashlib.sha256(str(parent / key).encode()).hexdigest()):
                    record, digest = store.read_record(REDOS, name)
                    require(record["app_id"] == key, "redo record changed")
                    if not _leftover_pending(record, parent):
                        continue
                    moving = _moving_name(record["redo_id"])
                    path = parent / moving
                    prefix = record.get("prefix_name", key)
                    require(prefix in prefix_names(key), "redo record unexpected")
                    target = record.get("targets", {}).get("prefix")
                    _, _, games = selection.registration_catalog(ctx.environment)
                    # A game started from the old prefix right before the rename still runs under its old path.
                    if shut_out(ctx.management) not in (None, accepted) or not _own_directory(path) or \
                            (target is not None and not same_folder(target["folder"], path)) or \
                            registered_inside(games, [path, parent / prefix]) or \
                            not ProcessStopCheck(parent / prefix).check()["clear_in_view"]:
                        remaining.append(moving)
                        continue
                    store.claim()  # Before the first deletion: it may stop part way (design: lifecycle 9).
                    if not _remove_tree(path):
                        remaining.append(moving)
                        continue
                    record["prefix"] = "removed"
                    record.pop("leftover", None)
                    store.write_record(REDOS, name, record, digest)
                    removed.append(moving)
            except FAILURES:
                if moving is not None and os.path.lexists(parent / moving):
                    remaining.append(moving)
    return removed, remaining




# ---- what runs that are over moved aside (2.0.3) ---------------------------------------------------

RETIRED_LOCK = hashlib.sha256(b"retired").hexdigest()


def remove_finished_retired(ctx):
    """Remove retired/<run ID>/ of every run whose record says it is over: a redo, request or withdrawal
    (``redos``) that is not running, or a slot removal (``slot-removals``) that ended. Only a run that goes on
    compares what it moved with retired/ (``_record_state``); nothing reads it afterwards. Kept: a folder no
    readable record names, one of a run still going on, and anything that is not our own private folder.
    Under the global lock, so no run starts meanwhile. The store's marker is left as it is: an older 2.0
    tool reads nothing there either. Returns the removed names."""
    from preparation_slot_removal import ENDED, records
    from preparation_store import PrivateStore
    removed = []
    if not os.path.lexists(ctx.management):
        return removed
    with PrivateStore(ctx.management) as store:
        try:
            with store.directory(("retired",)) as fd:
                names = sorted(store._names(fd))
        except FileNotFoundError:
            return removed
        if not names:
            return removed
        with store.locked(RETIRED_LOCK):
            over = {record["redo_id"] for _, record in _redo_records(store)
                    if not _unfinished(record) and record.get("status") != "running"}
            over |= {record["removal_id"] for _, record in records(store) if record["status"] in ENDED}
            for name in names:
                if name not in over:
                    continue
                try:
                    with store.directory(("retired", name)):
                        pass  # Our own private folder, reached without following a link.
                    store._guard()
                    if _remove_tree(safe_path(store.root / "retired" / name)):
                        removed.append(name)
                except FAILURES:
                    continue
    return removed
