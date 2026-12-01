"""recovery.sh 7: prepare one game again under the same registration.

The game's prefix is removed after a confirmation and the tool's records of that ID move to the
private ``retired`` folder (never deleted), so the next prepare.sh lists the game as new.

Two kinds of games are offered (design: lifecycle 7):

- never assigned by this tool and not set to a SoftDenchi Proton, as in 1.0.0 (one yes/no);
- assigned once (any binding record), or already prepared again by this tool and still set to a
  preparation Proton. Their SoftDenchi authentication is lost, so the registration ID has to be
  typed. The same stronger confirmation is asked when SoftDenchi is explained only by an
  initialization this tool cannot tell from a prefix made again.

A redo records what it is going to move before it moves anything, so that an interrupted one is
continued the next time 7 is opened.
"""

import hashlib
import os
import re
import secrets
import shutil
import stat
import time
from pathlib import Path

from preparation_common import (
    VERSION,
    Invalid,
    folder_pin,
    require,
    safe_path,
    same_folder,
)

MODE = "game-redo-result"
REDOS = "redos"
BINDINGS = "bindings"
IDENTITIES = "game-identities"
# In the order they move. The initialization record first: without it no step of this tool treats
# the game as initialized.
RETIRED = ("game-prefixes", "dependency-installs", "prefix-dlls", "installer-logs", "binding-notes", BINDINGS,
           IDENTITIES)
REMOVING = ".prefix-preparation-removing-"
WORK_ROOT = ".local/share/droiddeck-preparation-work"  # The per-game private work folder (preparation_installer_log).
FAILURES = (OSError, Invalid, ValueError, TypeError, KeyError, UnicodeError)
# What a redo's record says became of the prefix once nothing more is done with it.
FINISHED_PREFIX = ("removed", "absent", "kept")

REASON_TEXT = {
    "assigned-to-softdenchi-proton": "ソフト電池用のProtonが選ばれています（認証済みの可能性があるため、やり直しません）",
    "softdenchi-in-unprepared-prefix": "ツールが入れた記録のないソフト電池がprefixに入っています（手作業で準備した可能性があるため、やり直しません）",
    "settings-unreadable": "DroidDeckの設定を読めません",
    "records-unreadable": "読めない記録があり、このゲームのものか判断できません",
    "not-a-directory": "prefixの場所がフォルダーではありません",
    "several-prefixes": "このゲームのprefixが、IDの書き方違いで2つあります（どちらのものか判断できないため、やり直しません）",
    "work-folder-unexpected": "このゲームの作業用フォルダーが想定外の形です",
    "game-or-wine-running": "このゲームかWineが動いています。終了してからもう一度実行してください",
    "changed-since-confirmation": "確認したあとで、このゲームのprefixか記録が変わりました（起動したなど）。もう一度 recovery.sh の7を実行してください",
    "prefix-unreadable": "prefixの中を読めません（ソフト電池が入っているか確かめられないため、やり直しません）",
    "registered-game-inside": "消す場所の中に、登録されたゲームの実行ファイルがあります（消すとゲームも消えます）",
    "redo-unfinished": "前のやり直しの続きが終わっていません",
}
UNFINISHED_TEXT = ("このゲームは、やり直し（recovery.sh の7）が途中で止まっています。先に recovery.sh の7を開いて"
                   "続きを終わらせてください。何も変更していません。")


def _compatdata(ctx):
    return safe_path(ctx.steam / "steamapps/compatdata", ctx.steam)


def _records_of(store, directory, key):
    """Names of the records of ``key`` in one private directory, and the unreadable count.

    Acceptance records of a game are chosen by their file name and never interpreted, so a
    broken one is retired with the game and one of another game does not matter (7.2)."""
    try:
        with store.directory((directory,)) as fd:
            listing = sorted(store._names(fd))
    except FileNotFoundError:
        return [], 0
    names, unreadable = [], 0
    for name in listing:
        if name.startswith("tmp-") or not name.endswith(".json"):
            continue
        if directory == IDENTITIES:
            if name.startswith(key + "-"):
                names.append(name)
            continue
        try:
            record, _ = store.read_record(directory, name)
        except FAILURES:
            unreadable += 1
            continue
        if type(record) is dict and record.get("app_id") == key:
            names.append(name)
    return names, unreadable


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
    """A redo that recorded its targets and has not finished moving the records (design 7.5)."""
    return "targets" in record and record.get("status") != "stopped" and record.get("records") != "retired"


def _leftover_pending(record, parent):
    """A finished (or earlier version's) redo whose hidden prefix folder is still to be removed."""
    return not _unfinished(record) and record.get("status") != "stopped" and \
        record.get("prefix") not in FINISHED_PREFIX and os.path.lexists(parent / _moving_name(record["redo_id"]))


def _prefix_gone(record, parent):
    """Whether a redo whose records moved left nothing of the old prefix: recorded as such, or the
    hidden folder is no longer there (removed right before the record could be saved)."""
    if record.get("records") != "retired":
        return False
    return record.get("prefix") in FINISHED_PREFIX or \
        (record.get("prefix") in ("moved", "in-use", "removal-incomplete") and
         not os.path.lexists(parent / _moving_name(record["redo_id"])))


def unfinished_redo(store, key):
    """Whether preparing or assigning this ID must wait for 7 (design 7.5). A record of an earlier
    version (no targets) or one that cannot be read does not make a game wait."""
    return any(record["app_id"] == key and _unfinished(record) for _, record in _redo_records(store))


def waits_for_redo(management, key):
    """``unfinished_redo`` without an open store (read-only)."""
    from preparation_store import PrivateStore
    if not os.path.lexists(management):
        return False
    with PrivateStore(management) as store:
        return unfinished_redo(store, key)


def require_no_unfinished_redo(management, key):
    """For the operations that prepare or assign one game: stop while its redo is unfinished."""
    if waits_for_redo(management, key):
        error = Invalid("redo of this game unfinished; open recovery.sh 7")
        error.preparation_check = "unfinished-redo"
        raise error


def _slot_choice(files, key, wanted):
    """The first tool name any of DroidDeck's three files sets the registration to that ``wanted``
    accepts, or None."""
    from preparation_proton_update import current_selection
    selection = current_selection(files, key)
    names = [selection["config"]] + [choice.get(field) for choice in (selection["games"], selection["applied"])
                                     if type(choice) is dict and choice.get("valve") is False for field in ("dir", "name")]
    return next((name for name in names if type(name) is str and wanted(name)), None)


def _softdenchi_choice(files, key):
    """The SoftDenchi Proton (a preparation slot or a hand-installed one) a registration is set to."""
    return _slot_choice(files, key, lambda name: "softdenchi" in name.casefold())


def _preparation_choice(files, key):
    """The preparation slot (by folder name or tool ID) a registration is set to."""
    from preparation_slot_manifest import SLOT_PREFIX
    prefix = SLOT_PREFIX.strip().casefold()
    return _slot_choice(files, key, lambda name: name.casefold().startswith(prefix))


# Where SoftDenchi's installer leaves files in a prefix (preparation_softdenchi_recipe).
SOFTDENCHI_TRACES = (("pfx", "drive_c", "Program Files (x86)", "SoftDenchi"),
                     ("pfx", "drive_c", "Program Files", "SoftDenchi"),
                     ("pfx", "drive_c", "windows", "ucharge"))


def _has_softdenchi(compatdata):
    """Whether any of SoftDenchi's folders exists in a prefix (read-only, no links followed); None when a
    folder on the way cannot be read or is a link or a file (the caller refuses: never treated as absent)."""
    found = False
    for trace in SOFTDENCHI_TRACES:
        folder = compatdata
        for part in trace:
            try:
                with os.scandir(folder) as entries:
                    match = next((entry for entry in entries if entry.name.casefold() == part.casefold()), None)
            except FileNotFoundError:
                match = None
            except OSError:
                return None
            if match is None:
                break
            if not match.is_dir(follow_symlinks=False):
                return None  # A link (also a dangling one) or a file under that name.
            folder = folder / match.name
        else:
            found = True
    return found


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


def _removal_folders(ctx, store, key):
    """What a redo of this ID would remove or rename, and the hidden folders of earlier ones; the
    prefix paths also under their usual names, which a hidden folder once had."""
    base = _compatdata(ctx)
    hidden = [] if store is None else [base / _moving_name(record["redo_id"]) for _, record in _redo_records(store)
                                       if record["app_id"] == key]
    hidden = [folder for folder in hidden if os.path.lexists(folder)]
    prefixes = [base / name for name in prefix_names(key)]
    prefixes = [folder for folder in prefixes if os.path.lexists(folder) or hidden]
    work = ctx.home / WORK_ROOT / key
    return prefixes + hidden + ([work] if os.path.lexists(work) else [])


def candidate(ctx, key, title, files, games):
    """Whether one registration can be prepared again.

    Returns {app_id, title, eligible, reason, records, prefix, strong, warnings} and, when
    eligible, ``pins``: what the confirmation shows and the write compares again (the prefix and
    work folders and the records with their hashes). Reasons are checked in order of importance."""
    from preparation_game_prefix import prefix_identity, read_prefix_marker
    from preparation_store import PrivateStore
    from preparation_target import registered_inside
    item = {"app_id": key, "title": title, "eligible": False, "reason": None, "records": {}, "prefix": False,
            "strong": False, "warnings": []}

    def refused(reason, **extra):
        item.update(reason=reason, **extra)
        return item
    base = ctx.steam / "steamapps/compatdata"
    existing = [name for name in prefix_names(key) if os.path.lexists(base / name)]
    if len(existing) > 1:
        return refused("several-prefixes")
    compatdata = base / (existing[0] if existing else key)
    if existing:
        if not _own_directory(compatdata):
            return refused("not-a-directory")
        item.update(prefix=True, prefix_name=existing[0])
    work = ctx.home / WORK_ROOT / key
    if os.path.lexists(work) and not _own_directory(work):
        return refused("work-folder-unexpected")
    unreadable, redone, records, initialized, installed = 0, False, [], [], set()
    if os.path.lexists(ctx.management):
        with PrivateStore(ctx.management) as store:
            if unfinished_redo(store, key):
                return refused("redo-unfinished")
            for directory in RETIRED:
                names, more = _records_of(store, directory, key)
                unreadable += more
                if names:
                    item["records"][directory] = len(names)
                for name in names:
                    try:
                        records.append({"directory": directory, "name": name,
                                        "sha256": store.record_hash((directory,), name)})
                        if directory == "game-prefixes":
                            initialized.append(store.read_record(directory, name)[0])
                        elif directory == "dependency-installs":
                            found = store.read_record(directory, name)[0]
                            # "running" is saved before the installer is spawned (preparation_dependency_install).
                            if found["installer"]["status"] not in ("not-started", "staged"):
                                installed.add(found["trial_id"])
                    except FAILURES:
                        unreadable += 1
            redone = any(record["app_id"] == key and _prefix_gone(record, _compatdata(ctx))
                         for _, record in _redo_records(store))
            inside = registered_inside(games, _removal_folders(ctx, store, key))
    else:
        inside = registered_inside(games, _removal_folders(ctx, None, key))
    if unreadable:
        return refused("records-unreadable")
    if files is None:
        return refused("settings-unreadable")
    prepared = BINDINGS in item["records"] or (redone and _preparation_choice(files, key) is not None)
    tool = _softdenchi_choice(files, key)
    if tool is not None:
        item["tool"] = tool
        if not prepared:
            return refused("assigned-to-softdenchi-proton")
    found = _has_softdenchi(compatdata) if item["prefix"] else False
    if prepared:
        item["strong"] = True
        if found is not False:
            item["warnings"].append("softdenchi-found" if found else "softdenchi-unreadable")
        if tool is not None:
            item["warnings"].append("softdenchi-proton-chosen")
    elif found is not False:
        # SoftDenchi that no run of the tool's installer in this prefix explains may have been set
        # up (and authenticated) by hand, also in a prefix the tool initialized or a tool install
        # that stopped before its installer.
        identity = prefix_identity(compatdata)
        explaining = [record for record in initialized
                      if record.get("prefix_identity") == identity and record.get("trial_id") in installed]
        if not explaining:
            return refused("prefix-unreadable" if found is None else "softdenchi-in-unprepared-prefix")
        if not any(record.get("prefix_marker") and read_prefix_marker(compatdata) == record["trial_id"]
                   for record in explaining):
            item["strong"] = True  # The identity alone cannot rule out a prefix made again.
            item["warnings"].append("softdenchi-found" if found else "softdenchi-unreadable")
    if inside:
        return refused("registered-game-inside", inside=inside)
    item["pins"] = {
        "prefix": None if not item["prefix"] else {
            "name": item["prefix_name"], "folder": folder_pin(compatdata), "pfx": folder_pin(compatdata / "pfx")},
        "work": folder_pin(work), "records": records}
    item["eligible"] = True
    return item


def candidates(ctx):
    """Every registration with a prefix, tool records or a work folder of its ID, eligible or with its reason
    (read-only)."""
    import preparation_selection as selection
    from preparation_proton_update import current_files
    from preparation_store import PrivateStore
    _, _, games = selection.registration_catalog(ctx.environment)
    try:
        files = current_files(ctx.steam, ctx.settings)
    except FAILURES:
        files = None
    recorded = set()
    if os.path.lexists(ctx.management):
        with PrivateStore(ctx.management) as store:
            for key in games:
                if any(_records_of(store, directory, key)[0] for directory in RETIRED):
                    recorded.add(key)
    found = []
    for key in sorted(games, key=int):
        if not (any(os.path.lexists(ctx.steam / "steamapps/compatdata" / name) for name in prefix_names(key)) or
                key in recorded or
                os.path.lexists(ctx.home / WORK_ROOT / key)):
            continue
        try:
            found.append(candidate(ctx, key, games[key]["title"], files, games))
        except FAILURES:
            found.append({"app_id": key, "title": games[key]["title"], "eligible": False, "reason": "settings-unreadable",
                          "records": {}, "prefix": False, "strong": False, "warnings": []})
    return found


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


def continue_redo(ctx, store, name):
    """Continue one unfinished redo under its game's lock (design 7.5). Returns
    {"app_id", "redo_id", "outcome": "aborted" | "done" | "partial" | "waiting", ...}."""
    import preparation_selection as selection
    from preparation_target import registered_inside
    record, found = store.read_record(REDOS, name)
    key, redo_id = record["app_id"], record["redo_id"]
    result = {"app_id": key, "redo_id": redo_id}
    require(_unfinished(record), "redo record changed")
    if not _stopped_view(ctx, prefix_names(key)):
        return {**result, "outcome": "waiting", "reason": "game-or-wine-running"}
    states = _states(ctx, store, record)
    reached = [state for _, state in states["records"]] + [states["prefix"], states["work"]]
    base, root = _compatdata(ctx), safe_path(ctx.home / WORK_ROOT, ctx.home)
    hidden = base / _moving_name(redo_id)
    if "moved" not in reached and not os.path.lexists(hidden):
        # Nothing reached its destination: stop here and leave everything, so the game is judged as
        # it is now and can be chosen again.
        record.update(status="stopped", reason="nothing-moved")
        store.write_record(REDOS, name, record, found)
        return {**result, "outcome": "aborted"}
    _, _, games = selection.registration_catalog(ctx.environment)
    folders = [base / prefix for prefix in prefix_names(key)] + [hidden, root / key, root / _kept_work_name(redo_id)]
    inside = registered_inside(games, folders)
    if inside:
        return {**result, "outcome": "waiting", "reason": "registered-game-inside", "inside": inside}
    store.claim()  # Before the first change outside the store.
    digest = [found]
    _carry_out(ctx, store, record, digest, states)
    store.write_record(REDOS, name, record, digest[0])
    return {**result, "outcome": record["status"], "skipped": record.get("skipped", []), "prefix": record["prefix"],
            **({"leftover": str(hidden)} if record.get("leftover") else {})}


def finish_redos(ctx):
    """Continue every unfinished redo (not the removal of leftovers). Failures are reported."""
    from preparation_store import PrivateStore
    found = []
    if not os.path.lexists(ctx.management):
        return found
    parent = _compatdata(ctx)
    with PrivateStore(ctx.management) as store:
        for name, record in _redo_records(store):
            if not _unfinished(record):
                continue
            key = record["app_id"]
            try:
                with store.locked(hashlib.sha256(str(parent / key).encode()).hexdigest()):
                    found.append(continue_redo(ctx, store, name))
            except FAILURES as error:
                found.append({"app_id": key, "redo_id": record["redo_id"], "outcome": "waiting",
                              "reason": type(error).__name__})
    return found


def remove_leftovers(ctx, confirmed=False):
    """Prefixes an earlier redo renamed out of view but did not remove (power loss, a failure, a game still
    running, an incomplete removal). Only the hidden folder named after a ``redos`` record's ID is removed,
    under that game's lock, when no game or Wine of that prefix runs and no registered game lies inside. A
    store only an earlier version wrote needs ``confirmed`` (the operator's answer to the upgrade notice).
    Returns (removed, remaining) names."""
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
                    if (shut_out(ctx.management) is not None and not confirmed) or not _own_directory(path) or \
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


def pending_work(ctx):
    """Whether opening 7 has anything of an earlier redo to continue or remove (read-only)."""
    from preparation_store import PrivateStore
    parent = safe_path(ctx.steam / "steamapps/compatdata", ctx.steam)
    if not os.path.lexists(ctx.management):
        return False
    with PrivateStore(ctx.management) as store:
        return any(_unfinished(record) or _leftover_pending(record, parent) for _, record in _redo_records(store))


# ---- a new redo ----------------------------------------------------------------------------------


def redo(ctx, key, confirmed):
    """Under the game's lock: check again, record what will move, move the prefix out of view, retire the
    records and the work folder, then remove the prefix. ``confirmed`` is the candidate the operator saw;
    anything of its ``pins`` that differs now stops before any write.

    Returns the report; after the first write it always names the redo ID and how far it got."""
    import preparation_selection as selection
    from preparation_proton_update import current_files
    from preparation_store import PrivateStore
    _, _, games = selection.registration_catalog(ctx.environment)
    require(key in games, "registration missing")
    parent = _compatdata(ctx)
    compatdata = parent / key  # The lock of the game's prefix, as every writer takes it (the unsigned ID).
    report = {"mode": MODE, "tool_version": VERSION, "app_id": key, "title": games[key]["title"],
              "preparation_complete": False, "status": "stopped"}
    with PrivateStore(ctx.management, create=True) as store, \
            store.locked(hashlib.sha256(str(compatdata).encode()).hexdigest()):
        files = current_files(ctx.steam, ctx.settings)
        _, _, games = selection.registration_catalog(ctx.environment)  # Read again under the lock (7.4).
        require(key in games, "registration missing")
        again = candidate(ctx, key, games[key]["title"], files, games)
        if not again["eligible"]:
            report.update(reason=again["reason"], **({"inside": again["inside"]} if "inside" in again else {}))
            return report
        if again["pins"] != confirmed["pins"] or again["strong"] != confirmed["strong"]:
            report.update(reason="changed-since-confirmation")
            return report
        redo_id = "redo-" + secrets.token_hex(16)
        moving = parent / _moving_name(redo_id)
        record = {"schema_version": 1, "tool_version": VERSION, "redo_id": redo_id, "app_id": key,
                  "created_ns": time.time_ns(), "status": "running", "retired": {},
                  "prefix": "present" if again["prefix"] else "absent",
                  **({"prefix_name": again["prefix_name"]} if again["prefix"] else {}),
                  "targets": again["pins"]}
        # Written before the process check, so nothing but the check stands between it and the rename.
        digest = [store.write_record(REDOS, redo_id + ".json", record)]
        if not _stopped_view(ctx, prefix_names(key)):
            record.update(status="stopped", reason="game-or-wine-running")
            try:
                store.write_record(REDOS, redo_id + ".json", record, digest[0])
            except FAILURES:
                pass
            report.update(reason="game-or-wine-running")
            return report
        try:
            states = {"records": [(item, "pending") for item in again["pins"]["records"]],
                      "prefix": "pending" if again["prefix"] else None,
                      "work": None if again["pins"]["work"] is None else "pending"}
            _carry_out(ctx, store, record, digest, states)
        except FAILURES as error:
            record.update(status="partial", error_class=type(error).__name__)
        try:
            store.write_record(REDOS, redo_id + ".json", record, digest[0])
        except FAILURES:
            pass  # The report below still says how far it got.
    report.update(status=record["status"], redo_id=redo_id, retired=record["retired"], prefix=record["prefix"],
                  work=record.get("work"), records=record.get("records", "kept"),
                  **({"error_class": record["error_class"]} if "error_class" in record else {}),
                  **({"leftover": str(moving)} if record["prefix"] in ("moved", "removal-incomplete", "in-use") else {}))
    return report


# ---- the screen ------------------------------------------------------------------------------------

WARNING_TEXT = {
    "softdenchi-found": "このprefixにはソフト電池が入っています。",
    "softdenchi-unreadable": "このprefixにソフト電池が入っているか、読めずに確かめられません。",
    "softdenchi-proton-chosen": "DroidDeckでソフト電池用のProtonが選ばれています。",
}


def _earlier(ctx, stream, output, text):
    """Continue interrupted redos and remove leftovers before the list; returns the continued ones."""
    import preparation_selection as selection
    from preparation_batch import confirm
    from preparation_store import shut_out
    confirmed = False
    if pending_work(ctx) and shut_out(ctx.management) is not None:
        # The one write of this screen that no confirmation precedes (design: lifecycle 9).
        selection.print_upgrade_note(ctx.management, output)
        confirmed = confirm(stream, output, "前回のやり直しの続きを行い、消しきれなかったprefixを消しますか？")
        if not confirmed:
            return []
    continued = finish_redos(ctx) if confirmed or shut_out(ctx.management) is None else []
    for item in continued:
        head = "前のやり直し [ID " + item["app_id"] + "]: "
        if item["outcome"] == "aborted":
            print(head + "何も移していなかったので中止しました（選び直してやり直せます）。", file=output)
        elif item["outcome"] == "waiting":
            inside = "（" + text("、".join(item["inside"])) + "）" if item.get("inside") else ""
            print(head + "続きを行えません（" + text(REASON_TEXT.get(item["reason"], item["reason"])) + "）" + inside + "。",
                  file=output)
        else:
            print(head + "続きを行いました。" +
                  ("確認したときと違うため触れずに残したもの: " + text("、".join(item["skipped"])) + "。"
                   if item.get("skipped") else ""), file=output)
    removed, remaining = remove_leftovers(ctx, confirmed)
    if removed:
        print(f"前回消しきれなかったprefixを消しました（{len(removed)}件）。", file=output)
    if remaining:
        print("前回消しきれなかったprefixが残っています: " + text("、".join(remaining)), file=output)
    return continued


def _confirmation(ctx, chosen, stream, output, text):
    """Show what goes and ask; a stronger answer (the registration ID) when authentication may be lost."""
    import preparation_selection as selection
    from preparation_batch import confirm
    head = text(chosen["title"]) + f" [ID {chosen['app_id']}]"
    if chosen["prefix"]:
        compatdata = ctx.steam / "steamapps/compatdata" / chosen["prefix_name"]
        print(head + " のprefixを消します: " + text(str(compatdata)), file=output)
        print("  prefixの中のファイルはすべて消えます（prefixの中に入れたゲーム、prefixの中に保存されたものも消えます）。"
              "戻せません。ゲームのフォルダーは消しません。", file=output)
    else:
        print(head + " にはprefixがありません。ツールの記録だけを片付けます。", file=output)
    for warning in chosen["warnings"]:
        print("  注意: " + WARNING_TEXT[warning], file=output)
    print("  このゲームのツールの記録は私有の場所の retired に移し、作業用のフォルダーも名前を変えて残します（消しません）。",
          file=output)
    selection.print_upgrade_note(ctx.management, output)
    if not chosen["strong"]:
        return confirm(stream, output, "消して、準備をやり直せるようにしますか？")
    print("  ソフト電池の認証は消えます。もう一度認証が要ります。", file=output)
    print(f"消して進める場合は、このゲームの登録ID（{chosen['app_id']}）を入力してください（ほかの入力は取消）: ",
          end="", file=output, flush=True)
    return stream.readline(32).strip() == chosen["app_id"]


def _describe(report, output, text):
    if report["status"] == "done":
        print("消しました。prepare.sh を実行すると、このゲームが新しく準備するゲームとして一覧に出ます"
              "（自動で準備できないゲームは、「しないこと」に理由と準備のしかたが出ます）。起動は準備のあとで。", file=output)
    elif report["status"] == "partial" and report.get("prefix") == "in-use":
        print("ツールの記録は移しましたが、prefixを移す直前にゲームかWineが起動していたため、まだ消していません。"
              "残った場所: " + text(report["leftover"]), file=output)
        print("DroidDeckからは見えない名前に変えてあるので、prepare.sh で新しく準備できます。"
              "ゲームを終了してから recovery.sh の7を開くと、残りを消します。", file=output)
    elif report["status"] == "partial" and report.get("records") == "retired" and report.get("leftover"):
        print("ツールの記録は移しましたが、prefixを消しきれませんでした。残った場所: " + text(report["leftover"]), file=output)
        print("DroidDeckからは見えない名前に変えてあるので、prepare.sh で新しく準備できます。"
              "残りは、次に recovery.sh の7を開いたときにもう一度消します。", file=output)
    elif report["status"] == "partial" and report.get("records") == "retired":
        print("ツールの記録は片付けましたが、やり直しの記録を保存できませんでした（" +
              text(str(report.get("error_class"))) + "）。prepare.sh で新しく準備できます。", file=output)
    elif report["status"] == "partial":
        head = "prefixはDroidDeckから見えない名前に移しましたが、そのあと途中で止まりました（" if report.get("leftover") \
            else "ツールの記録を移す途中で止まりました（"
        print(head + text(str(report.get("error_class"))) + "）。もう一度 recovery.sh の7を開くと、続きを行います。"
              "それまで、このゲームは準備できません。", file=output)
    else:
        reason = str(report.get("reason") or report.get("error_class"))
        if reason in REASON_TEXT:
            print("やり直しませんでした（" + text(REASON_TEXT[reason]) + "）。", file=output)
        else:
            print("想定外の状態で止まり、やり直しませんでした（" + text(reason) + "）。何も変更していません。"
                  "結果JSONを置いてください。", file=output)


def interactive_redo(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                     steam=None, settings=None, home=None, runtime_root=Path("/")):
    import sys

    import preparation_selection as selection
    from preparation_batch import Context
    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    home = safe_path(home if home is not None else Path.home())
    ctx = Context(directory, renderer, config, input_stream=stream, output_stream=output,
                  environment=os.environ if environment is None else environment,
                  steam=steam if steam is not None else home / ".local/share/Steam",
                  settings=settings if settings is not None else home / ".local/share/droiddeck-compat", home=home,
                  runtime_root=runtime_root)
    text = selection._text
    print("準備をやり直すゲームを選びます。同じ登録のまま、今のprefixを消して、新しく準備し直せるようにします。", file=output)
    protected = [ctx.steam, ctx.settings]

    def save(report):
        try:
            saved, _ = selection.save_selection_result(ctx.directory, ctx.home, report, protected)
        except (OSError, ValueError):
            print("結果JSONを保存できませんでした。", file=output)
            return 1, None
        print("結果を保存しました: " + text(str(saved)), file=output)
        return 2, str(saved)

    try:
        earlier = _earlier(ctx, stream, output, text)
        found = candidates(ctx)
    except FAILURES as error:
        print("一覧を作れませんでした（" + type(error).__name__ + "）。何も変更していません。", file=output)
        return 1, None

    def closed(message):
        # What was continued before the list is kept in a result also when nothing is chosen after it.
        print(message, file=output)
        if not earlier:
            return 0, None
        return save({"mode": MODE, "tool_version": VERSION, "status": "earlier-only", "earlier": earlier,
                     "preparation_complete": False})

    eligible = [item for item in found if item["eligible"]]
    for item in found:
        if not item["eligible"]:
            extra = "（" + text("、".join(item["inside"])) + "）" if item.get("inside") else ""
            print("  やり直さないゲーム: " + text(item["title"]) + f" [ID {item['app_id']}]（" +
                  REASON_TEXT.get(item["reason"], item["reason"]) + "）" + extra, file=output)
    if not eligible:
        return closed("やり直せるゲームはありません。")
    for number, item in enumerate(eligible, 1):
        print(f"{number}. " + text(item["title"]) + f" [ID {item['app_id']}]" +
              ("（認証がやり直しになります）" if item["strong"] else ""), file=output)
    print("q. 取消", file=output)
    answer = stream.readline(32).strip()
    if not answer.isdigit() or not 1 <= int(answer) <= len(eligible):
        return closed("取り消しました。")
    chosen = eligible[int(answer) - 1]
    if not _confirmation(ctx, chosen, stream, output, text):
        return closed("取り消しました。")
    try:
        report = redo(ctx, chosen["app_id"], chosen)
    except FAILURES as error:
        from preparation_dependency_install import describe_error
        report = {"mode": MODE, "tool_version": VERSION, "app_id": chosen["app_id"], "status": "stopped",
                  "preparation_complete": False, **describe_error(error, "redo")}
    report.update(strong=chosen["strong"], **({"earlier": earlier} if earlier else {}))
    _describe(report, output, text)
    return save(report)
