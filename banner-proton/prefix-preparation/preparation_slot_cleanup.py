"""recovery.sh 10 (1.2.0): tidy up preparation Protons (design: lifecycle 8).

Three operations, each recorded before it changes anything and continued the next time 10 is
opened:

- delete a slot this tool placed that nothing names, runs or links to;
- replace the bundle slot when it no longer matches the payload: the new tree is staged and
  verified, then exchanged with the old one in one rename, so the slot name never goes away;
- remove the folders an operation left (the old tree of a replacement).

What a stopped operation reached is read from which folder holds the identity recorded for it,
never from the record's state alone. Nothing here follows a link into a folder it removes.
"""

import contextlib
import errno
import hashlib
import os
import secrets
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
from preparation_slot_removal import (
    ASIDE,
    DATA,
    ENDED,
    FAILURES,
    PROBE,
    RECORDS,
    REMOVING,
    STAGING,
    hidden_name,
    records,
    require_finished,
    unfinished_names,
    validate,
)

MODE = "slot-cleanup-result"
LINK = ("pfx", "drive_c", "windows", "syswow64", "kernel32.dll")
FOLDERS = (("pfx", "drive_c", "windows", "syswow64"), ("pfx", "drive_c", "windows", "system32"))
REFUSED_TEXT = {
    "not-placed-by-this-tool": "ツールが置いた記録がありません",
    "bundle-slot-verified": "このバンドルのProtonは配布物と一致しています（消しません）",
    "bundle-slot-unjudged": "このバンドルのProtonが配布物と一致するか確かめられないため、消しません",
    "referenced": "DroidDeckの設定がこのProtonを指しています",
    "settings-unreadable": "DroidDeckの設定を読めず、参照を調べられません",
    "in-use": "このProtonを使っているプロセスがあります",
    "prefix-links": "このProtonへリンクしているprefixがあります。そのゲームを今のProtonで一度起動してから",
    "prefixes-unreadable": "読めないprefixがあり、リンクを調べられません",
    "registered-game-inside": "中に登録されたゲームの実行ファイルがあります",
    "cleanup-unfinished": "このProtonの整理が途中です",
    "not-a-directory": "フォルダーではありません",
}


def _tools(ctx):
    return safe_path(ctx.steam / "compatibilitytools.d", ctx.steam)


def _lock_key(ctx, name):
    return hashlib.sha256(str(_tools(ctx) / name).encode()).hexdigest()


def _fsync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _games(ctx):
    import preparation_selection as selection
    return selection.registration_catalog(ctx.environment)[2]


def _inside(ctx, folders):
    from preparation_target import registered_inside
    return registered_inside(_games(ctx), folders)


def _links_into(folder, root_real):
    """Whether a link directly in ``folder`` leads into the folder ``root_real``. A missing folder,
    and a link whose target is gone, name nothing; other failures raise OSError."""
    try:
        entries = os.scandir(folder)
    except (FileNotFoundError, NotADirectoryError):
        return False
    with entries:
        for entry in entries:
            if not entry.is_symlink():
                continue
            try:
                os.stat(entry.path)
            except (FileNotFoundError, NotADirectoryError):
                continue
            if os.path.realpath(entry.path).startswith(root_real + os.sep):
                return True
    return False


def prefix_links(steam, root):
    """(prefix IDs with builtin links into the Proton at ``root``, unreadable IDs).

    A prefix whose game has not started since it was moved still links into the earlier Proton.
    ``syswow64/kernel32.dll`` is looked at first, then every link in ``syswow64`` and ``system32``.
    No file, a regular file or a dangling link names nothing; the folders a redo is removing are
    skipped (design: lifecycle 8.2)."""
    from preparation_redo import REMOVING as REDO_REMOVING
    base = safe_path(steam / "steamapps/compatdata", steam)
    root_real = os.path.realpath(root)
    try:
        own = os.stat(root.joinpath("files/lib/wine/i386-windows/kernel32.dll"))
    except OSError:
        own = None
    linked, unreadable = [], []
    try:
        names = sorted(os.listdir(base))
    except FileNotFoundError:
        return linked, unreadable
    for name in names:
        if name.startswith(REDO_REMOVING):
            continue
        path = base.joinpath(name, *LINK)
        try:
            kernel = False
            if stat.S_ISLNK(os.lstat(path).st_mode):
                found = os.stat(path)
                kernel = os.path.realpath(path).startswith(root_real + os.sep) or \
                    (own is not None and (found.st_dev, found.st_ino) == (own.st_dev, own.st_ino))
        except (FileNotFoundError, NotADirectoryError):
            kernel = False
        except OSError:
            unreadable.append(name)
            continue
        try:
            # A launch that stopped while it replaced the links may have left others behind (proton
            # update_builtin_libs replaces them one at a time).
            if kernel or any(_links_into(base.joinpath(name, *folder), root_real) for folder in FOLDERS):
                linked.append(name)
        except OSError:
            unreadable.append(name)
    return linked, unreadable


def _bundle_judgement(ctx):
    """(listing of the bundle slot from the same check prepare.sh makes, error text or None)."""
    from preparation_status import _slot
    slot = {"payload": "unverified", "slot": "unverified", "directory": None}
    try:
        _slot(slot, ctx.config, ctx.directory, ctx.renderer, ctx.steam, ctx.environment, ctx.runtime_root)
    except (OSError, ValueError, TypeError, KeyError) as error:
        slot["error"] = str(error) if isinstance(error, Invalid) else type(error).__name__
    return slot


def delete_refusal(ctx, store, name, bundle, judged, proc_root):
    """Why the slot ``name`` cannot be deleted, as (reason, details), or None (read-only).

    The same check lists the slots and, under the locks, precedes the removal."""
    from preparation_processes import observe_slot_users
    from preparation_slot_manifest import placed_slots
    from preparation_slots import references
    root = _tools(ctx) / name
    pin = folder_pin(root)
    if pin is None or not stat.S_ISDIR(os.lstat(root).st_mode):
        return "not-a-directory", []
    if name in unfinished_names(store):
        return "cleanup-unfinished", []
    if name == bundle:
        if judged["slot"] == "verified":
            return "bundle-slot-verified", []
        if judged.get("payload") != "verified" or judged.get("runtime") != "verified":
            return "bundle-slot-unjudged", []
    if name not in placed_slots(store)[0]:
        return "not-placed-by-this-tool", []
    found, unreadable = references(ctx.steam, ctx.settings, [name])
    if unreadable:
        return "settings-unreadable", unreadable
    if found[name]:
        return "referenced", sorted({item["file"] + ("" if item["app_id"] is None else " ID " + item["app_id"])
                                     for item in found[name]})
    if not observe_slot_users(root, proc_root)["clear"]:
        return "in-use", []
    linked, broken = prefix_links(ctx.steam, root)
    if broken:
        return "prefixes-unreadable", broken
    if linked:
        return "prefix-links", linked
    inside = _inside(ctx, [root])
    if inside:
        return "registered-game-inside", inside
    return None


def _targets(store, name):
    """The placement records and the slot data of ``name`` as an operation records them."""
    from preparation_slot_manifest import DIRECTORY, LIMIT, record_name
    from preparation_tool_writer import validate_installation_record
    installations = []
    try:
        with store.directory(("installations",)) as fd:
            names = sorted(store._names(fd))
    except FileNotFoundError:
        names = []
    for item in names:
        if item.startswith("tmp-"):
            continue
        try:
            record, digest = store.read_record("installations", item)
            validate_installation_record(record, any_version=True)
        except FAILURES:
            continue  # An unreadable record is shown by the status check; it names no folder here.
        if record["directory"] == name:
            installations.append({"name": item, "sha256": digest})
    manifest = None
    found = None
    try:
        found = store.read_large(DIRECTORY, record_name(name), LIMIT)
    except Invalid:
        found = None  # Unreadable data is left where it is; the status check names it.
    if found is not None:
        manifest = {"name": record_name(name), "sha256": found[1]}
    return installations, manifest


def _retire(store, record):
    """Move the listed records that are still the listed ones to retired/<removal ID>/."""
    from preparation_slot_manifest import DIRECTORY, LIMIT
    removal = record["removal_id"]
    for item in record.get("installations", ()):
        if store.record_hash(("installations",), item["name"]) == item["sha256"]:
            store.retire_record("installations", item["name"], removal)
    manifest = record.get("manifest")
    if manifest is not None:
        found = store.read_large(DIRECTORY, manifest["name"], LIMIT)
        if found is not None and found[1] == manifest["sha256"]:
            store.retire_large(DIRECTORY, manifest["name"], removal, manifest["sha256"], LIMIT)


def _new_record(operation, name, target, **extra):
    removal = extra.pop("removal_id", None) or "removal-" + secrets.token_hex(16)
    return {"schema_version": 1, "kind": "slot-removal", "tool_version": VERSION, "removal_id": removal,
            "operation": operation, "name": name, "status": "running", "created_ns": time.time_ns(),
            "target": target, **extra}


class _Saved:
    """One removal record and its hash while an operation goes on."""

    def __init__(self, store, record, digest=None):
        self.store, self.record, self.hash = store, record, digest

    def save(self, **changes):
        self.record.update(changes)
        validate(self.record)
        self.hash = self.store.write_record(RECORDS, self.record["removal_id"] + ".json", self.record, self.hash)


# ---- delete and leftovers ----------------------------------------------------------------------


def _remove_hidden(saved, path):
    """Remove the hidden folder of a delete or leftover operation, only the recorded one."""
    from preparation_redo import _remove_tree
    if not same_folder(saved.record["target"], path):
        saved.save(status="stopped", reason="hidden-folder-differs")
    elif _remove_tree(path):
        saved.save(status="done")
    else:
        saved.save(status="partial", reason="removal-incomplete")


def delete_slot(ctx, store, name, pin, bundle, judged, proc_root):
    """Under the held locks: check again, record, rename the folder out of view, retire its records
    and remove it. Returns the removal record."""
    if name == bundle:
        judged = _bundle_judgement(ctx)  # Not the answer before the confirmation: the slot may match again.
    refusal = delete_refusal(ctx, store, name, bundle, judged, proc_root)
    if refusal is not None:
        raise Invalid("slot can no longer be removed: " + refusal[0])
    root = _tools(ctx) / name
    require(folder_pin(root) == pin, "slot changed since confirmation")
    installations, manifest = _targets(store, name)
    record = _new_record("delete", name, pin, installations=installations, manifest=manifest)
    saved = _Saved(store, record)
    saved.save()
    hidden = root.parent / hidden_name(REMOVING, record["removal_id"])
    require(not os.path.lexists(hidden), "hidden folder already exists")
    os.rename(root, hidden)
    _fsync(root.parent)
    _retire(store, record)
    _remove_hidden(saved, hidden)
    return record


def remove_leftover(ctx, store, name, pin, proc_root):
    """Remove one folder an operation left, recorded first so a stop part way can be continued."""
    from preparation_processes import observe_slot_users
    path = _tools(ctx) / name
    require(folder_pin(path) == pin, "folder changed since confirmation")
    require(observe_slot_users(path, proc_root)["clear"], "folder in use")
    require(not _inside(ctx, [path]), "registered game inside")
    saved = _Saved(store, _new_record("leftover", name, pin))
    saved.save()
    _remove_hidden(saved, path)
    return saved.record


def leftovers(ctx, store):
    """Folders earlier operations left: [(name, pin)], from the records that name them."""
    tools, found = _tools(ctx), {}
    for _, record in records(store):
        if record["operation"] != "replace" or record["status"] not in ENDED:
            continue
        for name in (hidden_name(ASIDE, record["removal_id"]),
                     STAGING + record["installation_id"].removeprefix("installation-")):
            path = tools / name
            if os.path.lexists(path) and stat.S_ISDIR(os.lstat(path).st_mode):
                found[name] = folder_pin(path)
    return sorted(found.items())


# ---- replace -----------------------------------------------------------------------------------


def _drop_probe(folder):
    """Remove a probe folder and the empty folder a stop may leave in it. Only empty folders go."""
    with contextlib.suppress(FileNotFoundError):
        os.rmdir(folder / "tree")
    os.rmdir(folder)


def probe_exchange(tools):
    """Whether a folder inside a hidden folder can be exchanged with one directly in ``tools``, as the
    replacement does, tried on empty hidden folders that are removed again (design: lifecycle 8.3).
    Raises OSError when it cannot."""
    from preparation_publication import _rename_function, rename_exchange
    with os.scandir(tools) as entries:
        earlier = [entry.name for entry in entries if entry.name.startswith(PROBE)]
    for name in earlier:
        _drop_probe(tools / name)
    token = secrets.token_hex(8)
    staging, named = tools / (PROBE + token + "-a"), tools / (PROBE + token + "-b")
    rename = _rename_function()
    for folder in (staging, staging / "tree", named):
        os.mkdir(folder, 0o700)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    stage_fd = os.open(staging, flags)
    try:
        tools_fd = os.open(tools, flags)
        try:
            inside, outside = os.stat(staging / "tree").st_ino, os.stat(named).st_ino
            rename_exchange(rename, stage_fd, "tree", tools_fd, named.name)
            # A call that ignores the exchange flag would not fail on empty folders but would on the real ones.
            if (os.stat(staging / "tree").st_ino, os.stat(named).st_ino) != (outside, inside):
                raise OSError(errno.ENOTSUP, "the folders were not exchanged")
        finally:
            os.close(tools_fd)
    finally:
        os.close(stage_fd)
        for folder in (staging, named):
            _drop_probe(folder)


class _Replacement:
    """The steps the placement writer runs for a replacement (preparation_tool_writer)."""

    def __init__(self, ctx, saved, check_stopped):
        self.ctx, self.saved, self.check_stopped = ctx, saved, check_stopped
        self.token = saved.record["installation_id"].removeprefix("installation-")
        self.exchanged = False

    def require_old_in_place(self, destination):
        require(same_folder(self.saved.record["target"], destination), "slot changed since confirmation")

    def staged(self, installation):
        """The verification data of the new tree, saved with the operation before the exchange, so a
        stop can be finished without the payload."""
        from preparation_slot_manifest import LIMIT, record_for_installation
        data = record_for_installation(installation)
        digest = self.saved.store.write_new_large(DATA, self.saved.record["removal_id"] + ".json", data, LIMIT)
        self.saved.save(data_sha256=digest)

    def exchange(self, rename, stage_fd, tools_fd, name):
        from preparation_publication import rename_exchange
        self.check_stopped()
        info = os.stat(name, dir_fd=tools_fd, follow_symlinks=False)
        target = self.saved.record["target"]
        # The device and inode only: staging takes a while and DroidDeck may rewrite files inside.
        require((info.st_dev, info.st_ino) == (target["device"], target["inode"]), "slot changed since confirmation")
        rename_exchange(rename, stage_fd, "tree", tools_fd, name)
        self.exchanged = True

    def set_aside(self, rename, tools_fd, staging_name):
        """The wrapper, with the old tree still one level down, under the name the record gives."""
        from preparation_publication import rename_noreplace
        os.fsync(tools_fd)  # Both renames durable before any record moves (design: lifecycle 8.3).
        stage_fd = os.open(staging_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=tools_fd)
        try:
            os.fsync(stage_fd)
        finally:
            os.close(stage_fd)
        rename_noreplace(rename, tools_fd, staging_name, tools_fd,
                         hidden_name(ASIDE, self.saved.record["removal_id"]))


def _complete_replacement(ctx, saved):
    """After the new tree is published and verified: retire the old records, make the saved data the
    slot data and end the operation."""
    from preparation_slot_manifest import LIMIT, save
    record = saved.record
    _fsync(_tools(ctx))
    _retire(saved.store, record)
    data = saved.store.read_large(DATA, record["removal_id"] + ".json", LIMIT)
    require(data is not None and data[1] == record.get("data_sha256"), "saved slot data changed")
    state = save(saved.store, record["name"], data[0])
    saved.save(status="done", **({} if state in ("created", "same") else {"reason": "slot-data-" + state}))
    return state


def _close_installation(store, installation_id, published, matches):
    """The replacement's placement record, rewritten from what the folders show (design: 8.3)."""
    from preparation_tool_writer import validate_installation_record
    name = installation_id + ".json"
    if store.record_hash(("installations",), name) is None:
        return None  # The writer never made it.
    record, digest = store.read_record("installations", name)
    if published and matches:
        values = {"status": "installed-tree-verified", "phase": "post-verified", "published": True}
    elif published:
        values = {"status": "needs-inspection", "phase": "published", "published": True}
    else:
        phase = record["phase"] if record["phase"] in ("planned", "staging", "tree-verified") else "tree-verified"
        values = {"status": "failed", "phase": phase, "published": False}
    updated = {**record, **values}
    validate_installation_record(updated, any_version=True)
    if updated != record:
        store.write_record("installations", name, updated, digest)
    return values["status"]


def _matches_saved(ctx, store, record):
    """Whether the folder under the slot name verifies against the data saved for the new tree."""
    from preparation_binding import registered_tool
    from preparation_payload import verify_fex_runtime_tree
    from preparation_slot_manifest import LIMIT, inventory_of
    from preparation_slot_manifest import validate as validate_data
    try:
        data = store.read_large(DATA, record["removal_id"] + ".json", LIMIT)
        require(data is not None and data[1] == record.get("data_sha256"), "saved slot data changed")
        saved = validate_data(data[0], record["name"])
        root = safe_path(_tools(ctx) / record["name"], ctx.steam)
        verify_fex_runtime_tree(root, inventory_of(saved), saved["overlays"])
        require(registered_tool(ctx.steam, record["name"])[0] == saved["tool_id"], "slot tool ID differs")
    except FAILURES:
        return False
    return True


# ---- continuing --------------------------------------------------------------------------------


def continue_removal(ctx, store, name, proc_root):
    """Continue one unfinished operation under the held locks (the table of design 8.3). Returns
    {"removal_id", "name", "operation", "status", ...}."""
    record, digest = store.read_record(RECORDS, name)
    validate(record)
    saved = _Saved(store, record, digest)
    tools = _tools(ctx)
    folder = tools / record["name"]

    def result(**extra):
        return {"removal_id": record["removal_id"], "name": record["name"], "operation": record["operation"],
                "status": record["status"], **extra}
    if record["operation"] == "replace":
        staging = tools / (STAGING + record["installation_id"].removeprefix("installation-"))
        aside = tools / hidden_name(ASIDE, record["removal_id"])
        inside = _inside(ctx, [folder, staging, aside])
        if inside:
            return result(waiting="registered-game-inside", inside=inside)
        store.claim()
        if same_folder(record["target"], folder):
            # Not exchanged: the old Proton is unchanged; the staging folder stays for the leftovers.
            _close_installation(store, record["installation_id"], False, False)
            saved.save(status="stopped", reason="not-exchanged")
            return result()
        if same_folder(record["target"], staging / "tree"):
            from preparation_publication import _rename_function, rename_noreplace
            _fsync(tools)
            _fsync(staging)
            fd = os.open(tools, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                rename_noreplace(_rename_function(), fd, staging.name, fd, aside.name)
                os.fsync(fd)
            finally:
                os.close(fd)
        elif os.path.lexists(aside):
            _fsync(aside)
        matches = _matches_saved(ctx, store, record)
        _close_installation(store, record["installation_id"], True, matches)
        if not matches:
            saved.save(status="stopped", reason="published-tree-differs")
            return result()
        _complete_replacement(ctx, saved)
        return result()
    hidden = tools / (hidden_name(REMOVING, record["removal_id"]) if record["operation"] == "delete"
                      else record["name"])
    inside = _inside(ctx, [hidden] + ([folder] if record["operation"] == "delete" else []))
    if inside:
        return result(waiting="registered-game-inside", inside=inside)
    store.claim()
    if record["operation"] == "delete":
        if not os.path.lexists(hidden):
            if os.path.lexists(folder):
                saved.save(status="stopped", reason="nothing-moved")
                return result()
            _retire(store, record)
            saved.save(status="done")
            return result()
        if not same_folder(record["target"], hidden):
            saved.save(status="stopped", reason="hidden-folder-differs")
            return result()
        _fsync(tools)
        _retire(store, record)
    elif not os.path.lexists(hidden):
        saved.save(status="done")
        return result()
    from preparation_processes import observe_slot_users
    if not observe_slot_users(hidden, proc_root)["clear"] and record["operation"] == "leftover":
        return result(waiting="in-use")
    _remove_hidden(saved, hidden)
    return result()


def pending_removals(ctx):
    """Names of the records 10 continues when it is opened (read-only)."""
    from preparation_store import PrivateStore
    if not os.path.lexists(ctx.management):
        return []
    with PrivateStore(ctx.management) as store:
        return [name for name, record in records(store) if record["status"] not in ENDED]


def finish_removals(ctx, proc_root):
    """Continue every unfinished operation; failures are reported and the others go on."""
    from preparation_binding import droiddeck_lock
    from preparation_store import PrivateStore
    found = []
    for name in pending_removals(ctx):
        record = {"removal_id": name.removesuffix(".json"), "name": name, "operation": None, "status": "running"}
        try:
            with PrivateStore(ctx.management) as store:
                record = store.read_record(RECORDS, name)[0]
                with store.locked(_lock_key(ctx, record["name"])), droiddeck_lock(ctx.settings):
                    found.append(continue_removal(ctx, store, name, proc_root))
        except FAILURES as error:
            found.append({**{key: record[key] for key in ("removal_id", "name", "operation", "status")},
                          "waiting": str(error) if isinstance(error, Invalid) else type(error).__name__})
    return found


# ---- the screen --------------------------------------------------------------------------------

WAITING_TEXT = {"registered-game-inside": "中に登録されたゲームの実行ファイルがあります",
                "in-use": "このフォルダーを使っているプロセスがあります"}
OUTCOME_TEXT = {"done": "完了しました", "stopped": "中止しました", "partial": "消しきれませんでした（次に開いたときに続けます）",
                "running": "途中です"}
STOPPED_TEXT = {"not-exchanged": "入れ替える前で止まっていたため中止しました（古いProtonはそのままです）",
                "nothing-moved": "何も移していなかったので中止しました",
                "hidden-folder-differs": "記録と違うフォルダーがあるため、触れずに中止しました",
                "published-tree-differs": "置き直したProtonの中身が違うため中止しました（置き直しはもう一度選べます）"}


def _earlier(ctx, stream, output, text, proc_root):
    import preparation_selection as selection
    from preparation_batch import confirm
    from preparation_store import shut_out
    if not pending_removals(ctx):
        return []
    if shut_out(ctx.management) is not None:
        selection.print_upgrade_note(ctx.management, output)
        if not confirm(stream, output, "途中で止まった整理の続きを行いますか？"):
            return []
    found = finish_removals(ctx, proc_root)
    for item in found:
        head = "前の整理（" + text(item["name"]) + "）: "
        if item.get("waiting"):
            extra = "（" + text("、".join(item["inside"])) + "）" if item.get("inside") else ""
            print(head + "続きを行えません（" + text(WAITING_TEXT.get(item["waiting"], item["waiting"])) + "）" + extra + "。",
                  file=output)
        else:
            reason = None
            with_store = _record_reason(ctx, item["removal_id"])
            if item["status"] == "stopped":
                reason = STOPPED_TEXT.get(with_store, with_store)
            print(head + (reason or OUTCOME_TEXT[item["status"]]) + "。", file=output)
            if item["status"] == "done":
                _manifest_note(with_store, output)
    return found


def _manifest_note(state_or_reason, output):
    """What the slot data of a finished replacement is, when it could not be saved as new (design: lifecycle 8.3)."""
    from preparation_static_placement import MANIFEST_TEXT
    state = (state_or_reason or "").removeprefix("slot-data-")
    if state not in ("", "created", "same") and state in MANIFEST_TEXT:
        print(MANIFEST_TEXT[state], file=output)


def _record_reason(ctx, removal_id):
    from preparation_store import PrivateStore
    with PrivateStore(ctx.management) as store:
        return store.read_record(RECORDS, removal_id + ".json")[0].get("reason")


def _replace(ctx, screen, bundle, judged):
    """The replacement of the bundle slot: one confirmation, then stage, exchange and complete."""
    import preparation_selection as selection
    from preparation_batch import _assigned_to_slots, place_automatically
    from preparation_processes import ProcessStopCheck, observe_slot_users
    from preparation_runtime_context import plan_runtime_environment
    from preparation_slot_manifest import placed_slots
    from preparation_slots import references
    from preparation_store import PrivateStore
    output, text = screen["output"], screen["text"]
    root = _tools(ctx) / bundle
    pin = folder_pin(root)
    found, unreadable = references(ctx.steam, ctx.settings, [bundle])
    assigned = sorted({item["app_id"] for item in found[bundle] if item["app_id"] is not None}, key=int)
    games = _games(ctx)
    placed = False
    if os.path.lexists(ctx.management):
        with PrivateStore(ctx.management) as store:
            placed = bundle in placed_slots(store)[0]
    runtime = plan_runtime_environment(ctx.runtime_root, ctx.config["runtime_reference"], ctx.environment)

    def stopped():
        for app in assigned:
            compatdata = safe_path(ctx.steam / "steamapps/compatdata" / app, ctx.steam)
            require(ProcessStopCheck(compatdata, screen["proc_root"]).check()["clear_in_view"],
                    "a game assigned to this slot or its Wine is running")
        require(observe_slot_users(root, screen["proc_root"])["clear"], "slot in use")
        require(not _inside(ctx, [root]), "registered game inside")

    print("置き直すProton: " + text(bundle), file=output)
    print("新しいProtonを展開して確かめてから、今のフォルダーと入れ替えます。今の中身は脇に残します（消すのは別の操作です）。",
          file=output)
    if not placed:
        print("今のフォルダーには、ツールが置いた記録がありません。", file=output)
    if assigned:
        print("このProtonに割り当てているゲーム: " +
              text("、".join(games[app]["title"] if app in games else "ID " + app for app in assigned)), file=output)
    if unreadable:
        print("読めない設定ファイル: " + text("、".join(unreadable)), file=output)
    print("操作が終わるまで、ゲームを起動しないでください。", file=output)
    selection.print_drift(runtime.drift, output)
    selection.print_upgrade_note(ctx.management, output)
    if not screen["confirm"]("置き直しますか？"):
        return None
    stopped()
    screen["report"].update(runtime_drift=list(runtime.drift), replaced=bundle)
    holder = {}

    def replacer(store):
        require_finished(store, bundle)
        require(folder_pin(root) == pin, "slot changed since confirmation")
        stopped()
        store.claim()
        probe_exchange(_tools(ctx))
        installations, manifest = _targets(store, bundle)
        record = _new_record("replace", bundle, pin, installations=installations, manifest=manifest,
                             installation_id="installation-" + secrets.token_hex(16))
        saved = _Saved(store, record)
        saved.save()
        holder.update(saved=saved)
        return _Replacement(ctx, saved, stopped)

    placement = place_automatically(ctx, _assigned_to_slots(ctx), runtime, replacer=replacer)
    screen["report"]["placement"] = placement
    saved = holder["saved"]
    with PrivateStore(ctx.management) as store, store.locked(_lock_key(ctx, bundle)):
        record, digest = store.read_record(RECORDS, saved.record["removal_id"] + ".json")
        state = _complete_replacement(ctx, _Saved(store, record, digest))
    return {"status": "done", "slot_manifest": state, "removal_id": saved.record["removal_id"]}


def interactive_cleanup(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                        steam=None, settings=None, home=None, runtime_root=Path("/"), proc_root=None):
    """recovery.sh 10."""
    import sys

    import preparation_selection as selection
    from preparation_batch import Context, confirm
    from preparation_binding import droiddeck_lock
    from preparation_dependency_install import describe_error
    from preparation_proton_update import bundle_directory
    from preparation_slots import listed_folders
    from preparation_status import _print_slots
    from preparation_store import PrivateStore

    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    home = safe_path(home if home is not None else Path.home())
    ctx = Context(directory, renderer, config, input_stream=stream, output_stream=output,
                  environment=os.environ if environment is None else environment,
                  steam=steam if steam is not None else home / ".local/share/Steam",
                  settings=settings if settings is not None else home / ".local/share/droiddeck-compat", home=home,
                  runtime_root=runtime_root)
    proc_root = Path("/proc") if proc_root is None else proc_root
    text = selection._text
    protected, stage, started = [ctx.steam, ctx.settings], "cleanup-list", False
    report = {"mode": MODE, "tool_version": VERSION, "preparation_complete": False}

    def save():
        try:
            saved, _ = selection.save_selection_result(ctx.directory, ctx.home, report, protected)
        except (OSError, ValueError):
            print("結果JSONを保存できませんでした。", file=output)
            return 1, None
        print("結果を保存しました: " + text(str(saved)), file=output)
        return 2, str(saved)

    def closed(message):
        print(message, file=output)
        if not report.get("earlier"):
            return 0, None
        report["status"] = "earlier-only"
        return save()

    def choose(count):
        answer = stream.readline(32).strip()
        if not answer.isascii() or not answer.isdecimal() or not 1 <= int(answer) <= count:
            return None
        return int(answer) - 1

    try:
        selection.validate_selection_config(config)
        protected.extend(Path(game["exe"]).parent for game in _games(ctx).values())
        earlier = _earlier(ctx, stream, output, text, proc_root)
        if earlier:
            report["earlier"] = earlier
        bundle = bundle_directory(config)
        judged = _bundle_judgement(ctx)
        from preparation_status import _expected_manifest
        _print_slots(report, ctx.management, ctx.steam, ctx.settings, bundle, judged["slot"] == "verified",
                     _expected_manifest(judged.pop("inventory", None), judged.pop("customization", None)), output, text)
        judged.pop("runtime_plan", None)
        report["bundle_slot"] = judged
        directories = listed_folders(ctx.steam)
        removable, refused, left = [], {}, []
        if os.path.lexists(ctx.management):
            with PrivateStore(ctx.management) as store:
                for name in directories:
                    reason = delete_refusal(ctx, store, name, bundle, judged, proc_root)
                    if reason is None:
                        removable.append((name, folder_pin(_tools(ctx) / name)))
                    else:
                        refused[name] = {"reason": reason[0], "details": reason[1]}
                left = leftovers(ctx, store)
                waiting = unfinished_names(store)
        else:
            refused = {name: {"reason": "not-placed-by-this-tool", "details": []} for name in directories}
            waiting = set()
        replaceable = (bundle in directories and bundle not in waiting and judged.get("payload") == "verified" and
                       judged.get("runtime") == "verified" and judged["slot"] not in ("verified", "absent"))
        report.update(refused=refused, removable=[name for name, _ in removable],
                      leftovers=[name for name, _ in left], replaceable=replaceable)
        print(file=output)
        for name, item in refused.items():
            details = "（" + text("、".join(item["details"])) + "）" if item["details"] else ""
            print("消せないProton: " + text(name) + ": " + REFUSED_TEXT[item["reason"]] + details, file=output)
        operations = [label for label, offered in (("delete", removable), ("replace", replaceable), ("leftover", left))
                      if offered]
        if not operations:
            return closed("整理できるものはありません。")
        labels = {"delete": "使われていない準備用Protonを消す", "replace": "中身が合わないこのバンドルのProtonを置き直す",
                  "leftover": "残ったフォルダーを消す"}
        for number, operation in enumerate(operations, 1):
            print(f"{number}. " + labels[operation], file=output)
        print("操作の番号（qで取消）: ", end="", file=output, flush=True)
        index = choose(len(operations))
        if index is None:
            return closed("取り消しました。")
        operation = operations[index]
        report["operation"] = operation
        stage = "cleanup-" + operation
        if operation == "delete":
            for number, (name, _) in enumerate(removable, 1):
                print(f"{number}. " + text(name), file=output)
            print("消すProtonの番号（qで取消）: ", end="", file=output, flush=True)
            index = choose(len(removable))
            if index is None:
                return closed("取り消しました。")
            name, pin = removable[index]
            print("消すと、ツールでこのProtonへ戻せなくなります。", file=output)
            print("操作が終わるまで、ゲームを起動しないでください。", file=output)
            selection.print_upgrade_note(ctx.management, output)
            if not confirm(stream, output, text(name) + " を消しますか？"):
                return closed("取り消しました。")
            started = True
            selection._private_report_directory(ctx.home, protected)
            with PrivateStore(ctx.management) as store, store.locked(_lock_key(ctx, name)), \
                    droiddeck_lock(ctx.settings):
                record = delete_slot(ctx, store, name, pin, bundle, judged, proc_root)
            report.update(status=record["status"], removal=record)
            print(OUTCOME_TEXT[record["status"]] + "。", file=output)
        elif operation == "replace":
            screen = {"output": output, "text": text, "proc_root": proc_root, "report": report,
                      "confirm": lambda question: confirm(stream, output, question)}
            started = True
            result = _replace(ctx, screen, bundle, judged)
            if result is None:
                return closed("取り消しました。")
            report.update(result)
            print("置き直しました。status.sh で確かめてください。", file=output)
            _manifest_note(result.get("slot_manifest"), output)
        else:
            for name, _ in left:
                print("  " + text(str(_tools(ctx) / name)), file=output)
            selection.print_upgrade_note(ctx.management, output)
            if not confirm(stream, output, "これらのフォルダーを消しますか？"):
                return closed("取り消しました。")
            started = True
            selection._private_report_directory(ctx.home, protected)
            removed = []
            for name, pin in left:
                with PrivateStore(ctx.management) as store, store.locked(_lock_key(ctx, name)), \
                        droiddeck_lock(ctx.settings):
                    removed.append(remove_leftover(ctx, store, name, pin, proc_root))
            report.update(status="done" if all(item["status"] == "done" for item in removed) else "partial",
                          removed=removed)
            for item in removed:
                print(text(item["name"]) + ": " + OUTCOME_TEXT[item["status"]] + "。", file=output)
    except FAILURES as error:
        report.update(status="stopped", stage=stage, **describe_error(error, stage))
        if hasattr(error, "skipped_candidates"):
            report.update(skipped_candidates=error.skipped_candidates, excluded_candidates=error.excluded)
        print("検査停止: " + text(report["check"]) + " / " + text(str(report["reason"] or report["error_class"])),
              file=output)
        if started:
            print("途中で止まった場合は、もう一度 recovery.sh の10を開くと続きを行います。", file=output)
    return save()
