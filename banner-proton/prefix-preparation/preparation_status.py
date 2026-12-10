"""Operational entry 2: the state of each game this tool prepared, read-only.

No locks (neither the private store locks nor the DroidDeck settings lock), no store
creation, no Wine, no SdProxy stop offer; only the result JSON is written, by the usual
rule for results. The next step comes from the evaluation menu 1 uses before it writes
(``evaluate_resume``), so the two cannot disagree. A problem of one game is shown and the
next game follows (design: operational entry 6).
"""

import os
from dataclasses import dataclass, field
from pathlib import Path

from preparation_binding import (
    FILES,
    STEAM_PATH,
    _choice,
    _games_document,
    _json,
    _raw,
    plan_binding,
    registered_tool,
)
from preparation_common import (
    MAX_JSON,
    VERSION,
    Invalid,
    input_change,
    require,
    safe_path,
)
from preparation_dependency_install import describe_error
from preparation_game_prefix import RECORDS, validate_game_config
from preparation_one_pass import UNCLEAR, _game_records, action_text, evaluate_resume
from preparation_processes import ProcessStopCheck
from preparation_store import PrivateStore, decode
from preparation_vdf import Document

MODE = "game-status-result"
SCOPE = "read-only-game-status"
FILE_NAMES = {"games": "games.json", "config": "config.vdf", "state": "state.json"}


def _current(steam, settings, key):
    """The current assignment items of one registration in the three files (None when absent)."""
    raw = _raw(safe_path(steam / "config/config.vdf", steam))
    require(raw is not None, "existing config required")
    node = Document(raw, value_limit=MAX_JSON).node(STEAM_PATH).value
    require(type(node) is dict, "invalid Steam block")
    mapping = node.get("CompatToolMapping")
    entry = mapping.value.get(key) if mapping is not None and type(mapping.value) is dict else None
    name = entry.value.get("name") if entry is not None and type(entry.value) is dict else None
    games = _games_document(_raw(safe_path(settings / "games.json", settings)))["games"].get(key)
    state = _json(_raw(safe_path(settings / "state.json", settings)), {})
    applied = state.get("games_applied")
    applied = applied.get(key) if type(applied) is dict else None
    _choice(applied)  # a malformed entry stops this game, not the whole check
    return {"config": None if name is None else str(name.value), "games": games, "state": applied}


def _tool_id(steam, directory):
    """The tool ID declared by an installed custom tool directory, or None when it cannot be read."""
    try:
        root = safe_path(steam / "compatibilitytools.d" / directory, steam)
        tools = Document(_raw(root / "compatibilitytool.vdf")).node(("compatibilitytools", "compat_tools")).value
        return next(iter(tools)) if type(tools) is dict and len(tools) == 1 else None
    except (OSError, ValueError, TypeError, KeyError, StopIteration):
        return None


def assignment(steam, settings, key, slot):
    """Classify the assignment from the three files (design 6.3).

    ``slot`` is this bundle's preparation slot directory when it is placed and verified. The
    comparison with the slot is the one menu 1 makes (``plan_binding`` before/after, which
    covers ``state.json``); the current tool name comes from ``config.vdf``.
    """
    current = _current(steam, settings, key)
    result = {"current_tool": current["config"], "games_dir": (current["games"] or {}).get("dir"),
              "applied_dir": (current["state"] or {}).get("dir")}
    if slot is not None:
        plan = plan_binding(steam, settings, key, slot)
        from preparation_proton_update import bound_files
        meaning = bound_files(plan.before, key, slot, plan.tool)
        bound = [name for name in FILES if plan.before[name] == plan.after[name] or name in meaning]
        if len(bound) == len(FILES):
            return {**result, "kind": "this-slot"}
        if bound:
            return {**result, "kind": "partial", "differing_files": [FILE_NAMES[name] for name in FILES if name not in bound]}
        if slot in (result["games_dir"], result["applied_dir"]) or current["config"] == plan.tool:
            return {**result, "kind": "partial", "differing_files": [FILE_NAMES[name] for name in FILES]}
    if current["config"] is None and current["games"] is None and current["state"] is None:
        return {**result, "kind": "none"}
    consistent = (current["config"] is not None and current["games"] is not None and current["state"] == current["games"]
                  and (current["games"].get("valve") or _tool_id(steam, current["games"]["dir"]) in (None, current["config"])))
    if consistent:
        return {**result, "kind": "other"}
    return {**result, "kind": "other-disagreeing", "differing_files": [
        FILE_NAMES[name] for name, value in current.items() if value is None] or ["games.json", "config.vdf", "state.json"]}


ASSIGNMENT_TEXT = {"this-slot": "このバンドルの準備用Proton", "none": "なし"}


def _assignment_text(found, text):
    if found["kind"] in ASSIGNMENT_TEXT:
        return ASSIGNMENT_TEXT[found["kind"]]
    if found["kind"] == "other":
        return "別のProton（" + text(found["current_tool"]) + "）"
    files = "・".join(found["differing_files"])
    if found["kind"] == "partial":
        return "一部だけ（このバンドルの準備用Protonと食い違うファイル: " + files + "）"
    return "別のProtonへの割り当てが3つのファイルで食い違っています（" + files + "。今の名前: " + text(str(found["current_tool"])) + "）"


def _slot(result, config, directory, renderer, steam, environment, runtime_root, collect=False):
    """Global check, once: the payload in the asset folder, the runtime, and the placed slot (design 6.2).

    ``result`` is filled as each part is verified, so a later failure (runtime, slot tree)
    keeps the verified payload and the slot directory.
    """
    from preparation_customization import plan_customizations
    from preparation_payload import verify_fex_runtime_tree
    from preparation_recheck import _require_live, read_payload_inventory
    from preparation_runtime_context import plan_runtime_environment, require_templates
    inventory = read_payload_inventory(config, directory)
    result.update(payload="verified", inventory=inventory)
    runtime = plan_runtime_environment(runtime_root, config["runtime_reference"], environment)
    _require_live(runtime)
    require_templates(runtime)  # DroidDeck's helper too: its failure is not the placed slot's.
    result["runtime"] = "verified"  # A later failure is the placed slot, not DroidDeck's runtime (1.0.0).
    result["runtime_plan"] = runtime  # Popped by callers: the batch confirmation pins it (design: lifecycle 3.4).
    result["runtime_drift"] = list(runtime.drift)
    payload = config["payload"]
    custom = plan_customizations(inventory, payload["archive"], payload["mode"], runtime_root / "usr/local/bin/steam-compatibility",
                                 renderer, label=runtime.label, umask=int(runtime.umask, 8), tool_slot="preparation")
    result["directory"] = custom.directory
    result["customization"] = custom  # Popped by callers; the batch run saves the slot data with it (0.31.0).
    tool = safe_path(steam / "compatibilitytools.d" / custom.directory, steam)
    if not os.path.lexists(tool):
        result["slot"] = "absent"
        return
    checked = verify_fex_runtime_tree(tool, inventory, custom.overlays, collect=collect)
    registered_tool(steam, custom.directory)
    result["slot"] = "verified"
    # Files accepted as DroidDeck's hook's rewrite (1.4.3): shown, so a match tells which form was there.
    result["hook_rewritten"] = list(checked.get("hook_rewritten", []))


MOVE_TEXT = {
    # Design: Proton update 4.9, the same wording as the first screen.
    "move": "prepare.sh で、{source} からこのバンドルの準備用Protonへ移します。",
    "align": "prepare.sh で、DroidDeckの画面で選んだ内容にほかの2つのファイルをそろえます（今: {source}）。",
    "returned-from-this-slot": "別の準備用Proton（{source}）へ戻してあります。もう一度移すときはrecovery.sh の2を使ってください。",
    "not-superseded-by-this-bundle": "このバンドルが置き換える版ではありません（今: {source}）。移すときはrecovery.sh の2を使ってください。",
    "binding-note-missing": "割り当ての補足の記録が欠けています（今: {source}）。移すときはrecovery.sh の2を使ってください。",
    "screen-chose-another-proton": "DroidDeckの画面で別のProton（{source}）を選択中です。ツールは書きません。",
}


def _interrupted_revert(context, key):
    """A revert that stopped after its note and before its binding record (design 4.7, 4.9), or None."""
    from preparation_proton_update import CACHES, history
    management = context["management"]
    if not os.path.lexists(management):
        return None
    try:
        with PrivateStore(management) as store:
            items, orphans = history(store, key)
            moved_now = {}
            for record in orphans + [item["note"] for item in items if item["note"] is not None]:
                try:
                    with store.directory((CACHES, record["binding_id"])) as fd:
                        moved_now[record["binding_id"]] = len(store._names(fd))
                except FileNotFoundError:
                    moved_now[record["binding_id"]] = 0
    except (OSError, ValueError, TypeError, KeyError):
        return None
    # A later completed binding (a revert run again, a move) supersedes the interrupted one.
    latest = max((item["note"]["created_ns"] for item in items
                  if item["note_state"] == "valid" and item["status"] == "binding-verified"), default=0)
    # Notes without a binding record, and notes whose binding did not complete (its first write failed).
    unfinished = orphans + [item["note"] for item in items
                            if item["note"] is not None and item["status"] in ("binding-failed", "binding-running")]
    for record in sorted(unfinished, key=lambda value: value["created_ns"], reverse=True):
        move = record.get("cache_move")
        if record["note_kind"] in ("revert", "repair") and move and record["created_ns"] > latest:
            binding = next((item for item in items if item["binding_id"] == record["binding_id"]), None)
            # Settings are unchanged only without a binding record, or when it failed before its first replacement;
            # a running record may have replaced a file just before it stopped.
            unchanged = binding is None or (binding["status"] == "binding-failed" and not binding["completed_files"])
            return {"binding_id": record["binding_id"], "kind": record["note_kind"],
                    # The folder too: a rename may have finished just before the note was updated.
                    "moved": max(len(move["moved"]), moved_now.get(record["binding_id"], 0)),
                    "planned": len(move["planned"]), "destination": move["destination"],
                    "settings": "unchanged" if unchanged else "may-be-partial",
                    "binding_status": None if binding is None else binding["status"],
                    "backup": os.path.isdir(Path(management) / "backups" / record["binding_id"]) and
                    not os.path.islink(Path(management) / "backups" / record["binding_id"]),
                    "completed_files": [] if binding is None else list(binding["completed_files"])}
    return None


def _move_view(context, key, bundle):
    """How the move decision sees a game not assigned to this bundle slot (read-only), or None."""
    from preparation_proton_update import classify, current_files, history, placed_roots
    management = context["management"]
    if not os.path.lexists(management):
        return None
    try:
        with PrivateStore(management) as store:
            items, _ = history(store, key)
            roots, placed = placed_roots(store, context["steam"], bundle)
        decision = classify(current_files(context["steam"], context["settings"]), key, bundle, placed, context["steam"],
                            tuple(context["config"].get("supersedes", ())), items)
        return {**decision, "roots": [str(root) for root in roots]}
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _binding_verified(context, key):
    """Whether this tool's binding of the game completed once (read-only; unreadable counts as no)."""
    from preparation_proton_update import history
    try:
        with PrivateStore(context["management"]) as store:
            items, _ = history(store, key)
    except (OSError, ValueError, TypeError, KeyError):
        return False
    return any(item["status"] == "binding-verified" for item in items)


VC_STATE_TEXT = {"releasing": "外している途中で止まりました", "absent": "なし（外すものはありませんでした）",
                 "absent-after-release": "外し終えています（前回の続き）", "released": "外しました",
                 "kept-vc-present": "VC++の実体があるため外していません",
                 "template-original": "なし（ひな形のもとの値のまま。外すものはありません）", "failed": "外せませんでした"}


def _describe_steps(steps):
    for step in steps:
        if step["step"] == "binding-plan":
            return [{"dependency_id": item["dependency_id"], "state": item["state"]} for item in step["plan"]["dependencies"]]
    return None


def _dependency_line(output, text, dependencies):
    print("  依存: " + ("、".join(text(item["dependency_id"] + " / " + item["state"]) for item in dependencies)
                       or "なし"), file=output)


# ---- the parts that do not depend on the bundle Proton (design: lifecycle 4.1) -------------

# Every directory of the private store this version reads, with how one record of it is read.
def _record_readers():
    from preparation_binding import validate_binding_record
    from preparation_dependency_install import validate_install_record
    from preparation_game_prefix import ID_PREFIX
    from preparation_game_prefix import SCOPE as GAME_SCOPE
    from preparation_identity import validate as validate_identity
    from preparation_installer_log import validate_record as validate_log_record
    from preparation_prefix_dll import validate_prefix_dll_record
    from preparation_proton_update import validate_note
    from preparation_slot_removal import validate as validate_removal
    from preparation_tool_writer import validate_installation_record
    from preparation_trial import validate_trial_record

    def keyed(*names):
        def check(record):
            require(type(record) is dict and all(type(record.get(name)) is str for name in names), "invalid record")
        return check
    return {"game-prefixes": lambda record: validate_trial_record(record, GAME_SCOPE, ID_PREFIX),
            "bindings": lambda record: validate_binding_record(record, any_version=True),
            "binding-notes": validate_note,
            "installations": lambda record: validate_installation_record(record, any_version=True),
            "dependency-installs": validate_install_record,
            "prefix-dlls": validate_prefix_dll_record,
            "installer-logs": validate_log_record,
            "game-identities": validate_identity,
            "batch-runs": keyed("run_id", "status"),
            "redos": keyed("redo_id", "app_id"),
            "slot-removals": validate_removal}


# Written only by 1.0.0 and earlier; this version counts them and does not read them.
OLD_DIRECTORIES = ("runs", "launches", "trials", "rechecks")
HIDDEN = ".prefix-preparation-"
RECORD_FAILURES = (OSError, ValueError, TypeError, KeyError, UnicodeError, AttributeError)


def _count(path):
    try:
        with os.scandir(path) as entries:
            return sum(1 for _ in entries)
    except FileNotFoundError:
        return 0


def unfinished_slot_removals(management):
    """Slot names with a removal or replacement of recovery.sh 10 that has not ended (read-only)."""
    from preparation_slot_removal import unfinished_names
    if not os.path.lexists(management):
        return []
    with PrivateStore(management) as store:
        return sorted(unfinished_names(store))


def unfinished_redos(management):
    """Registration IDs whose redo (recovery.sh 7) stopped part way (read-only)."""
    from preparation_redo import _redo_records, _unfinished
    if not os.path.lexists(management):
        return []
    with PrivateStore(management) as store:
        return sorted({record["app_id"] for _, record in _redo_records(store) if _unfinished(record)}, key=int)


def store_findings(management, steam):
    """Unreadable records, unfinished assets, leftover hidden folders and records of old versions
    (read-only; one failure never stops the others)."""
    from preparation_slot_manifest import DIRECTORY as MANIFESTS
    from preparation_slot_manifest import LIMIT, record_name, validate
    found = {"unreadable": [], "incomplete_assets": [], "hidden_folders": [], "old_records": 0}
    for base in (steam / "steamapps/compatdata", steam / "compatibilitytools.d"):
        try:
            with os.scandir(safe_path(base, steam)) as entries:
                found["hidden_folders"].extend(sorted(str(base / entry.name) for entry in entries
                                                      if entry.name.startswith(HIDDEN)))
        except FileNotFoundError:
            pass
        except RECORD_FAILURES:
            found["unreadable"].append(str(base))
    for old in (*(management / name for name in OLD_DIRECTORIES), management.parent / "probe-store"):
        try:
            found["old_records"] += _count(old)
        except OSError:
            found["unreadable"].append(old.name)
    if not os.path.lexists(management):
        return found
    try:
        store = PrivateStore(management)
    except RECORD_FAILURES:
        found["unreadable"].append("store.json")
        return found
    with store:
        def names_of(parts):
            try:
                with store.directory(parts) as fd:
                    return sorted(store._names(fd))
            except FileNotFoundError:
                return []
            except RECORD_FAILURES:
                found["unreadable"].append("/".join(parts))
                return []
        for directory, check in _record_readers().items():
            for name in names_of((directory,)):
                if name.startswith("tmp-"):
                    continue
                try:
                    check(store.read_record(directory, name)[0])
                except RECORD_FAILURES:
                    found["unreadable"].append(directory + "/" + name)
        for name in names_of((MANIFESTS,)):
            if name.startswith("tmp-"):
                continue
            try:
                record = store.read_large(MANIFESTS, name, LIMIT)[0]
                require(name == record_name(validate(record, record.get("directory"))["directory"]), "other name")
            except RECORD_FAILURES:
                found["unreadable"].append(MANIFESTS + "/" + name)
        for name in names_of(("assets",)):
            try:
                with store.directory(("assets", name)) as fd:
                    receipt = store._read(fd, "receipt.json", missing=True)
                if receipt is None:
                    found["incomplete_assets"].append(name)
                else:
                    require(type(decode(receipt)) is dict, "invalid receipt")
            except RECORD_FAILURES:
                found["unreadable"].append("assets/" + name)
    return found


INSTALL_TEXT = {"recorded": "あり", "unfinished": "途中", "none": "なし", "unreadable": "確かめられない"}
MANIFEST_STATE_TEXT = {"usable": "使える", "mismatch": "違う", "broken": "読めない", "rules-differ": "決まりが違う",
                       "missing": "なし", "unreadable": "確かめられない"}


def slot_views(management, steam, settings, bundle, bundle_verified, expected):
    """Every preparation slot folder: its records, whether its contents still match them, and what
    refers to it. ``expected`` is the bundle slot's verification data when the payload was read."""
    from preparation_payload import verify_fex_runtime_tree
    from preparation_slot_manifest import inventory_of, usable
    from preparation_slot_manifest import state as manifest_state
    from preparation_slots import installation_states, listed_folders, references
    directories = listed_folders(steam)
    found, unreadable = references(steam, settings, directories)
    views = []
    for directory in directories:
        view = {"directory": directory, "bundle": directory == bundle, "installation": "none",
                "manifest": "missing", "contents": "unknown", "references": found[directory]}
        record = None
        if os.path.lexists(management):
            try:
                with PrivateStore(management) as store:
                    states, broken = installation_states(store)
                    view["installation"] = states.get(directory, "unreadable" if broken else "none")
                    state, record = manifest_state(store, directory, expected if view["bundle"] else None)
                view["manifest"] = state if state != "same" else "usable" if usable(record) else "rules-differ"
            except RECORD_FAILURES:
                view.update(installation="unreadable", manifest="unreadable")
        if view["bundle"] and bundle_verified and view["manifest"] == "usable":
            view["contents"] = "match"  # Verified against this bundle's payload, which the data describes.
        elif view["manifest"] == "usable":
            stage = "status-slot-contents"
            try:
                root = safe_path(steam / "compatibilitytools.d" / directory, steam)
                checked = verify_fex_runtime_tree(root, inventory_of(record), record["overlays"], collect=True)
                registered_tool(steam, directory)
                view["contents"] = "match"
                view["hook_rewritten"] = list(checked.get("hook_rewritten", []))
            except (OSError, ValueError, TypeError, KeyError) as error:
                view["contents"] = "unknown" if isinstance(error, OSError) else "differs"
                view["contents_error"] = describe_error(error, stage)
        views.append(view)
    return views, unreadable


def _reference_text(view, unreadable, text):
    if not view["references"]:
        return "読めないファイルがあり、調べきれません" if unreadable else "なし"
    by_app = {}
    for item in view["references"]:
        by_app.setdefault(item["app_id"], []).append(item["file"])
    parts = [("ゲーム以外の設定" if app is None else "ID " + text(app)) + "（" + "、".join(files) + "）"
             for app, files in sorted(by_app.items(), key=lambda pair: (pair[0] is None, str(pair[0])))]
    return "、".join(parts) + ("（読めないファイルがあります）" if unreadable else "")


def _print_runtime(report, config, runtime_root, environment, output, text):
    """Differences from the bundle's reference and an unmet required item (design: lifecycle 4.1)."""
    from preparation_runtime import inspect_runtime
    from preparation_runtime_context import differences, write_check
    from preparation_selection import drift_text
    entry = report["runtime"] = {"drift": None, "unmet": None}
    try:
        reference = config["runtime_reference"]
        entry["drift"] = list(differences(reference, inspect_runtime(runtime_root, environment)))
        _, error = write_check(runtime_root, reference, environment)
    except RECORD_FAILURES as failure:
        error = failure
    if error is not None:
        entry["unmet"] = describe_error(error, "status-runtime")
    if entry["drift"]:
        print("DroidDeckの中の環境で、このツールを作ったときと違うもの（書き込む操作では確認します）:", file=output)
        for item in entry["drift"]:
            print("  違い: " + drift_text(item), file=output)
    elif entry["drift"] is not None and error is None:
        print("DroidDeckの中の環境は、このツールを作ったときと同じです。", file=output)
    if error is not None:
        print("書き込む操作に必須の項目が満たされていません（" +
              text(str(entry["unmet"]["reason"] or entry["unmet"]["error_class"])) +
              "）。diagnose.sh を実行して、その結果を置いてください。", file=output)


def _difference_counts(detail):
    """The counts of a tree comparison that listed every difference (1.4.3), or "" for one difference."""
    if "differing_objects" not in detail:
        return ""
    # Every differing object is in the result JSON (tree_diagnostic.more).
    return ("。違うもの全部で" + str(detail["differing_objects"]) + "件・ないもの" + str(detail.get("missing_objects", 0)) + "件" +
            ("・中を見ていないフォルダー" + str(detail["directories_not_entered"]) + "件" if detail.get("directories_not_entered") else "") +
            "（結果のJSONに一覧）")


def _print_hook_rewritten(names, output, text, indent=""):
    """The files the check accepted as DroidDeck's hook's rewrite (1.4.3, ``HOOK_REWRITES``)."""
    if names:
        print(indent + "  DroidDeckのフックが書き換えた形で一致: " + text("、".join(names)), file=output)


def _print_slots(report, management, steam, settings, bundle, bundle_verified, expected, output, text):
    try:
        views, unreadable = slot_views(management, steam, settings, bundle, bundle_verified, expected)
    except RECORD_FAILURES as error:
        report["slots_error"] = describe_error(error, "status-slots")
        print("置いてある準備用Protonの一覧を作れません（" + text(type(error).__name__) + "）。", file=output)
        return
    report.update(slots=views, unreadable_settings=unreadable)
    print(file=output)
    print("置いてある準備用Proton" + ("" if views else ": なし"), file=output)
    for view in views:
        print("- " + text(view["directory"]) + ("（このバンドル）" if view["bundle"] else ""), file=output)
        contents = {"match": "照合データと一致", "unknown": "確かめられない"}.get(view["contents"])
        if view["contents"] == "differs":
            error = view["contents_error"]
            detail = error.get("tree_diagnostic") or {}
            why = " ".join(str(item) for item in (detail.get("check"), detail.get("relative_path")) if item) or \
                str(error.get("reason") or error.get("error_class"))
            why += _difference_counts(detail)
            contents = "違う（" + text(why) + "）"
        print("  置いた記録: " + INSTALL_TEXT[view["installation"]] + " / 照合データ: " +
              MANIFEST_STATE_TEXT[view["manifest"]] + " / 中身: " + contents, file=output)
        _print_hook_rewritten(view.get("hook_rewritten"), output, text, indent="  ")
        print("  参照: " + _reference_text(view, unreadable, text), file=output)
    if unreadable:
        print("読めない設定ファイル: " + text("、".join(unreadable)), file=output)


def _print_findings(report, management, steam, output, text):
    try:
        found = store_findings(management, steam)
    except RECORD_FAILURES as error:
        report["records_error"] = describe_error(error, "status-records")
        print("記録を調べられません（" + text(type(error).__name__) + "）。", file=output)
        return
    report["records"] = found
    try:
        waiting = unfinished_redos(management)
    except RECORD_FAILURES:
        waiting = []  # The unreadable records are named below.
    try:
        removals = unfinished_slot_removals(management)
    except RECORD_FAILURES:
        removals = []
    if removals:
        report["unfinished_slot_removals"] = removals
        print(file=output)
        print("整理が途中で止まっている準備用Proton: " + text("、".join(removals)) +
              "（recovery.sh の10を開いて、続きを終わらせてください）", file=output)
    if waiting:
        report["unfinished_redos"] = waiting
        print(file=output)
        print("やり直しが途中で止まっているID: " + text("、".join(waiting)) +
              "（recovery.sh の7を開いて、続きを終わらせてください）", file=output)
    print(file=output)
    if not any(found.values()):
        print("読めない記録、書きかけの資材、残っている隠しフォルダーはありません。", file=output)
    for key, label in (("unreadable", "読めない記録"), ("incomplete_assets", "書きかけの資材"),
                       ("hidden_folders", "残っている隠しフォルダー")):
        if found[key]:
            print(label + f"（{len(found[key])}件）:", file=output)
            for name in found[key]:
                print("  " + text(name), file=output)
    if found["old_records"]:
        print(f"古い版の記録: {found['old_records']}件（このツールは読みません）", file=output)


def interactive_status(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                       steam=None, settings=None, home=None, runtime_root=Path("/"), recipe=None, silent_launch=None):
    import sys

    import preparation_selection as selection

    # Looked up at call time, as menu 1 does, so both use the same recipe.
    from preparation_softdenchi_recipe import softdenchi_recipe, validate_recipe

    output = sys.stdout if output_stream is None else output_stream
    environment = os.environ if environment is None else environment
    home = safe_path(home if home is not None else Path.home())
    steam = safe_path(steam if steam is not None else home / ".local/share/Steam")
    settings = safe_path(settings if settings is not None else home / ".local/share/droiddeck-compat")
    directory = safe_path(directory)
    management = home / ".local/state/droiddeck-prefix-preparation/tool-store"
    text = selection._text
    protected = [steam, settings]
    report = {"mode": MODE, "scope": SCOPE, "tool_version": VERSION, "games": [], "writes_other_than_result": False,
              "locks_taken": False, "wine_executed": False}
    stage = "status-config"
    print("ゲームの状態を確認します（何も変更しません。ロックも取りません）。", file=output, flush=True)
    try:
        softdenchi = softdenchi_recipe() if recipe is None else validate_recipe(recipe)
        selection.validate_selection_config(config)
        require(config.get("initialization_trial") is True and "placement_review" in config and
                "game_preparation" in config and "dependency_installation" in config, "one-pass preparation not enabled")
        profiles, recipes = validate_game_config(config.get("game_preparation"))
        stage = "status-runtime"
        _print_run_mode(report, environment, output)
        _print_runtime(report, config, runtime_root, environment, output, text)
        inventory, custom = None, None
        slot = {"payload": "unverified", "slot": "unverified", "directory": None}
        stage = "status-payload-and-slot"
        print("配布物・runtime・準備用Protonを照合しています。", file=output, flush=True)
        try:
            # Only status.sh lists every difference (Codex review of 1.4.3, low 1).
            _slot(slot, config, directory, renderer, steam, environment, runtime_root, collect=True)
        except (OSError, ValueError, TypeError, KeyError) as error:
            slot["error"] = describe_error(error, stage)
        inventory = slot.pop("inventory", None)
        custom = slot.pop("customization", None)
        slot.pop("runtime_plan", None)
        report["global"] = slot
        _print_bundle_slot(slot, output, text)
        from preparation_proton_update import bundle_directory
        stage = "status-slots"
        _print_slots(report, management, steam, settings, slot["directory"] or bundle_directory(config),
                     slot["slot"] == "verified", _expected_manifest(inventory, custom), output, text)
        _print_findings(report, management, steam, output, text)
        # An unreadable registration list stops neither the lists above nor the recorded IDs below.
        stage = "status-registrations"
        try:
            source, _, games = selection.registration_catalog(environment)
            protected.extend(Path(game["exe"]).parent for game in games.values())
        except RECORD_FAILURES as error:
            source, games = None, None
            report["registrations_error"] = describe_error(error, stage)
        stage = "status-records"
        records, unreadable = _game_records(management) if os.path.lexists(management) else ([], 0)
        report["unreadable_game_prefix_records"] = unreadable
        if unreadable:
            print(f"読めない初期化記録が{unreadable}件あります（どの登録のものか分からないため、ゲームの表示に使いません）。",
                  file=output)
        if not records:
            report["status"] = "no-prepared-games"
            print(file=output)
            print("準備したゲームはありません" + ("。" if not os.path.lexists(management) else "（初期化の記録がありません）。"),
                  file=output)
        by_key = {}
        for item in records:
            by_key.setdefault(item["app_id"], []).append(item)
        if games is None:
            print(file=output)
            print("DroidDeckの登録の一覧を読めないため、ゲームごとの判定はしません（" +
                  text(str(report["registrations_error"]["reason"] or report["registrations_error"]["error_class"])) + "）。",
                  file=output)
            if by_key:
                print("初期化の記録があるID: " + text("、".join(sorted(by_key, key=int))), file=output)
            report.update(status="reported", recorded_app_ids=sorted(by_key, key=int))
            by_key = {}
        common = {"config": config, "directory": directory, "renderer": renderer, "steam": steam, "settings": settings,
                  "home": home, "environment": environment, "runtime_root": runtime_root}
        for key in sorted(by_key, key=int):
            entry = {"app_id": key}
            report["games"].append(entry)
            title = games[key]["title"] if key in games else None
            print(file=output)
            print("- " + (text(title) if title is not None else "（登録が見つかりません）") + f" [ID {key}]", file=output)
            context = {"games": games, "profiles": profiles, "recipes": recipes, "softdenchi": softdenchi, "source": source,
                       "common": common, "slot": slot, "inventory": inventory, "management": management,
                       "silent_launch": silent_launch, "output": output, "text": text, "steam": steam,
                       "settings": settings, "config": config, "runtime": report["runtime"],
                       "slots": report.get("slots", ())}
            entry.update(_game(key, by_key[key], title, context))
        report.setdefault("status", "reported")
    except (OSError, ValueError, TypeError, KeyError) as error:
        report.update(status="stopped", stage=stage, **describe_error(error, stage))
        print("検査停止: " + text(report["check"]) + " / " + text(str(report["reason"] or report["error_class"])), file=output)
    report.update(schema_version=1, preparation_complete=False)
    try:
        saved, _ = selection.save_selection_result(directory, home, report, protected)
    except (OSError, ValueError):
        print("結果JSONを保存できませんでした。", file=output)
        return 1, None
    print(file=output)
    print("結果を保存しました: " + text(str(saved)), file=output)
    return 2, str(saved)


def _expected_manifest(inventory, custom):
    """The bundle slot's verification data as it would be saved, or None when it cannot be built."""
    from preparation_slot_manifest import build
    if inventory is None or custom is None:
        return None
    try:
        return build(custom.directory, custom.directory.replace(" ", "-", 1), inventory, custom.overlays,
                     inventory.captured["version"].decode("utf-8").strip())
    except RECORD_FAILURES:
        return None


def _print_bundle_slot(slot, output, text):
    if slot["payload"] != "verified":
        print("このバンドルのProtonの配布物を照合できません（" + text(str(slot["error"]["reason"] or slot["error"]["error_class"])) +
              "）。", file=output)
    elif slot["slot"] == "absent":
        print("このバンドルの準備用Protonはまだ置かれていません（先に prepare.sh で置いてください）。", file=output)
    elif slot["slot"] != "verified" and slot.get("runtime") != "verified":
        print("DroidDeckの中の環境が、このツールの書き込みに必要な状態ではありません（" +
              text(str(slot["error"]["reason"] or slot["error"]["error_class"])) + "）。"
              "DroidDeckを更新したあとなら、diagnose.sh を実行して、その結果を置いてください。", file=output)
    elif slot["slot"] != "verified":
        detail = slot["error"].get("tree_diagnostic") or {}
        print("このバンドルの準備用Protonを照合できません（" + text(str(slot["error"]["reason"] or slot["error"]["error_class"])) +
              text(_difference_counts(detail)) + "）。配布物と中身が違う場合は、recovery.shの10で置き直せます。", file=output)
    else:
        print("準備用Proton: " + text(slot["directory"]) + "（配布物と一致）", file=output)
        _print_hook_rewritten(slot.get("hook_rewritten"), output, text)


RUN_TEXT = {"without-proot": "proot なし（0.7.11 の「proot なしで実行」がオン、または 0.8.0 以降）", "root-user": "prootの下・利用者番号0（sudo・su などの下）",
            None: "prootの下・通常の利用者"}
HELD_TEXT = ("この版は、proot なしでは、prepare.sh の新しいゲームの準備・途中からの再開と、recovery.sh の 1・4・5・7・10〜13 を"
             "行いません（6 は状態を読むだけ、8 はほかの準備用Protonへそろえるだけ）。下の「次にすること」がこれらに当たるときは、"
             "prootの下で行う場合の案内です。")
CURRENT_TEXT = {"without-proot": "proot なしで実行中", "root-user": "利用者番号が0", "machine-id-unreadable": "machine-id を読めない"}
VALUE_TEXT = {"absent": "値なし", "invalid": "値のファイルが正しくありません（リンク・ほかの利用者の所有・形の違いなど）",
              "no-prefix": "prefixがありません", "unreadable": "prefixを読めません"}
MARKER_TEXT = {"absent": "なし", "current": "あり（今の machine-id と同じ）", "other": "あり（今の machine-id と違うか、読めません）"}


def _print_run_mode(report, environment, output):
    """How the tool runs now and whether the current user SID can be computed (design: app update 7, 8)."""
    from preparation_user_sid import current_sid
    _, reason = current_sid(environment)
    mode = reason if reason in ("without-proot", "root-user") else None
    report["run_mode"] = {"mode": mode or "proot-user", "current_sid": "computed" if reason is None else reason}
    print("実行のしかた: " + RUN_TEXT[mode] + ("" if reason is None else "。今の利用者のSIDは計算できません（" +
                                              CURRENT_TEXT[reason] + "）"), file=output)
    if mode == "without-proot":
        # A next step below that is one of these is the one under proot (1.4.2, 1.4.3).
        report["run_mode"]["held_without_proot"] = True
        print(HELD_TEXT, file=output)


def _user_sid(context, key, record):
    """The SID value of the game's prefix against the current SID and the record, the "created without
    proot" marker and whether the Proton games.json names reads the value (read-only)."""
    from preparation_user_sid import prefix_view, proton_reads_value
    output, steam = context["output"], context["steam"]
    environment = context["common"]["environment"]
    view = prefix_view(steam / "steamapps/compatdata" / key / "pfx", environment)
    if view["value"] == "valid":
        line = "値あり（" + ("今のSIDと同じ" if view["comparison"] == "same" else "今のSIDと違います"
                             if view["comparison"] == "different" else
                             "今のSIDと比べられません：" + CURRENT_TEXT[view["current"]]) + "）"
    else:
        line = VALUE_TEXT[view["value"]]
    kept = record.get("user_sid")
    if kept is None:
        view["record"] = "none"
        line += " / 記録: SIDなし（1.3.0以前の準備）"
    else:
        from preparation_user_sid import kept_blocker
        view["record"] = "same" if kept_blocker(record, steam / "steamapps/compatdata" / key / "pfx") is None else "missing"
        line += " / 記録: " + ("値と同じSID" if view["record"] == "same" else
                              "SIDがあるのに、同じ値がprefixにありません（recovery.sh の2・3・5・8はこのゲームで止まります）")
    print("  利用者のSID: " + line, file=output)
    if view["value"] in ("absent", "invalid") or view["record"] == "missing":
        print("  値は、prootの下の通常の利用者のセッションで recovery.sh の11を使うと書けます。", file=output)
    print("  prootなしで作った目印: " + MARKER_TEXT[view["marker"]], file=output)
    try:
        current = _current(steam, context["settings"], key)
        directory = (current["games"] or {}).get("dir")
        valve = bool((current["games"] or {}).get("valve"))
    except (OSError, ValueError, TypeError, KeyError):
        directory, valve = None, False
    if directory is None or valve or type(directory) is not str or "/" in directory or directory in ("", ".", ".."):
        reads = None
    else:
        reads = proton_reads_value(steam / "compatibilitytools.d" / directory)
    view["proton_reads_value"] = reads
    print("  割り当て先のProton（games.json）: " + ("値を読みます" if reads is True else "値を読みません" if reads is False
                                                   else "判定できません"), file=output)
    return view


def _assigned_slot(management, steam, current):
    """The placed preparation slot a game is assigned to and its usable saved data, or a reason."""
    from preparation_proton_update import placed_roots, tool_id_of
    from preparation_slot_manifest import state as manifest_state
    from preparation_slot_manifest import usable
    from preparation_slots import listed_folders
    names = {tool_id_of(directory): directory for directory in listed_folders(steam)}
    directory = names.get(current["current_tool"])
    if directory is None:
        return None, "準備用Protonに割り当てられていません"
    with PrivateStore(management) as store:
        state, record = manifest_state(store, directory)
        if state != "same" or not usable(record):
            return None, "割り当て先の照合データを使えません"
        roots, placed = placed_roots(store, steam, directory)
    if directory not in placed:
        return None, "割り当て先を置いた記録がありません"
    return (directory, record, roots), None


MAX_OBSERVATIONS = 32  # Kept per game; later ones are only counted.


@dataclass(frozen=True)
class CountedStopCheck(ProcessStopCheck):
    """The same check, keeping the counts of each in ``seen`` for the result JSON: why a game shows as
    running can be told apart later, e.g. idle workers of DroidDeck 0.8.0 (DD_HANDOFF) counted as
    unreadable (1.4.2). Counts and fixed stage names only, no process IDs or contents."""
    seen: list = field(default_factory=list, repr=False, compare=False)
    purpose: str = "next-step"

    def check(self):
        result = super().check()
        if len(self.seen) < MAX_OBSERVATIONS:
            self.seen.append({"check": self.purpose, **{name: result[name] for name in
                              ("active_count", "unknown_count", "inspected_count", "failure_stages")}})
        elif self.seen[-1]["check"] == "omitted":
            self.seen[-1]["count"] += 1
        else:
            # Bounded, so that the result stays within its size (Codex review of 1.4.2, low 7).
            self.seen.append({"check": "omitted", "count": 1})
        return result


def _observations(entry):
    return entry.setdefault("process_observations", [])


def _fallback_dependencies(key, record, context, observations=None):
    """Dependency states without a next step (design: lifecycle 4.1): with the bundle Proton when it
    is verified, else with the saved data of the preparation slot the game is assigned to. The process
    checks are kept in ``observations`` when given (1.4.2)."""
    from preparation_game_prefix import _dependency_states
    output, text, slot, steam = context["output"], context["text"], context["slot"], context["steam"]
    try:
        profile = context["profiles"][record["profile"]["profile_id"]]
        compatdata = safe_path(steam / "steamapps/compatdata" / key, steam)
        require(compatdata.is_dir(), "prefix missing")
        exe = safe_path(context["games"][key]["exe"])
        if slot["slot"] == "verified":
            from preparation_one_pass import previous_roots
            payload = (context["inventory"], safe_path(steam / "compatibilitytools.d" / slot["directory"], steam))
            roots, basis = previous_roots(context["common"]), "bundle"
        else:
            from preparation_slot_manifest import inventory_of
            current = _current(steam, context["settings"], key)
            found, reason = _assigned_slot(context["management"], steam, {"current_tool": current["config"]})
            if found is None:
                print("  依存: 判定できません（このバンドルのProtonを照合できず、" + reason + "）。", file=output)
                return {"dependencies_unavailable": reason}
            directory, saved, roots = found
            chosen = (current["games"], current["state"])
            if not all(item and not item.get("valve") and item.get("dir") == directory for item in chosen):
                reason = "3つの設定が同じ準備用Protonを指していません"
                print("  依存: 判定できません（このバンドルのProtonを照合できず、" + reason + "）。", file=output)
                return {"dependencies_unavailable": reason}
            # Compared for the list above; a folder that no longer matches is not judged by its saved data.
            contents = next((view["contents"] for view in context["slots"] if view["directory"] == directory), "unknown")
            if contents != "match":
                reason = "割り当て先の中身が照合データと一致しません" if contents == "differs" else \
                    "割り当て先の中身を確かめられません"
                print("  依存: 判定できません（このバンドルのProtonを照合できず、" + reason + "）。", file=output)
                return {"dependencies_unavailable": reason}
            payload = (inventory_of(saved), safe_path(steam / "compatibilitytools.d" / directory, steam))
            basis = "assigned-slot"
        states = _dependency_states(profile, context["recipes"], compatdata, context["softdenchi"],
                                    ProcessStopCheck(compatdata) if observations is None else
                                    CountedStopCheck(compatdata, seen=observations, purpose="dependencies"),
                                    exe, payload, roots)
    except (OSError, ValueError, TypeError, KeyError) as error:
        print("  依存: 判定できません（" + text(str(error) if isinstance(error, Invalid) else type(error).__name__) + "）。",
              file=output)
        return {"dependencies_unavailable": describe_error(error, "status-dependencies")}
    dependencies = [{"dependency_id": item["dependency_id"], "state": item["state"]} for item in states]
    if basis == "assigned-slot":
        print("  依存の判定の基準: 割り当て先の " + text(directory) + " の照合データ", file=output)
    _dependency_line(output, text, dependencies)
    return {"dependencies": dependencies, "dependencies_basis": basis,
            **({"dependencies_slot": directory} if basis == "assigned-slot" else {})}


def _binding_records(context, key):
    """The state of the game's binding records (shown whatever the Proton check says)."""
    from preparation_proton_update import history
    output, text = context["output"], context["text"]
    if not os.path.lexists(context["management"]):
        return None
    try:
        with PrivateStore(context["management"]) as store:
            items, _ = history(store, key)
    except (OSError, ValueError, TypeError, KeyError) as error:
        print("  割り当ての記録: 読めません（" + text(type(error).__name__) + "）。", file=output)
        return "unreadable"
    verified = sum(item["status"] == "binding-verified" for item in items)
    # Running, or failed after writing: a binding that stopped part way (one that wrote nothing is not counted).
    running = sum(item["status"] == "binding-running" for item in items)
    failed = sum(item["status"] == "binding-failed" and bool(item["completed_files"]) for item in items)
    parts = (["完了 " + str(verified) + "件"] if verified else []) + \
        (["途中で止まった記録 " + str(running + failed) + "件"] if running + failed else [])
    print("  割り当ての記録: " + ("、".join(parts) or "なし"), file=output)
    return {"verified": verified, "running": running, "failed_after_writing": failed}


def _repair_hint(context, key, bundle):
    """The line pointing at recovery.sh 8 for a game it handles, unless a move or alignment of
    prepare.sh does (design: lifecycle 5.1, 7.1); None otherwise or when it cannot be judged."""
    from preparation_proton_update import classify, current_files, history, placed_roots
    from preparation_repair import REASON_TEXT, repair_reason
    if not os.path.lexists(context["management"]):
        return None
    try:
        with PrivateStore(context["management"]) as store:
            items, _ = history(store, key)
            placed = placed_roots(store, context["steam"], bundle)[1]
        files = current_files(context["steam"], context["settings"])
        reason = repair_reason(files, key, placed, bundle, items)
        if reason in (None, "no-record"):
            return None  # Without a completed record prepare.sh writes one.
        decision = classify(files, key, bundle, placed, context["steam"],
                            tuple(context["config"].get("supersedes", ())), items)
    except (OSError, ValueError, TypeError, KeyError):
        return None
    if decision["kind"] in ("move", "align"):
        return None
    context["output"].write("  そろえ直し: recovery.sh の8でそろえ直せます（" + REASON_TEXT[reason] + "）。\n")
    return reason


def _identity_check(context, key, record):
    from preparation_identity import LABELS, identity_of
    from preparation_recheck import identity_changes
    output, text = context["output"], context["text"]
    try:
        changed = identity_changes(identity_of(context["management"], record), context["games"][key])
    except (OSError, ValueError, TypeError, KeyError) as error:
        print("  ゲームの照合: 確かめられません（" + text(type(error).__name__) + "）。", file=output)
        return {"result": "unreadable"}
    if changed:
        print("  ゲームの照合: 初期化したときと違います（" + "、".join(LABELS[name] for name in changed) +
              "）。同じゲームなら recovery.sh の9で受け入れられます。", file=output)
    else:
        print("  ゲームの照合: 一致（パス・名前・実行ファイル）", file=output)
    return {"result": "changed" if changed else "same", "changed": changed}


def _current_names(context, key):
    """The names the three files hold for the game now, whatever any Proton check says."""
    output, text = context["output"], context["text"]
    try:
        current = _current(context["steam"], context["settings"], key)
    except (OSError, ValueError, TypeError, KeyError) as error:
        print("  今の設定: 読めません（" + text(type(error).__name__) + "）。", file=output)
        return None
    names = {"config.vdf": current["config"], "games.json": (current["games"] or {}).get("dir"),
             "state.json": (current["state"] or {}).get("dir")}
    print("  今の設定: " + " / ".join(label + " " + text(str(name or "なし")) for label, name in names.items()),
          file=output)
    return names


def _game(key, listed, title, context):
    """One game's lines and result entry; every failure is shown and the next game follows."""
    output, text, slot, recipes = context["output"], context["text"], context["slot"], context["recipes"]
    steam, settings = context["common"]["steam"], context["common"]["settings"]
    entry = {}
    stage = "status-record"
    record = None
    interrupted = _interrupted_revert(context, key)
    if interrupted is not None:
        entry["interrupted_revert"] = interrupted
        doing = "戻すとき" if interrupted["kind"] == "revert" else "そろえ直すとき"
        if interrupted["settings"] == "unchanged":
            again = "recovery.sh の3でもう一度戻せます" if interrupted["kind"] == "revert" else \
                "recovery.sh の8をもう一度実行してください"
            print(f"  {doing}のキャッシュの退避が途中で止まりました（{interrupted['moved']}か所を移しました。場所: 私有記録の " +
                  text(interrupted["destination"]) + "）。設定は変わっていません。" + again + "。", file=output)
        else:
            print(f"  {doing}に、設定（3つのファイル）の書き換えが途中で止まりました（キャッシュは{interrupted['moved']}か所を"
                  "移しました。場所: 私有記録の " + text(interrupted["destination"]) + "）。設定が一部だけ書き換わっている"
                  "可能性があります。" + ("書き換える前の設定のバックアップは私有記録の backups/" +
                                          text(interrupted["binding_id"]) + " にあります。" if interrupted["backup"] else "") +
                  "recovery.sh の8でそろえ直せます。", file=output)
    from preparation_installer_log import logs_of
    unfinished_logs = [record["install_id"] for record in logs_of(context["management"], key) if record["state"] == "open"]
    if unfinished_logs:
        # Design: installer log 3.5. An attempt left before its end (q, Ctrl+C, a refused stop) is never fixed later.
        entry["installer_logs_open"] = unfinished_logs
        print(f"  導入のログ（未確定）があります（{len(unfinished_logs)}件、私有の場所。導入の途中で抜けた回の分です）。", file=output)
    try:
        if title is None:
            entry.update(record="several" if len(listed) != 1 else listed[0]["status"],
                         next={"next": "not-listed", "reason": "registration-missing"})
            entry["assignment_names"] = _current_names(context, key)
            entry["binding_records"] = _binding_records(context, key)
            print("  DroidDeckの登録が見つからないため、recovery.sh の1（1本だけ準備する）の一覧に出ません。", file=output)
            return entry
        # The same checks and stage names as menu 1 when the game is selected (profile-selection).
        if len(listed) != 1:
            entry.update(record="several", next={"next": "stop", "stage": "profile-selection",
                                                  "reason": "several game prefix records for this registration"})
            print("  初期化の記録: 同じIDの記録が複数あります。recovery.sh の1（1本だけ準備する）はこのゲームで止まります。", file=output)
            return entry
        item = listed[0]
        entry["record"] = item["status"]
        if item["status"] != "initialized-unverified":
            entry["next"] = {"next": "stop", "stage": "resume-state", "reason": "initialization-" + item["status"]}
            print("  初期化の記録: 完了していません（" + text(item["status"]) + "）。recovery.sh の1（1本だけ準備する）はこのゲームで止まります"
                  "（作成物は削除せずに残しています）。", file=output)
            return entry
        print("  初期化の記録: 初期化済み / prefix: " + text(str(steam / "steamapps/compatdata" / key)), file=output)
        with PrivateStore(context["management"]) as store:
            record, record_digest = store.read_record(RECORDS, item["trial_id"] + ".json")
        stage = "status-user-sid"
        entry["user_sid"] = _user_sid(context, key, record)
        profile = context["profiles"].get(record["profile"]["profile_id"])
        if profile is None:
            entry["next"] = {"next": "stop", "stage": "profile-selection", "reason": "game profile changed since initialization"}
            print("  作品プロファイル: このバンドルにありません。recovery.sh の1（1本だけ準備する）はこのゲームで止まります。", file=output)
            entry["assignment_names"] = _current_names(context, key)
            entry["identity"] = _identity_check(context, key, record)
            entry["binding_records"] = _binding_records(context, key)
            return entry
        entry["profile_id"] = profile["profile_id"]
        print("  作品プロファイル: " + text(profile["title"]) + f"（改訂{profile['revision']}）", file=output)
        stage = "status-assignment"
        entry["assignment_names"] = _current_names(context, key)
        entry["identity"] = _identity_check(context, key, record)
        entry["binding_records"] = _binding_records(context, key)
        from preparation_proton_update import bundle_directory
        hint = _repair_hint(context, key, slot["directory"] or bundle_directory(context["config"]))
        if hint is not None:
            entry["repair"] = hint
        unmet = context["runtime"]["unmet"]
        if slot["slot"] != "verified" or unmet is not None:
            # Without the required items and a verified bundle Proton there is no next step (design: lifecycle 4.1).
            files = assignment(steam, settings, key, None)
            entry["assignment"] = {**files, "kind": "undetermined", "files_kind": files["kind"]}
            if slot["slot"] == "verified":
                found = assignment(steam, settings, key, slot["directory"])
                entry["assignment"] = found
                print("  割り当て: " + _assignment_text(found, text), file=output)
                reason, why = "runtime-required", "書き込みに必須の項目が満たされていない"
            else:
                if files["kind"] == "other-disagreeing":
                    # The three files disagree among themselves whatever the slot is.
                    print("  割り当て: " + _assignment_text(files, text) + "。このバンドルの準備用Protonかどうかは判定できません",
                          file=output)
                else:
                    print("  割り当て: 今の名前 " + text(str(files["current_tool"] or "なし")) +
                          "（このバンドルの準備用Protonかどうかは判定できません）", file=output)
                reason, why = "slot-" + slot["slot"], "このバンドルの準備用Protonを照合できない"
            entry["next"] = {"next": "undetermined", "reason": reason}
            entry.update(_fallback_dependencies(key, record, context, _observations(entry)))
            print("  次にすること: 判定できません（" + why + "ため）。", file=output)
            return entry
        found = assignment(steam, settings, key, slot["directory"])
        entry["assignment"] = found
        print("  割り当て: " + _assignment_text(found, text), file=output)
        if found["kind"] in ("other", "partial", "other-disagreeing"):
            move = _move_view(context, key, slot["directory"])
            if move is not None:
                entry["move"] = move
                text_ = MOVE_TEXT.get(move["kind"] if move["batch"] else move["reason"], None)
                if text_ is not None and move["batch"]:
                    # The run's own read-only plan: dependencies, and what would stop the move (4.4, 4.9).
                    import types

                    from preparation_batch import plan_move_for
                    common = context["common"]
                    ctx = types.SimpleNamespace(**common, management=context["management"])
                    try:
                        counted = CountedStopCheck(safe_path(steam / "steamapps/compatdata" / key, steam),
                                                   seen=_observations(entry), purpose="move")
                        plan, _, blockers, _ = plan_move_for(ctx, key, record["trial_id"], move, move["roots"],
                                                             stop=counted)
                        dependencies = [{"dependency_id": value["dependency_id"], "state": value["state"]}
                                        for value in plan.dependencies]
                        entry["dependencies"] = dependencies
                        _dependency_line(output, text, dependencies)
                    except (OSError, ValueError, TypeError, KeyError) as error:
                        blockers = ["unreadable:" + type(error).__name__]
                    if blockers:
                        entry["move"] = dict(move, blockers=blockers)
                        entry["next"] = {"next": "move-blocked", "decision": move, "blockers": blockers}
                        print("  次にすること: 移すと途中で止まる状態です（" + text(",".join(blockers)) + "）。"
                              "表示された理由を解消してから、prepare.sh を使ってください。", file=output)
                        return entry
                if text_ is not None:
                    if "dependencies" not in entry:
                        entry.update(_fallback_dependencies(key, record, context, _observations(entry)))
                    entry["next"] = {"next": "move" if move["batch"] else "move-individually", "decision": move}
                    print("  次にすること: " + text_.format(source=text(str(move["source"]))), file=output)
                    return entry
        if found["kind"] == "other":
            entry["next"] = {"next": "out-of-scope"}
            from preparation_batch import SKIP_TEXT
            why = SKIP_TEXT.get((entry.get("move") or {}).get("reason"))
            entry.update(_fallback_dependencies(key, record, context, _observations(entry)))
            print("  このバンドルの対象外です（別のProtonに割り当て済み" + ("。" + why if why else "") + "）。"
                  "次にすることは表示しません。", file=output)
            return entry
        stage = "status-evaluation"
        compatdata = safe_path(steam / "steamapps/compatdata" / key, steam)
        stop_check = CountedStopCheck(compatdata, seen=_observations(entry))
        if not stop_check.check()["clear_in_view"]:
            entry["next"] = {"next": "undetermined", "reason": "game-running"}
            print("  確認できません（動作中または変化中）。ゲームとWineを終了してから、もう一度状態の確認を実行してください。", file=output)
            return entry
        evaluation = evaluate_resume(record=record, record_digest=record_digest, profile=profile, recipes=recipes,
                                     softdenchi=context["softdenchi"], source=context["source"], games=context["games"],
                                     common=context["common"], stop_check=stop_check, silent_launch=context["silent_launch"],
                                     inventory=context["inventory"])
        entry["next"] = {name: evaluation[name] for name in ("next", "stage", "reason", "actions") if name in evaluation}
        entry["evaluated_steps"] = evaluation["steps"]
        dependencies = _describe_steps(evaluation["steps"])
        if dependencies is not None:
            entry["dependencies"] = dependencies
            _dependency_line(output, text, dependencies)
        else:
            # An earlier check of menu 1 stopped: the dependencies are still judged (design: lifecycle 4.1).
            entry.update(_fallback_dependencies(key, record, context, _observations(entry)))
        released = next((step["latest"] for step in evaluation["steps"] if step["step"] == "inherited-vc-record"), None)
        if released is not None:
            # The newest evaluated release of this initialization (design: inherited VC record 6, Codex L1).
            from preparation_vc_record import text_reason
            entry["inherited_vc_record"] = released
            print("  受け継いだVC++の記録: " + text(VC_STATE_TEXT.get(released["state"], released["state"])) +
                  ("（" + text(text_reason(released["reason"])) + "）" if released.get("reason") else ""), file=output)
        if evaluation["next"] == "ready":
            print("  次にすること: 起動できます（依存はすべて検証済みで、準備用Protonに割り当て済み）。", file=output)
        elif evaluation["next"] == "continue":
            doing = "・".join(text(action_text(action, recipes)) for action in evaluation["actions"])
            if _binding_verified(context, key) and [action for action in evaluation["actions"] if action != "binding"]:
                # The batch run leaves a bound game that needs more than a move to individual operation 1 (design 3.2).
                print("  次にすること: recovery.sh の1（1本だけ準備する）で続きから進めます（" + doing + "）。"
                      "割り当て済みのゲームなので、prepare.sh では行いません。", file=output)
            else:
                print("  次にすること: prepare.sh で続きから進めます（" + doing + "）。", file=output)
        elif any(mark in evaluation["reason"] for mark in UNCLEAR):
            print("  確認できません（動作中または変化中）。ゲームとWineを終了してから、もう一度状態の確認を実行してください。", file=output)
        else:
            print("  次にすること: recovery.sh の1（1本だけ準備する）はここで止まります（" + text(evaluation["stage"] + " / " + evaluation["reason"]) + "）。", file=output)
            if evaluation.get("next_step"):
                print("  " + evaluation["next_step"], file=output)
    except (OSError, ValueError, TypeError, KeyError) as error:
        entry["error"] = describe_error(error, stage)
        changing = bool(input_change(error))
        entry["next"] = {"next": "undetermined", "reason": "changing" if changing else "unreadable"}
        if changing:
            print("  確認できません（動作中または変化中）。ゲームとWineを終了してから、もう一度状態の確認を実行してください。", file=output)
        else:
            print("  照合できません: " + text(entry["error"]["check"]) + " / " +
                  text(str(entry["error"]["reason"] or entry["error"]["error_class"])), file=output)
        if record is not None and "dependencies" not in entry and "dependencies_unavailable" not in entry:
            entry.update(_fallback_dependencies(key, record, context, _observations(entry)))
    return entry
