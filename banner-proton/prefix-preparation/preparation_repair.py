"""recovery.sh 8 (1.2.0): bring one game's assignment back to one preparation slot.

A binding that stopped part way, or settings that no longer agree, otherwise leave the game
unable to move or revert. The operator chooses the destination: this bundle's slot (the same
checks as a move) or another slot this tool placed (the same checks as a revert). The records
of the stopped bindings stay where they are; the supplementary record of the new binding names
them, and once it completes they no longer count (design: lifecycle 5).
"""

import hashlib
import os
from pathlib import Path

from preparation_common import VERSION, Invalid, require, safe_path, without_proot
from preparation_user_sid import print_notes as print_sid_notes
from preparation_user_sid import sid_changes

MODE = "repair-result"
FAILURES = (OSError, Invalid, ValueError, TypeError, KeyError, UnicodeError)
REASON_TEXT = {
    "not-one-slot": "3つの設定が1つの準備用Protonにそろっていません",
    "unfinished-record": "途中で止まった割り当ての記録があります",
    "no-record": "完了した割り当ての記録がありません",
}


def _pointed(files, key, directories):
    """The slot of ``directories`` each of the three files names, in the order the previous slot
    of a repair is chosen: config.vdf (what a launch uses), state.json, games.json (None when it
    names none of them)."""
    from preparation_proton_update import current_selection, tool_id_of
    current = current_selection(files, key)
    by_tool = {tool_id_of(directory): directory for directory in directories}

    def chosen(item):
        if type(item) is dict and item.get("valve") is False and item.get("dir") in directories:
            return item["dir"]
        return None
    return (by_tool.get(current["config"]), chosen(current["applied"]), chosen(current["games"]))


def _names_a_preparation_slot(files, key):
    from preparation_proton_update import current_selection, tool_id_of
    from preparation_slot_manifest import SLOT_PREFIX
    current = current_selection(files, key)
    prefix = tool_id_of(SLOT_PREFIX + "x")[:-1]
    if (current["config"] or "").startswith(prefix):
        return True
    return any(type(item) is dict and item.get("valve") is False and str(item.get("dir")).startswith(SLOT_PREFIX)
               for item in (current["games"], current["applied"]))


def repair_reason(files, key, placed, bundle, items):
    """Why this initialized game is one 8 handles, or None (design: lifecycle 5.1).

    ``items`` is the binding history (resolved records left out). A game with no binding record
    whose settings name no preparation slot was never assigned: prepare.sh and 1 handle it.
    """
    from preparation_proton_update import bound_files, tool_id_of, unfinished
    if not items and not _names_a_preparation_slot(files, key):
        return None
    together = any(len(bound_files(files, key, directory, tool_id_of(directory))) == 3
                   for directory in sorted(set(placed) | {bundle}))
    if not together:
        return "not-one-slot"
    if unfinished(items):
        return "unfinished-record"
    if not any(item["status"] == "binding-verified" for item in items):
        return "no-record"
    return None


def previous_slot(files, key, placed, bundle):
    """The previous slot a repair to the bundle slot records: another placed slot the settings
    still name, or None."""
    others = set(placed) - {bundle}
    return next((found for found in _pointed(files, key, others) if found is not None), None)


def candidates(store, steam, settings, bundle, games):
    """Initialized, registered games 8 handles: (found, unreadable). Read-only."""
    from preparation_game_prefix import RECORDS
    from preparation_proton_update import (
        current_files,
        history,
        placed_roots,
        unreadable_reason,
    )
    placed = placed_roots(store, steam, bundle)[1]
    listed = {}
    for item in store.inventory()["game_prefixes"]:
        if item.get("status") == "initialized-unverified":
            listed.setdefault(item["app_id"], []).append(item["trial_id"])
    found, unreadable = [], []
    for key in sorted(listed, key=int):
        if key not in games:
            continue
        try:
            require(len(listed[key]) == 1, "several game prefix records for this registration")
            record, digest = store.read_record(RECORDS, listed[key][0] + ".json")
            items, _ = history(store, key)
            files = current_files(steam, settings)
            reason = repair_reason(files, key, placed, bundle, items)
        except FAILURES as error:
            unreadable.append({"app_id": key, "reason": unreadable_reason(error)})
            continue
        if reason is not None:
            found.append({"app_id": key, "record": record, "digest": digest, "items": items, "reason": reason})
    return found, unreadable


def _current_names(files, key):
    from preparation_proton_update import current_selection
    current = current_selection(files, key)
    names = {"config.vdf": current["config"], "games.json": (current["games"] or {}).get("dir"),
             "state.json": (current["applied"] or {}).get("dir")}
    return {name: str(value) if value is not None else None for name, value in names.items()}


def _unfinished_ids(items):
    from preparation_proton_update import unfinished
    return sorted(item["binding_id"] for item in unfinished(items))


class _Screen:
    """The paths, streams and inputs of one run of 8, and how far it got (``progress``)."""

    def __init__(self, **values):
        self.__dict__.update(values)
        self.progress = {"stage": "repair-list", "started": False}
        self.moved = {}  # The note of a running assignment to another slot, for its moved caches.

    def choose(self, count):
        """The index of a numbered choice, or None when cancelled."""
        answer = self.stream.readline(32).strip()
        if answer == "q" or not answer:
            return None
        require(answer.isascii() and answer.isdecimal() and 1 <= int(answer) <= count, "invalid selection")
        return int(answer) - 1


def _check_unchanged(screen, store, chosen, targets, planned, fresh):
    """Under the settings lock: the settings and the unfinished records are the confirmed ones."""
    from preparation_proton_update import history, target_items
    from preparation_redo import unfinished_redo
    key = chosen["app_id"]
    require(not unfinished_redo(store, key), "redo of this game unfinished; open recovery.sh 7")
    require(target_items(fresh.before, key) == targets, "confirmed target items changed")
    require(_unfinished_ids(history(store, key)[0]) == planned, "unfinished binding records changed")


def _notice(screen, chosen, files, destination):
    key, output, text = chosen["app_id"], screen.output, screen.text
    names = _current_names(files, key)
    print("今の設定: " + " / ".join(name + " " + text(value or "なし") for name, value in names.items()), file=output)
    print("そろえる先: " + text(destination), file=output)
    pending = _unfinished_ids(chosen["items"])
    if pending:
        print(f"途中で止まった割り当ての記録{len(pending)}件は残したまま、このあとの判定から外します。", file=output)
    print("操作が終わるまで、ゲームを起動せず、DroidDeckの画面でProtonを変えないでください。", file=output)


def _cleanup_note(blockers, output):
    from preparation_slot_removal import BLOCKER, UNFINISHED_TEXT
    if BLOCKER in blockers:
        print(UNFINISHED_TEXT, file=output)


def _to_bundle(screen, chosen, placed):
    """The destination this bundle's slot: the plan of a move, its dependencies required."""
    from preparation_game_prefix import apply_game_binding
    from preparation_processes import ProcessStopCheck
    from preparation_proton_update import (
        FIRST_LAUNCH_NOTE,
        note,
        placed_roots,
        plan_move,
        target_items,
        write_note,
    )
    from preparation_selection import (
        _private_report_directory,
        print_drift,
        print_upgrade_note,
    )
    from preparation_store import PrivateStore
    key, record, output, text = chosen["app_id"], chosen["record"], screen.output, screen.text
    with PrivateStore(screen.management) as store:
        roots = placed_roots(store, screen.steam, screen.bundle)[0]
    stop = ProcessStopCheck(safe_path(screen.steam / "steamapps/compatdata" / key, screen.steam), screen.proc_root)
    plan, refresh, blockers = plan_move(
        record=record, digest=chosen["digest"], decision={"choice": None}, roots=roots, config=screen.config,
        directory=screen.directory, renderer=screen.renderer, steam=screen.steam, settings=screen.settings,
        home=screen.home, environment=screen.environment, runtime_root=screen.runtime_root, source=screen.source,
        stop=stop)
    summary = plan.summary()
    for item in summary["dependencies"]:
        print("  依存: " + text(item["dependency_id"] + " / " + item["state"] +
                              (" / " + item["reason"] if item.get("reason") else "")), file=output)
    result = {"to": screen.bundle, "plan": summary, "blockers": blockers, "binding_written": False}
    if blockers:
        for blocker in blockers:
            print("停止理由: " + text(blocker), file=output)
        _cleanup_note(blockers, output)
        print_sid_notes(blockers, output)
        print("そろえ直しません。変更せずに結果を保存します。", file=output)
        return result
    files = plan.binding.before
    targets, planned = target_items(files, key), _unfinished_ids(chosen["items"])
    previous = previous_slot(files, key, placed, screen.bundle)
    _notice(screen, chosen, files, screen.bundle)
    result["user_sid_changes"] = sid_changes(plan.base.compatdata / "pfx",
                                             screen.steam / "compatibilitytools.d" / screen.bundle, screen.environment)
    print_sid_notes(blockers, output, result["user_sid_changes"])
    print("変更予定: " + text(", ".join(summary["binding"]["planned_files"]) or "設定の変更なし（記録だけを残します）"), file=output)
    print(FIRST_LAUNCH_NOTE, file=output)
    if plan.base.runtime.drift:
        result["runtime_drift"] = list(plan.base.runtime.drift)
    print_drift(plan.base.runtime.drift, output)
    print_upgrade_note(screen.management, output)
    if not screen.confirm("この内容でそろえ直しますか？"):
        return {"cancelled": True}
    screen.progress.update(stage="repair-apply", started=True)
    _private_report_directory(screen.home, screen.protected)
    lock = hashlib.sha256(str(plan.base.compatdata).encode()).hexdigest()
    with PrivateStore(screen.management) as store, store.locked(lock):
        def on_binding_id(run_id):
            write_note(store, note(run_id, key, "repair", screen.bundle, previous, plan.binding, resolved=planned))

        binding = apply_game_binding(
            plan, store, refresh, plan.digest, stop, on_binding_id=on_binding_id,
            under_lock=lambda fresh: _check_unchanged(screen, store, chosen, targets, planned, fresh))
    result.update(binding=binding, binding_written=binding["status"] == "binding-verified",
                  writes=[{"scope": "target-only-games-config-state"}, {"scope": "private-binding-backup-record-and-note"}])
    return result


def _to_other(screen, chosen, target_dir, saved, placed_record, previous_slots):
    """The destination another placed slot: the checks and cache handling of a revert."""
    from preparation_proton_update import (
        FIRST_LAUNCH_NOTE,
        apply_return,
        check_return,
        note,
        target_items,
    )
    from preparation_selection import _private_report_directory, print_upgrade_note
    from preparation_store import PrivateStore
    key, record, output, text = chosen["app_id"], chosen["record"], screen.output, screen.text
    found = check_return(record=record, record_sha256=chosen["digest"], config=screen.config, source=screen.source,
                         games=screen.games, steam=screen.steam, settings=screen.settings, home=screen.home,
                         target_dir=target_dir, saved=saved, previous_slots=previous_slots, proc_root=screen.proc_root,
                         environment=screen.environment)
    result = {"to": target_dir, "blockers": found.blockers, "dependencies": found.dependencies,
              "dependencies_unreadable": found.dependencies_unreadable, "caches_to_move": len(found.caches),
              "binding_written": False}
    print("このProtonは、置いたときに保存した中身の一覧と照合しました（配布物とは照合していません）。", file=output)
    for item in found.dependencies:
        print("  依存: " + text(" / ".join(str(item[name]) for name in ("dependency_id", "state", "layout", "reason")
                                          if item.get(name))), file=output)
    if found.dependencies_unreadable:
        print("  依存: 判定できません（" + text(found.dependencies_unreadable) + "）", file=output)
    if found.blockers:
        for blocker in found.blockers:
            print("停止理由: " + text(blocker), file=output)
        _cleanup_note(found.blockers, output)
        print_sid_notes(found.blockers, output)
        print("そろえ直しません。変更せずに結果を保存します。", file=output)
        return result
    files = found.plan.before
    targets, planned = target_items(files, key), _unfinished_ids(chosen["items"])
    _notice(screen, chosen, files, target_dir)
    result["user_sid_changes"] = found.sid_change
    print_sid_notes(found.blockers, output, found.sid_change)
    print("依存（DLL・ソフト電池）の判定は条件にしません（prefixの中は変えません）。", file=output)
    print(f"このProtonのPythonキャッシュ（{len(found.caches)}か所）をツールの私有の場所へ移します。"
          "割り当てが途中で止まっても、移したキャッシュは移したままです（次の起動で作り直されます）。", file=output)
    print(FIRST_LAUNCH_NOTE, file=output)
    print_upgrade_note(screen.management, output)
    if not screen.confirm("この内容でそろえ直しますか？"):
        return {"cancelled": True}
    screen.progress.update(stage="repair-apply", started=True)
    _private_report_directory(screen.home, screen.protected)
    lock = hashlib.sha256(str(found.compatdata).encode()).hexdigest()
    with PrivateStore(screen.management) as store, store.locked(lock):
        def make_note(run_id, cache_move):
            return note(run_id, key, "repair", target_dir, screen.bundle, found.plan, cache_move=cache_move,
                        resolved=planned)

        binding = apply_return(
            found, store, environment=screen.environment, placed_record=placed_record, bundle=screen.bundle,
            under_lock=lambda fresh: _check_unchanged(screen, store, chosen, targets, planned, fresh),
            make_note=make_note, progress=screen.moved)
    result.update(binding=binding, binding_written=binding["status"] == "binding-verified",
                  writes=[{"scope": "target-only-games-config-state"}, {"scope": "private-binding-backup-record-and-note"},
                          {"scope": "revert-target-caches-moved-to-private-store", "count": len(found.caches)}])
    return result


def _choose_and_apply(screen, chosen):
    """List the destinations of one game, plan the chosen one and apply it after one confirmation."""
    from preparation_proton_update import (
        marked_slot,
        placed_roots,
        print_refused,
        revert_targets,
    )
    from preparation_slot_manifest import placed_slots
    from preparation_status import _slot
    from preparation_store import PrivateStore
    output, text = screen.output, screen.text
    slot = {"payload": "unverified", "slot": "unverified", "directory": None}
    why = None
    try:
        # Without proot not to this bundle's Proton, as when the runtime check stopped it up to 1.4.1; the
        # other placed slots stay, with the checks recovery.sh 3 makes (1.4.2).
        require(not without_proot(screen.environment), "running without proot")
        _slot(slot, screen.config, screen.directory, screen.renderer, screen.steam, screen.environment,
              screen.runtime_root)
    except FAILURES as error:
        why = str(error) if isinstance(error, Invalid) else type(error).__name__
    with PrivateStore(screen.management) as store:
        placed = placed_roots(store, screen.steam, screen.bundle)[1]
        records = placed_slots(store)[0]
        # Another slot only for a game once assigned: a record means its dependencies were verified then.
        others, refused = revert_targets(store, screen.steam, screen.bundle) if chosen["items"] else ([], {})
        roots = {name: placed_roots(store, screen.steam, name)[0] for name, _ in others}
    destinations = [(screen.bundle, None)] if slot["slot"] == "verified" else []
    mark = marked_slot(chosen["items"], screen.bundle, [name for name, _ in others])
    destinations += sorted(others, key=lambda pair: (pair[0] != mark, pair[0]))
    if slot["slot"] != "verified":
        print("このバンドルのProtonへはそろえられません（" +
              text(why or ("まだ置かれていません" if slot["slot"] == "absent" else "照合できません")) + "）。", file=output)
    if refused:
        print("そろえる先にできないProton:", file=output)
        print_refused(refused, output, text)
    if not destinations:
        print("そろえる先がありません。変更せずに結果を保存します。", file=output)
        return {"status": "no-destination", "refused_targets": refused}
    print("そろえる先の番号（qで取消）:", file=output)
    for number, (name, _) in enumerate(destinations, 1):
        label = "（このバンドル。依存がすべて検証済みのときだけ）" if name == screen.bundle else \
            "（このバンドルへ移す前のProton）" if name == mark else ""
        print(f"{number}. " + text(name) + label, file=output)
    index = screen.choose(len(destinations))
    if index is None:
        return {"cancelled": True}
    name, saved = destinations[index]
    result = _to_bundle(screen, chosen, placed) if name == screen.bundle else \
        _to_other(screen, chosen, name, saved, records[name], roots[name])
    if result.get("cancelled"):
        return result
    return {**result, "refused_targets": refused}


def interactive_repair(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                       steam=None, settings=None, home=None, runtime_root=None, proc_root=None):
    """recovery.sh 8."""
    import sys

    import preparation_selection as selection
    from preparation_batch import confirm
    from preparation_dependency_install import describe_error
    from preparation_identity import identity_of
    from preparation_proton_update import bundle_directory, print_unreadable
    from preparation_recheck import identity_changes
    from preparation_redo import UNFINISHED_TEXT, waits_for_redo
    from preparation_store import PrivateStore

    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    home = safe_path(home if home is not None else Path.home())
    steam = safe_path(steam if steam is not None else home / ".local/share/Steam")
    settings = safe_path(settings if settings is not None else home / ".local/share/droiddeck-compat")
    directory = safe_path(directory)
    text = selection._text
    screen = _Screen(
        directory=directory, renderer=renderer, config=config, stream=stream, output=output, text=text,
        environment=os.environ if environment is None else environment, steam=steam, settings=settings, home=home,
        runtime_root=Path("/") if runtime_root is None else runtime_root,
        proc_root=Path("/proc") if proc_root is None else proc_root,
        management=home / ".local/state/droiddeck-prefix-preparation/tool-store", protected=[steam, settings],
        confirm=lambda question: confirm(stream, output, question))
    report = {"mode": MODE, "tool_version": VERSION, "preparation_complete": False, "writes": []}
    try:
        selection.validate_selection_config(config)
        require("game_preparation" in config, "game preparation not enabled")
        screen.bundle = bundle_directory(config)
        screen.source, _, screen.games = selection.registration_catalog(screen.environment)
        games = screen.games
        found, unreadable = [], []
        if os.path.lexists(screen.management):
            with PrivateStore(screen.management) as store:
                found, unreadable = candidates(store, steam, settings, screen.bundle, games)
        print_unreadable(unreadable, output, text)
        report["unreadable_games"] = unreadable
        if not found:
            print("割り当てをそろえ直すゲームはありません。", file=output)
            report["status"] = "nothing-to-repair"
        else:
            for number, item in enumerate(found, 1):
                print(f"{number}. {text(games[item['app_id']]['title'])} [ID {item['app_id']}]: " +
                      REASON_TEXT[item["reason"]], file=output)
            print("そろえ直すゲームの番号（qで取消）: ", end="", file=output, flush=True)
            index = screen.choose(len(found))
            if index is None:
                print("取り消しました。", file=output)
                return 0, None
            chosen = found[index]
            key = chosen["app_id"]
            screen.protected.extend(Path(game["exe"]).parent for game in games.values())
            report.update(app_id=key, reason_to_repair=chosen["reason"])
            screen.progress["stage"] = "repair-check"
            waiting = waits_for_redo(screen.management, key)
            changed = [] if waiting else identity_changes(identity_of(screen.management, chosen["record"]), games[key])
            if waiting:
                print(UNFINISHED_TEXT, file=output)
                report.update(status="stopped", reason="redo-unfinished")
            elif changed:
                print("初期化したときと、ゲームの実行ファイルか登録の名前が違います。先に recovery.sh の9で確かめてから、"
                      "もう一度8を実行してください。", file=output)
                report.update(status="stopped", reason="game-identity-changed", changed=changed)
            else:
                result = _choose_and_apply(screen, chosen)
                if result.pop("cancelled", False):
                    print("取り消しました。", file=output)
                    return 0, None
                report.update(result)
                if report.get("binding_written"):
                    print("そろえ直しました。起動してよいかは status.sh で確かめてください。", file=output)
    except FAILURES as error:
        stage, started = screen.progress["stage"], screen.progress["started"]
        report.update(status="stopped", stage=stage, **describe_error(error, stage))
        if started:
            report["writes"] = [{"scope": "partial-repair-preserve"}]
        print("検査停止: " + text(report["check"]) + " / " + text(str(report["reason"] or report["error_class"])),
              file=output)
        if started:
            print("途中で止まりました。もう一度 recovery.sh の8を実行すると、そろえ直せます。", file=output)
        if screen.moved:
            entry = screen.moved["entry"]
            move = entry["cache_move"]
            report["cache_move"] = {"binding_id": entry["binding_id"], "moved": len(move["moved"]),
                                    "planned": len(move["planned"]), "destination": move["destination"]}
            print(f"そろえる先のPythonキャッシュを{len(move['moved'])}か所移しました（私有記録の " +
                  text(move["destination"]) + "）。次の起動で作り直されます。", file=output)
    try:
        saved, _ = selection.save_selection_result(directory, home, report, screen.protected)
    except (OSError, ValueError):
        print("結果JSONを保存できませんでした。私有記録と設定のバックアップは保持しています。", file=output)
        return 1, None
    print("結果を保存しました: " + text(str(saved)), file=output)
    return 2, str(saved)
