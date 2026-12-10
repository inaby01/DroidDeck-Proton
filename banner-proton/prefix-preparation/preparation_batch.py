"""The first screen of 0.31.0: what this bundle would do, run after one confirmation.

Design: Proton update 3 and 6. The list is built read-only (no locks, nothing written),
with the same parts as the status check and menu 1. Running it plans every step again
under that step's own locks; a game whose confirmed items changed is skipped before it
writes anything, and a stop after a game started writing ends the run.
"""

import hashlib
import io
import json
import os
import re
import secrets
import stat
import time
from pathlib import Path

from preparation_common import (
    VERSION,
    Invalid,
    adjust_owner_view,
    guest_path,
    require,
    safe_path,
    without_proot,
)

MODE = "batch-result"
RUNS = "batch-runs"
RUNS_LOCK = hashlib.sha256(b"droiddeck-batch-runs").hexdigest()  # One lock file for every run's progress record.
# Locks held by someone else: not about the game, so the run ends instead of going on (design 6).
LOCK_REASONS = ("preparation already locked", "DroidDeck settings are locked")
OUTCOMES = {"done": "完了", "not-started": "未着手", "skipped": "書き込み前に中止", "partial": "一部適用・要確認",
            "running": "実行中に中断・要確認"}
# binding_action's stops (preparation_one_pass.py): the settings need a look before any rerun.
BINDING_HISTORY_STOPS = frozenset(("binding-partially-applied", "binding-changed-after-verified-binding",
                                   "binding-record-incomplete", "binding-assigned-to-another-slot"))
STAGE_TEXT = {
    "softdenchi-interactive": "ソフト電池の導入",
    "softdenchi-silent": "ソフト電池の導入",
    "initialize": "prefixの初期化",
    "user-sid": "利用者のSIDの書き込み",
    "prefix-dll": "prefixのDLLの用意",
    "binding": "設定（3つのファイル）の書き換え",
}
# 1.4.1 resumed a game without proot when its prefix has the value and its Proton reads it (design:
# app update 7, 8). 1.4.3 keeps that code for a later version but does not resume there.
RESUME_WITHOUT_PROOT = False
# The records of a placed slot (its data and the finishing of its placement record), written by the run.
RECORD_ITEMS = ("save-manifest", "finish-placement")
SKIP_TEXT = {
    # The SID is computed only under proot as an ordinary user (design: app update 7, 8).
    "user-sid-without-proot": "proot なしで動いているため、利用者のSIDを計算できず、準備を進めません"
                              "（0.7.11 では「proot なしで実行」をオフにし、通常の利用者のセッションで prepare.sh を"
                              "実行すると準備できます。0.8.0 以降は、この版ではできません）",
    # Without proot prepare.sh only places the Proton and moves games to it (1.4.3, user 2026-12-10).
    "resume-without-proot": "準備の途中のゲームです。proot なしでは、この版は途中からの再開をしません",
    "user-sid-root-user": "利用者番号が0（root）のため、利用者のSIDを計算できず、準備を進めません"
                          "（通常の利用者のセッションで prepare.sh を実行してください）",
    "no-record-prefix-exists": "ツールの記録がなく、prefixがあります",
    "non-ascii-path": "EXEのパスに日本語などが含まれます（まとめての実行では準備しません。recovery.sh の1で準備できます）",
    "profile-not-automatic": "自動で選べる作品プロファイルがありません（recovery.sh の1で選んでください）",
    "not-superseded-by-this-bundle": "このバンドルが置き換える版ではありません（recovery.sh の2で移せます）",
    "returned-from-this-slot": "このProtonから戻してあります（recovery.sh の2で移せます）",
    "binding-note-missing": "割り当ての補足の記録が欠けています（recovery.sh の2で、理由を確かめてから移せます）",
    "screen-chose-another-proton": "DroidDeckの画面で別のProtonを選択中です",
    "bound-needs-more": "割り当て済みのゲームで、移す以外のことが要ります（recovery.sh の1で確かめてください）",
    "several-records": "このゲームの初期化の記録が複数あります",
    "redo-unfinished": "やり直しが途中で止まっています（recovery.sh の7を開いて、続きを終わらせてください）",
    # Why a game assigned elsewhere is not moved (design 3.3, the same text as the status check).
    "not-a-preparation-slot": "準備用Proton以外に割り当てられています（ツールは移しません）",
    "slot-not-placed-by-this-tool": "ツールが置いた記録のない準備用Protonに割り当てられています（DroidDeckの画面と同期のコマンドで移せます）",
    "slot-folder-missing-or-unregistered": "割り当て先の準備用Protonのフォルダーがないか、登録を読めません（DroidDeckの画面と同期のコマンドで移せます）",
    "slot-tool-id-differs": "割り当て先の準備用Protonの名前が、フォルダーの登録と違います（DroidDeckの画面と同期のコマンドで移せます）",
    "binding-running-record": "割り当ての書き換えが途中で止まった記録があります（recovery.sh の8でそろえ直せます）",
    "binding-failed-after-writing": "割り当ての書き換えが途中で失敗した記録があります（recovery.sh の8でそろえ直せます）",
    "no-verified-binding": "割り当てが完了した記録がありません",
    "not-assigned-to-a-placed-slot": "ツールが置いた準備用Protonに割り当てられていません（ツールは移しません）",
}
MANIFEST_SKIP_TEXT = {
    "mismatch": "同じ名前で別の中身の照合情報が保存されています",
    "broken": "保存済みの照合情報を読めません",
    "rules-differ": "保存済みの照合情報は照合規則の版が違います",
    "unknown": "保存済みの照合情報と比べられません",
}
OUTCOME_TEXT = {
    "runtime-changed-since-confirmation": "確認したときから、DroidDeckの中の環境が変わりました。もう一度 prepare.sh を実行してください",
    "confirmed-target-items-changed": "確認したときから、このゲームの割り当ての設定が変わりました",
    "manifest-save-failed": "照合情報を保存できませんでした。このProtonは置けていますが、戻す先には使えません",
    "placement-record-not-finished": "置く途中で止まった記録を仕上げられませんでした。status.sh で確かめてください",
    "manifest-mismatch": "同じ名前で別の中身の照合情報があるため、書き換えていません",
    "manifest-broken": "保存済みの照合情報を読めないため、書き換えていません",
    "manifest-rules-differ": "保存済みの照合情報は照合規則の版が違うため、書き換えていません",
    "records-without-a-move": "proot なしでは、移したゲームがあるときだけ行います。今回は移したゲームがないので行っていません",
}


def _text(value):
    import preparation_selection as selection
    return selection._text(value)


class Context:
    """Paths and inputs shared by the list and the run."""

    def __init__(self, directory, renderer, config, *, input_stream, output_stream, environment, steam, settings, home,
                 runtime_root, recipe=None, silent_launch=None):
        self.directory = safe_path(directory)
        self.renderer, self.config = renderer, config
        self.stream, self.output = input_stream, output_stream
        self.environment = environment
        self.home = safe_path(home)
        self.steam, self.settings = safe_path(steam), safe_path(settings)
        self.runtime_root = runtime_root
        self.recipe, self.silent_launch = recipe, silent_launch
        self.management = self.home / ".local/state/droiddeck-prefix-preparation/tool-store"

    def options(self, stream=None, output=None):
        return {"input_stream": self.stream if stream is None else stream,
                "output_stream": self.output if output is None else output, "environment": self.environment,
                "steam": self.steam, "settings": self.settings, "home": self.home, "runtime_root": self.runtime_root}

    def one_pass(self, **extra):
        from preparation_one_pass import interactive_one_pass
        sink = io.StringIO()
        return interactive_one_pass(self.directory, self.renderer, self.config, recipe=self.recipe,
                                    silent_launch=self.silent_launch, **self.options(output=extra.pop("output", sink)),
                                    **extra)


# ---- the list --------------------------------------------------------------------------------

def build(ctx):
    """Read-only list: {"global", "manifest", "items", "skipped", "groups", "consent"} (design 3.1-3.3)."""
    import preparation_selection as selection
    from preparation_assets import exe_identity
    from preparation_one_pass import _game_records
    from preparation_proton_update import (
        bundle_directory,
        classify,
        current_files,
        history,
        placed_roots,
        target_items,
    )
    from preparation_redo import waits_for_redo
    from preparation_slot_manifest import build as build_manifest
    from preparation_slot_manifest import placed_slots
    from preparation_slot_manifest import state as manifest_state
    from preparation_slot_removal import waits_for_removal
    from preparation_status import _slot
    from preparation_store import PrivateStore
    config = ctx.config
    bundle = bundle_directory(config)
    result = {"global": {"payload": "unverified", "slot": "unverified", "directory": None}, "manifest": None,
              "items": [], "skipped": [], "groups": {}, "consent": None, "bundle": bundle}
    slot = result["global"]
    try:
        _slot(slot, config, ctx.directory, ctx.renderer, ctx.steam, ctx.environment, ctx.runtime_root)
    except (OSError, ValueError, TypeError, KeyError) as error:
        from preparation_dependency_install import describe_error
        slot["error"] = describe_error(error, "batch-payload-and-slot")
    result["inventory"] = slot.pop("inventory", None)
    result["customization"] = slot.pop("customization", None)
    result["runtime"] = slot.pop("runtime_plan", None)
    if waits_for_removal(ctx.management, bundle):
        # Nothing of this slot is placed, completed, saved or assigned until 10 finished (design 8.3).
        result["blocked"] = "slot-removal-unfinished"
        return result
    if slot["payload"] != "verified":
        return result
    if slot["slot"] == "absent":
        result["items"].append({"kind": "place"})
        return result
    if slot["slot"] != "verified":
        return result
    source, _, games = selection.registration_catalog(ctx.environment)
    result["source"] = source
    if os.path.lexists(ctx.management):
        try:
            expected = build_manifest(bundle, bundle.replace(" ", "-", 1), result["inventory"],
                                      result["customization"].overlays,
                                      result["inventory"].captured["version"].decode("utf-8").strip())
            with PrivateStore(ctx.management) as store:
                result["manifest"], _ = manifest_state(store, bundle, expected)
        except (OSError, Invalid, TypeError, KeyError, ValueError, UnicodeError):
            result["manifest"] = "unknown"
    else:
        result["manifest"] = "missing"
    if os.path.lexists(ctx.management):
        try:
            with PrivateStore(ctx.management) as store:
                unfinished = unfinished_placements(store, bundle)
        except (OSError, Invalid, TypeError, KeyError, ValueError):
            unfinished = []
        if unfinished:
            # Before the slot data and any game: this slot then counts as placed by this tool (1.0.0, 7.1).
            result["items"].append({"kind": "finish-placement"})
    else:
        unfinished = []
    if not unfinished:
        # A matching slot that no record shows this tool placed is not finished either; it is listed (7.1).
        try:
            if os.path.lexists(ctx.management):
                with PrivateStore(ctx.management) as store:
                    placed_here = bundle in placed_slots(store)[0]
            else:
                placed_here = False
        except (OSError, Invalid, TypeError, KeyError, ValueError):
            placed_here = True  # Unknown: the status check names unreadable records.
        if not placed_here:
            result["placement"] = "not-placed-by-this-tool"
    if result["manifest"] == "missing":
        result["items"].append({"kind": "save-manifest"})
    records, unreadable = _game_records(ctx.management) if os.path.lexists(ctx.management) else ([], 0)
    result["unreadable_records"] = unreadable
    by_key = {}
    for item in records:
        by_key.setdefault(item["app_id"], []).append(item)
    profiles = config["game_preparation"]["profiles"]
    from preparation_game_prefix import automatic_profiles
    automatic = automatic_profiles(config["game_preparation"])
    moves, resumes, new = [], [], []
    roots, placed = (), {}
    if os.path.lexists(ctx.management):
        with PrivateStore(ctx.management) as store:
            roots, placed = placed_roots(store, ctx.steam, bundle)
    base_dir = ctx.steam / "steamapps/compatdata"
    for key in sorted(games, key=int):
        game = games[key]
        entry = {"app_id": key, "title": game["title"]}
        try:
            entry["targets"] = target_items(current_files(ctx.steam, ctx.settings), key)
        except (OSError, Invalid, TypeError, KeyError, ValueError) as error:
            result["skipped"].append({**entry, "reason": "unreadable:" + type(error).__name__})
            continue
        listed = by_key.get(key, [])
        try:
            waiting = waits_for_redo(ctx.management, key)
        except (OSError, Invalid, TypeError, KeyError, ValueError) as error:
            result["skipped"].append({**entry, "reason": "unreadable:" + type(error).__name__})
            continue
        if waiting:
            result["skipped"].append({**entry, "reason": "redo-unfinished"})
            continue
        if len(listed) > 1:
            result["skipped"].append({**entry, "reason": "several-records"})
            continue
        if listed:
            try:
                with PrivateStore(ctx.management) as store:
                    items, _ = history(store, key)
                decision = classify(current_files(ctx.steam, ctx.settings), key, bundle, placed, ctx.steam,
                                    tuple(config.get("supersedes", ())), items)
            except (OSError, Invalid, TypeError, KeyError, ValueError) as error:
                result["skipped"].append({**entry, "reason": "unreadable:" + type(error).__name__})
                continue
            verified = any(item["status"] == "binding-verified" for item in items)
            if decision["kind"] in ("move", "align"):
                if not decision["batch"]:
                    result["skipped"].append({**entry, "reason": decision["reason"]})
                    continue
                moves.append({**entry, "kind": decision["kind"], "decision": decision, "trial_id": listed[0]["trial_id"]})
                continue
            if decision["kind"] == "screen-other":
                result["skipped"].append({**entry, "reason": decision["reason"]})
                continue
            if decision["kind"] == "other" and verified:
                result["skipped"].append({**entry, "reason": decision["reason"]})
                continue
            _, plan = ctx.one_pass(select=(key, None), mode="plan", inventory=result["inventory"])
            if "fixed" not in plan:
                result["skipped"].append({**entry, "reason": plan.get("reason") or plan.get("error_class") or "stopped",
                                          "next_step": plan.get("next_step")})
                continue
            if decision["kind"] == "bound" and not plan["actions"]:
                # Ready to launch: nothing to do. A bound game without a completed binding record
                # still has its "binding" action, which writes the record (design: lifecycle 7.1).
                continue
            if verified and [action for action in plan["actions"] if action != "binding"]:
                result["skipped"].append({**entry, "reason": "bound-needs-more"})
                continue
            if without_proot(ctx.environment) and not RESUME_WITHOUT_PROOT:
                result["skipped"].append({**entry, "reason": "resume-without-proot"})
                continue
            resumes.append({**entry, "kind": "resume", "plan": plan})
            continue
        prefix_exists = os.path.lexists(base_dir / key) or (int(key) >= 2**31 and os.path.lexists(base_dir / str(int(key) - 2**32)))
        if prefix_exists:
            result["groups"].setdefault("no-record-prefix-exists", []).append(entry)
            continue
        if not str(game["exe"]).isascii():
            result["skipped"].append({**entry, "reason": "non-ascii-path"})
            continue
        if len(automatic) != 1:
            result["skipped"].append({**entry, "reason": "profile-not-automatic"})
            continue
        _, plan = ctx.one_pass(select=(key, automatic[0]), mode="plan", inventory=result["inventory"])
        if "fixed" not in plan:
            result["skipped"].append({**entry, "reason": plan.get("reason") or plan.get("error_class") or "stopped",
                                      "next_step": plan.get("next_step")})
            continue
        try:
            measured = exe_identity(safe_path(game["exe"]))["sha256"]
            entry["also_matches"] = [item["title"] for item in profiles
                                     if item["exe_sha256"] == measured and item["profile_id"] != automatic[0]]
        except (OSError, Invalid, ValueError):
            entry["also_matches"] = []
        new.append({**entry, "kind": "new", "plan": plan})
    ready = []
    for item in moves:
        item.update(roots=[str(root) for root in roots])
        # The same read-only plan as the run: a game it would stop is listed under "しないこと" (3.1, 4.4).
        try:
            plan, _, blockers, _ = plan_move_for(ctx, item["app_id"], item["trial_id"], item["decision"], item["roots"])
            item["dependencies"] = [{"dependency_id": value["dependency_id"], "state": value["state"]}
                                    for value in plan.dependencies]
            # The confirmation says when the game would run with another SID (design: app update 7).
            from preparation_user_sid import sid_changes
            item["user_sid_changes"] = sid_changes(
                plan.base.compatdata / "pfx", ctx.steam / "compatibilitytools.d" / plan.base.customization.directory,
                ctx.environment)
        except (OSError, Invalid, TypeError, KeyError, ValueError) as error:
            blockers = ["unreadable:" + type(error).__name__]
        if blockers:
            result["skipped"].append({"app_id": item["app_id"], "title": item["title"],
                                      "reason": "move-blocked:" + ",".join(blockers)})
            continue
        ready.append(item)
    result["items"].extend(ready + resumes + new)
    if without_proot(ctx.environment) and not any(item["kind"] in ("move", "align") for item in result["items"]):
        # Without proot the records of a placed slot are written only with a move (Codex review of 1.4.3,
        # high 2; user 2026-12-11): placing saves them itself, so alone they are not run here.
        held = [item["kind"] for item in result["items"] if item["kind"] in RECORD_ITEMS]
        if held:
            result["items"] = [item for item in result["items"] if item["kind"] not in held]
            result["records_held_without_proot"] = held
    elif without_proot(ctx.environment):
        # With a move they come after the moves and run only when one of them was done (Codex review of
        # 1.4.3, 2nd high 1): a move confirmed but skipped at the run then writes no slot record.
        result["items"] = ([item for item in result["items"] if item["kind"] not in RECORD_ITEMS] +
                           [item for item in result["items"] if item["kind"] in RECORD_ITEMS])
    for item in result["skipped"] + [entry for entries in result["groups"].values() for entry in entries]:
        item.pop("targets", None)  # Only items that run need their confirmed settings (not the result JSON).
    installs = [item for item in resumes + new if "softdenchi-silent" in item["plan"]["actions"]]
    if installs:
        result["consent"] = {"games": [item["title"] for item in installs], "asset": installs[0]["plan"]["asset"]}
    return result


def _skip_text(reason, next_step=None):
    if reason.startswith("move-blocked:"):
        from preparation_user_sid import BLOCKER_TEXT
        codes = reason.removeprefix("move-blocked:")
        notes = "".join(BLOCKER_TEXT[code] for code in codes.split(",") if code in BLOCKER_TEXT)
        return "移すと途中で止まる状態です（" + codes + "）。" + notes + "status.shで確かめてください"
    if reason.startswith("unreadable:"):
        return "記録や設定を読めません（" + reason.removeprefix("unreadable:") + "）。status.shで確かめてください"
    if reason in SKIP_TEXT:
        return SKIP_TEXT[reason]
    # A stop of menu 1's own checks: its reason and, when it has one, the same next step as the status check.
    return "止まる理由があります（" + reason + "）" + ("。" + next_step if next_step else "。status.shで確かめてください")


def show(ctx, listing):
    """Print the list (design 3.1). Returns whether "1" is offered."""
    output, config = ctx.output, ctx.config
    slot = listing["global"]
    print("このバンドルのProton: " + _text(listing["bundle"]) +
          ("（置き済み）" if slot["slot"] == "verified" else "（まだ置かれていません）" if slot["slot"] == "absent" else ""),
          file=output)
    if listing.get("blocked"):
        from preparation_slot_removal import UNFINISHED_TEXT
        print(UNFINISHED_TEXT, file=output)
        return False
    if slot["payload"] != "verified":
        error = slot.get("error") or {}
        print("このバンドルのProtonの配布物を照合できません（" + _text(str(error.get("reason") or error.get("error_class"))) +
              "）。NASのフォルダーの中身を、prepare.sh と同じフォルダーへコピーしてください。", file=output)
        return False
    if slot["slot"] not in ("verified", "absent") and slot.get("runtime") != "verified":
        error = slot.get("error") or {}
        print("DroidDeckの中の環境が、このツールの書き込みに必要な状態ではありません（" +
              _text(str(error.get("reason") or error.get("error_class"))) + "）。", file=output)
        print("DroidDeckを更新したあとなら、diagnose.sh を実行して、その結果を置いてください（何が変わったかを調べます）。",
              file=output)
        return False
    if slot["slot"] not in ("verified", "absent"):
        error = slot.get("error") or {}
        print("置いてある準備用Protonが配布物と一致しません（" + _text(str(error.get("reason") or error.get("error_class"))) +
              "）。", file=output)
        print("配布物は照合できました。同じ名前で置いてある準備用Protonの中身が違います。このバンドルでは"
              "準備も移すこともしません。違いはstatus.shで確かめられます。recovery.shの10で、新しいProtonを置き直せます"
              "（今のProtonは脇に残ります）。", file=output)
        return False
    print(file=output)
    items = listing["items"]
    if items:
        print("すること", file=output)
    for number, item in enumerate(items, 1):
        if item["kind"] == "place":
            print(f"  {number}) 新しいProtonを準備用slotに置く（確認に登録済みのゲームを1つ読むだけ）", file=output)
            print("     置いたあと、移すゲーム・新しく準備するゲームを出して、もう一度確認します。", file=output)
        elif item["kind"] == "save-manifest":
            print(f"  {number}) このProtonの照合情報を保存する（あとでこのProtonへ戻せるようにするため）", file=output)
        elif item["kind"] == "finish-placement":
            print(f"  {number}) このProtonを置いた記録を仕上げる（置く途中で止まった記録があります。"
                  "仕上げないと、あとで新しいProtonへ移せません）", file=output)
        elif item["kind"] in ("move", "align"):
            verb = "移す" if item["kind"] == "move" else "DroidDeckの画面で選んだ内容にそろえる"
            print(f"  {number}) " + _text(item["title"]) + f" [ID {item['app_id']}] を " + _text(listing["bundle"]) +
                  f" へ{verb}（今: " + _text(item["decision"]["source"]) + "）", file=output)
            print("     切り替えたあとの最初の起動は、prefixの更新で長くなることがあります。", file=output)
            if item.get("user_sid_changes"):
                from preparation_user_sid import SID_CHANGE_TEXT
                print("     " + SID_CHANGE_TEXT, file=output)
        elif item["kind"] == "resume":
            from preparation_game_prefix import validate_game_config
            from preparation_one_pass import action_text
            _, recipes = validate_game_config(config["game_preparation"])
            doing = "・".join(action_text(action, recipes) for action in item["plan"]["actions"]) or "照合だけ"
            print(f"  {number}) " + _text(item["title"]) + f" [ID {item['app_id']}] の準備を続きから進める（" +
                  _text(doing) + "）", file=output)
            if item["plan"].get("user_sid"):
                print("     利用者のSID（prefixに固定する値）: " + item["plan"]["user_sid"], file=output)
        else:
            profile = next(p for p in config["game_preparation"]["profiles"] if p["profile_id"] == item["plan"]["profile_id"])
            print(f"  {number}) " + _text(item["title"]) + f" [ID {item['app_id']}] を新しく準備する（" +
                  _text(profile["title"]) + "）", file=output)
            print("     利用者のSID（prefixに固定する値）: " + item["plan"]["user_sid"], file=output)
            if item["plan"].get("uses_softdenchi", True):
                print("     準備が終わったら起動して、ソフト電池の認証をしてください。", file=output)
            for title in item.get("also_matches", []):
                print("     このゲームは" + _text(title) + "のプロファイルとも一致します。" + _text(profile["title"]) +
                      "のプロファイルで準備します（ほかのプロファイルはrecovery.sh の1で選べます）。", file=output)
    if listing["consent"]:
        spec = config["dependency_installation"]["asset"]
        consent = listing["consent"]
        print(file=output)
        print(f"ソフト電池を入れるゲーム: {len(consent['games'])}本（" + _text("、".join(consent["games"])) + "）", file=output)
        print("  インストーラー " + _text(spec["filename"]) + "（SHA-256 " + spec["expected_sha256"][:16] + "…）を画面なしで実行（" +
              " ".join(consent["asset"]["arguments"]) + "）", file=output)
        print("  インストーラーに同梱された使用許諾に同意したうえで導入します。下の確認で y を選ぶと、その同意を含みます。", file=output)
        print("  使用許諾を画面で読んでから導入したい場合は、下の確認で n を選んで、recovery.sh の5を使ってください"
              "（新しいゲームは、先にrecovery.sh の4で初期化します）。", file=output)
        print("  導入後にSdProxyが残った場合は、recovery.sh の5と同じ条件を満たすものだけにSIGTERMを送ります（強制終了はしません）。",
              file=output)
        from preparation_vc_record import RELEASE_TEXT
        print("  " + RELEASE_TEXT, file=output)
    skipped, groups = listing["skipped"], listing["groups"]
    manifest = MANIFEST_SKIP_TEXT.get(listing.get("manifest"))
    placement = listing.get("placement") == "not-placed-by-this-tool"
    held = listing.get("records_held_without_proot")
    if skipped or groups or manifest or placement or held:
        print(file=output)
        print("しないこと", file=output)
        if held:
            print("  - " + "・".join({"save-manifest": "このProtonの照合情報の保存",
                                     "finish-placement": "このProtonを置いた記録の仕上げ"}[kind] for kind in held) +
                  ": proot なしでは、この版は移すゲームがあるときだけ一緒に行います", file=output)
        if placement:
            print("  - このProtonを置いた記録の仕上げ: ツールが置いた記録がありません（ツール以外で置かれたものとして扱い、"
                  "記録は作りません）。このProtonに割り当てたゲームは、あとで新しいProtonへツールでは移しません"
                  "（DroidDeckの画面と同期のコマンドで移せます）。", file=output)
        if manifest:
            print("  - このProtonの照合情報の保存: " + manifest + "（書き換えません）。このProtonへは、あとでツールでは戻せません"
                  "（DroidDeckの画面と同期のコマンドで戻せます）。", file=output)
        for item in skipped:
            print("  - " + _text(item["title"]) + f" [ID {item['app_id']}]: " +
                  _text(_skip_text(item["reason"], item.get("next_step"))), file=output)
        others = groups.get("no-record-prefix-exists", [])
        if others:
            print(f"  - ツールの記録がなく、prefixがあるゲーム（{len(others)}本）: " +
                  _text("、".join(item["title"] for item in others)), file=output)
            print("    ツールは既にあるprefixに書きません。準備したいゲームがあれば、recovery.sh の7でprefixを消して、"
                  "もう一度 prepare.sh を実行してください（登録はそのままで構いません。"
                  "ソフト電池を使わず標準のProtonで遊ぶゲームは、このままで構いません）。", file=output)
    if not items:
        print("することはありません。", file=output)
    print("DroidDeckに登録したゲームは、起動する前に prepare.sh を実行してください。", file=output)
    return bool(items)


# ---- running -----------------------------------------------------------------------------------

class Journal:
    """Progress of one run in the private store (design 6), written between steps."""

    def __init__(self, ctx, pinned=None):
        self.ctx, self.pinned = ctx, pinned
        self.run_id = "batch-" + secrets.token_hex(16)
        self.record = {"schema_version": 1, "kind": "batch-run", "tool_version": VERSION, "run_id": self.run_id,
                       "created_ns": time.time_ns(), "status": "running", "games": []}
        self.hash = None
        self.on_change = None

    def save(self):
        from preparation_store import PrivateStore
        with PrivateStore(self.ctx.management, create=True) as store, store.locked(RUNS_LOCK):
            if self.hash is None and self.pinned is not None:  # The first record of the run (lifecycle 3.4).
                require_pinned_runtime(self.ctx, self.pinned)
            self.hash = store.write_record(RUNS, self.run_id + ".json", self.record, self.hash)

    def ids(self, store, app_id, step, ids):
        """Record a step's ID with the locked store of that step, before the step writes (design 6)."""
        found = next((item for item in self.record["games"] if item["app_id"] == app_id), None)
        require(found is not None, "progress record of the game missing")
        found.setdefault("ids", {}).setdefault(step, {}).update(ids)
        self.hash = store.write_record(RUNS, self.run_id + ".json", self.record, self.hash)
        if self.on_change is not None:
            self.on_change(app_id, step, ids)

    def step(self, app_id, step, outcome=None, **extra):
        found = next((item for item in self.record["games"] if item["app_id"] == app_id and item["step"] == step), None)
        if found is None:
            found = {"app_id": app_id, "step": step, "started_ns": None, "outcome": None}
            self.record["games"].append(found)
        if outcome == "running" and found["started_ns"] is None:
            found["started_ns"] = time.time_ns()
        found.update(outcome=outcome, **extra)
        self.save()

    def listed(self, items):
        """Every confirmed item, not started yet, so an interrupted run shows the ones it never reached."""
        for item in items:
            self.record["games"].append({"app_id": item.get("app_id") or "-", "step": item["kind"], "started_ns": None,
                                         "outcome": "not-started"})


ID_RECORDS = {"trial_id": "game-prefixes", "record_id": "prefix-dlls", "install_id": "dependency-installs",
              "binding_id": "bindings"}


def _record_or_none(store, directory, name):
    """A private record, None when it does not exist, {} when it exists but cannot be read."""
    try:
        found, _ = store.read_record(directory, name)
        return found if type(found) is dict else {}
    except FileNotFoundError:
        return None
    except Invalid as error:
        return None if str(error) == "managed record missing" else {}
    except (OSError, ValueError):
        return {}


def _exists(path):
    try:
        os.lstat(path)
        return True
    except OSError:
        return False


def _binding_files(note, files):
    """``after`` when every file the binding changes already holds its new bytes, else ``mixed`` (design 6)."""
    states = set()
    for name, entry in note["files"].items():
        if not entry["changed"]:
            continue  # Files the binding does not change are not counted (4.6).
        raw = files.get(name) if files else None
        current = None if raw is None else hashlib.sha256(raw).hexdigest()
        states.add("after" if current == entry["after_sha256"] else
                   "before" if current == entry["before_sha256"] else "other")
    return "after" if states == {"after"} else "mixed"


def _target_written(note, files, app):
    """Every file the binding changes assigns its slot for this game (design 6, the 4.6 judgement).

    The files are shared by every game, so whole-file hashes change when another game's
    entry changes; the target's own items are read again instead.
    """
    from preparation_proton_update import bound_files, tool_id_of
    if not files:
        return False
    changed = {name for name, entry in note["files"].items() if entry["changed"]}
    found = set(bound_files(files, app, note["directory"], tool_id_of(note["directory"])))
    return bool(changed) and changed <= found


def reconcile(store, record, *, home=None, files=None, details=None):
    """Outcome of each game of an interrupted run, from its journaled IDs and what they made (design 6).

    "done" when the game's binding record is verified; "partial" when a record of a journaled
    ID exists, or something made under that ID before its record (an installer's input folder,
    a binding's backups); "skipped" when the game started but nothing with its IDs was written
    (a binding note alone: it is written before the binding record and changes no setting).
    For a binding that did not finish, the three files (``files``) are compared with the note's
    per-file hashes, never with ``completed_files``: ``details[app] = "final-check-only"``
    when every changed file already holds its new bytes. Journaled outcomes are kept.
    """
    from preparation_proton_update import NOTES, validate_note
    from preparation_store import COMPONENT
    result = {}
    for item in record.get("games", []):
        app = item["app_id"]
        if item.get("outcome") in ("done", "not-started", "skipped", "partial"):
            result[app] = item["outcome"]
            continue
        evidence, done = False, False
        for ids in item.get("ids", {}).values():
            for name, value in ids.items():
                directory = ID_RECORDS.get(name)
                if directory is None or type(value) is not str or not COMPONENT.fullmatch(value):
                    continue
                found = _record_or_none(store, directory, value + ".json")
                if found is not None:
                    evidence = True
                    done = done or (name == "binding_id" and found.get("status") == "binding-verified")
                    if name == "binding_id" and found.get("status") != "binding-verified" and details is not None:
                        note = _record_or_none(store, NOTES, value + ".json")
                        try:
                            validate_note(note)
                            if note["binding_id"] == value and (_binding_files(note, files) == "after" or
                                                                _target_written(note, files, app)):
                                details[app] = "final-check-only"
                        except (Invalid, TypeError, KeyError, ValueError):
                            pass
                elif name == "binding_id":
                    evidence = evidence or _exists(store.root / "backups" / value)
                elif name == "install_id" and home is not None:
                    evidence = evidence or _exists(
                        Path(home) / ".local/share/droiddeck-preparation-work" / str(app) / "inputs" / value)
        result[app] = "done" if done else "partial" if evidence else "skipped"
    return result


def close_runs(ctx, records, pinned):
    """Mark interrupted runs as reviewed once a new run starts (the operator has seen them). The runtime
    is held to the confirmed screen (``pinned``) under the same lock (design: lifecycle 3.4)."""
    from preparation_store import PrivateStore
    for record in records:
        with PrivateStore(ctx.management) as store, store.locked(RUNS_LOCK):
            require_pinned_runtime(ctx, pinned)
            current, digest = store.read_record(RUNS, record["run_id"] + ".json")
            current["status"] = "reviewed"
            store.write_record(RUNS, record["run_id"] + ".json", current, digest)


def interrupted_runs(ctx):
    """Earlier runs that did not finish (shown on the first screen)."""
    from preparation_store import PrivateStore
    found = []
    if not os.path.lexists(ctx.management):
        return found
    with PrivateStore(ctx.management) as store:
        try:
            with store.directory((RUNS,)) as fd:
                names = sorted(store._names(fd))
        except FileNotFoundError:
            return found
        for name in names:
            if name.startswith("tmp-"):
                continue
            try:
                record, _ = store.read_record(RUNS, name)
            except (OSError, Invalid, ValueError):
                continue
            if record.get("status") == "running":
                found.append(record)
    return found


def _write_private(ctx, protected, name, report):
    """Atomic private copy of the result, rewritten after each step (design 6)."""
    import preparation_selection as selection
    folder = selection._private_report_directory(ctx.home, protected)
    temporary = folder / (name + "." + secrets.token_hex(8) + ".tmp")
    raw = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode()
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, folder / name)
    return folder / name


def unfinished_placements(store, directory):
    """Installation records of ``directory`` left running or needing inspection (read-only, any tool version)."""
    from preparation_tool_writer import validate_installation_record
    found = []
    try:
        with store.directory(("installations",)) as fd:
            names = sorted(store._names(fd))
    except FileNotFoundError:
        return found
    for name in names:
        if name.startswith("tmp-"):
            continue
        try:
            record, digest = store.read_record("installations", name)
            validate_installation_record(record, any_version=True)
        except (OSError, Invalid, TypeError, KeyError, ValueError):
            continue
        if record["directory"] == directory and record["status"] in ("running", "needs-inspection"):
            found.append((name, record, digest))
    return found


RUNTIME_CHANGED = "runtime-changed-since-confirmation"


def require_pinned_runtime(ctx, pinned, current=None):
    """Every writing step of a run: DroidDeck's runtime is still the one the confirmed screen measured,
    with the same differences (design: lifecycle 3.4). ``current`` is a runtime plan a step just made;
    without it the runtime is measured now."""
    from preparation_runtime_context import plan_runtime_environment
    if current is None:
        current = plan_runtime_environment(ctx.runtime_root, ctx.config["runtime_reference"], ctx.environment)
    require(pinned is not None and current.identity_digest == pinned.identity_digest and current.drift == pinned.drift,
            RUNTIME_CHANGED)


def _finish_placement(ctx, listing):
    """Finish the records of an interrupted placement of the bundle slot (1.0.0, 7.1); failures are reported."""
    try:
        return _finish_placement_locked(ctx, listing), None
    except (OSError, Invalid, TypeError, KeyError, ValueError, UnicodeError) as error:
        return "failed", {"error_class": type(error).__name__, "reason": str(error) if isinstance(error, Invalid) else None}


def _finish_placement_locked(ctx, listing):
    """A record that reached publication becomes installed-tree-verified when the placed tree verifies now
    and its staging wrapper is gone or empty (the checks the placement would have made last); an earlier
    running record becomes failed (its staging folder is kept, as on any failure)."""
    import stat as stat_module

    from preparation_payload import verify_fex_runtime_tree
    from preparation_slot_removal import require_finished
    from preparation_store import PrivateStore
    from preparation_tool_writer import validate_installation_record
    bundle = listing["bundle"]
    tools = safe_path(ctx.steam / "compatibilitytools.d", ctx.steam)
    tool = safe_path(tools / bundle, ctx.steam)
    with PrivateStore(ctx.management, create=True) as store, \
            store.locked(hashlib.sha256(str(tool).encode()).hexdigest()):
        require_pinned_runtime(ctx, listing["runtime"])
        require_finished(store, bundle)
        verify_fex_runtime_tree(tool, listing["inventory"], listing["customization"].overlays)
        left = changed = 0
        for name, record, digest in unfinished_placements(store, bundle):
            try:
                staging = tools / record["staging_name"]
                holds_tree = False
                if os.path.lexists(staging):
                    info = os.lstat(staging)
                    require(stat_module.S_ISDIR(info.st_mode) and info.st_uid == os.getuid(), "staging folder unexpected")
                    with os.scandir(staging) as entries:
                        holds_tree = any(True for _ in entries)
                if record["phase"] == "publish-intent" and holds_tree:
                    # The tree never left its staging folder: this record did not publish (the slot in place is
                    # another placement's). Its staging folder is kept, as on any failure.
                    record.update(status="failed", phase="tree-verified", published=False)
                elif record["phase"] in ("publish-intent", "published", "post-verified") and not holds_tree:
                    # post-verified: the writer's last save failed and its retry kept needs-inspection.
                    if os.path.lexists(staging):
                        os.rmdir(staging)  # Only the empty wrapper the placement would have removed last.
                    record.update(status="installed-tree-verified", phase="post-verified", published=True)
                elif record["phase"] in ("publish-intent", "published", "post-verified"):
                    left += 1  # Published, yet its staging folder is not empty: left for inspection.
                    continue
                else:
                    record.update(status="failed")
                validate_installation_record(record, any_version=True)
                store.write_record("installations", name, record, digest)
                changed += 1
            except (OSError, Invalid, TypeError, KeyError, ValueError):
                left += 1  # The other records are still finished.
    if left:
        return "partial" if changed else "not-finished"
    return "finished"


def _save_manifest(ctx, listing):
    """Save the bundle slot's verification data; a failure is reported and the run goes on (design 4.7)."""
    try:
        return _save_manifest_locked(ctx, listing), None
    except (OSError, Invalid, TypeError, KeyError, ValueError, UnicodeError) as error:
        return "failed", {"error_class": type(error).__name__, "errno": getattr(error, "errno", None),
                          "reason": str(error) if isinstance(error, Invalid) else None}


def _save_manifest_locked(ctx, listing):
    from preparation_payload import verify_fex_runtime_tree
    from preparation_slot_manifest import build as build_manifest
    from preparation_slot_manifest import save
    from preparation_slot_removal import require_finished
    from preparation_store import PrivateStore
    bundle = listing["bundle"]
    tool = safe_path(ctx.steam / "compatibilitytools.d" / bundle, ctx.steam)
    inventory, custom = listing["inventory"], listing["customization"]
    with PrivateStore(ctx.management, create=True) as store, \
            store.locked(hashlib.sha256(str(tool).encode()).hexdigest()):
        require_pinned_runtime(ctx, listing["runtime"])
        require_finished(store, bundle)
        verify_fex_runtime_tree(tool, inventory, custom.overlays)
        version = inventory.captured["version"].decode("utf-8").strip()
        return save(store, bundle, build_manifest(bundle, bundle.replace(" ", "-", 1), inventory, custom.overlays, version))


def plan_move_for(ctx, key, trial_id, decision, roots, stop=None):
    """Read-only move plan of one game: (plan, refresh, blockers, stop); the list, the status and the run use it.
    ``stop`` is the process check to use (status.sh keeps its counts, 1.4.2); a new one when not given."""
    import preparation_selection as selection
    from preparation_game_prefix import RECORDS
    from preparation_processes import ProcessStopCheck
    from preparation_proton_update import plan_move
    from preparation_store import PrivateStore
    with PrivateStore(ctx.management) as store:
        record, digest = store.read_record(RECORDS, trial_id + ".json")
    source, _, _ = selection.registration_catalog(ctx.environment)
    if stop is None:
        stop = ProcessStopCheck(safe_path(ctx.steam / "steamapps/compatdata" / key, ctx.steam))
    plan, refresh, blockers = plan_move(
        record=record, digest=digest, decision=decision, roots=tuple(Path(root) for root in roots),
        config=ctx.config, directory=ctx.directory, renderer=ctx.renderer, steam=ctx.steam, settings=ctx.settings,
        home=ctx.home, environment=ctx.environment, runtime_root=ctx.runtime_root, source=source, stop=stop)
    return plan, refresh, blockers, stop


def _run_move(ctx, item, listing, journal):
    """Move or align one game (design 4.2-4.6) with the code of operation 5; returns (outcome, detail)."""
    from preparation_proton_update import apply_move
    from preparation_store import PrivateStore
    key, decision = item["app_id"], item["decision"]
    started = False
    try:
        plan, refresh, blockers, stop = plan_move_for(ctx, key, item["trial_id"], decision, item["roots"])
        if blockers:
            return "skipped", {"blockers": blockers}
        # apply_move compares its own plan again under the lock, so the pin holds up to the write.
        require_pinned_runtime(ctx, listing["runtime"], plan.base.runtime)
        lock = hashlib.sha256(str(plan.base.compatdata).encode()).hexdigest()
        with _NotAboutGame(lambda: PrivateStore(ctx.management)) as store, _NotAboutGame(lambda: store.locked(lock)):
            def before(run_id):
                nonlocal started
                journal.ids(store, key, "binding", {"binding_id": run_id})
                started = True
            result = apply_move(store, plan, refresh, stop, key=key, decision=decision, config=ctx.config,
                                steam=ctx.steam, targets=item["targets"], before=before)
        return ("done" if result["status"] == "binding-verified" else "partial"), {"binding": result}
    except _LockFailed as failed:
        from preparation_dependency_install import describe_error
        return "skipped", {"error": describe_error(failed.error, "batch-move-lock"), "run_stop": True}
    except (OSError, ValueError, TypeError, KeyError) as error:
        from preparation_dependency_install import describe_error
        detail = {"error": describe_error(error, "batch-move")}
        if not started and str(error) in LOCK_REASONS:
            detail["run_stop"] = True  # The DroidDeck settings lock taken inside the binding writer.
        return ("partial" if started else "skipped"), detail


class _LockFailed(Exception):
    def __init__(self, error):
        super().__init__(str(error))
        self.error = error


class _NotAboutGame:
    """Opening the private store or taking a move's lock: a failure there is not about this game,
    so the run ends instead of going on to the next game (design 6)."""

    def __init__(self, factory):
        self.factory, self.held = factory, None

    def __enter__(self):
        try:
            self.held = self.factory()
            return self.held.__enter__()
        except (OSError, ValueError) as error:
            raise _LockFailed(error) from error

    def __exit__(self, *details):
        return self.held.__exit__(*details)


def _run_one_pass(ctx, item, journal):
    def noted(store, step, ids):
        journal.ids(store, item["app_id"], step, ids)
    _, report = ctx.one_pass(select=(item["app_id"], item["plan"]["profile_id"] if item["kind"] == "new" else None),
                             mode="run", expected=item["plan"], output=ctx.output, journal=noted,
                             targets=item["targets"])
    if report.get("status") == "ready-to-launch":
        return "done", {"report": report}
    wrote = bool(report.get("writes_may_exist")) or any(step.get("record") or step.get("result") or step.get("step") == "initialize"
                                                        for step in report.get("steps", []))
    detail = {"report": report}
    if not wrote and report.get("reason") in LOCK_REASONS:
        detail["run_stop"] = True
    return ("partial" if wrote else "skipped"), detail


def _targets_now(ctx, key):
    from preparation_proton_update import current_files, target_items
    return target_items(current_files(ctx.steam, ctx.settings), key)


def run(ctx, listing, protected, report=None):
    """Run the confirmed items in order (design 6), updating ``report`` (returned too).

    Before a game starts, its items in the three files must be the confirmed ones (3.5);
    other games' entries may have changed (earlier steps write them). The result is written
    after every step: privately, and to the shared copy once it exists.
    """
    import preparation_selection as selection
    selection._private_report_directory(ctx.home, protected)  # Creates the private folders on a new device.
    journal = Journal(ctx, listing["runtime"] if listing["items"] else None)
    journal.listed(listing["items"])
    journal.save()  # Before the result names the run: a stop here leaves no ID of a record never written.
    report = {} if report is None else report
    report.update({"mode": MODE, "tool_version": VERSION, "run_id": journal.run_id, "bundle": listing["bundle"],
                   "items": [{"kind": item["kind"], "app_id": item.get("app_id"), "outcome": "not-started"}
                             for item in listing["items"]],
                   "skipped_before": listing["skipped"], "groups": listing["groups"], "preparation_complete": False})
    name = journal.run_id + ".json"
    state = {"shared": None}

    def write_results():
        _write_private(ctx, protected, name, report)
        state["shared"] = _update_shared(ctx, protected, report, state["shared"])
        report["shared_result"] = None if state["shared"] is None else str(state["shared"])

    def changed(app_id, step, ids):
        for entry in report["items"]:
            if entry["app_id"] == app_id and entry["outcome"] in ("not-started", "running"):
                entry.update(outcome="running")
                entry.setdefault("ids", {}).setdefault(step, {}).update(ids)
                break
        write_results()
    journal.on_change = changed
    stopped = False
    for index, item in enumerate(listing["items"]):
        entry = report["items"][index]
        if stopped:
            break
        app = item.get("app_id") or "-"
        try:
            require_pinned_runtime(ctx, listing["runtime"])
            changed_runtime = None
        except (OSError, Invalid, TypeError, KeyError, ValueError) as error:
            changed_runtime = str(error) if isinstance(error, Invalid) else type(error).__name__
        if changed_runtime is None:
            journal.step(app, item["kind"], "running")  # Never "running" for an item that will not start.
        if changed_runtime is not None:
            # Not about this game: nothing of it is written and the run ends (design: lifecycle 3.4).
            entry.update(outcome="skipped", reason=changed_runtime, run_stop=True)
        elif (item["kind"] in RECORD_ITEMS and without_proot(ctx.environment)
              and not any(done["kind"] in ("move", "align") and done["outcome"] == "done" for done in report["items"])):
            # Without proot only together with a move that was done (1.4.3; listed after the moves).
            entry.update(outcome="skipped", reason="records-without-a-move")
        elif item["kind"] == "finish-placement":
            finished, error = _finish_placement(ctx, listing)
            entry.update(outcome="done" if finished == "finished" else "skipped", state=finished)
            if finished != "finished":
                entry.update(reason="placement-record-not-finished", **({"error": error} if error else {}))
            if error and error.get("reason") == RUNTIME_CHANGED:
                entry.update(reason=RUNTIME_CHANGED, run_stop=True)
        elif item["kind"] == "save-manifest":
            saved, error = _save_manifest(ctx, listing)
            entry.update(outcome="done" if saved in ("created", "same") else "skipped", state=saved)
            if saved not in ("created", "same"):
                entry.update(reason="manifest-save-failed" if saved == "failed" else "manifest-" + saved,
                             **({"error": error} if error else {}))
            if error and error.get("reason") == RUNTIME_CHANGED:
                entry.update(reason=RUNTIME_CHANGED, run_stop=True)  # As before an item: the run ends.
        else:
            try:
                same = _targets_now(ctx, item["app_id"]) == item["targets"]
            except (OSError, Invalid, TypeError, KeyError, ValueError):
                same = False
            if not same:
                entry.update(outcome="skipped", reason="confirmed-target-items-changed")
            elif item["kind"] in ("move", "align"):
                outcome, detail = _run_move(ctx, item, listing, journal)
                entry.update(outcome=outcome, **detail)
            else:
                outcome, detail = _run_one_pass(ctx, item, journal)
                result = detail["report"]
                entry.update(outcome=outcome, status=result.get("status"), reason=result.get("reason"),
                             stage=result.get("stage"), report=result, **({"run_stop": True} if detail.get("run_stop") else {}))
        journal.step(app, item["kind"], entry["outcome"])
        write_results()
        if entry["outcome"] == "partial" or entry.pop("run_stop", False):
            stopped = True  # A stop after writing, or one not about this game, ends the run (design 6).
            if entry["outcome"] != "partial":
                entry["run_stopped"] = True
                write_results()
    journal.record["status"] = "finished"
    journal.save()
    return report


def _update_shared(ctx, protected, report, path):
    """Create the shared result once, then replace it atomically after each step (design 6)."""
    import preparation_selection as selection
    try:
        if path is None:
            saved, _ = selection.save_selection_result(ctx.directory, ctx.home, report, protected)
            return Path(saved)
        raw = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode()
        temporary = path.parent / (path.name + "." + secrets.token_hex(8) + ".tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        return path
    except (OSError, ValueError):
        return path  # The private copy is kept either way.


def show_outcomes(ctx, report, listing):
    output = ctx.output
    print(file=output)
    print("結果", file=output)
    for item, entry in zip(listing["items"], report["items"], strict=True):
        label = {"place": "Protonを置く", "save-manifest": "照合情報の保存",
                 "finish-placement": "置いた記録の仕上げ"}.get(item["kind"]) or \
            (_text(item["title"]) + f" [ID {item['app_id']}]")
        reason = entry.get("reason") or (entry.get("error") or {}).get("reason") or \
            (entry.get("error") or {}).get("error_class") or ",".join(entry.get("blockers", []))
        reason = OUTCOME_TEXT.get(reason, reason)
        if entry.get("reason") in ("manifest-save-failed", "placement-record-not-finished") and entry.get("error"):
            reason += "／理由: " + str(entry["error"].get("reason") or entry["error"].get("error_class"))
        state = OUTCOMES[entry["outcome"]]
        if item["kind"] == "finish-placement" and entry.get("state") == "partial":
            state = "一部だけ仕上げ・要確認"  # Some records were finished; the run goes on (the slot is verified).
        print("  " + label + ": " + state + (f"（{_text(str(reason))}）" if reason else ""), file=output)
        if entry.get("run_stopped"):
            print("    このゲームによらない理由で止まったため、このあとのゲームは実行していません。", file=output)
        if entry["outcome"] in ("partial", "running"):
            for line in _partial_lines(ctx, item, entry):
                print("    " + line, file=output)
    ready = [item for item, entry in zip(listing["items"], report["items"], strict=True)
             if entry["outcome"] == "done" and item["kind"] in ("move", "align", "new", "resume")]
    if ready:
        print("起動してよいゲーム: " + _text("、".join(item["title"] for item in ready)), file=output)
        if any(item["kind"] == "new" and item["plan"].get("uses_softdenchi", True) for item in ready):
            print("新しく準備したゲームは、起動したらソフト電池の認証をしてください。", file=output)
        if any(item["kind"] in ("move", "align") for item in ready):
            print("移したゲームは、切り替えたあとの最初の起動が長くなることがあります。", file=output)


def _backup_exists(ctx, binding_id):
    if not isinstance(binding_id, str) or not re.fullmatch(r"binding-[0-9a-f]{32}", binding_id):
        return False
    try:
        return stat.S_ISDIR(os.lstat(Path(ctx.management) / "backups" / binding_id).st_mode)
    except OSError:
        return False


def _partial_lines(ctx, item, entry):
    """What a stop after writing left behind, by stage (design 6); the backup only when it exists."""
    ids = entry.get("ids") or {}
    if item["kind"] in ("move", "align"):
        steps = ["binding"]
    else:
        steps = [step for step in STAGE_TEXT if any(key.split(":", 1)[0] == step for key in ids)]
        stage = (entry.get("report") or {}).get("stage")
        if stage in STAGE_TEXT and stage not in steps:
            steps.append(stage)
    stage = steps[-1] if steps else None
    binding_id = (ids.get("binding") or {}).get("binding_id")
    # Stopped at binding before any binding run began (its id is recorded before the first settings
    # write): this run did not touch the settings (a running game, a dependency not verified, a plan
    # changed right before the write), and the next run continues from the initialized prefix or
    # names why it cannot (design: no-SoftDenchi 4.4). A binding history that needs a look (the
    # settings may be half written by an earlier run) keeps the earlier text.
    reason = str((entry.get("report") or {}).get("reason") or "")
    before_binding = (stage == "binding" and item["kind"] not in ("move", "align") and binding_id is None and
                      reason not in BINDING_HISTORY_STOPS)
    if before_binding:
        lines = ["「" + STAGE_TEXT[stage] + "」の前で止まりました（設定は書き換えていません）。"]
    else:
        lines = [("「" + STAGE_TEXT[stage] + "」の途中かその後で止まりました。") if stage else "書き込みのあとで止まりました。"]
    if _backup_exists(ctx, binding_id):
        lines.append(f"書き換える前の設定のバックアップが私有記録（backups/{binding_id}）にあります。")
    elif stage == "binding" and not before_binding:
        lines.append("設定のバックアップは作られていません（設定はまだ書き換えていない可能性があります）。")
    if stage == "binding" and not before_binding:
        lines.append("再実行では飛ばされます（設定の書き換えが途中で止まった状態は、もう一度実行しても書き換える前に止まるため）。")
    else:
        lines.append("再実行では続きから準備します（続きから行えない状態なら、一覧の「しないこと」に理由が出ます）。")
    lines.append("このあとのゲームは実行していません。status.shで確かめてください。")
    return lines


def place_automatically(ctx, preferred=(), pinned=None, replacer=None):
    """Place the bundle slot with an automatically chosen confirmation registration (design 3.6).

    ``replacer`` (recovery.sh 10) replaces the slot in place: it is given the locked store right
    before the writer and returns the writer's ``replacing`` steps."""
    import preparation_selection as selection
    from preparation_installation import plan_installation
    from preparation_proton_update import bundle_directory
    from preparation_slot_removal import require_finished
    from preparation_static_placement import (
        _confirmation_candidates,
        _same_plan,
        apply_static_placement,
        plan_confirmed_placement,
    )
    from preparation_store import PrivateStore
    from preparation_target import pin_registration
    config = ctx.config
    source, _, games = selection.registration_catalog(ctx.environment)
    selection._private_report_directory(ctx.home, [ctx.steam, ctx.settings])  # Creates the private folders.
    selectable, excluded = _confirmation_candidates(games, ctx.steam, ctx.settings, ctx.management)
    order = sorted(selectable, key=lambda key: (key not in preferred, int(key)))
    skipped = []
    payload = config["payload"]
    archive = selection._archive(ctx.directory, payload)
    for key in order:
        exe = safe_path(games[key]["exe"])
        try:
            pin_registration(source, key, exe.parent, ctx.steam)
        except (OSError, ValueError) as error:
            skipped.append({"app_id": key, "reason": str(error) if isinstance(error, ValueError) else type(error).__name__})
            continue

        def refresh(key=key, exe=exe):
            installation = plan_installation(archive=archive, sha512=payload["sha512"], archive_root=payload["root"],
                mode=payload["mode"], runtime_root=ctx.runtime_root, runtime_audit=config["runtime_reference"],
                registrations=source, registration_id=key, exe_root=exe.parent, steam=ctx.steam, renderer=ctx.renderer,
                parent_environment=ctx.environment, tool_slot="preparation", archive_from_folder=True,
                replacing=replacer is not None)
            if pinned is not None:  # Also the plan made again under the lock, and the writer's refreshes.
                require_pinned_runtime(ctx, pinned, installation.runtime)
            return plan_confirmed_placement(installation, config["placement_review"], ctx.management, ctx.settings)
        try:
            plan = refresh()
        except (OSError, ValueError) as error:
            if getattr(error, "preparation_check", None) == "target-registration-exe":
                skipped.append({"app_id": key, "reason": str(error) if isinstance(error, ValueError) else type(error).__name__})
                continue
            raise  # Common to every registration (payload, runtime, capacity): stop once.
        compatdata = safe_path(ctx.steam / "steamapps/compatdata" / key, ctx.steam)
        failed = None
        with PrivateStore(ctx.management, create=True) as store, \
                store.locked(hashlib.sha256(str(compatdata).encode()).hexdigest()):
            try:
                again = refresh()
            except (OSError, ValueError) as error:
                # This registration failed in the plan made again under the lock, before anything is placed.
                if getattr(error, "preparation_check", None) != "target-registration-exe":
                    raise
                failed = error
            if failed is None:
                require(_same_plan(again, plan), "static placement plan changed")
                if replacer is None:
                    require_finished(store, bundle_directory(config))
                    result = apply_static_placement(plan, refresh, store, plan.digest)
                else:
                    result = apply_static_placement(plan, refresh, store, plan.digest, replacer(store))
        if failed is not None:
            skipped.append({"app_id": key, "reason": str(failed) if isinstance(failed, ValueError) else type(failed).__name__})
            continue
        return {"confirmation": key, "title": games[key]["title"], "skipped_candidates": skipped,
                "excluded": [list(item) for item in excluded], "result": result}
    error = Invalid("no registered game can confirm the placement")
    error.skipped_candidates, error.excluded = skipped, [list(item) for item in excluded]
    raise error


def interactive_batch(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                      steam=None, settings=None, home=None, runtime_root=Path("/"), recipe=None, silent_launch=None):
    """prepare.sh (1.0.0): the list of design 3.1, then one yes/no confirmation runs everything listed."""
    import sys

    from preparation_dependency_install import describe_error
    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    environment = os.environ if environment is None else environment
    home = safe_path(home if home is not None else Path.home())
    import preparation_selection as selection
    ctx = Context(directory, renderer, config, input_stream=stream, output_stream=output, environment=environment,
                  steam=steam if steam is not None else home / ".local/share/Steam",
                  settings=settings if settings is not None else home / ".local/share/droiddeck-compat", home=home,
                  runtime_root=runtime_root, recipe=recipe, silent_launch=silent_launch)
    protected = [ctx.steam, ctx.settings]
    listing, offered, earlier, listed = None, False, [], False
    try:
        earlier = interrupted_runs(ctx)
        if earlier:
            from preparation_store import PrivateStore
            with PrivateStore(ctx.management) as store:
                try:
                    from preparation_proton_update import current_files
                    files = current_files(ctx.steam, ctx.settings)
                except (OSError, Invalid, ValueError):
                    files = None
                for record in earlier:
                    details = {}
                    outcomes = reconcile(store, record, home=ctx.home, files=files, details=details)
                    print("前回のまとめての実行が途中で終わっています（" + record["run_id"][:14] + "…）:", file=output)
                    for app, outcome in outcomes.items():
                        if app == "-":
                            continue  # The slot data item: nothing of a game.
                        extra = ""
                        if outcome == "partial":
                            extra = ("（設定はすべて書き換え済みで、最後の確認だけが済んでいません。"
                                     if details.get(app) == "final-check-only" else "（") + \
                                "status.shで確かめてください）"
                        print("  ID " + _text(str(app)) + ": " + OUTCOMES[outcome] + extra, file=output)
        print("配布物・準備用Proton・登録済みのゲームを照合しています（何も変更しません）。", file=output, flush=True)
        listing = build(ctx)
        offered = show(ctx, listing)
        listed = True
    except (OSError, ValueError, TypeError, KeyError) as error:
        detail = describe_error(error, "batch-list")
        print("一覧を作れませんでした（" + _text(str(detail.get("reason") or detail.get("error_class"))) + "）。", file=output)
    print(file=output)
    if not (listed and _verified(listing)):
        # Could not verify: never the same as "nothing to do" (1.0.0).
        print("照合できなかったため、何も変更していません。", file=output)
        return 1, None
    if not offered:
        return 0, None  # The list already said there is nothing to do.
    _print_notes(ctx, listing)
    if not confirm(stream, output, "この内容で実行しますか？"):
        print("取り消しました。", file=output)
        return 0, None
    report = {"mode": MODE, "tool_version": VERSION, "preparation_complete": False,
              # The shared result is rewritten from this report, so it carries the identity itself.
              "bundle_identity": selection.bundle_identity(config)}
    _record_drift(report, listing)
    try:
        # Stops before a device without a private store gets one; each record is held to the screen again
        # under its lock (design: lifecycle 3.4).
        require_pinned_runtime(ctx, listing["runtime"])
        close_runs(ctx, earlier, listing["runtime"])
        if listing["items"] and listing["items"][0]["kind"] == "place":
            print("新しいProtonを置いています。", file=output, flush=True)
            report["placement"] = place_automatically(ctx, _assigned_to_slots(ctx), listing["runtime"])
            # What the screen that confirmed the placement showed; empty when nothing differed.
            report["placement"]["runtime_drift"] = list(listing["runtime"].drift)
            _show_placement(ctx, report["placement"])
            print("新しいProtonを置きました。移すゲーム・新しく準備するゲームを確かめています。", file=output, flush=True)
            listing = build(ctx)
            if not show(ctx, listing):
                if not _verified(listing):
                    # The slot is written; what follows could not be verified (1.0.0).
                    error = listing["global"].get("error") or {}
                    report.update(status="stopped-after-placement", stage=error.get("check"),
                                  reason=error.get("reason") or error.get("error_class"))
                    print("新しいProtonは置きました。そのあとの照合で止まったため、ゲームの準備・移動はしていません。", file=output)
                return _finish(ctx, protected, report)
            _record_drift(report, listing)
            _print_notes(ctx, listing)  # This screen's values are the ones the run is held to.
            if not confirm(stream, output, "この内容で実行しますか？"):
                print("取り消しました（新しいProtonは置いたままです）。", file=output)
                return _finish(ctx, protected, report)
        print("実行しています。操作が終わるまで、ゲームを起動しないでください。", file=output, flush=True)
        run(ctx, listing, protected, report)
        show_outcomes(ctx, report, listing)
        _offer_log_copies(ctx, protected, report, listing)
    except (OSError, ValueError, TypeError, KeyError) as error:
        report.update(status="stopped", **describe_error(error, "batch-run"))
        reason = str(report.get("reason") or report.get("error_class"))
        print("停止: " + _text(OUTCOME_TEXT.get(reason, reason)), file=output)
        if hasattr(error, "skipped_candidates"):
            report.update(skipped_candidates=error.skipped_candidates, excluded_candidates=error.excluded)
            print("新しいProtonを置く確認に使える登録済みのゲームがありません。何も置いていません。", file=output)
            for item in error.skipped_candidates:
                print("  使えなかった登録: ID " + _text(item["app_id"]) + "（" + _text(item["reason"]) + "）", file=output)
            print("DroidDeckにゲームを1本登録し（起動はしません）、もう一度 prepare.sh を実行してください。", file=output)
    return _finish(ctx, protected, report)


def _print_notes(ctx, listing):
    """What every confirmation of the batch screen adds: runtime differences and the upgrade notice."""
    import preparation_selection as selection
    selection.print_drift(listing["runtime"].drift, ctx.output)
    selection.print_upgrade_note(ctx.management, ctx.output)


def _record_drift(report, listing):
    """The result's differences are those of the latest confirmation screen; an earlier screen's go away."""
    runtime = listing.get("runtime")
    if runtime is not None and runtime.drift:
        report["runtime_drift"] = list(runtime.drift)
    else:
        report.pop("runtime_drift", None)


def _show_placement(ctx, placement):
    """Which registration confirmed the placement and the state of the slot data (design 3.6, 4.7)."""
    from preparation_static_placement import MANIFEST_TEXT
    output = ctx.output
    print("置く確認に使った登録: " + _text(placement["title"]) + f" [ID {placement['confirmation']}]（読み取るだけで、起動しません）",
          file=output)
    for item in placement["skipped_candidates"]:
        print("  使えなかった登録: ID " + _text(item["app_id"]) + "（" + _text(item["reason"]) + "）", file=output)
    manifest = (placement.get("result") or {}).get("slot_manifest") or {}
    if manifest.get("state") in MANIFEST_TEXT:
        print(MANIFEST_TEXT[manifest["state"]], file=output)


def _offer_log_copies(ctx, protected, report, listing):
    """Per attempt, after this result is saved to the shared folder (design: installer log 3.7).

    A failure here is reported and never turns a finished run into a stopped one.
    """
    from preparation_installer_log import offer_shared_copies
    from preparation_one_pass import log_views
    titles = {item.get("app_id"): item.get("title") for item in listing.get("items", []) if item.get("app_id")}
    views, statuses, labels = [], {}, {}
    for entry in report.get("items", []):
        found, status = log_views(entry.get("report") or {})
        views.extend(found)
        statuses.update(status)
        for view in found:
            labels[view["install_id"]] = f"{titles.get(entry.get('app_id'), '')} [ID {entry.get('app_id')}]"
    if not views:
        return
    try:
        saved = _save_shared_now(ctx, protected, report)
        if saved is None:
            print("結果を共有のフォルダーに保存できなかったので、導入のログは写しません（私有の場所にあります）。",
                  file=ctx.output)
            return
        copies = offer_shared_copies(views, statuses, saved=saved, shared_folder=ctx.directory, store_root=ctx.management,
                                     home=ctx.home, stream=ctx.stream, output=ctx.output, text=_text, labels=labels, yes_no=True)
    except (OSError, ValueError, TypeError, KeyError) as error:
        print("導入のログを写す処理で止まりました（" + type(error).__name__ + "）。結果は保存済みです。", file=ctx.output)
        report["installer_log_copies_error"] = type(error).__name__
        return
    if copies:
        report["installer_log_copies"] = copies


def _save_shared_now(ctx, protected, report):
    """Save this result to the shared folder now; the path only when that save succeeded there."""
    import preparation_selection as selection
    try:
        if report.get("shared_result"):
            path = Path(report["shared_result"])
            raw = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode()
            temporary = path.parent / (path.name + "." + secrets.token_hex(8) + ".tmp")
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        else:
            saved, _ = selection.save_selection_result(ctx.directory, ctx.home, report, protected)
            path = Path(saved)
            report["shared_result"] = str(path)
    except (OSError, ValueError):
        return None
    return path if safe_path(path.parent) == safe_path(ctx.directory) else None


def _assigned_to_slots(ctx):
    """Registrations assigned to a preparation slot: preferred confirmation registrations (design 3.6)."""
    import preparation_selection as selection
    from preparation_proton_update import current_files, current_selection
    preferred = set()
    try:
        _, _, games = selection.registration_catalog(ctx.environment)
        files = current_files(ctx.steam, ctx.settings)
        for key in games:
            name = current_selection(files, key)["config"]
            if name is not None and name.startswith("SoftDenchi-Prep-Proton-"):
                preferred.add(key)
    except (OSError, Invalid, TypeError, KeyError, ValueError):
        pass
    return preferred


def _finish(ctx, protected, report):
    import preparation_selection as selection
    if report.get("shared_result"):
        path = _update_shared(ctx, protected, report, Path(report["shared_result"]))
        print("結果を保存しました: " + _text(str(path)), file=ctx.output)
        return 2, str(path)
    try:
        saved, _ = selection.save_selection_result(ctx.directory, ctx.home, report, protected)
    except (OSError, ValueError):
        print("結果JSONを保存できませんでした。私有記録は保持しています。", file=ctx.output)
        return 1, None
    print("結果を保存しました: " + _text(str(saved)), file=ctx.output)
    return 2, str(saved)


def _verified(listing):
    """Whether the list could verify the payload, DroidDeck's runtime and the slot (or its absence)."""
    slot = listing["global"]
    # A blocked list said why nothing runs; it is not a failed check.
    return bool(listing.get("blocked")) or slot["payload"] == "verified" and slot["slot"] in ("verified", "absent")


def confirm(stream, output, question):
    """One yes/no answer (1.0.0); anything but y cancels."""
    print(question + "（y: はい / n: いいえ）: ", end="", file=output, flush=True)
    return stream.readline(32).strip() in ("y", "Y")


ENTRIES = ("prepare", "status", "diagnose", "recovery")


def interactive_workflow(directory, renderer, config=None, *, input_stream=None, output_stream=None, environment=None,
                         steam=None, settings=None, home=None, runtime_root=Path("/"), entry="prepare"):
    """Common entry of the four scripts (1.0.0): prepare, status, diagnose or recovery.

    Only an operational bundle is accepted; the earlier screens were removed in 1.0.1.
    """
    import sys

    import preparation_selection as selection

    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    environment = os.environ if environment is None else environment
    # Without proot (design: app update 8): fstat owners as stat shows them, and the script folder
    # (pwd -P) inside the runtime.
    adjust_owner_view(environment)
    directory = guest_path(directory, environment)
    options = {"input_stream": stream, "output_stream": output, "environment": environment,
               "steam": steam, "settings": settings, "home": home, "runtime_root": runtime_root}
    require(selection.operational_layout(config), "operational bundle required")
    selection.validate_selection_config(config)
    print(selection.identity_line(config), file=output, flush=True)  # The first screen of every script.
    with selection.identified(config):
        return interactive_entry(entry, directory, renderer, config, **options)


def refused_here(output, environment=None):
    """recovery.sh's operations that prepare a game, add a value or need preparing again afterwards run
    only under proot as an ordinary user (design: app update 7, 8): without proot, or with getuid() 0 (a
    fake root under proot), the user SID cannot be computed. Says so and returns True when refused."""
    import preparation_common
    if without_proot(environment):
        reason = "proot なしで動いています"
    elif preparation_common.root_user():
        reason = "利用者番号が0（root）です（sudo・su などの下）"
    else:
        return False
    print("この操作はできません：" + reason + "。", file=output)
    print("prootの下の通常の利用者のセッションで実行してください（0.7.11 では「proot なしで実行」をオフにします。"
          "0.8.0 以降はprootの下で動かないので、この版ではできません）。何も変更していません。", file=output)
    return True


# 1.4.2 reads DroidDeck without proot (0.8.0 always runs so) for status.sh and diagnose.sh. What went
# through the runtime check, which stopped it without proot up to 1.4.1, stays stopped until running
# without proot is designed for writes: recovery.sh 5 here; 6 only reads the state and 8 offers only
# other placed slots, as they did when the check stopped (in their modules). recovery.sh 3 and 9 use no
# runtime check and run as before. 1.4.3 lets prepare.sh place the Proton and move games to it, and
# recovery.sh 2 move one game, without proot (user, 2026-12-10: moving the six games to the fixed
# preparation Proton on 0.8.0); prepare.sh still does not prepare new games or resume one there.
HELD_WITHOUT_PROOT = ("5",)


def held_without_proot(output, environment=None):
    """Says so and returns True when running without proot (1.4.2): nothing is read or written."""
    if not without_proot(environment):
        return False
    print("この操作はできません：proot なしで動いています。この操作は、この版では proot なしでは行いません。"
          "何も変更していません。", file=output)
    return True


def interactive_entry(entry, directory, renderer, config, **options):
    """The four scripts of 1.0.0, one use each."""
    require(entry in ENTRIES, "unknown entry")
    if entry == "prepare":
        # As user ID 0 under proot not refused as a whole (design: app update 8): new games are listed
        # under "not done" (the SID cannot be computed); placing, moving and resuming go on with the
        # conditions of design 7. Without proot only placing and moving go on (1.4.3): new games and
        # resumes are listed under "not done".
        return interactive_batch(directory, renderer, config, **options)
    if entry == "status":
        from preparation_status import interactive_status
        return interactive_status(directory, renderer, config, **options)
    if entry == "diagnose":
        from preparation_diagnose import interactive_diagnose
        return interactive_diagnose(directory, renderer, config, **options)
    return recovery(directory, renderer, config, **options)


REFUSED_WITHOUT_PROOT = ("1", "4", "7", "10", "11", "12", "13")


def recovery(directory, renderer, config, **options):
    """recovery.sh: operations used rarely (1.0.0). The batch run does the usual ones."""
    import sys
    output = options.get("output_stream") or sys.stdout
    stream = options.get("input_stream") or sys.stdin
    print("めったに使わない操作です。ふだんの準備は prepare.sh で行います。", file=output)
    print("1. 1本だけ準備する（まとめての実行で準備できないゲーム・途中からの再開）", file=output)
    print("2. ゲームを1本だけ新しいProtonへ移す", file=output)
    print("3. 前のProtonへ戻す", file=output)
    print("4. 新しいゲームのprefixを初期化だけする（5の前に。ゲームは起動しません）", file=output)
    print("5. ソフト電池を画面ありで入れる（使用許諾を画面で読む・画面なしの導入で入らなかったとき）", file=output)
    print("6. ソフト電池の状態を見る（Wineは起動しません。SdProxyが残っていれば、確認のうえ終了の合図を送れます）", file=output)
    print("7. ゲームの準備をやり直す（同じ登録のまま、prefixを消して新しく準備できるようにする）", file=output)
    print("8. 割り当てをそろえ直す（途中で止まった・3つの設定が食い違うゲームを、1つの準備用Protonにそろえる）", file=output)
    print("9. ゲームの変化を受け入れる（実行ファイルか登録の名前が変わったゲーム。prefixと認証は変えません）", file=output)
    print("10. 準備用Protonを整理する（使っていないものを消す・中身が合わないものを置き直す）", file=output)
    print("11. 利用者のSIDの値を書く（準備済みで値のないゲーム。prootの下の通常の利用者だけ。ゲームは起動しません）", file=output)
    print("12. 控えからリンクを戻す（「proot なしで実行」のあと。ld.so・libc.so.6 は権限だけ。prootの下の通常の利用者だけ）", file=output)
    print("13. 控えから ProgramData の記述子（user.wine.sd）と権限を書き戻す（prootの下の通常の利用者だけ）", file=output)
    print("q. 取消", file=output)
    answer = stream.readline(32).strip()
    # These prepare a game, write its SID value (11) or put back what the run without proot changed
    # (12, 13; design: app update 10), or delete or set aside what only preparing again
    # restores; 7 and 10 also continue an earlier run as soon as they open (design: app update 8).
    if answer in REFUSED_WITHOUT_PROOT and refused_here(output, options.get("environment")):
        return 1, None
    if answer in HELD_WITHOUT_PROOT and held_without_proot(output, options.get("environment")):
        return 1, None
    if answer == "1":
        from preparation_one_pass import interactive_one_pass
        return interactive_one_pass(directory, renderer, config, **options)
    if answer == "2":
        from preparation_proton_update import interactive_move
        return interactive_move(directory, renderer, config, **options)
    if answer == "3":
        from preparation_proton_update import interactive_revert
        return interactive_revert(directory, renderer, config, **options)
    if answer == "4":
        from preparation_game_prefix import interactive_game_prefix
        return interactive_game_prefix(directory, renderer, config, **options)
    if answer in ("5", "6"):
        import preparation_dependency_install as dependency
        action = dependency.interactive_dependency_install if answer == "5" else dependency.interactive_dependency_reinspect
        return action(directory, renderer, config, **options)
    if answer == "7":
        from preparation_redo import interactive_redo
        return interactive_redo(directory, renderer, config, **options)
    if answer == "8":
        from preparation_repair import interactive_repair
        return interactive_repair(directory, renderer, config, **options)
    if answer == "9":
        from preparation_identity import interactive_identity
        return interactive_identity(directory, renderer, config, **options)
    if answer == "10":
        from preparation_slot_cleanup import interactive_cleanup
        return interactive_cleanup(directory, renderer, config, **options)
    if answer == "11":
        from preparation_user_sid import interactive_add_value
        return interactive_add_value(directory, renderer, config, **options)
    if answer in ("12", "13"):
        import preparation_native_backup as native
        action = native.interactive_put_back_links if answer == "12" else native.interactive_put_back_descriptors
        return action(directory, renderer, config, **options)
    print("取り消しました。", file=output)
    return 0, None
