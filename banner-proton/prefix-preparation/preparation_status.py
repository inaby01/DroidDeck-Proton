"""status.sh (2.0.0): the preparation Protons and each game's state, read-only (design 7.3).

For every game that points to a preparation Proton, waits for its assignment, has a request place, a
mark or this tool's request record, one row of design 7.3's table: the state, a reason, what a launch
would do now and the ways out (``EXITS``), in the order of the exit rules. Nothing is written but the
result JSON, no lock is taken and Wine is not started. The dependencies of a prepared game are read
only while its game and Wine are seen stopped.
"""

import os
from pathlib import Path

import preparation_launch as launch
import preparation_launch_view as view_of
from preparation_common import VERSION, Invalid, safe_path

MODE = "game-status-result"
SCOPE = "read-only-game-status"
FAILURES = view_of.FAILURES + (AttributeError,)

STATE_TEXT = {
    "pending": "割り当て待ち",
    "assigned-unusable": "割り当ては準備用Protonだが、使えない",
    "previous": "前の版を指している",
    "not-prep": "準備用Protonを指していない",
    "link": "prefixのフォルダーがリンク",
    "unknown": "分かりません",
    "before-request": "置き場所があるが、準備の前からあるprefix",
    "can-request": "準備を頼めます",
    "rerequest": "準備が止まりました（頼み直し）",
    "will-prepare": "起動すると準備します",
    "inside": "準備が止まりました（ゲームがprefixの中）",
    "to-redo": "準備が止まりました（やり直しへ）",
    "relaunch": "準備が止まりました（起動でやり直し）",
    "ready": "起動できます",
    "not-verified": "依存が検証済みでない",
    "done-without-prefix": "準備済みの印があるのにprefixがない",
    "untouched": "ツールの準備を通っていないprefix",
}
EXIT_TEXT = {
    "nothing": "このまま使うなら、何もしなくてかまいません",
    "launch": "ゲームを起動してください",
    "choose": "画面でこの束の準備用Proton（{slot}）を選び、Steamを1回起動して閉じてください。そのあと、もう一度 status.sh を見てください",
    "choose-pending": "画面では選んであります。Steamを1回起動して閉じてください。そのあと、もう一度 status.sh を見てください",
    "steam-once": "Steamを1回起動して閉じてください（本体が取り込みます）。そのあと、もう一度 status.sh を見てください",
    "replace": "準備用Protonを置き直してください（置いていないときは prepare.sh、置いてあって配布物と違うときは recovery.sh の2）",
    "request": "prepare.sh で準備を頼んでください",
    "withdraw": "recovery.sh の3（依頼の取り下げ）で、依頼を片付けられます",
    "other-proton": "このまま使うなら、画面でほかのProtonを選んでください（印と置き場所を見るのは、準備用Protonだけです）",
    "keep-sid": "recovery.sh の4（SIDの値を控える）で、今のprefixのまま起動できるようになります（認証は消えません）",
    "redo": "準備し直すには、recovery.sh の1（やり直し。prefixを消します）",
    "game-outside": "ツールは、ゲームの入ったprefixを消しません。準備するには、ゲームをprefixの外へ移して登録し直してください",
    "tidy-one": "ツールは、どちらのフォルダーも扱いません。片方を片付けてから、もう一度 status.sh を見てください",
    "fix-running": "ゲームを閉じてから、もう一度 status.sh を見てください",
    "fix-unreadable": "読めない理由を直してから、もう一度 status.sh を見てください",
}
LAUNCH_TEXT = {
    "pending": "今の割り当て（{name}）で起動します（この束の準備用Protonは、まだ使われません）",
    "unusable": "本体が、既定やほかのProtonで起動します（準備用Protonの準備と片付けは働きません）",
    "not-adopted": "本体がまだ取り込んでいないので、本体のラッパー（環境の設定・DirectAudio・Windows部品）を通らずに、"
                   "この準備用Protonで起動します（依頼があれば準備も走ります）。Steamを1回起動して閉じるまで、起動しないでください",
    "previous-same": "前の版で、今までどおり起動します",
    "previous-other": "前の版が起動の中の準備を持つ版なら、起動は止まるか、その版の準備が走ります。r3 は持たないので、準備なしで進みます",
    "not-prep": "今の割り当て（{name}）のProtonで進みます（準備用Protonの準備と片付けは働きません）",
    "not-prep-partial": "今の割り当て（{name}）のProtonで、作りかけのprefixのまま起動します（準備用Protonの準備と片付けは働きません）",
    "link-place": "起動の中の準備を持つ準備用Protonは、起動を止めます（リンクのprefixでは準備しません）",
    "link-free": "準備なしで進みます",
    "stops": "止まります",
    "proceeds": "ゲームへ進みます",
    "unknown-stops": "読めた分では、準備用Protonは起動を止めます",
    "unknown-proceeds": "読めた分では、準備用Protonは何もせずに進みます",
    "can-request": "準備なしで進みます（頼む前に起動すると、準備なしのprefixができます）",
    "rerequest": "準備は進みません（依頼を取る前に止まるか、準備の途中で失敗します）",
    "will-prepare": "準備します（最初の起動は長くかかります）",
    "to-redo": "止まります（result.json が読めないために「跡がある」とした場合だけは、準備用Protonが自分の値と比べて決めるので、"
               "やり直しが走ることがあります）",
    "relaunch": "作りかけを消して、準備し直します",
    "not-verified": "ゲームへ進みます（準備用Protonは、起動のときに依存を見ません）",
    "untouched": "準備なしで進みます",
    "launch-id": "登録のIDが合わないので、依頼を取る前に止まります",
    "sid": "SIDの段で止まります（prefixのSIDの値が正しくないか、値も今のmachine-idの目印もありません）",
}
# Why the preparation Proton stopped (softdenchi_prep's Stop codes, kept in stopped.json and in the session log).
STOP_TEXT = {
    "compatdata-link": "prefixのフォルダーがリンクなので、依頼を取りませんでした",
    "mark-unreadable": "prefixの印を読めません",
    "done-without-prefix": "準備済みの印があるのに、prefixがありません",
    "prefix-unknown": "prefixがあるか確かめられません",
    "busy": "ツールか、同じゲームの別の起動が、置き場所を使っていました",
    "place-unsafe": "置き場所が、この利用者だけのフォルダーではありません",
    "prefix-before-request": "依頼より前からあるprefix（または中身）があるので、依頼を取りませんでした",
    "request-invalid": "置き場所に、正しい依頼がありません",
    "request-already-done": "この依頼は実行済みで、そのprefixは消されています",
    "launch-id": "この起動の登録のIDが分からないか、prefixのフォルダー名のIDと違います",
    "not-native": "proot なしの本体の下でないので、準備しませんでした",
    "mark-unwritable": "prefixに印を置けませんでした",
    "partial-without-request": "作りかけのprefixがありますが、置き場所がありません",
    "prepared-without-prefix": "準備は完了しましたが、prefixがありません",
    "partial-other-request": "作りかけのprefixは、今の依頼のものではありません",
    "partial-unclear": "作りかけのprefixを確かめられません",
    "partial-used": "作りかけのprefixを、ほかのランタイムが使った跡があります",
    "partial-exe-unknown": "ゲームの実行ファイルが絶対パスで渡されていないため、作りかけを消しませんでした",
    "partial-exe-inside": "ゲームの実行ファイルがprefixのフォルダーの中にあります",
    "partial-other-version": "作りかけのprefixは、別の版の準備用Protonが作ったものです",
    "partial-in-use": "このprefixのWineが動いていました",
    "partial-unremovable": "作りかけのprefixを消せませんでした",
    "template": "準備用Protonのひな形が、組み立てたときと違います",
    "asset": "資材の写しが、準備用Protonの表と合いません",
    "mfc42": "MFC42を置けませんでした",
    "vc-record": "VC++の記録を外せませんでした",
    "stop": "導入のあとのSdProxyを止められませんでした",
    "verify": "導入のあとの確かめが通りませんでした",
    "unexpected": "想定外の失敗",
    "version-unknown": "準備用Protonが自分の版を読めません",
}
REREQUEST_TEXT = {
    "no-request": "依頼がありません",
    "request-invalid": "依頼がこの束と合わないか、正しくありません",
    "request-other-id": "依頼のIDが、prefixの印と違います",
    "other-version": "作りかけを作った準備用Protonが、この束のものではありません",
    "assets": "資材の写しがないか、この束の表と合いません",
    "request-already-done": "依頼は実行済みで、prefixがありません",
}
UNKNOWN_TEXT = {
    "two-folders": "このIDのprefixのフォルダーが、IDの書き方違いで2つあります",
    "running": "ゲームかWineが動いているので、依存を読めません",
    "mark-unreadable": "prefixの印を読めません",
    "place-unreadable": "依頼の置き場所を確かめられません",
    "place-unsafe": "依頼の置き場所が、この利用者だけのフォルダーではありません",
    "prefix-unreadable": "prefixがあるか確かめられません",
    "settings-unreadable": "DroidDeckの割り当て（config.vdf）を読めません",
    "journal-unfinished": "このゲームの依頼・やり直しが途中で止まっています（prepare.sh か recovery.sh の1・3で続きを行います）",
}


def _note(text):
    import preparation_selection as selection
    return selection._text(text)


# ---- the dependencies of a prepared game ------------------------------------------------------------

def _prefix_dll(compatdata, recipe):
    """present-verified / absent / incompatible / uninspected of one prefix DLL in syswow64 (no link followed)."""
    from preparation_prefix_dll_state import examine, state_of
    fd = None
    try:
        fd = launch.open_folder(os.path.join(compatdata, "pfx"))
        for name in ("drive_c", "windows", "syswow64"):
            child = launch.open_folder(name, fd)
            os.close(fd)
            fd = child
        return state_of(examine(fd, recipe["asset"]["filename"].lower()), recipe["asset"])
    except FileNotFoundError:
        return {"state": "absent"}
    except FAILURES as error:
        return {"state": "uninspected", "reason": type(error).__name__}
    finally:
        if fd is not None:
            os.close(fd)


def requested_profile(config, view):
    """The profile whose dependencies are read: from this tool's request record or the bundle's default
    (design 7.3; 1.x's initialization record is no longer read, 2.0.3). Returns (profile, basis)."""
    from preparation_game_prefix import validate_game_config
    profiles, _ = validate_game_config(config["game_preparation"])
    record = view["store"]["launch"]
    if type(record) is dict and record.get("profile_id") in profiles:
        return profiles[record["profile_id"]], "request-record"
    return profiles[config["game_preparation"]["default_profile"]], "default"


def read_dependencies(ctx, view, game):
    """{"state": "verified" | "not-verified" | "running", "items": [...], "basis"} while the game and its Wine
    are seen stopped before and after (design 7.3: the same measures as the preparation Proton's checks)."""
    from preparation_dependency_state import inspect_dependency_state
    from preparation_game_prefix import inspect_game_folder_file, validate_game_config
    from preparation_processes import ProcessStopCheck
    from preparation_softdenchi_recipe import softdenchi_recipe
    profile, basis = requested_profile(ctx.config, view)
    _, recipes = validate_game_config(ctx.config["game_preparation"])
    compatdata = view["compat"]["path"]
    check = ProcessStopCheck(Path(compatdata), ctx.proc_root)
    found = {"basis": basis, "profile_id": profile["profile_id"], "items": []}
    if not check.check()["clear_in_view"]:
        found["state"] = "running"
        return found
    for dependency in profile["dependencies"]:
        recipe = recipes[dependency]
        try:
            if recipe["status"] != "ready":
                state = {"state": "blocked"}
            elif recipe["handler"] == "game-folder-file":
                state = inspect_game_folder_file(game["exe"], recipe["file"])
            elif recipe["handler"] == "prefix-dll":
                state = _prefix_dll(compatdata, recipe)
            else:
                state = {"state": inspect_dependency_state(Path(compatdata), softdenchi_recipe())["state"]}
        except FAILURES as error:
            state = {"state": "uninspected", "reason": type(error).__name__}
        found["items"].append({"dependency_id": dependency, **state})
    if not check.check()["clear_in_view"]:
        found["state"] = "running"
        return found
    found["state"] = "verified" if all(item["state"] == "present-verified" for item in found["items"]) else "not-verified"
    return found


# ---- one row ---------------------------------------------------------------------------------------

def _exits(names, view, judged):
    """The exits of a row in its order, each only when its condition holds (design 7.3, exit rule 1)."""
    found = []
    for name in names:
        if name == "launch" and judged["launch_id"]:
            continue
        if name == "request" and not judged["candidate"]["ok"]:
            continue
        if name == "withdraw" and not judged["withdraw"]["eligible"]:
            continue
        if name == "other-proton" and view_of.registry(view["compat"]) != "present":
            continue
        if name == "redo":
            redo = judged["redo"]
            if not redo["eligible"]:
                if redo["reason"] == "registered-game-inside" and "game-outside" not in found:
                    found.append("game-outside")
                elif redo["reason"]:
                    found.append("redo-refused:" + redo["reason"])
                continue
        if name not in found:
            found.append(name)
    # Exit rule 2: the ones that remove nothing come before the redo.
    return [name for name in found if not name.startswith("redo")] + [name for name in found if name.startswith("redo")]


def judge(ctx, view, game, version):
    """The decisions a row needs: the candidate, the redo, the withdrawal and the launch-ID stop."""
    stopped = view["place"]["stopped"]
    return {"candidate": view_of.candidate(view, version), "redo": view_of.redo_target(view),
            "withdraw": view_of.withdraw_target(view),
            "launch_id": bool(stopped and stopped["code"] == "launch-id" and view["mark_state"] != "done")}


def row(ctx, view, game, version):
    """One row of design 7.3: {"state", "reason", "launch", "exits", "assignment_row", ...}."""
    compat, assigned, place = view["compat"], view["assignment"], view["place"]
    judged = judge(ctx, view, game, version)
    found = {"state": None, "reason": None, "launch": None, "exits": [], "assignment_row": None}
    name = assigned["name"] or "割り当てなし"

    def finish(state, launch_text, exits, reason=None):
        found.update(state=state, launch=launch_text, reason=reason)
        found["exits"] = _exits(exits, view, judged)
        return found

    # The assignment rows (the first four of the table).
    assignment_row = None
    if assigned["kind"] == "unreadable":
        return finish("unknown", None, ["fix-unreadable"], "settings-unreadable")
    if assigned["pending"]:
        assignment_row = "pending"
    elif assigned["kind"] in ("this-unusable", "other-unusable"):
        assignment_row = "assigned-unusable"
    elif assigned["kind"] == "other":
        assignment_row = "previous"
    elif assigned["kind"] in ("not-prep", "none"):
        assignment_row = "not-prep"
    found["assignment_row"] = assignment_row
    if compat["folder"] in ("two", "link"):
        # Only "choose" and "replace" of the assignment row; then the folder's own row (design 7.3).
        head = {"pending": ["choose-pending"], "assigned-unusable": ["replace", "choose"], "previous": ["choose"],
                "not-prep": ["choose"]}.get(assignment_row, [])
        if compat["folder"] == "two":
            found.update(state="unknown", reason="two-folders", launch=None,
                         exits=head + ["tidy-one"])
            return found
        exits = head + (["withdraw"] if place["kind"] == "dir" else ["nothing"])
        return finish("link", LAUNCH_TEXT["link-place" if place["kind"] != "absent" else "link-free"], exits)
    if assignment_row is not None:
        return _assignment_row(ctx, view, game, judged, assignment_row, name, finish)
    return _state_row(ctx, view, game, judged, version, finish)


def _assignment_row(ctx, view, game, judged, assignment_row, name, finish):
    mark = view["mark_state"]
    if assignment_row == "pending":
        return finish("pending", LAUNCH_TEXT["pending"].format(name=_note(name)), ["choose-pending"])
    if assignment_row == "assigned-unusable":
        if view["assignment"].get("not_adopted"):
            return finish("assigned-unusable", LAUNCH_TEXT["not-adopted"], ["steam-once"])
        return finish("assigned-unusable", LAUNCH_TEXT["unusable"], ["replace", "choose"])
    if assignment_row == "previous":
        prefix = view_of.registry(view["compat"]) == "present"
        same = (mark == "absent" and view["place"]["kind"] == "absent") or (view["prepared"] and prefix)
        text = LAUNCH_TEXT["previous-same" if same else "previous-other"]
        exits = ["choose"]
        if same and prefix:
            # design 7.3: with a prefix, what reading its dependencies found is added.
            view["dependencies"] = read_dependencies(ctx, view, game)
            if view["dependencies"]["state"] == "running":
                text += "（ゲームかWineが動いているので、依存は読んでいません）"
            elif view["dependencies"]["state"] != "verified":
                text += "（依存は検証済みではありません）"
        if same and prefix and _sid_stop(ctx, view):
            text = LAUNCH_TEXT["sid"]
            exits = ["choose", _sid_exit(ctx, view)]
        return finish("previous", text, exits)
    partial = mark == "preparing" and not view["prepared"]
    text = LAUNCH_TEXT["not-prep-partial" if partial else "not-prep"].format(name=_note(name))
    exits = ["nothing", "choose"]
    if mark == "absent" and view["place"]["kind"] != "absent":
        exits.append("withdraw")
    if partial:
        exits.append("redo")
    return finish("not-prep", text, exits)


def _sid_stop(ctx, view):
    try:
        return view_of.sid_stop_expected(view["compat"], ctx.environment)
    except FAILURES:
        return False


def _sid_target(ctx, view):
    try:
        return view_of.sid_target(view, ctx.environment)
    except FAILURES:
        return None


def _sid_exit(ctx, view):
    """The way out of a stop at the SID step: the value from the marker (2.0.5), which keeps the prefix; the
    redo only where it cannot be written."""
    target = _sid_target(ctx, view)
    return "keep-sid" if target is not None and target["eligible"] else "redo"


def _state_row(ctx, view, game, judged, version, finish):
    compat, place = view["compat"], view["place"]
    mark, prepared = view["mark_state"], view["prepared"]
    candidate = judged["candidate"]
    registry = view_of.registry(compat)

    def unknown(reason, stops):
        return finish("unknown", LAUNCH_TEXT["unknown-stops" if stops else "unknown-proceeds"],
                      (["withdraw", "other-proton", "redo"] if stops else ["nothing"]) + ["fix-unreadable"], reason)
    if compat["folder"] == "unknown":
        return unknown("prefix-unreadable", place["kind"] != "absent")
    if mark == "unreadable":
        return unknown("mark-unreadable", place["kind"] != "absent")
    if place["kind"] in ("unknown", "unsafe", "other"):
        return unknown("place-unsafe" if place["kind"] == "unsafe" else "place-unreadable", mark != "absent")
    if view["store"]["unfinished"]:
        return finish("unknown", None, ["fix-unreadable"], "journal-unfinished")
    if mark != "absent" and registry == "unknown":
        return unknown("prefix-unreadable", True)
    if mark == "absent" and compat["prefix"] == "unknown":
        return unknown("prefix-unreadable", place["kind"] != "absent")
    takeable = compat["prefix"] in ("absent", "takeable")
    if prepared:
        if registry != "present":
            return finish("done-without-prefix", LAUNCH_TEXT["stops"], ["redo"])
        deps = read_dependencies(ctx, view, game)
        view["dependencies"] = deps
        if deps["state"] == "running":
            return finish("unknown", None, ["fix-running"], "running")
        state = "ready" if deps["state"] == "verified" else "not-verified"
        exits = [] if state == "ready" else ["nothing", "redo"]
        text = LAUNCH_TEXT["proceeds" if state == "ready" else "not-verified"]
        if _sid_stop(ctx, view):
            text = LAUNCH_TEXT["sid"]
            exits = [_sid_exit(ctx, view)] + [item for item in exits if item != "nothing"]
        return finish(state, text, exits)
    if mark == "absent" and place["kind"] == "dir" and not takeable:
        return finish("before-request", LAUNCH_TEXT["stops"], ["withdraw", "redo"])
    if candidate["ok"]:
        if mark == "absent" and place["kind"] == "absent":
            return finish("can-request", LAUNCH_TEXT["can-request"], ["request"])
        return finish("rerequest", LAUNCH_TEXT["rerequest"], ["request"],
                      "、".join(REREQUEST_TEXT.get(item, item) for item in candidate["rerequest"]))
    request = place["request"]
    if mark == "absent" and takeable and request["state"] == "valid" and \
            all(state == "ok" for state in place["assets"].values()) and \
            view_of.result_state(view, request["id"]) != "done":
        if judged["launch_id"]:
            return finish("will-prepare", LAUNCH_TEXT["launch-id"], ["withdraw"])
        return finish("will-prepare", LAUNCH_TEXT["will-prepare"], ["launch", "withdraw"])
    if mark == "preparing":
        if view.get("inside"):
            return finish("inside", LAUNCH_TEXT["stops"], ["game-outside", "other-proton"])
        if view["traces"] or view_of.pfx_abnormal(view):
            text = LAUNCH_TEXT["to-redo"] if view["place"]["result"]["status"] == "unreadable" else LAUNCH_TEXT["stops"]
            return finish("to-redo", text, ["other-proton", "redo"])
        found_version = view_of.result_version(view)
        if request["state"] == "valid" and request["id"] == view["mark_id"] and \
                all(state == "ok" for state in place["assets"].values()) and found_version in (None, version):
            if judged["launch_id"]:
                return finish("relaunch", LAUNCH_TEXT["launch-id"], ["redo"])
            return finish("relaunch", LAUNCH_TEXT["relaunch"], ["launch", "redo"])
    if mark == "absent" and place["kind"] == "absent" and not takeable:
        exits = ["nothing", "redo"]
        text = LAUNCH_TEXT["untouched"]
        if _sid_stop(ctx, view):
            text = LAUNCH_TEXT["sid"]
            exits = ["other-proton", "redo"]
        return finish("untouched", text, exits)
    if candidate["reason"] == "journal-unfinished":
        return finish("unknown", None, ["fix-unreadable"], "journal-unfinished")
    return finish("unknown", None, ["fix-unreadable"], candidate["reason"] or "unclassified")


def listed(view):
    """Whether a game gets its own row (design 7.3): it points to or waits for a preparation Proton, or it
    has a request place, a mark or this tool's request record."""
    assigned = view["assignment"]
    return (assigned["kind"] in ("this", "this-unusable", "other", "other-unusable") or assigned["pending"] or
            view["place"]["kind"] != "absent" or view["mark_state"] != "absent" or
            view["store"]["launch"] is not None or view["store"]["unfinished"])


def exit_lines(row_found, slot, redo):
    """The exit texts of a row, with the notes design 7.3's exit table adds."""
    lines = []
    for name in row_found["exits"]:
        if name.startswith("redo-refused:"):
            reason = name.split(":", 1)[1]
            from preparation_recovery import REDO_REFUSED_TEXT
            lines.append("やり直しはできません（" + REDO_REFUSED_TEXT.get(reason, reason) + "）")
            continue
        text = EXIT_TEXT[name].format(slot=slot)
        if name == "request" and row_found.get("remove"):
            text += "（作りかけのprefixは消します）"
        if name == "withdraw":
            text += "（prefixには触れません）"
        if name == "redo":
            notes = []
            if redo.get("strong"):
                notes.append("認証は消えます")
            if row_found.get("assigned_kind") != "this":
                notes.append("割り当てがこの束でないので、消すだけで終わり、準備は頼みません")
            if row_found.get("launch_id_note"):
                notes.append("登録のIDが合わない間は準備できません。やり直しが続けて依頼を書いたときは、そのあと取り下げてください")
            if notes:
                text += "（" + "。".join(notes) + "）"
        if name == "keep-sid" and not row_found.get("keep_sid_here"):
            text += "（この画面では書けません。proot なしの、利用者が root の画面で開いてください）"
        if name == "tidy-one":
            text += "（消す前に、どちらにprefix（pfx）があるかを確かめてください。ツールは、どちらが使われているかを出しません）"
        lines.append(text)
    return lines


# ---- the preparation Protons -------------------------------------------------------------------------

FEX_PARENT_NOTE = ("この束の準備用Protonは配置も置き直しもできません。compatibilitytools.d の所有者が"
                   "実行ユーザーと違うか、権限が 0700 ではありません。")


def bundle_slot_check(ctx, collect=True):
    """The bundle's payload from the asset folder and its placed folder: {"payload", "slot", "differences"}."""
    import preparation_selection as selection
    from preparation_customization import plan_customizations
    from preparation_installation import fex_placement_blocked, verify_slot
    from preparation_payload import fex_contract
    found = {"payload": "unverified", "slot": "unverified", "directory": view_of.bundle_slot(ctx.config)}
    try:
        inventory = selection.read_payload_inventory(ctx.config, ctx.directory)
        contract = fex_contract(inventory)
        found["payload"] = "verified"
        custom = plan_customizations(inventory, ctx.config["payload"]["archive"], ctx.config["payload"]["mode"],
                                     ctx.renderer)
        found["inventory"], found["customization"] = inventory, custom
        tool = safe_path(ctx.steam / "compatibilitytools.d" / custom.directory, ctx.steam)
        if fex_placement_blocked(contract, tool.parent):
            # The parent alone does not establish a content difference or justify removal or replacement.
            found["placement_blocked"] = "fex-parent"
            if not os.path.lexists(tool):
                found["slot"] = "absent"
            return found
        if not os.path.lexists(tool):
            found["slot"] = "absent"
            return found
        checked = verify_slot(tool, inventory, custom.overlays, collect=collect)
        found["slot"] = "verified"
        found["adopted"] = checked.get("adopted")
        found["hook_rewritten"] = list(checked.get("hook_rewritten", []))
    except FAILURES as error:
        found["slot"] = "differs" if found["payload"] == "verified" and not isinstance(error, OSError) else found["slot"]
        found["error"] = selection.describe_error(error, "status-slot")
    return found


def slot_rows(ctx, bundle_found, settings_view, games):
    """Every preparation Proton folder: placed by this tool, adopted by DroidDeck (usable), its contents and
    which registrations config.vdf points to it (design 7.3)."""
    from preparation_slot_manifest import placed_slots
    from preparation_slots import listed_folders
    from preparation_store import PrivateStore
    placed = {}
    if os.path.lexists(ctx.management):
        try:
            with PrivateStore(ctx.management) as store:
                placed, _ = placed_slots(store)
        except FAILURES:
            placed = None
    mapping = settings_view["mapping"] or {}
    rows = []
    for directory in listed_folders(ctx.steam):
        tool = view_of.tool_id_of(directory)
        pointing = sorted((key for key, name in mapping.items() if name == tool and key != "0"), key=int)
        rows.append({"directory": directory, "bundle": directory == bundle_found["directory"],
                     "placed": None if placed is None else directory in placed,
                     "usable": view_of.usable(ctx.steam, directory), "default": mapping.get("0") == tool,
                     "pointing": pointing, "titles": [games[key]["title"] if key in games else "ID " + key
                                                      for key in pointing]})
    return rows


def _print_slots(output, rows, bundle_found):
    print(file=output)
    if bundle_found.get("placement_blocked") == "fex-parent":
        print(FEX_PARENT_NOTE, file=output)
    print("置いてある準備用Proton" + ("" if rows else ": なし"), file=output)
    for item in rows:
        state = "使える（本体が取り込み済み）" if item["usable"] else "置いた（取り込み待ち：Steamを1回起動すると本体が取り込みます）"
        head = "- " + _note(item["directory"]) + ("（この束）" if item["bundle"] else "")
        print(head + ": " + state + ("" if item["placed"] else " / ツールが置いた記録なし"), file=output)
        if item["bundle"]:
            if bundle_found["slot"] == "verified":
                print("  中身: 配布物と一致", file=output)
            elif bundle_found.get("placement_blocked") == "fex-parent":
                print("  中身: 親フォルダーの条件を満たさないため未確認", file=output)
            elif bundle_found["slot"] != "absent":
                error = bundle_found.get("error") or {}
                detail = error.get("tree_diagnostic") or {}
                why = " ".join(str(part) for part in (detail.get("check"), detail.get("relative_path")) if part) or \
                    str(error.get("reason") or error.get("error_class"))
                if "differing_objects" in detail:
                    why += f"。違うもの{detail['differing_objects']}件・ないもの{detail.get('missing_objects', 0)}件"
                print("  中身: 確かめられないか違います（" + _note(why) + "）。recovery.sh の2で置き直せます", file=output)
        pointing = "、".join(item["titles"]) or "なし"
        print("  指している登録: " + _note(pointing) + ("（既定の割り当て）" if item["default"] else ""), file=output)


def _print_runtime(report, config, runtime_root, environment, output):
    """Differences from the bundle's reference (measurement only since 2.0.0; nothing is required)."""
    from preparation_runtime import inspect_runtime
    from preparation_runtime_context import differences
    from preparation_selection import drift_text
    try:
        drift = list(differences(config["runtime_reference"], inspect_runtime(runtime_root, environment)))
    except FAILURES as error:
        report["runtime"] = {"error_class": type(error).__name__}
        print("DroidDeckの中の環境を測れませんでした（" + type(error).__name__ + "）。", file=output)
        return
    report["runtime"] = {"drift": drift}
    if drift:
        print("DroidDeckの中の環境で、この束を作ったときと違うもの（表示だけです）:",
              file=output)
        for item in drift:
            print("  違い: " + drift_text(item), file=output)
    else:
        print("DroidDeckの中の環境は、この束を作ったときと同じです。", file=output)


# ---- the screen ------------------------------------------------------------------------------------

def observe_all(ctx, games):
    """Views of every registration (read-only); listed ones and the count of the others."""
    from preparation_launch_write import inside_of
    settings_view = view_of.read_settings(ctx.steam, ctx.settings)
    bundle = view_of.bundle_slot(ctx.config)
    views, others = [], 0
    for key in sorted(games, key=int):
        found = view_of.observe(ctx, key, games[key]["title"], settings_view, bundle)
        found["inside"] = inside_of(ctx, found, games)
        if listed(found):
            views.append(found)
        else:
            others += 1
    return settings_view, views, others


def print_game(ctx, output, found, game, version, report_games):
    from preparation_user_sid import runs_as_marked
    entry = row(ctx, found, game, version)
    entry["assigned_kind"] = found["assignment"]["kind"]
    candidate = view_of.candidate(found, version)
    entry["remove"] = candidate["remove"]
    entry["launch_id_note"] = bool(found["place"]["stopped"] and found["place"]["stopped"]["code"] == "launch-id"
                                   and found["mark_state"] == "preparing")
    entry["keep_sid_here"] = runs_as_marked(ctx.environment)
    redo = view_of.redo_target(found)
    print(file=output)
    print("- " + _note(found["title"]) + f" [ID {found['app_id']}]", file=output)
    if entry["assignment_row"] is not None and entry["state"] in ("unknown", "link") and \
            found["compat"]["folder"] in ("two", "link"):
        print("  割り当て: " + STATE_TEXT[entry["assignment_row"]], file=output)
    sid = entry["launch"] == LAUNCH_TEXT["sid"]
    entry["sid_stop_expected"] = sid
    print("  状態: " + STATE_TEXT[entry["state"]] + ("（SIDの段で止まる見込み）" if sid else ""), file=output)
    reason = entry["reason"]
    if reason:
        print("  理由: " + _note(UNKNOWN_TEXT.get(reason, reason)), file=output)
    stopped = found["place"]["stopped"]
    if stopped and found["mark_state"] != "done" and entry["state"] in ("rerequest", "will-prepare", "relaunch", "inside",
                                                                         "to-redo", "before-request", "link", "unknown"):
        print("  準備用Protonが止めた理由: " + _note(STOP_TEXT.get(stopped["code"], stopped["code"])), file=output)
    result = found["place"]["result"]
    if result["status"] == "ok" and type(result["data"]) is dict and result["data"].get("state") == "failed" and \
            entry["state"] in ("rerequest", "relaunch", "to-redo", "inside"):
        print("  準備の結果: 失敗（" + _note(str(result["data"].get("reason"))[:200]) + "）", file=output)
    if entry["launch"]:
        print("  起動で起きること: " + entry["launch"], file=output)
    deps = found.get("dependencies")
    if deps and deps["state"] in ("verified", "not-verified"):
        basis = {"request-record": "頼んだ記録", "default": "既定のプロファイル（頼んだ記録がありません）"}
        print("  依存（" + basis[deps["basis"]] + "の " + _note(deps["profile_id"]) + "）: " +
              ("、".join(_note(item["dependency_id"]) + " " + _note(item["state"]) for item in deps["items"]) or "なし"),
              file=output)
    if entry["state"] == "will-prepare":
        print("  起動しても結果ができない場合: 本体がSteamのApp IDに振り替えて起動している登録では準備されません", file=output)
    lines = exit_lines(entry, view_of.bundle_slot(ctx.config), redo)
    for number, line in enumerate(lines, 1):
        print(f"  出口{number}: " + line, file=output)
    report_games.append({"app_id": found["app_id"], "state": entry["state"], "reason": reason,
                         "assignment_row": entry["assignment_row"], "exits": entry["exits"],
                         "sid_stop_expected": entry["sid_stop_expected"], "sid_keep": _sid_target(ctx, found),
                         "mark": found["mark_state"], "prefix": found["compat"]["prefix"],
                         "place": found["place"]["kind"], "request": found["place"]["request"].get("state"),
                         "result": result["data"] if result["status"] == "ok" else result["status"],
                         "stopped": stopped, "dependencies": deps, "assignment": found["assignment"]})
    return entry


def interactive_status(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                       steam=None, settings=None, home=None, runtime_root=Path("/"), proc_root=None):
    import sys

    import preparation_selection as selection
    from preparation_batch import Context
    output = sys.stdout if output_stream is None else output_stream
    ctx = Context(directory, renderer, config, input_stream=input_stream, output_stream=output, environment=environment,
                  steam=steam, settings=settings, home=home, runtime_root=runtime_root, proc_root=proc_root)
    protected = [ctx.steam, ctx.settings]
    report = {"mode": MODE, "scope": SCOPE, "tool_version": VERSION, "games": [], "writes_other_than_result": False,
              "locks_taken": False, "wine_executed": False}
    stage = "status-config"
    print("ゲームの状態を確認します（何も変更しません。ロックも取りません）。", file=output, flush=True)
    try:
        version = view_of.bundle_version(config)
        _print_runtime(report, config, ctx.runtime_root, ctx.environment, output)
        stage = "status-slots"
        print("配布物と準備用Protonを照合しています。", file=output, flush=True)
        bundle_found = bundle_slot_check(ctx)
        report["bundle_slot"] = {key: value for key, value in bundle_found.items() if key not in ("inventory", "customization")}
        if bundle_found["payload"] != "verified":
            print("この束の配布物を照合できません（" + _note(str((bundle_found.get("error") or {}).get("reason") or
                                                         (bundle_found.get("error") or {}).get("error_class"))) + "）。",
                  file=output)
        stage = "status-registrations"
        _source, _, games = selection.registration_catalog(ctx.environment)
        protected.extend(Path(game["exe"]).parent for game in games.values())
        settings_view, views, others = observe_all(ctx, games)
        report["slots"] = slot_rows(ctx, bundle_found, settings_view, games)
        _print_slots(output, report["slots"], bundle_found)
        stage = "status-games"
        print(file=output)
        print(f"ゲームごとの状態（{len(views)}本。ほかの登録 {others}本は準備用Protonと関係がないので数だけ）", file=output)
        for found in views:
            print_game(ctx, output, found, games[found["app_id"]], version, report["games"])
        report.update(status="reported", other_registrations=others)
    except FAILURES as error:
        report.update(status="stopped", stage=stage, **selection.describe_error(error, stage))
        print("検査停止: " + _note(report["check"]) + " / " + _note(str(report["reason"] or report["error_class"])),
              file=output)
    report.update(schema_version=2, preparation_complete=False)
    try:
        saved, _ = selection.save_selection_result(ctx.directory, ctx.home, report, protected)
    except (OSError, ValueError):
        print("結果JSONを保存できませんでした。", file=output)
        return 1, None
    print(file=output)
    print("結果を保存しました: " + _note(str(saved)), file=output)
    return 2, str(saved)


__all__ = ["Invalid", "interactive_status", "read_dependencies", "row"]
