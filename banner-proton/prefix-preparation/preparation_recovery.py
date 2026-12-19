"""recovery.sh (2.0.0, design 7.4): operations used rarely.

1. Read a prepared game's dependencies again (read-only).
2. Prepare a game again: remove its prefix (renamed out of view first) with the tool's records and the
   request place's history, then request again when the game is assigned to this bundle's preparation
   Proton, else stop there. The last question names the game and says whether the authentication is lost.
3. Tidy up the preparation Protons (preparation_slot_cleanup).
4. Withdraw a request and clear its place; the prefix and its mark are not touched.
5. Keep the SID each prefix was made with (2.0.5): one small file in every prefix that lacks it, taken from
   the prefix's own marker, so that a new Linux runtime (another /etc/machine-id) does not stop its launch.

Where one game (or one folder) is all there is to choose from, no number is asked (2.0.5). Until 2.0.4 a
redo that loses the authentication asked for the registration ID to be typed; the operator types on an
on-screen keyboard and the ID says nothing about which game it is, so the game's name is shown instead.
"""

import os
from pathlib import Path

import preparation_launch_view as view_of
from preparation_batch import FAILURES, Context, confirm, earlier, outcome_text, save
from preparation_common import VERSION

REDO_REFUSED_TEXT = {
    "several-prefixes": "このゲームのprefixが、IDの書き方違いで2つあります（どちらのものか判断できないため、やり直しません）",
    "not-a-directory": "prefixの場所がリンクか、フォルダーではありません",
    "prefix-unreadable": "prefixの中を読めません（ソフト電池が入っているか確かめられないため、やり直しません）",
    "redo-unfinished": "前の依頼・やり直しの続きが終わっていません（もう一度開くと続きを行います）",
    "records-unreadable": "読めない記録があり、このゲームのものか判断できません",
    "place-unsafe": "依頼の置き場所が、この利用者だけのフォルダーではありません",
    "registered-game-inside": "消す場所の中に、登録されたゲームの実行ファイルがあります（消すとゲームも消えます）",
    "softdenchi-in-unprepared-prefix": "印のないprefixにソフト電池が入っています（手作業か、ツール 1.x で準備したもの。認証を消さないため、やり直しません）",
}
WITHDRAW_REFUSED_TEXT = {
    "partial": "作りかけのprefixがあります（prepare.sh の頼み直しか、やり直しで扱います）",
    "prepared-wait": "準備は完了していますが、印の書き直しがまだです（一度起動すると取り下げられます）",
    "prepared-without-prefix": "準備は完了しましたがprefixがありません（やり直しで扱います）",
    "unreadable": "prefixか印を読めません",
    "two-folders": "prefixのフォルダーがIDの書き方違いで2つあります",
    "place-unsafe": "依頼の置き場所が、この利用者だけのフォルダーではありません",
    "journal-unfinished": "前の依頼・やり直しの続きが終わっていません",
}
KEEP_REFUSED_TEXT = {  # What recovery.sh 5 does not write a value for.
    "value-unusable": "SIDの値のファイルが正しくないか、読めません",
    "mark-unreadable": "prefixの印を読めません",
    "partial": "作りかけのprefixです（status.sh で状態を見てください）",
    "journal-unfinished": "前の依頼・やり直しの続きが終わっていません。prepare.sh を開くと続きを行います",
    "no-marker": "prefixを作ったときの目印がないか正しくないので、元のSIDが分かりません",
}
KEEP_OUTCOME_TEXT = {
    "game-or-wine-running": "控えていません（ゲームかWineが動いています。閉じてから、もう一度実行してください）",
    "changed-since-confirmation": "控えていません（確認したあとで状態が変わりました。もう一度実行してください）",
}


def _text(value):
    import preparation_selection as selection
    return selection._text(value)


def _named(item):
    """The game as a question names it; the ID tells two registrations of one name apart."""
    return "『" + _text(item["title"]) + f"』[ID {item['app_id']}]"


def _choose(ctx, items):
    """The chosen item, or None when cancelled. A single one is named and taken without a question: what
    follows either only reads or asks by name."""
    if len(items) == 1:
        (item,) = items
        print("対象は1本だけです: " + _text(item["title"]) + f" [ID {item['app_id']}]" + item.get("suffix", ""), file=ctx.output)
        return item
    print("番号でゲームを選んでください。", file=ctx.output)
    for number, item in enumerate(items, 1):
        print(f"{number}. " + _text(item["title"]) + f" [ID {item['app_id']}]" + item.get("suffix", ""), file=ctx.output)
    print("q. 取消", file=ctx.output)
    answer = ctx.stream.readline(32).strip()
    if not answer.isascii() or not answer.isdecimal() or not 1 <= int(answer) <= len(items):
        return None
    return items[int(answer) - 1]


def _views(ctx, games):
    from preparation_launch_write import inside_of
    settings_view = view_of.read_settings(ctx.steam, ctx.settings)
    bundle = view_of.bundle_slot(ctx.config)
    found = []
    for key in sorted(games, key=int):
        item = view_of.observe(ctx, key, games[key]["title"], settings_view, bundle)
        item["inside"] = inside_of(ctx, item, games)
        found.append(item)
    return found


# ---- 1: reading the dependencies again --------------------------------------------------------------

def reread(ctx, games, report):
    from preparation_status import read_dependencies
    items = [item for item in _views(ctx, games) if view_of.registry(item["compat"]) == "present" and
             item["compat"]["folder"] == "dir" and item["prepared"]]
    if not items:
        print("依存を読み直せるゲーム（準備済みのゲーム）はありません。", file=ctx.output)
        report["status"] = "nothing"
        return
    print("依存を読み直します（読むだけで、何も変更しません）。", file=ctx.output)
    chosen = _choose(ctx, [{"app_id": item["app_id"], "title": item["title"], "view": item} for item in items])
    if chosen is None:
        report["status"] = "cancelled"
        print("取り消しました。", file=ctx.output)
        return
    deps = read_dependencies(ctx, chosen["view"], games[chosen["app_id"]])
    report.update(status="reported", app_id=chosen["app_id"], dependencies=deps)
    if deps["state"] == "running":
        print("ゲームかWineが動いているので読めません。ゲームを閉じてから、もう一度実行してください。", file=ctx.output)
        return
    for item in deps["items"]:
        print("  " + _text(item["dependency_id"]) + ": " + _text(item["state"]) +
              ("（" + _text(str(item["reason"])) + "）" if item.get("reason") else ""), file=ctx.output)
    print("すべて検証済みです。" if deps["state"] == "verified" else "検証済みでないものがあります。準備し直すには、recovery.sh の2（やり直し）。",
          file=ctx.output)


# ---- 2: preparing again ------------------------------------------------------------------------------

def redo_list(ctx, games):
    """(eligible, refused): registrations with a compatdata folder, a mark, a place, the tool's records or a 1.x
    work folder, each with the redo's decision and what follows it (request or removal only)."""
    import preparation_launch_write as write
    eligible, refused = [], []
    for item in _views(ctx, games):
        compat = item["compat"]
        if not (compat["folder"] != "absent" or item["place"]["kind"] != "absent" or
                item["store"]["launch"] is not None or item["work"] or item["store"]["unfinished"]):
            continue
        target = view_of.redo_target(item)
        entry = {"app_id": item["app_id"], "title": item["title"], "view": item, "target": target}
        if not target["eligible"]:
            refused.append(entry)
            continue
        entry["ending"], entry["why_not"] = "remove-only", "assignment"
        if item["assignment"]["kind"] == "this":
            plan = write.plan_request(ctx.config, games[item["app_id"]])
            entry["plan"] = plan
            if not plan["ok"]:
                entry["why_not"] = plan["reason"]
            else:
                sources = write.source_assets(ctx.directory, plan["steps"])
                if any(state != "ok" for state in sources.values()):
                    entry["why_not"] = "assets"
                elif not write.capacity_fits(ctx.home, plan["steps"]):
                    entry["why_not"] = "no-space"
                else:
                    entry["ending"], entry["why_not"] = "request", None
        entry["suffix"] = "（認証がやり直しになります）" if target["strong"] else ""
        eligible.append(entry)
    return eligible, refused


def _redo_confirmation(ctx, chosen):
    import preparation_selection as selection
    from preparation_batch import AFTER_TEXT, CONSENT_TEXT, SKIP_TEXT, choose_after
    item = chosen["view"]
    output = ctx.output
    head = _text(chosen["title"]) + f" [ID {chosen['app_id']}]"
    present = item["compat"]["folder"] == "dir"
    if present:
        print(head + " のprefixを消します: " + _text(item["compat"]["path"]), file=output)
        print("  prefixの中のファイルはすべて消えます（prefixの中に入れたゲーム、prefixの中に保存されたものも消えます）。"
              "戻せません。ゲームのフォルダーは消しません。", file=output)
    else:
        print(head + " にはprefixがありません。依頼の置き場所とツールの記録だけを片付けます。", file=output)
    print("  ツールの記録と、依頼の置き場所の結果・ログは、私有の場所の retired に移します（終わったあと、次に開いたときに消します）。", file=output)
    after = None
    if chosen["ending"] == "request":
        print("  消したあと: 続けて準備を頼みます（次の起動の中で準備されます）。", file=output)
        print("  " + CONSENT_TEXT, file=output)
        after = choose_after(ctx)
        print("  最初の起動: " + AFTER_TEXT[after] + "。", file=output)
    else:
        why = "この束の準備用Protonが割り当てられていません（画面で選び、Steamを1回起動して閉じてから prepare.sh で頼めます）" \
            if chosen["why_not"] == "assignment" else SKIP_TEXT.get(chosen["why_not"], chosen["why_not"])
        print("  消したあと: 消すだけで、頼めません（" + why + "）。", file=output)
    selection.print_upgrade_note(ctx.management, output)
    asks = chosen["ending"] == "request"
    if not present:
        question = " の依頼の置き場所とツールの記録を" + ("片付けて、続けて準備を頼みますか？" if asks else "片付けますか？")
    elif chosen["target"]["strong"]:
        print("  ソフト電池の認証も消えます。もう一度認証が要ります。", file=output)
        question = " のprefixを消します。ソフト電池の認証も、prefixの中のファイルも戻せません。"
    else:
        question = " のprefixを消します。prefixの中のファイルは戻せません。"
    if present:
        question += "消して、続けて準備を頼みますか？" if asks else "消しますか？"
    return confirm(ctx.stream, output, _named(chosen) + question), after


def redo(ctx, games, report):
    import preparation_launch_write as write
    import preparation_selection as selection
    print("準備をやり直します。同じ登録のまま、今のprefixを消して、新しく準備し直せるようにします。", file=ctx.output)
    eligible, refused = redo_list(ctx, games)
    for item in refused:
        print("  やり直さないゲーム: " + _text(item["title"]) + f" [ID {item['app_id']}]（" +
              REDO_REFUSED_TEXT.get(item["target"]["reason"], item["target"]["reason"]) + "）", file=ctx.output)
    if not eligible:
        report["status"] = "nothing"
        print("やり直せるゲームはありません。", file=ctx.output)
        return
    chosen = _choose(ctx, eligible)
    if chosen is None:
        report["status"] = "cancelled"
        print("取り消しました。", file=ctx.output)
        return
    accepted, after = _redo_confirmation(ctx, chosen)
    if not accepted:
        report["status"] = "cancelled"
        print("取り消しました。", file=ctx.output)
        return
    selection._private_report_directory(ctx.home, [ctx.steam, ctx.settings])
    try:
        result = write.run(ctx, chosen["app_id"], chosen["title"], "redo", chosen["view"], chosen.get("plan"),
                           after=after, ending=chosen["ending"], games=games)
    except FAILURES as error:
        result = {"status": "stopped", **selection.describe_error(error, "redo")}
    report.update(status=result["status"], redo=result, strong=chosen["target"]["strong"])
    left = result.get("leftover") or result.get("prefix") in ("in-use", "removal-incomplete")
    if result["status"] == "done":
        print(("" if left else "消しました。") + ("続けて準備を頼みました。ゲームを起動すると準備します。" if chosen["ending"] == "request"
                              else "準備は頼んでいません。"), file=ctx.output)
    else:
        print(outcome_text(result) + "。", file=ctx.output)
    if left:
        print("前のprefixは消しきれていません。DroidDeckから見えない名前に変えてあり、残りは次にツールを開いたときに消します。",
              file=ctx.output)


# ---- 4: withdrawing a request ------------------------------------------------------------------------

UNREGISTERED = "（登録なし）"


def unregistered_places(ctx, games):
    """Views of request places whose ID no registration has any longer (design 7.4: they can be withdrawn)."""
    import preparation_launch as launch
    try:
        names = sorted(os.listdir(view_of.place_root(ctx.home)))
    except (FileNotFoundError, NotADirectoryError):
        return []
    settings_view = view_of.read_settings(ctx.steam, ctx.settings)
    bundle = view_of.bundle_slot(ctx.config)
    found = []
    for name in names:
        if launch.folder_id(name) == name and name not in games:
            item = view_of.observe(ctx, name, UNREGISTERED, settings_view, bundle)
            item["inside"] = []
            found.append(item)
    return found


def withdraw(ctx, games, report):
    import preparation_launch_write as write
    import preparation_selection as selection
    items = [item for item in _views(ctx, games) if item["place"]["kind"] != "absent"] + unregistered_places(ctx, games)
    eligible = []
    for item in items:
        target = view_of.withdraw_target(item)
        if target["eligible"]:
            eligible.append({"app_id": item["app_id"], "title": item["title"], "view": item})
        else:
            print("  取り下げないゲーム: " + _text(item["title"]) + f" [ID {item['app_id']}]（" +
                  WITHDRAW_REFUSED_TEXT.get(target["reason"], target["reason"]) + "）", file=ctx.output)
    if not eligible:
        report["status"] = "nothing"
        print("取り下げられる依頼はありません。", file=ctx.output)
        return
    print("依頼を取り下げます（依頼と資材の写しを消し、結果とログは retired に移し、次に開いたときに消します。prefixには触れません）。",
          file=ctx.output)
    chosen = _choose(ctx, eligible)
    if chosen is not None:
        selection.print_upgrade_note(ctx.management, ctx.output)  # It may be this version's first write (Codex, 2.0.5).
    if chosen is None or not confirm(ctx.stream, ctx.output, _named(chosen) + " の依頼を取り下げますか？"):
        report["status"] = "cancelled"
        print("取り消しました。", file=ctx.output)
        return
    selection._private_report_directory(ctx.home, [ctx.steam, ctx.settings])
    try:
        result = write.run(ctx, chosen["app_id"], chosen["title"], "withdraw", chosen["view"], None, after=None,
                           ending="remove-only", games=games)
    except FAILURES as error:
        result = {"status": "stopped", **selection.describe_error(error, "withdraw")}
    report.update(status=result["status"], withdraw=result)
    print("取り下げました。" if result["status"] == "done" else outcome_text(result) + "。", file=ctx.output)


# ---- 5: keeping the SID ------------------------------------------------------------------------------

def _keep_one(ctx, key, title):
    """Write the value for one game under its lock, after looking at it again."""
    import preparation_launch_write as write
    from preparation_store import PrivateStore
    from preparation_user_sid import keep_from_marker
    with PrivateStore(ctx.management, create=True) as store, store.locked(view_of.lock_key(ctx.steam, key)):
        again = view_of.observe(ctx, key, title, view_of.read_settings(ctx.steam, ctx.settings),
                                view_of.bundle_slot(ctx.config))
        target = view_of.sid_target(again, ctx.environment)
        if target is not None and target["reason"] == "kept":
            return {"status": "present"}  # Written from another terminal meanwhile.
        if target is None or not target["eligible"]:
            return {"status": "stopped", "reason": "changed-since-confirmation"}
        if not write._stopped_view(ctx, key):
            return {"status": "stopped", "reason": "game-or-wine-running"}
        return {"status": keep_from_marker(Path(again["compat"]["path"]) / "pfx")}


def keep_sid(ctx, games, report):
    import preparation_selection as selection
    from preparation_user_sid import SID_FILE, runs_as_marked
    output = ctx.output
    print("準備したときのSIDの値を、prefixに控えます。Linuxランタイムが入れ替わっても、ゲームが起動の前に止まらなくなります"
          "（入れ替わって止まったあとでも使えます）。", file=output)
    if not runs_as_marked(ctx.environment):
        report.update(status="stopped", reason="not-native-root")
        print("この環境では書けません（proot なしで、利用者が root のときだけ書けます）。何もしていません。"
              "デスクトップを一般の利用者で動かしているときは、それをやめてから開き直してください。prefixのやり直しは要りません。",
              file=output)
        return
    eligible, kept = [], 0
    for item in _views(ctx, games):
        target = view_of.sid_target(item, ctx.environment)
        if target is None:
            continue
        if target["eligible"]:
            eligible.append(item)
        elif target["reason"] == "kept":
            kept += 1
        else:
            print("  控えないゲーム: " + _text(item["title"]) + f" [ID {item['app_id']}]（" +
                  KEEP_REFUSED_TEXT[target["reason"]] + "）", file=output)
    if kept:
        print(f"値がすでにあるゲーム: {kept}本", file=output)
    if not eligible:
        report["status"] = "nothing"
        print("値を控えるゲームはありません。", file=output)
        return
    print(f"値を控えるゲーム（{len(eligible)}本）:", file=output)
    for item in eligible:
        print("  - " + _text(item["title"]) + f" [ID {item['app_id']}]", file=output)
    print("書くのは、それぞれのprefixの " + SID_FILE + "（小さなファイル1つ）だけです。認証・セーブ・ほかのファイルには触れません。",
          file=output)
    if not confirm(ctx.stream, output, "控えますか？"):
        report["status"] = "cancelled"
        print("取り消しました。", file=output)
        return
    selection._private_report_directory(ctx.home, [ctx.steam, ctx.settings])
    outcomes = []
    for item in eligible:
        try:
            result = _keep_one(ctx, item["app_id"], item["title"])
        except FAILURES as error:
            result = {"status": "stopped", **selection.describe_error(error, "keep-sid")}
        outcomes.append({"app_id": item["app_id"], **result})
        done = result["status"] in ("written", "present")
        print("  " + _text(item["title"]) + f" [ID {item['app_id']}]: " +
              ("控えました" if done else KEEP_OUTCOME_TEXT.get(result.get("reason")) or
               "控えていません（" + _text(str(result.get("reason") or result.get("error_class"))) + "）"), file=output)
    left = sum(item["status"] == "stopped" for item in outcomes)
    report.update(status="partial" if left else "done", games=outcomes)
    print(f"控えられなかったゲームが{left}本あります。" if left else "すべて控えました。", file=output)


# ---- the menu ----------------------------------------------------------------------------------------

def recovery(directory, renderer, config, **options):
    import preparation_selection as selection
    output_options = {key: options.get(key) for key in ("input_stream", "output_stream", "environment", "steam",
                                                        "settings", "home", "proc_root")}
    ctx = Context(directory, renderer, config, runtime_root=options.get("runtime_root", Path("/")), **output_options)
    output = ctx.output
    print("めったに使わない操作です。ふだんの準備は prepare.sh で行います。", file=output)
    print("1. 依存を読み直す（準備したゲームのソフト電池・MFC42を確かめます。読むだけです）", file=output)
    print("2. ゲームの準備をやり直す（同じ登録のまま、prefixを消して、続けて準備を頼みます）", file=output)
    print("3. 準備用Protonを整理する（使っていないものを消す・中身が合わないものを置き直す）", file=output)
    print("4. 依頼を取り下げる（依頼の置き場所を片付けます。prefixには触れません）", file=output)
    print("5. SIDの値を控える（ランタイムの入れ替わりで、準備済みのゲームが止まらないようにします。prefixは消しません）", file=output)
    print("q. 取消", file=output)
    answer = ctx.stream.readline(32).strip()
    if answer == "3":
        from preparation_slot_cleanup import interactive_cleanup
        return interactive_cleanup(directory, renderer, config, **options)
    if answer not in ("1", "2", "4", "5"):
        print("取り消しました。", file=output)
        return 0, None
    protected = [ctx.steam, ctx.settings]
    report = {"mode": {"1": "dependency-reread-result", "2": "game-redo-result", "4": "request-withdraw-result",
                       "5": "keep-sid-result"}[answer],
              "tool_version": VERSION, "wine_executed": False, "settings_written": False, "preparation_complete": False}
    try:
        _, _, games = selection.registration_catalog(ctx.environment)
        protected.extend(Path(game["exe"]).parent for game in games.values())
        if answer not in ("1", "5"):  # 5 writes one file into prefixes no run is working on; nothing to tidy first.
            found = earlier(ctx)
            if found:
                report["earlier"] = found
        {"1": reread, "2": redo, "4": withdraw, "5": keep_sid}[answer](ctx, games, report)
    except FAILURES as error:
        report.update(status="stopped", **selection.describe_error(error, "recovery-" + answer))
        print("検査停止: " + _text(report["check"]) + " / " + _text(str(report["reason"] or report["error_class"])), file=output)
    if report.get("status") in ("cancelled", "nothing") and not report.get("earlier"):
        return 0, None
    return save(ctx, report, protected)
