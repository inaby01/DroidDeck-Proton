"""The entry of the three scripts and prepare.sh (2.0.0, design 7.1 and 7.2).

prepare.sh places the bundle's preparation Proton (without DroidDeck's wrapper: DroidDeck adopts it on
its next Steam start) and writes launch preparation requests for the games assigned to it on DroidDeck's
screen. Everything is listed read-only first; one confirmation (which includes the three agreements of a
request) is asked; each game is then checked again under its locks before anything is written. The tool
starts no Wine and writes none of DroidDeck's settings.
"""

import os
import sys
from pathlib import Path

import preparation_launch_view as view_of
from preparation_common import (
    VERSION,
    Invalid,
    adjust_owner_view,
    guest_path,
    require,
    safe_path,
)

MODE = "prepare-result"
FAILURES = view_of.FAILURES + (AttributeError,)
ENTRIES = ("prepare", "status", "recovery")
AFTER_TEXT = {"game": "準備が終わったら、続けてゲームを起動します", "exit": "準備だけで終えます（ゲームは次の起動から）"}
STEP_TEXT = {"softdenchi-runtime": "ソフト電池", "mfc42-prefix": "MFC42（prefixに置く）"}
# Why a registration is not requested (design 7.2's last paragraph), with what to do.
SKIP_TEXT = {
    "assignment-none": "準備用Protonが割り当てられていません（画面でこの束の準備用Protonを選び、Steamを1回起動して閉じてください）",
    "assignment-not-prep": "準備用Proton以外が割り当てられています（準備するなら、画面でこの束の準備用Protonを選び、Steamを1回起動して閉じてください）",
    "assignment-other": "前の準備用Protonを指しています（画面でこの束の準備用Protonを選び直し、Steamを1回起動して閉じてください）",
    "assignment-this-unusable": "この束の準備用Protonがまだ取り込まれていません（Steamを1回起動して閉じてください）",
    "assignment-other-unusable": "取り込まれていない準備用Protonを指しています（画面で選び直してください）",
    "assignment-unreadable": "DroidDeckの割り当て（config.vdf）を読めません",
    "pending": "画面で選んであり、Steamをまだ起動していません（Steamを1回起動して閉じてください）",
    "not-assigned": "準備用Protonに割り当てられていない登録です（準備するゲームなら、画面でこの束の準備用Protonを選び、"
                    "Steamを1回起動して閉じてから、もう一度 prepare.sh を実行してください）",
    "prefix-exists": "prefixがすでにあります（status.sh で状態を見てください）",
    "prepared": "準備済みです",
    "already-requested": "準備を頼んであります（起動すると準備します）",
    "two-folders": "prefixのフォルダーがIDの書き方違いで2つあります（status.sh を見てください）",
    "compatdata-link": "prefixのフォルダーがリンクです（status.sh を見てください）",
    "unreadable": "prefixか印を読めません（status.sh を見てください）",
    "place-unsafe": "依頼の置き場所が、この利用者だけのフォルダーではありません",
    "journal-unfinished": "前の依頼・やり直しの続きが終わっていません",
    "game-inside": "作りかけのprefixの中に、登録されたゲームがあります（status.sh を見てください）",
    "used-by-other": "作りかけのprefixを、ほかのランタイムが使った跡があります（status.sh を見てください）",
    "pfx-abnormal": "作りかけのprefixのpfxがリンクか、フォルダーでないか、読めません（status.sh を見てください）",
    "exe-unreadable": "ゲームの実行ファイルを読めません",
    "no-dependencies": "プロファイルに入れるものがありません（依頼は要りません）",
    "no-softdenchi": "プロファイルにソフト電池がありません（この版は頼みません）",
    "recipe-blocked": "プロファイルに、まだ使えないレシピがあります",
    "assets": "資材（sdrt5090_x64.exe・mfc42.dll）がスクリプトのフォルダーにないか、準備用Protonの表と合いません",
    "no-space": "資材の写しを置く空きがありません",
}


def _text(value):
    import preparation_selection as selection
    return selection._text(value)


class Context:
    """Paths and inputs shared by the scripts."""

    def __init__(self, directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                 steam=None, settings=None, home=None, runtime_root=Path("/"), proc_root=None):
        self.directory = safe_path(directory)
        self.renderer, self.config = renderer, config
        self.stream = sys.stdin if input_stream is None else input_stream
        self.output = sys.stdout if output_stream is None else output_stream
        self.environment = os.environ if environment is None else environment
        self.home = safe_path(home if home is not None else Path.home())
        self.steam = safe_path(steam if steam is not None else self.home / ".local/share/Steam")
        self.settings = safe_path(settings if settings is not None else self.home / ".local/share/droiddeck-compat")
        self.runtime_root = runtime_root
        self.proc_root = Path("/proc") if proc_root is None else proc_root
        self.management = self.home / ".local/state/droiddeck-prefix-preparation/tool-store"


def confirm(stream, output, question):
    """One yes/no answer; anything but y cancels."""
    print(question + "（y: はい / n: いいえ）: ", end="", file=output, flush=True)
    return stream.readline(32).strip() in ("y", "Y")


def save(ctx, report, protected):
    import preparation_selection as selection
    try:
        saved, _ = selection.save_selection_result(ctx.directory, ctx.home, report, protected)
    except (OSError, ValueError):
        print("結果JSONを保存できませんでした。", file=ctx.output)
        return 1, None
    print("結果を保存しました: " + _text(str(saved)), file=ctx.output)
    return 2, str(saved)


# ---- what an earlier run left ----------------------------------------------------------------------

def earlier(ctx):
    """Before a list that may write: go on with interrupted runs, remove what earlier redos hid and could
    not remove, what runs that are over moved aside (2.0.3), and places a run made and left right away
    (design 7.2). Returns a report."""
    import preparation_launch_write as write
    import preparation_redo as redo
    import preparation_selection as selection
    from preparation_store import shut_out
    found = {}
    output = ctx.output
    continued = write.continue_runs(ctx)
    if continued:
        found["continued"] = continued
        for item in continued:
            head = "前回の続き [ID " + item["app_id"] + "]: "
            if item.get("outcome") == "done":
                print(head + "終わらせました。", file=output)
            elif item.get("outcome") == "waiting" and item.get("reason") == write.NEEDS_2_0_2:
                print(head + "ツール 2.0.2 で始めたやり直しです。この版では続けません。2.0.2 の prepare.sh を開くと続きを行います"
                      "（この版が記録を書いたあとは、2.0.2 では続けられません）。", file=output)
            elif item.get("outcome") == "waiting":
                print(head + "まだ続けられません（" + _text(str(item.get("reason"))) + "）。もう一度開くと続きを行います。",
                      file=output)
            else:
                print(head + "依頼を書かずに閉じました（" + _text(str(item.get("reason"))) + "）。status.sh で状態を見てください。",
                      file=output)
    pending, older = redo.pending_leftovers(ctx), shut_out(ctx.management)
    if pending:
        # Removing writes to the store, which shuts an older tool out: asked first when one wrote it last (2.0.5).
        # Not while an earlier run waits: 2.0.2 may be the only one that can go on with it (NEEDS_2_0_2), and a
        # run that is busy now has not been judged yet (Fable review of 2.0.5).
        removed, remaining = [], pending
        if older is None:
            removed, remaining = redo.remove_leftovers(ctx)
        elif not any(item.get("outcome") == "waiting" for item in continued):
            selection.print_upgrade_note(ctx.management, output)
            if confirm(ctx.stream, output, f"前回消しきれなかったprefixが残っています（{len(pending)}件）。消しますか？"):
                removed, remaining = redo.remove_leftovers(ctx, accepted=older)
        if removed:
            found["leftovers_removed"] = removed
            print(f"前回消しきれなかったprefixを消しました（{len(removed)}件）。", file=output)
        if remaining:
            found["leftovers_remaining"] = remaining
            print("前回消しきれなかったprefixが残っています: " + _text("、".join(remaining)), file=output)
    try:
        cleared = redo.remove_finished_retired(ctx)
    except redo.FAILURES as error:
        cleared = []
        found["retired_error"] = type(error).__name__
    if cleared:
        found["retired_removed"] = cleared
        print(f"終わった操作で脇へ移した記録とログを消しました（{len(cleared)}件）。", file=output)
    swept = write.sweep_places(ctx)
    if swept:
        found["places_removed"] = swept
        print("途中で残った依頼の置き場所を片付けました: ID " + _text("、".join(swept)), file=output)
    return found


# ---- placing the bundle's preparation Proton ---------------------------------------------------------

def plan_placement(ctx, replacing=False):
    """The placement plan of the bundle slot from the asset folder (read-only)."""
    import preparation_selection as selection
    from preparation_installation import plan_installation
    from preparation_static_placement import plan_placement as plan_static
    payload = ctx.config["payload"]
    archive = selection._archive(ctx.directory, payload)
    installation = plan_installation(archive=archive, sha512=payload["sha512"], archive_root=payload["root"],
                                     mode=payload["mode"], steam=ctx.steam, renderer=ctx.renderer, replacing=replacing)
    return plan_static(installation, ctx.config["placement_review"], ctx.management, ctx.settings)


def place(ctx, plan, replacer=None):
    """Place (or, with ``replacer``, replace) the bundle slot under its lock, checking the plan again."""
    from preparation_slot_removal import require_finished
    from preparation_static_placement import (
        _same_plan,
        apply_static_placement,
        slot_lock_key,
    )
    from preparation_store import PrivateStore
    destination = plan.installation.summary()["destination"]
    refresh = lambda: plan_placement(ctx, replacing=replacer is not None)
    with PrivateStore(ctx.management, create=True) as store, store.locked(slot_lock_key(destination)):
        again = refresh()
        require(_same_plan(again, plan), "static placement plan changed")
        if replacer is None:
            require_finished(store, Path(destination).name)
            return apply_static_placement(plan, refresh, store, plan.digest)
        return apply_static_placement(plan, refresh, store, plan.digest, replacer(store))


# ---- the list --------------------------------------------------------------------------------------

def request_list(ctx, games):
    """(requests, skipped): the games to request with their plans, and why the others are not requested."""
    import preparation_launch_write as write
    from preparation_status import observe_all
    version = view_of.bundle_version(ctx.config)
    _, views, others = observe_all(ctx, games)
    requests, skipped = [], {}
    if others:
        # Registrations not assigned to a preparation Proton at all (design 7.2's last paragraph).
        skipped["not-assigned"] = others
    for found in views:
        key = found["app_id"]
        candidate = view_of.candidate(found, version)
        if not candidate["ok"]:
            reason = "pending" if found["assignment"]["pending"] else candidate["reason"]
            skipped.setdefault(reason, []).append(key)
            continue
        plan = write.plan_request(ctx.config, games[key])
        if not plan["ok"]:
            skipped.setdefault(plan["reason"], []).append(key)
            continue
        requests.append({"app_id": key, "title": games[key]["title"], "view": found, "candidate": candidate, "plan": plan})
    needed = sorted({step for item in requests for step in item["plan"]["steps"]})
    if needed:
        sources = write.source_assets(ctx.directory, needed)
        if any(state != "ok" for state in sources.values()):
            skipped.setdefault("assets", []).extend(item["app_id"] for item in requests)
            return [], skipped
        if not write.capacity_fits(ctx.home, needed):
            skipped.setdefault("no-space", []).extend(item["app_id"] for item in requests)
            return [], skipped
    return requests, skipped


def choose_after(ctx):
    """The request's ``after`` from the bundle (launch_preparation.after, design 7.2, 11.6). The question of
    2.0.2 and earlier ("ask") went in 2.0.3: a first authentication can end in a black screen either way."""
    return ctx.config["launch_preparation"]["after"]


CONSENT_TEXT = ("頼むときに同意してもらうこと（3つ）: ソフト電池の使用許諾に同意して入れること、導入のあと準備用ProtonがSdProxyに"
                "終了の合図（SIGTERM）を送ること、準備が途中で止まったら次の起動で作りかけのprefixを消して最初からやり直すこと。")


def print_request(output, item):
    plan = item["plan"]
    steps = "、".join(STEP_TEXT.get(step, step) for step in plan["steps"])
    print("  - " + _text(item["title"]) + f" [ID {item['app_id']}]: " + steps + "（プロファイル " + _text(plan["profile_id"]) + "）",
          file=output)
    if item["candidate"]["remove"]:
        print("    作りかけのprefixを消してから頼みます。", file=output)
    if plan["note"] == "matched-profile-without-game-folder-file":
        print("    このゲーム用のプロファイルに一致しましたが、ゲームのフォルダーに必要なDLLがないので、既定のプロファイルで頼みます。",
              file=output)


def interactive_batch(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                      steam=None, settings=None, home=None, runtime_root=Path("/"), proc_root=None):
    import preparation_launch_write as write
    import preparation_selection as selection
    ctx = Context(directory, renderer, config, input_stream=input_stream, output_stream=output_stream,
                  environment=environment, steam=steam, settings=settings, home=home, runtime_root=runtime_root,
                  proc_root=proc_root)
    output = ctx.output
    protected = [ctx.steam, ctx.settings]
    report = {"mode": MODE, "tool_version": VERSION, "wine_executed": False, "settings_written": False,
              "preparation_complete": False}
    stage = "prepare-earlier"
    try:
        _source, _, games = selection.registration_catalog(ctx.environment)
        protected.extend(Path(game["exe"]).parent for game in games.values())
        found = earlier(ctx)
        if found:
            report["earlier"] = found
        stage = "prepare-placement"
        print("この束の準備用Protonを確かめています（配布物を照合します）。", file=output, flush=True)
        differs = None
        try:
            placement = plan_placement(ctx)
        except Invalid as error:
            if not hasattr(error, "installed_tree_diagnostic"):
                raise
            # design 4.3: what DroidDeck or anything else changed in a placed preparation Proton is shown, and
            # does not keep requests from being written (the launch uses that folder either way).
            placement, differs = None, error.installed_tree_diagnostic
            report["placed_slot_differs"] = differs
        placing = placement is not None and placement.installation.summary()["action"] == "install-new"
        if placement is not None:
            report["placement_plan"] = placement.summary()
        stage = "prepare-list"
        requests, skipped = request_list(ctx, games)
        report["skipped"] = skipped
        print(file=output)
        if differs is not None:
            why = " ".join(str(part) for part in (differs.get("check"), differs.get("relative_path")) if part)
            print("この束の準備用Protonは置いてありますが、配布物と違います（" + _text(why or "違い") + "）。置き直さずに続けます"
                  "（置き直すには recovery.sh の3）。", file=output)
        elif placing:
            print("置くもの: " + _text(placement.installation.customization.directory) + "（DroidDeckのラッパーは書きません。"
                  "置いたあと、Steamを1回起動して閉じると本体が取り込みます）", file=output)
        else:
            print("この束の準備用Proton（" + _text(placement.installation.customization.directory) + "）は置いてあり、配布物と一致します。",
                  file=output)
        if requests:
            print(f"準備を頼むゲーム（{len(requests)}本。次の起動の中で、準備用Protonが準備します）:", file=output)
            for item in requests:
                print_request(output, item)
        else:
            print("準備を頼めるゲームはありません。", file=output)
        for reason, keys in skipped.items():
            count = keys if type(keys) is int else len(keys)
            print(f"  頼まないもの（{count}本）: " + SKIP_TEXT.get(reason, reason), file=output)
        if not placing and not requests:
            report["status"] = "nothing-to-do"
            print("することはありません。", file=output)
            return save(ctx, report, protected)
        after = None
        if requests:
            print(CONSENT_TEXT, file=output)
            after = choose_after(ctx)
            print("最初の起動: " + AFTER_TEXT[after] + "。", file=output)
        selection.print_upgrade_note(ctx.management, output)
        question = "置いて、準備を頼みますか？" if placing and requests else "置きますか？" if placing else "同意して、準備を頼みますか？"
        if not confirm(ctx.stream, output, question):
            report["status"] = "cancelled"
            print("取り消しました。置くこと・頼むことはしていません。", file=output)
            return save(ctx, report, protected)
        selection._private_report_directory(ctx.home, protected)
        if placing:
            stage = "prepare-place"
            report["placement"] = place(ctx, placement)
            print("置きました: " + _text(placement.installation.customization.directory) +
                  "。Steamを1回起動して閉じると本体が取り込み、画面で選べるようになります。", file=output)
        outcomes = []
        stage = "prepare-request"
        for item in requests:
            try:
                result = write.run(ctx, item["app_id"], item["title"], "request", item["view"], item["plan"],
                                   after=after, games=games)
            except FAILURES as error:
                result = {"app_id": item["app_id"], "status": "stopped", **selection.describe_error(error, stage)}
            outcomes.append(result)
            print("  " + _text(item["title"]) + f" [ID {item['app_id']}]: " + outcome_text(result), file=output)
        report["requests"] = outcomes
        report["status"] = "done" if all(item["status"] == "done" for item in outcomes) else "partial"
        if requests:
            print("頼んだゲームは、DroidDeckの画面から起動すると、その起動の中で準備されます（最初の起動は長くかかります）。",
                  file=output)
    except FAILURES as error:
        report.update(status="stopped", stage=stage, **selection.describe_error(error, stage))
        print("検査停止: " + _text(report["check"]) + " / " + _text(str(report["reason"] or report["error_class"])), file=output)
        if getattr(error, "installed_tree_diagnostic", None):
            print("置いてある準備用Protonが配布物と違います。recovery.sh の3で置き直せます。", file=output)
    return save(ctx, report, protected)


CLOSED_TEXT = {
    "failed": "書き込みに失敗しました",
    "prefix-changed": "prefixのフォルダーが確認のときと違いました",
    "records-changed": "ツールの記録が確認のときと違いました",
    "place-left": "置き場所に知らないものが残り、消せませんでした",
    "changed-since-confirmation": "確認のときから状態が変わりました",
    "game-or-wine-running": "ゲームかWineが動いていました",
    "assets": "資材を確かめられませんでした",
    "place-gone": "置き場所がなくなっていました",
}
OUTCOME_TEXT = {
    "changed-since-confirmation": "確認したあとで状態が変わったため、何もしていません（もう一度 prepare.sh を実行してください）",
    "game-or-wine-running": "ゲームかWineが動いているため、何もしていません",
    "busy": "起動中のため、書いていません（置き場所はそのままです。次に開いたときに片付けます）",
    "assets": "資材を確かめられないため、何もしていません",
    "no-space": "空きが足りないため、何もしていません",
}


def outcome_text(result):
    if result["status"] == "done":
        return "頼みました（依頼 " + str(result.get("request_id", ""))[:8] + "）" if result.get("request_id") else "終わりました"
    reason = result.get("reason") or result.get("error_class")
    if result["status"] == "stopped":
        return OUTCOME_TEXT.get(reason, "何もしていません（" + _text(str(reason)) + "）")
    if result["status"] == "running":
        return "途中で止まりました（" + _text(str(reason)) + "）。もう一度開くと続きを行います"
    # "closed": the run ended part way and does not go on; what is there now is status.sh's to say.
    left = "（置き場所に残っているもの: " + _text("、".join(result["left"])) + "）" if result.get("left") else ""
    return "途中で終わりました（" + _text(CLOSED_TEXT.get(reason, str(reason))) + "）" + left + "。status.sh で状態と次の操作を見てください"


# ---- the entry -------------------------------------------------------------------------------------

def interactive_workflow(directory, renderer, config=None, *, input_stream=None, output_stream=None, environment=None,
                         steam=None, settings=None, home=None, runtime_root=Path("/"), entry="prepare", proc_root=None):
    """Common entry of the three scripts: prepare, status or recovery."""
    import preparation_selection as selection
    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    environment = os.environ if environment is None else environment
    # Without proot (design: app update 8): fstat owners as stat shows them, and the script folder
    # (pwd -P) inside the runtime.
    adjust_owner_view(environment)
    directory = guest_path(directory, environment)
    options = {"input_stream": stream, "output_stream": output, "environment": environment,
               "steam": steam, "settings": settings, "home": home, "runtime_root": runtime_root, "proc_root": proc_root}
    selection.validate_selection_config(config)
    print(selection.identity_line(config), file=output, flush=True)  # The first screen of every script.
    with selection.identified(config):
        return interactive_entry(entry, directory, renderer, config, **options)


def interactive_entry(entry, directory, renderer, config, **options):
    require(entry in ENTRIES, "unknown entry")
    if entry == "prepare":
        return interactive_batch(directory, renderer, config, **options)
    if entry == "status":
        from preparation_status import interactive_status
        return interactive_status(directory, renderer, config, **options)
    from preparation_recovery import recovery
    return recovery(directory, renderer, config, **options)

