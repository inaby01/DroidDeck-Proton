"""diagnose.sh (1.0.0): what in DroidDeck differs from what this tool was built against.

Read-only. Measures the same items as the runtime check every write path makes
(``preparation_runtime_context.write_check``), lists each one next to the
bundle's reference and saves the comparison as the result JSON. Nothing is executed.
Values are hashes, OS fields and presence flags; no paths, environment values or game data.
From 1.3.0 it also runs the read-only check before DroidDeck is updated
(``preparation_update_check``): the runtime version, interrupted installs, queued component swaps,
and per registered game's prefix the Wine owners of ``ProgramData`` and DLLs moved aside (registration
IDs, SIDs and DLL names, no paths).
"""

import os
import re
from pathlib import Path

from preparation_common import VERSION, Invalid, safe_path

MODE = "droiddeck-diagnosis"
# The presence the runtime check compares (preparation_runtime_context.plan_runtime_environment);
# LD_PRELOAD and LD_AUDIT are checked there by content, not presence.
PRESENCE = ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "PULSE_SERVER", "PROOT_FP_KEY")
FAILURES = (Invalid, OSError, ValueError, KeyError, TypeError, AttributeError)
_LIBRARY = re.compile(r"usr/local/lib/[A-Za-z0-9_-]+\.so", re.ASCII)


def _word(value):
    """Only short identifier-like text (status words, hex digests, OS fields); anything else is dropped."""
    return value if type(value) is str and len(value) <= 128 and re.fullmatch(r"[A-Za-z0-9._-]*", value) else None


def _flag(value):
    return value if type(value) is bool else None


def _source(item):
    item = item if type(item) is dict else {}
    status = _word(item.get("status"))
    # A 1.0.x reference says whether the file matched the then pinned hash; only that it was read counts now.
    status = "measured" if status in ("matched", "different") else status
    return {"status": status, "sha256": _word(item.get("sha256")), "executable": _flag(item.get("executable"))}


def _library(item):
    item = item if type(item) is dict else {}
    return {"status": _word(item.get("status")), "sha256": _word(item.get("sha256")), "elf_arm64": _flag(item.get("elf_arm64"))}


def _label(item):
    item = item if type(item) is dict else {}
    return {"status": _word(item.get("status")), "sha256": _word(item.get("sha256"))}


def _release(item):
    item = item if type(item) is dict else {}
    return {key: _word(item.get(key)) for key in ("ID", "VERSION_ID")}


def _mapping(value):
    return value if type(value) is dict else {}


def _umask(report):
    from preparation_runtime_context import _mask
    try:
        return _mask(report)
    except FAILURES:
        return None


def compare(reference, fresh, live=True):
    """Items as (group, name, expected, measured, same); groups follow the runtime check, which
    compares the architecture and umask only for the live root."""
    items = [("os", "os_release", _release(reference.get("os_release")), _release(fresh.get("os_release")))]
    if live:
        items += [("os", "architecture", _word(reference.get("auditor_architecture")), _word(fresh.get("auditor_architecture"))),
                  ("os", "umask", _umask(reference), _umask(fresh))]
    expected, measured = _mapping(reference.get("runtime_sources")), _mapping(fresh.get("runtime_sources"))
    # Only the names this tool measures (its pinned files); a bundle cannot put other text into the report.
    for name in sorted(measured):
        items.append(("script", name, _source(expected.get(name)) if name in expected else None, _source(measured.get(name))))
    from preparation_runtime_context import (
        category,
        measured_libraries,
        reference_libraries,
    )
    names, extra = _mapping(fresh.get("library_names")), {}
    if names.get("status") != "read":
        # Without the names the libraries were not measured; a write stops (design: app update 2.2).
        reason = names.get("reason")
        extra[len(items)] = {"reason": reason if type(reason) is str and re.fullmatch(r"[a-z ]{1,80}", reason) else None}
        items.append(("library", "names", None, _word(names.get("status"))))
    try:
        bundle = reference_libraries(reference)
    except Invalid:
        # Two names for one role in the bundle: a write stops (design: app update 3). The libraries
        # are still listed, but whether they differ is not decided.
        bundle = None
        items.append(("library", "reference", "two-names-for-one-role", None))
    for role, (name, entry) in measured_libraries(fresh).items():
        known = (bundle or {}).get(role)
        # The bundle's name is shown only in the shape of a library path (design: app update 3).
        extra[len(items)] = {"role": role, "reference_name": known[0] if known and _LIBRARY.fullmatch(known[0]) else None}
        if bundle is None:
            extra[len(items)]["same"] = None
        items.append(("library", name, _library(known[1]) if known else None, _library(entry)))
    items.append(("label", "etc/steam-compatibility-label", _label(reference.get("label")), _label(fresh.get("label"))))
    expected, measured = _mapping(reference.get("environment_presence")), _mapping(fresh.get("environment_presence"))
    for name in PRESENCE:
        items.append(("environment", name, _flag(expected.get(name)), _flag(measured.get(name))))
    found = []
    for index, (group, name, want, have) in enumerate(items):
        # "required": a write stops on it (design: lifecycle 3.4); "difference": confirmed, then written.
        kind = "required" if group == "library" and name in ("names", "reference") else category(fresh, name if group == "os" else group, name)
        found.append({"group": group, "name": name, "expected": want, "measured": have, "same": want == have,
                      "category": kind, **extra.get(index, {})})
    return found


def _actual_folder(path, home):
    """Where a folder that did not pass the path checks really is (links resolved), when that passes
    them; else the nearest checked folder above it. The result folder is checked without links, so the
    real place is what must not contain it."""
    try:
        return safe_path(Path(os.path.realpath(path)))
    except FAILURES:
        return _nearest_checked(path, home)


def _nearest_checked(path, home):
    """The folder itself, or the nearest folder above it that passes the path checks (``home`` at most)."""
    for candidate in (path, *path.parents):
        try:
            return safe_path(candidate)
        except FAILURES:
            if candidate == home:
                break
    return home


_UPDATE_STATUS = {"none": "なし", "present": "あり", "unknown": "調べられない"}


def _update_check(report, runtime_root, environment, steam, output):
    """The read-only check before DroidDeck is updated (design: app update 4, step 2)."""
    import preparation_selection as selection
    from preparation_update_check import inspect_update_readiness
    text = selection._text
    print(file=output)
    print("本体を更新する前の確認（読むだけで、何も変更しません）。", file=output, flush=True)
    try:
        try:
            games = selection.registration_catalog(environment)[2]
        except FAILURES:
            games = None
        check = report["update_check"] = inspect_update_readiness(runtime_root, environment, steam, games)
    except FAILURES as error:
        report["update_check"] = {"status": "stopped", "error_class": type(error).__name__}
        print("  確認できませんでした（" + type(error).__name__ + "）。本体を更新しないでください。", file=output)
        return
    version = check["runtime_version"]
    print("  ランタイムの版: " + (text(version["version"]) + "（公開カタログの版と同じかを確かめてください）"
                              if version["status"] == "read" else "読めません"), file=output)
    installs = check["interrupted_installs"]
    print("  中断した導入の記録: " + _UPDATE_STATUS[installs["status"]] +
          (f"（{installs['count']}件）" if installs["status"] == "present" else ""), file=output)
    print("  保留中のコンポーネントの差し替え: " + _UPDATE_STATUS[check["queued_components"]["status"]], file=output)
    print("  今の利用者のSID: " + text(check["user_sid"]) +
          ("" if check["machine_id"] == "read" else "（machine-idを読めないため、本体と同じ既定の値）"), file=output)
    if check["prefixes"] is None:
        print("  追加ゲームの一覧を読めないため、prefixを調べていません。", file=output)
    for entry in check["prefixes"] or ():
        name = "ID " + text(entry["app_id"]) + ("" if entry["form"] in (None, entry["app_id"]) else "（" + text(entry["form"]) + "）")
        if entry.get("status") in ("no-prefix", "unknown"):
            print("  " + name + ": " + ("prefixなし" if entry["status"] == "no-prefix" else "prefixがあるか調べられない"
                                        if entry["form"] is None else "prefixのフォルダーか調べられない"), file=output)
            continue
        data = entry["shared_data"]
        if data["status"] == "examined":
            line = (f"ProgramDataの記述子のうち本体が消すもの {data['removed_by_app']}件・判定できないもの "
                    f"{data['undecided']}件")
        else:
            line = {"missing": "ProgramDataなし", "link": "ProgramDataがリンク（本体も調べない）",
                    "not-a-directory": "ProgramDataがフォルダーでない（本体も調べない）"}.get(data["status"],
                                                                                     "ProgramDataを調べきれない")
        moved = [folder + " " + str(item["count"]) + "件" if item["status"] == "read" else folder + " 読めない"
                 for folder, item in entry["foreign_dlls"].items() if item["status"] != "missing"]
        print("  " + name + ": " + line + "。脇へ移したDLL: " + ("、".join(moved) or "なし"), file=output)
    if check["stop_reasons"]:
        print("  本体を更新しないでください。理由:", file=output)
        for reason in check["stop_reasons"]:
            print("    " + text(reason), file=output)
    else:
        print("  この確認で止める項目はありません（ランタイムの版がカタログと同じかは、別に確かめてください）。", file=output)


def interactive_diagnose(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                         steam=None, settings=None, home=None, runtime_root=Path("/")):
    import sys

    import preparation_selection as selection
    from preparation_runtime import inspect_runtime
    from preparation_runtime_context import blocking_items, write_check
    output = sys.stdout if output_stream is None else output_stream
    environment = os.environ if environment is None else environment
    try:
        home = safe_path(home if home is not None else Path.home())
    except FAILURES as error:
        print("ホームのフォルダーを確かめられないため、測りませんでした（" + type(error).__name__ + "）。", file=output)
        return 1, None
    report = {"mode": MODE, "tool_version": VERSION, "scope": "read-only-droiddeck-diagnosis",
              "writes_other_than_result": False, "wine_executed": False, "preparation_complete": False}
    # Steam's and DroidDeck's settings folders are only read here; the result must not be saved into
    # them. One that cannot be checked (a link on its path) is protected where it really is, so the
    # measurements that do not need it are still saved (design: app update 4, step 2).
    steam = Path(steam if steam is not None else home / ".local/share/Steam")
    settings = Path(settings if settings is not None else home / ".local/share/droiddeck-compat")
    protected = []
    for name, path in (("steam", steam), ("settings", settings)):
        try:
            protected.append(safe_path(path))
        except FAILURES as error:
            protected.append(_actual_folder(path, home))
            report.setdefault("unchecked_folders", {})[name] = type(error).__name__
            print("（" + {"steam": "Steam", "settings": "DroidDeckの設定"}[name] +
                  "のフォルダーの経路を確かめられませんでした。読むだけなので、このまま測ります。）", file=output)
    print("DroidDeckの中の環境を測り、このツールが前提にしている値と比べます（何も変更しません）。", file=output, flush=True)
    try:
        reference = config["runtime_reference"]
        if type(reference) is not dict:
            raise Invalid("runtime reference missing")
        fresh = inspect_runtime(runtime_root, environment)
        items = compare(reference, fresh, live=safe_path(runtime_root) == Path("/"))
        blocking = blocking_items(runtime_root, fresh)
        for item in items:
            if (item["group"], item["name"]) in blocking:
                item["category"] = "required"
        report["items"] = items
        _, error = write_check(runtime_root, reference, environment)
        if error is None:
            report["tool_check"] = {"result": "passed"}
        else:
            report["tool_check"] = {"result": "stopped", "error_class": type(error).__name__,
                                    "reason": str(error) if isinstance(error, Invalid) else None}
        different = [item for item in items if item["same"] is False]
        report["different"] = len(different)
        if not different and report["tool_check"]["result"] == "passed":
            print("違いはありません。ツールの前提どおりです。", file=output)
        else:
            print(f"前提と違う項目: {len(different)}件（ツールの確認: " +
                  ("通過" if report["tool_check"]["result"] == "passed" else "止まります") + "）", file=output)
            for item in different:
                kind = "必須" if item["category"] == "required" else "違い"
                bundle = ""
                if "role" in item and item["reference_name"] != item["name"]:
                    bundle = "（束: " + (item["reference_name"] or "なし") + "）"
                print("  [" + kind + "] " + item["group"] + ": " + item["name"] + bundle, file=output)
            if report["tool_check"]["result"] == "stopped":
                print("  ツールの確認が止まる理由: " + str(report["tool_check"]["reason"] or report["tool_check"]["error_class"]),
                      file=output)
            print("結果のJSONをNASに置いてください。DroidDeckのどこが変わったかを、これで調べます。", file=output)
        report["status"] = "reported"
    except FAILURES as error:
        report.update(status="stopped", error_class=type(error).__name__,
                      reason=str(error) if isinstance(error, Invalid) else None)
        print("測れませんでした（" + type(error).__name__ + "）。", file=output)
    _update_check(report, runtime_root, environment, steam, output)
    # The backup before "run without proot" is turned on, only on its own word (design: app update 10).
    from preparation_native_backup import offer_backup
    try:
        games = selection.registration_catalog(environment)[2]
    except FAILURES:
        games = None
    offer_backup(report, stream=sys.stdin if input_stream is None else input_stream, output=output, directory=directory, home=home,
                 runtime_root=runtime_root, environment=environment, steam=steam, games=games)
    if report.get("native_backup", {}).get("status") == "saved":
        report["writes_other_than_result"] = True
    try:
        saved, _ = selection.save_selection_result(directory, home, report, protected)
    except (OSError, ValueError):
        print("結果JSONを保存できませんでした。", file=output)
        return 1, None
    print("結果を保存しました: " + selection._text(str(saved)), file=output)
    return 2, str(saved)
