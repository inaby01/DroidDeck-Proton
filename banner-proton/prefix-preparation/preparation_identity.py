"""Which registration and game EXE a prepared game is checked against, and recovery.sh 9 (1.2.0).

A game's initialization record names the registered path, title and EXE it was prepared with.
When the game is updated or its registration renamed, the operator can accept the new values:
a record in ``game-identities`` replaces them for the checks, the original record and the
prefix stay as they are (design: lifecycle 6).
"""

import hashlib
import os
import time
from pathlib import Path

from preparation_common import (
    SHA256,
    VERSION,
    Invalid,
    app_id,
    fields,
    require,
    safe_path,
)
from preparation_store import PrivateStore

RECORDS = "game-identities"
MODE = "identity-result"
NAMES = ("exe_path_sha256", "title_sha256", "exe_sha256", "exe_size")
FAILURES = (OSError, Invalid, ValueError, TypeError, KeyError, UnicodeError)
LABELS = {"path": "実行ファイルのパス", "title": "登録の名前", "executable": "実行ファイルの中身"}


def record_name(key, revision):
    return f"{key}-{revision}.json"


def validate(record):
    fields(record, ("schema_version", "kind", "tool_version", "app_id", "trial_id", "revision", "created_ns", *NAMES))
    require(record["schema_version"] == 1 and record["kind"] == "game-identity", "unknown game identity record")
    require(type(record["tool_version"]) is str and 0 < len(record["tool_version"]) <= 64, "invalid identity writer")
    require(app_id(record["app_id"]) == record["app_id"], "invalid identity app ID")
    require(type(record["trial_id"]) is str and 0 < len(record["trial_id"]) <= 64, "invalid identity origin")
    require(type(record["revision"]) is int and record["revision"] > 0 and
            type(record["created_ns"]) is int and record["created_ns"] > 0, "invalid identity revision")
    require(all(type(record[name]) is str and SHA256.fullmatch(record[name]) for name in NAMES[:3]) and
            type(record["exe_size"]) is int and record["exe_size"] > 0, "invalid game identity")
    return record


def accepted(store, key):
    """The acceptance records of one registration. A record of this ID that cannot be read, or that
    does not match its name, stops (only this game: records of other IDs are not opened)."""
    try:
        with store.directory((RECORDS,)) as fd:
            names = sorted(store._names(fd))
    except FileNotFoundError:
        return []
    found = []
    for name in names:
        if not (name.startswith(key + "-") and name.endswith(".json")):
            continue
        try:
            record = validate(store.read_record(RECORDS, name)[0])
        except FAILURES as error:
            raise Invalid("game identity record unreadable") from error
        require(name == record_name(record["app_id"], record["revision"]) and record["app_id"] == key,
                "game identity record unreadable")
        found.append(record)
    return found


def current_identity(store, record):
    """The values a prepared game is checked against: the newest acceptance for its initialization
    record, else what the initialization measured."""
    found = [item for item in accepted(store, record["app_id"]) if item["trial_id"] == record["trial_id"]]
    source = max(found, key=lambda item: item["revision"]) if found else record["profile"]
    return {name: source[name] for name in NAMES}


def executables(store, record):
    """Every game EXE hash this initialization was accepted with: the initialized one and each
    acceptance since. A profile revision pinned to any of them stays usable (design: lifecycle 6.3)."""
    return (record["profile"]["exe_sha256"],) + tuple(
        item["exe_sha256"] for item in accepted(store, record["app_id"]) if item["trial_id"] == record["trial_id"])


def executables_of(management, record):
    """``executables`` without an open store (read-only)."""
    if not os.path.lexists(management):
        return (record["profile"]["exe_sha256"],)
    with PrivateStore(management) as store:
        return executables(store, record)


def identity_of(management, record):
    """``current_identity`` without an open store (read-only)."""
    if not os.path.lexists(management):
        return {name: record["profile"][name] for name in NAMES}
    with PrivateStore(management) as store:
        return current_identity(store, record)


def measure(game):
    """The same values for the registration and EXE as they are now."""
    from preparation_assets import exe_identity
    from preparation_game_prefix import registration_identity
    exe = safe_path(game["exe"])
    found = exe_identity(exe)
    return {**registration_identity(exe, game["title"]), "exe_sha256": found["sha256"], "exe_size": found["size"]}


def differences(identity, measured):
    """Which of the path, title and executable differ."""
    changed = [label for name, label in (("exe_path_sha256", "path"), ("title_sha256", "title"))
               if measured[name] != identity[name]]
    if (measured["exe_sha256"], measured["exe_size"]) != (identity["exe_sha256"], identity["exe_size"]):
        changed.append("executable")
    return changed


def _candidates(store, steam, games):
    """Initialized games whose prefix is the initialized one and whose registration or EXE differs."""
    from preparation_game_prefix import RECORDS as PREFIXES
    from preparation_game_prefix import require_initialized_directories
    from preparation_proton_update import unreadable_reason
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
            record, digest = store.read_record(PREFIXES, listed[key][0] + ".json")
            measured = measure(games[key])
            changed = differences(current_identity(store, record), measured)
            if not changed:
                continue
            compatdata = safe_path(steam / "steamapps/compatdata" / key, steam)
            require_initialized_directories(compatdata, record)
        except FAILURES as error:
            unreadable.append({"app_id": key, "reason": unreadable_reason(error)})
            continue
        found.append({"app_id": key, "record": record, "digest": digest, "measured": measured, "changed": changed,
                      "compatdata": compatdata})
    return found, unreadable


def accept(store, chosen, *, environment, stop_check):
    """Under the game's lock: nothing runs, and the registration, EXE, record and prefix are the ones
    shown; then write the next revision. Returns its number."""
    import preparation_selection as selection
    from preparation_game_prefix import RECORDS as PREFIXES
    from preparation_game_prefix import require_initialized_directories
    from preparation_redo import unfinished_redo
    key, record = chosen["app_id"], chosen["record"]
    require(not unfinished_redo(store, key), "redo of this game unfinished; open recovery.sh 7")
    require(stop_check.check()["clear_in_view"], "target process view not clear")
    _, _, games = selection.registration_catalog(environment)
    require(key in games and measure(games[key]) == chosen["measured"], "game changed since confirmation")
    require(store.read_record(PREFIXES, record["trial_id"] + ".json")[1] == chosen["digest"], "trial record changed")
    require_initialized_directories(chosen["compatdata"], record)
    revision = max((item["revision"] for item in accepted(store, key)), default=0) + 1
    entry = {"schema_version": 1, "kind": "game-identity", "tool_version": VERSION, "app_id": key,
             "trial_id": record["trial_id"], "revision": revision, "created_ns": time.time_ns(), **chosen["measured"]}
    store.write_record(RECORDS, record_name(key, revision), validate(entry))
    return revision


def interactive_identity(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                         steam=None, settings=None, home=None, runtime_root=None, proc_root=None):
    """recovery.sh 9. Uses no runtime check or payload (it writes one private record)."""
    import sys

    import preparation_selection as selection
    from preparation_batch import confirm
    from preparation_dependency_install import describe_error
    from preparation_processes import ProcessStopCheck
    from preparation_proton_update import print_unreadable
    from preparation_redo import UNFINISHED_TEXT, waits_for_redo

    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    environment = os.environ if environment is None else environment
    proc_root = Path("/proc") if proc_root is None else proc_root
    home = safe_path(home if home is not None else Path.home())
    steam = safe_path(steam if steam is not None else home / ".local/share/Steam")
    settings = safe_path(settings if settings is not None else home / ".local/share/droiddeck-compat")
    directory = safe_path(directory)
    management = home / ".local/state/droiddeck-prefix-preparation/tool-store"
    text = selection._text
    protected, stage = [steam, settings], "identity-list"
    report = {"mode": MODE, "tool_version": VERSION, "preparation_complete": False, "writes": []}
    try:
        selection.validate_selection_config(config)
        require("game_preparation" in config, "game preparation not enabled")
        _, _, games = selection.registration_catalog(environment)
        found, unreadable = [], []
        if os.path.lexists(management):
            with PrivateStore(management) as store:
                found, unreadable = _candidates(store, steam, games)
        print_unreadable(unreadable, output, text)
        report["unreadable_games"] = unreadable
        if not found:
            print("記録と違うゲームはありません。", file=output)
            report["status"] = "nothing-to-accept"
        else:
            for number, item in enumerate(found, 1):
                print(f"{number}. {text(games[item['app_id']]['title'])} [ID {item['app_id']}]: 違うもの: " +
                      "、".join(LABELS[name] for name in item["changed"]), file=output)
            print("受け入れるゲームの番号（qで取消）: ", end="", file=output, flush=True)
            answer = stream.readline(32).strip()
            if answer == "q" or not answer:
                print("取り消しました。", file=output)
                return 0, None
            require(answer.isascii() and answer.isdecimal() and 1 <= int(answer) <= len(found), "invalid game selection")
            chosen = found[int(answer) - 1]
            key = chosen["app_id"]
            protected.extend(Path(game["exe"]).parent for game in games.values())
            report.update(app_id=key, changed=chosen["changed"])
            if waits_for_redo(management, key):
                print(UNFINISHED_TEXT, file=output)
                return 0, None
            print("違うもの: " + "、".join(LABELS[name] for name in chosen["changed"]), file=output)
            print("今の登録の名前: " + text(games[key]["title"]), file=output)
            print("今の実行ファイル: " + text(games[key]["exe"]), file=output)
            print("prefixと認証は変えません。同じゲームであることを確かめてください。", file=output)
            profile = next((item for item in config["game_preparation"]["profiles"]
                            if item["profile_id"] == chosen["record"]["profile"]["profile_id"]), None)
            if "executable" in chosen["changed"] and profile is not None and profile["exe_sha256"] is not None:
                print("依存の指定は前の実行ファイルから決めたものです。新しい束が要ることがあります。", file=output)
            selection.print_upgrade_note(management, output)
            if not confirm(stream, output, "この内容を受け入れますか？"):
                print("取り消しました。", file=output)
                return 0, None
            stage = "identity-apply"
            selection._private_report_directory(home, protected)
            lock = hashlib.sha256(str(chosen["compatdata"]).encode()).hexdigest()
            with PrivateStore(management) as store, store.locked(lock):
                revision = accept(store, chosen, environment=environment,
                                  stop_check=ProcessStopCheck(chosen["compatdata"], proc_root))
            report.update(status="accepted", revision=revision,
                          writes=[{"scope": "private-game-identity-record"}])
            print("受け入れました。status.sh で確かめてください。", file=output)
    except FAILURES as error:
        report.update(status="stopped", stage=stage, **describe_error(error, stage))
        print("検査停止: " + text(report["check"]) + " / " + text(str(report["reason"] or report["error_class"])),
              file=output)
    try:
        saved, _ = selection.save_selection_result(directory, home, report, protected)
    except (OSError, ValueError):
        print("結果JSONを保存できませんでした。", file=output)
        return 1, None
    print("結果を保存しました: " + text(str(saved)), file=output)
    return 2, str(saved)
