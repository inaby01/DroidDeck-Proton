"""The Windows user SID a prefix keeps for DroidDeck's run without proot (design: app update 7).

Wine's wineserver makes the user SID ``S-1-5-21-<a>-<b>-<uid>-1000`` from the first 16 characters of
/etc/machine-id and getuid(). Without proot getuid() is 0, so the SID of an existing prefix would
change. The preparation Proton from 11-12.8-softdenchi-r2 (it ships ``softdenchi_user_sid_support``)
uses the SID kept in ``pfx/.softdenchi-user-sid`` instead. This module computes the SID under proot as
an ordinary user, writes that file, and reads it and the "created without proot" marker for status.
It is never written without proot or as root (getuid() is 0 there and the SID cannot be computed).
"""

import os
import re
import secrets
import stat
from pathlib import Path

from preparation_common import Invalid, require, safe_path, without_proot

SID_FILE = ".softdenchi-user-sid"
MARKER = ".softdenchi-created-without-proot"
SUPPORT = "softdenchi_user_sid_support"
MACHINE_ID = Path("/etc/machine-id")
SID_LIMIT = 64
TEMPORARY = SID_FILE + ".tmp-"
MAX_REGISTRY = 64 * 1024 * 1024
_NUMBER = r"(0|[1-9][0-9]{0,9})"
_SID = re.compile(r"S-1-5-21-" + _NUMBER + "-" + _NUMBER + "-" + _NUMBER + r"-1000\n?")
_HEX16 = re.compile(r"[0-9A-Fa-f]{16}")
_PROFILE = re.compile(rb"^\[Software\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\ProfileList\\\\"
                      rb"(S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-([0-9]{1,10})-1000)\]", re.MULTILINE)


def parse_sid(data):
    """The SID text of a valid file's bytes, or None. The same rule as the wineserver patch."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    match = _SID.fullmatch(text)
    if match is None or any(int(part) > 0xFFFFFFFF for part in match.groups()):
        return None
    return text.removesuffix("\n")


def machine_prefix(path=None):
    """The first 16 characters of /etc/machine-id when they are hexadecimal, else None."""
    path = MACHINE_ID if path is None else path
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        data = os.read(descriptor, 16)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if _HEX16.fullmatch(text) else None


def sid_from(machine, uid):
    """The SID the wineserver computes (``init_user_sid`` of Wine 303894db) for ``machine`` and ``uid``."""
    require(type(machine) is str and _HEX16.fullmatch(machine) and type(uid) is int and 0 <= uid <= 0xFFFFFFFF,
            "invalid SID inputs")
    return f"S-1-5-21-{int(machine[:8], 16)}-{int(machine[8:], 16)}-{uid}-1000"


def computable(environment=None):
    """None when the current SID can be computed here, else the fixed reason it cannot."""
    import preparation_common
    if without_proot(environment):
        return "without-proot"
    if preparation_common.root_user():
        return "root-user"
    return None


def current_sid(environment=None, machine_id=None):
    """(SID, None) under proot as an ordinary user, else (None, reason)."""
    reason = computable(environment)
    if reason is not None:
        return None, reason
    machine = machine_prefix(machine_id)
    if machine is None:
        return None, "machine-id-unreadable"
    return sid_from(machine, os.getuid()), None


def required_sid(environment=None, machine_id=None):
    """The current SID, or Invalid with the reason (preparing and writing stop then)."""
    sid, reason = current_sid(environment, machine_id)
    require(sid is not None, "user SID not computable: " + str(reason))
    return sid


def _open_directory(path, identity=None):
    descriptor = os.open(safe_path(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if identity is not None:
            info = os.fstat(descriptor)
            require((info.st_dev, info.st_ino) == (identity["device"], identity["inode"]), "prefix folder changed")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _read_small(directory_fd, name, limit, owned):
    """("absent" | "invalid" | "ok", bytes): a single-link regular file, not followed, never waited on."""
    try:
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory_fd)
    except FileNotFoundError:
        return "absent", b""
    except OSError:
        return "invalid", b""
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit or \
                owned and info.st_uid != os.getuid():
            return "invalid", b""
        data = os.read(descriptor, limit + 1)
        return ("ok", data) if len(data) <= limit else ("invalid", b"")
    except OSError:
        return "invalid", b""
    finally:
        os.close(descriptor)


def read_value(directory_fd):
    """("absent" | "invalid" | "valid", SID or None) for the opened prefix folder's value file. The file
    must be the user's own, as the wineserver requires."""
    state, data = _read_small(directory_fd, SID_FILE, SID_LIMIT, True)
    if state != "ok":
        return state, None
    sid = parse_sid(data)
    return ("valid", sid) if sid is not None else ("invalid", None)


def read_marker(directory_fd, machine):
    """"absent", "current" (made for this machine-id) or "other" (anything else at the name)."""
    state, data = _read_small(directory_fd, MARKER, 64, False)
    if state == "absent":
        return "absent"
    if state == "ok" and machine is not None and data == (machine + "\n").encode("ascii"):
        return "current"
    return "other"


def write_value(pfx, sid, identity=None, rename=None):
    """Keep ``sid`` in ``pfx``: "present" when the same value is there, "written" after writing it. A
    different value, a link or anything but a single-link regular file at the name stops. The value is
    written to a temporary file of its own name, read back, then published without replacing anything."""
    require(parse_sid(sid.encode("ascii")) == sid, "invalid user SID")
    if rename is None:
        from preparation_publication import _rename_function
        rename = _rename_function()
    from preparation_publication import rename_noreplace
    directory_fd = _open_directory(pfx, identity)
    temporary = None
    try:
        state, kept = read_value(directory_fd)
        if state == "valid":
            require(kept == sid, "a different user SID is kept in this prefix")
            return "present"
        require(state == "absent", "something other than a valid user SID file is at " + SID_FILE)
        temporary = TEMPORARY + secrets.token_hex(8)
        raw = (sid + "\n").encode("ascii")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=directory_fd)
        try:
            os.write(descriptor, raw)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        written, data = _read_small(directory_fd, temporary, SID_LIMIT, True)
        require(written == "ok" and data == raw, "user SID file did not read back")
        try:
            rename_noreplace(rename, directory_fd, temporary, directory_fd, SID_FILE)
            temporary, published = None, True
        except FileExistsError:
            published = False  # Written meanwhile: the same value is accepted below, anything else stops.
        os.fsync(directory_fd)
        state, kept = read_value(directory_fd)
        require(state == "valid", "something other than a valid user SID file is at " + SID_FILE)
        require(kept == sid, "a different user SID is kept in this prefix")
        return "written" if published else "present"
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except OSError:
                pass
        os.close(directory_fd)


def prefix_view(pfx, environment=None, machine_id=None):
    """Read-only view of one prefix for status: the value, how it compares with the current SID, and
    the marker. Nothing is written."""
    machine = machine_prefix(machine_id)
    current, reason = current_sid(environment, machine_id)
    view = {"value": "absent", "comparison": None, "marker": "absent", "current": "computed" if current else reason}
    try:
        directory_fd = _open_directory(pfx)
    except FileNotFoundError:
        view["value"] = "no-prefix"
        return view
    except (OSError, Invalid):
        view["value"] = "unreadable"
        return view
    try:
        state, kept = read_value(directory_fd)
        view["value"] = state
        if state == "valid":
            view["comparison"] = "uncomputable" if current is None else "same" if kept == current else "different"
        view["marker"] = read_marker(directory_fd, machine)
    finally:
        os.close(directory_fd)
    return view


def proton_reads_value(slot):
    """True when the Proton in ``slot`` ships the SID-support file, False when it does not, None when
    that cannot be read."""
    try:
        directory_fd = _open_directory(slot)
    except FileNotFoundError:
        return None
    except (OSError, Invalid):
        return None
    try:
        state, data = _read_small(directory_fd, SUPPORT, 16, False)
    finally:
        os.close(directory_fd)
    if state == "absent":
        return False
    return True if state == "ok" and data == b"1\n" else None


def profile_list(pfx, uid=None):
    """User profiles of this uid in the prefix's system.reg (shown on the confirmation only, never used to
    choose the SID): {"status": "read" | "absent" | "unreadable", "sids": [...]}."""
    uid = os.getuid() if uid is None else uid
    try:
        directory_fd = _open_directory(pfx)
    except FileNotFoundError:
        return {"status": "absent", "sids": []}
    except (OSError, Invalid):
        return {"status": "unreadable", "sids": []}
    try:
        state, data = _read_small(directory_fd, "system.reg", MAX_REGISTRY, False)
    finally:
        os.close(directory_fd)
    if state == "absent":
        return {"status": "absent", "sids": []}
    if state != "ok":
        return {"status": "unreadable", "sids": []}
    found = sorted({match.group(1).decode("ascii") for match in _PROFILE.finditer(data) if int(match.group(2)) == uid})
    return {"status": "read", "sids": found}


def kept_blocker(record, pfx):
    """"user-sid-missing" when ``record`` keeps a SID that ``pfx`` does not hold as the same value, else
    None. Operations that use an initialized record and never write the value stop then (design 7)."""
    if "user_sid" not in record:
        return None
    try:
        directory_fd = _open_directory(pfx, record.get("wineprefix_identity"))
    except (OSError, Invalid):
        return "user-sid-missing"
    try:
        state, kept = read_value(directory_fd)
    finally:
        os.close(directory_fd)
    return None if state == "valid" and kept == record["user_sid"] else "user-sid-missing"


def assignment_blockers(record, pfx, slot, environment=None):
    """Blockers to assign a game to the Proton in ``slot`` (move, return, alignment; design 7, 8): the
    kept value above, and without proot a Proton that does not read the value (or cannot be read)."""
    blockers = [] if kept_blocker(record, pfx) is None else ["user-sid-missing"]
    if without_proot(environment) and proton_reads_value(slot) is not True:
        blockers.append("proton-ignores-user-sid")
    return blockers


def launch_blockers(record, pfx, slot, environment=None):
    """Blockers to start Wine in ``pfx`` with the Proton in ``slot`` outside a preparation (design 7): the
    kept value, and without proot a valid value in the prefix and a Proton that reads it."""
    blockers = assignment_blockers(record, pfx, slot, environment)
    if without_proot(environment):
        try:
            directory_fd = _open_directory(pfx, record.get("wineprefix_identity"))
        except (OSError, Invalid):
            state = "unreadable"
        else:
            try:
                state, _ = read_value(directory_fd)
            finally:
                os.close(directory_fd)
        if state != "valid" and "user-sid-missing" not in blockers:
            blockers.insert(0, "user-sid-missing")
    return blockers


def sid_changes(pfx, slot, environment=None, machine_id=None):
    """True when, under proot, ``pfx`` keeps a value other than the current SID and the Proton in ``slot``
    does not read it (or cannot be read): the game would then run with another SID (design 7)."""
    if without_proot(environment) or proton_reads_value(slot) is True:
        return False
    return prefix_view(pfx, environment, machine_id)["comparison"] == "different"


BLOCKER_TEXT = {
    "user-sid-missing": "prefixに、利用者のSIDの正しい値がありません（値がないか、読めないか、違う値です）。",
    "proton-ignores-user-sid": "proot なしで動いていて、このProtonは利用者のSIDの値を読みません。",
}
SID_CHANGE_TEXT = ("このprefixの利用者のSIDの値は、今のSIDと違います。このProtonは値を読まないので、"
                   "ゲームは今のSIDで起動します（SIDが変わります）。")
ADD_TEXT = ("値は、prootの下の通常の利用者のセッションで recovery.sh の11を使うと書けます（0.7.11 では「proot なしで実行」を"
            "オフにします。0.8.0 以降はprootの下で動かないので、この版では書けません）。")


def print_notes(blockers, output, sid_change=False):
    """The explanation of the SID blockers in ``blockers`` and of a SID change, on a confirmation screen."""
    for code in ("user-sid-missing", "proton-ignores-user-sid"):
        if code in blockers:
            print(BLOCKER_TEXT[code], file=output)
    if "user-sid-missing" in blockers:
        print(ADD_TEXT, file=output)
    if sid_change:
        print(SID_CHANGE_TEXT, file=output)


PROFILE_TEXT = {"absent": "prefixに system.reg がありません。",
                "unreadable": "prefixの system.reg を読めません（書き込みは止めません）。"}
RESULT_MODE = "user-sid-result"


def _profile_lines(found, output):
    """The ProfileList entries of this user, shown beside the value only (design 7)."""
    if found["status"] != "read":
        print("  " + PROFILE_TEXT[found["status"]], file=output)
    elif found["sids"]:
        print("  prefixの ProfileList にあるこの利用者の項目: " + "、".join(found["sids"]), file=output)
    else:
        print("  prefixの ProfileList に、この利用者の項目はありません（このツールの準備用Protonが作ったprefixでは普通です）。",
              file=output)


def interactive_add_value(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                          steam=None, settings=None, home=None, runtime_root=None, proc_root=None):
    """recovery.sh 11: keep the current SID in the prefix of a prepared game that has no value yet (a
    1.3.0 preparation, or a stopped write). Only under proot as an ordinary user (design: app update 7)."""
    import hashlib
    import sys

    import preparation_selection as selection
    from preparation_common import VERSION
    from preparation_game_prefix import RECORDS
    from preparation_processes import ProcessStopCheck
    from preparation_redo import UNFINISHED_TEXT, unfinished_redo
    from preparation_store import PrivateStore

    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    environment = os.environ if environment is None else environment
    home = safe_path(home if home is not None else Path.home())
    steam = safe_path(steam if steam is not None else home / ".local/share/Steam")
    settings = safe_path(settings if settings is not None else home / ".local/share/droiddeck-compat")
    directory = safe_path(directory)
    management = home / ".local/state/droiddeck-prefix-preparation/tool-store"
    protected, stage, started = [steam, settings], "user-sid-config", False
    text = selection._text
    try:
        selection.validate_selection_config(config)
        require("game_preparation" in config, "game preparation not enabled")
        stage = "user-sid-current"
        sid = required_sid(environment)
        stage = "user-sid-candidates"
        _, _, games = selection.registration_catalog(environment)
        protected.extend(Path(game["exe"]).parent for game in games.values())
        candidates = []
        if os.path.lexists(management):
            with PrivateStore(management) as store:
                for item in store.inventory()["game_prefixes"]:
                    if item.get("status") != "initialized-unverified" or item["app_id"] not in games:
                        continue
                    record, digest = store.read_record(RECORDS, item["trial_id"] + ".json")
                    view = prefix_view(steam / "steamapps/compatdata" / record["app_id"] / "pfx", environment)
                    if view["value"] != "valid":
                        candidates.append((record, digest, view))
        if not candidates:
            print("値を書くゲームはありません（準備済みのゲームのprefixには、すべて値があります）。", file=output)
            report = {"mode": RESULT_MODE, "tool_version": VERSION, "status": "nothing-to-write", "writes": []}
        else:
            for number, (record, _, view) in enumerate(candidates, 1):
                state = {"absent": "値なし", "invalid": "値のファイルが正しくありません"}.get(view["value"], "prefixを読めません")
                print(f"{number}. {text(games[record['app_id']]['title'])} [ID {record['app_id']}]（{state}）", file=output)
            print("値を書くゲームの番号（qで取消）: ", end="", file=output, flush=True)
            answer = stream.readline(32).strip()
            if answer == "q":
                return 0, None
            require(answer.isascii() and answer.isdecimal() and 1 <= int(answer) <= len(candidates), "invalid game selection")
            record, digest, view = candidates[int(answer) - 1]
            key = record["app_id"]
            compatdata = safe_path(steam / "steamapps/compatdata" / key, steam)
            report = {"mode": RESULT_MODE, "tool_version": VERSION, "app_id": key, "value_before": view["value"],
                      "writes": []}
            if record.get("user_sid", sid) != sid:
                # The machine-id changed after the preparation: the recorded SID is no longer the current one.
                report.update(status="stopped", reason="user-sid-changed")
                print("準備したときの利用者のSIDと、今のSIDが違います（machine-id が変わっています）。値は書きません。"
                      "やり直すときは recovery.sh の7を使います。", file=output)
            elif view["value"] != "absent":
                report.update(status="stopped", reason="user-sid-file-" + view["value"])
                print("prefixの値のファイルが正しくないか、prefixを読めません。値は書きません（何も変更していません）。", file=output)
            else:
                found = profile_list(compatdata / "pfx")
                report["profile_list"] = found
                print("書く値（利用者のSID）: " + sid, file=output)
                _profile_lines(found, output)
                print("書くもの: prefixの " + SID_FILE + "（1つのファイル）だけです。ゲームは起動しません。", file=output)
                print("ゲームとWineを終了してから続けてください。", file=output)
                print("この値を書く場合は1、取消はq: ", end="", file=output, flush=True)
                if stream.readline(32).strip() != "1":
                    print("取り消しました。", file=output)
                    return 0, None
                stage, started = "user-sid-write", True
                selection._private_report_directory(home, protected)
                lock = hashlib.sha256(str(compatdata).encode()).hexdigest()
                with PrivateStore(management) as store, store.locked(lock):
                    if unfinished_redo(store, key):
                        print(UNFINISHED_TEXT, file=output)
                        raise Invalid("redo of this game unfinished; open recovery.sh 7")
                    require(store.read_record(RECORDS, record["trial_id"] + ".json")[1] == digest, "trial record changed")
                    stop = ProcessStopCheck(compatdata) if proc_root is None else ProcessStopCheck(compatdata, proc_root)
                    require(stop.check()["clear_in_view"], "game prefix in use")
                    require(required_sid(environment) == sid, "user SID changed")
                    result = write_value(compatdata / "pfx", sid, identity=record.get("wineprefix_identity"))
                report.update(status=result, writes=[{"scope": "prefix-user-sid-file", "path": str(compatdata / "pfx" / SID_FILE)}]
                              if result == "written" else [])
                print("値を書きました。" if result == "written" else "同じ値がすでにありました（書いていません）。", file=output)
    except (OSError, ValueError, TypeError, KeyError) as error:
        from preparation_dependency_install import describe_error
        report = {"mode": RESULT_MODE, "tool_version": VERSION, "stage": stage, **describe_error(error, stage),
                  "writes": [] if not started else [{"scope": "prefix-user-sid-file-preserve-and-inspect"}]}
        print("検査停止: " + text(report["check"]) + " / " + text(str(report["reason"] or report["error_class"])), file=output)
        print("値の書き込みは止めました。", file=output)
    try:
        saved, _ = selection.save_selection_result(directory, home, report, protected)
    except (OSError, ValueError):
        print("結果JSONを保存できませんでした。", file=output)
        return 1, None
    print("結果を保存しました: " + text(str(saved)), file=output)
    return 2, str(saved)
