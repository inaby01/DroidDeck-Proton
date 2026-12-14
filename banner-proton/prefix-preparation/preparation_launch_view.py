"""Read-only: what the tool sees of one game for the launch preparation (design 7.2-7.4).

For one registration this reads, without following a link and without writing anything: the
compatdata folders of its ID (the unsigned and the signed name), the prefix's mark, the pfx
folder, the request place (request.json, result.json, stopped.json and the asset copies),
DroidDeck's assignment (config.vdf, games.json) and the tool's own records. From that view it
decides what prepare.sh may request (``candidate``), what recovery.sh may redo or withdraw
(``redo_target``, ``withdraw_target``) and whether the game counts as prepared. The judgments
of the prefix and the mark are the preparation Proton's own (preparation_launch).
"""

import errno
import hashlib
import os
import stat

import preparation_launch as launch
from preparation_common import Invalid, app_id, folder_pin, require, safe_path

FAILURES = (OSError, Invalid, ValueError, TypeError, KeyError, UnicodeError)
SLOT_PREFIX = "SoftDenchi-Prep-Proton "
TOOL_PREFIX = "SoftDenchi-Prep-Proton-"
PAYLOAD_PREFIX = "DroidDeck-Proton "
# The tool's records about a game (design 7.5): written by 1.x (read only now) and by this version.
LEGACY = ("game-prefixes", "dependency-installs", "prefix-dlls", "installer-logs", "binding-notes", "bindings",
          "game-identities")
LAUNCH_REQUESTS = "launch-requests"
# The private work folder of 1.x (one per game ID), kept by a redo under another name.
WORK_ROOT = ".local/share/droiddeck-preparation-work"
# Where SoftDenchi's installer leaves files in a prefix (preparation_softdenchi_recipe).
SOFTDENCHI_TRACES = (("pfx", "drive_c", "Program Files (x86)", "SoftDenchi"),
                     ("pfx", "drive_c", "Program Files", "SoftDenchi"),
                     ("pfx", "drive_c", "windows", "ucharge"))
ASSET_LIMIT = 64 * 1024 * 1024
STOPPED_LIMIT = 64 * 1024
CHUNK = 1024 * 1024


# ---- names -----------------------------------------------------------------------------------------

def bundle_version(config):
    """The preparation Proton version of the bundle: what its folder and result.json name."""
    root = config["payload"]["root"]
    require(type(root) is str and root.startswith(PAYLOAD_PREFIX), "unsupported payload root")
    return root.removeprefix(PAYLOAD_PREFIX)


def bundle_slot(config):
    return SLOT_PREFIX + bundle_version(config)


def tool_id_of(directory):
    """The tool ID DroidDeck registers for a slot folder (the first space made a hyphen)."""
    return directory.replace(" ", "-", 1)


def prefix_names(key):
    """The folder names a registration's prefix can have: its ID, and for a large ID also the signed form."""
    number = int(key)
    return [key] + ([str(number - 2**32)] if number >= 2**31 else [])


def compatdata_base(steam):
    return safe_path(steam / "steamapps/compatdata", steam)


def place_root(home):
    """The folder of the request places (launch/), as the preparation Proton finds it below HOME."""
    return safe_path(home / launch.PLACE_ROOT, home)


def lock_key(steam, key):
    """The tool's lock name for one game (the unsigned compatdata path, as every writer takes it)."""
    return hashlib.sha256(str(compatdata_base(steam) / key).encode()).hexdigest()


def same_place(a, b):
    """The same comparison the preparation Proton makes of request.json's compatdata (softdenchi_prep)."""
    try:
        return os.path.realpath(a) == os.path.realpath(b)
    except (OSError, ValueError):
        return False


def _private(info):
    return info.st_uid == os.getuid() and not info.st_mode & 0o022


# ---- DroidDeck's assignment ------------------------------------------------------------------------

def read_settings(steam, settings):
    """{"mapping": {id: tool name} | None, "games": {id: choice} | None}: config.vdf's CompatToolMapping
    (the keys as written, "0" being the default of every game) and games.json's choices. None when a file
    cannot be read (design 4.3: reading config.vdf is needed to request; games.json only for a hint)."""
    from preparation_binding import STEAM_PATH, _games_document, _raw
    from preparation_common import MAX_JSON
    from preparation_vdf import Document
    found = {"mapping": None, "games": None}
    try:
        raw = _raw(safe_path(steam / "config/config.vdf", steam))
        mapping = {}
        if raw is not None:
            node = Document(raw, value_limit=MAX_JSON).node(STEAM_PATH).value
            require(type(node) is dict, "invalid Steam block")
            block = node.get("CompatToolMapping")
            entries = block.value if block is not None else {}
            require(type(entries) is dict, "invalid mapping block")
            for key, entry in entries.items():
                name = entry.value.get("name") if type(entry.value) is dict else None
                if name is not None and type(name.value) is str and name.value:
                    mapping[key if key == "0" else app_id(key)] = name.value
        found["mapping"] = mapping
    except FAILURES + (AttributeError,):
        pass
    try:
        found["games"] = _games_document(_raw(safe_path(settings / "games.json", settings)))["games"]
    except FAILURES + (AttributeError,):
        pass
    return found


def usable(steam, directory):
    """Whether DroidDeck has adopted a placed preparation Proton so that a launch can start it (design 7.1):
    its wrapper is there, toolmanifest.vdf names it, compatibilitytool.vdf registers the folder's tool ID for
    windows and the entry points are executable (preparation_binding.inspect_registration)."""
    from preparation_binding import registered_tool
    try:
        tool_id, _ = registered_tool(steam, directory)
    except FAILURES:
        return False
    return tool_id == tool_id_of(directory)


def not_adopted(steam, directory):
    """A placed preparation Proton DroidDeck has not adopted yet but would still start: its own manifest names
    ``proton``, which is executable, and its catalog is for windows (``droiddeck-proton-run`` tools():
    no wrapper is needed). DroidDeck's preparations of the launch (game-env, DirectAudio, components) are
    then left out (Fable review 1, L4)."""
    from preparation_binding import _raw
    from preparation_vdf import Document
    try:
        root = safe_path(steam / "compatibilitytools.d" / directory, steam)
        manifest = Document(_raw(root / "toolmanifest.vdf")).node(("manifest",)).value
        tools = Document(_raw(root / "compatibilitytool.vdf")).node(("compatibilitytools", "compat_tools")).value
        entry = next(iter(tools.values())).value
        return (manifest["commandline"].value.split()[0] == "/proton" and os.access(root / "proton", os.X_OK) and
                "windows" in entry["from_oslist"].value)
    except FAILURES + (AttributeError, StopIteration):
        return False


def assignment(settings_view, key, steam, bundle):
    """What a launch of ``key`` starts as DroidDeck chooses it from config.vdf (design 7.3's first rows).

    kind: "this" (the bundle's preparation Proton, adopted), "this-unusable", "other" (another preparation
    Proton, adopted), "other-unusable", "not-prep" (any other tool), "none" (no entry, no default) or
    "unreadable". ``pending``: games.json chose the bundle's Proton and config.vdf does not name it yet."""
    mapping = settings_view["mapping"]
    found = {"kind": "unreadable", "name": None, "directory": None, "pending": False, "default": False}
    if mapping is not None:
        name = mapping.get(key)
        if name is None and "0" in mapping:
            name, found["default"] = mapping["0"], True
        found["name"] = name
        if not name:
            found["kind"] = "none"
        elif name.startswith(TOOL_PREFIX):
            directory = SLOT_PREFIX + name.removeprefix(TOOL_PREFIX)
            this = directory == bundle
            good = usable(steam, directory)
            found.update(directory=directory, kind=("this" if this else "other") + ("" if good else "-unusable"),
                         not_adopted=not good and not_adopted(steam, directory))
        else:
            found["kind"] = "not-prep"
    choice = (settings_view["games"] or {}).get(key)
    # Waiting for the assignment only while config.vdf does not name the bundle's tool yet (a bundle slot that is
    # named but not adopted, right after a replacement, is the "not usable" row: Codex review, low).
    if type(choice) is dict and choice.get("valve") is False and choice.get("dir") == bundle and \
            choice.get("name", tool_id_of(bundle)) == tool_id_of(bundle) and found["name"] != tool_id_of(bundle):
        found["pending"] = True
    return found


# ---- the compatdata folder -------------------------------------------------------------------------

def compat_view(steam, key):
    """The compatdata folder of ``key`` as the preparation Proton would read it (design 6.2, 7.2).

    folder: "absent", "dir", "link" (a link or something other than a folder, never followed), "two"
    (the unsigned and the signed name both exist: nothing is read) or "unknown"."""
    base = compatdata_base(steam)
    view = {"names": [], "name": key, "path": str(base / key), "folder": "absent", "mark": "absent",
            "prefix": "absent", "pfx": "absent", "found_link": None, "pin": None}
    try:
        present = [name for name in prefix_names(key) if os.path.lexists(base / name)]
    except OSError:
        view["folder"] = "unknown"
        return view
    view["names"] = present
    if len(present) > 1:
        view["folder"] = "two"
        return view
    if present:
        view["name"] = present[0]
        view["path"] = str(base / present[0])
    path = view["path"]
    try:
        fd = launch.open_folder(path)
    except FileNotFoundError:
        return view
    except OSError as error:
        view["folder"] = "link" if error.errno in (errno.ELOOP, errno.ENOTDIR) else "unknown"
        return view
    try:
        view["folder"] = "dir"
        view["pin"] = folder_pin(path)
        try:
            view["mark"] = launch.read_mark(fd)
        except (OSError, launch.Invalid):
            view["mark"] = "unreadable"
        found = []
        view["prefix"] = launch.prefix_state(fd, found)
        view["found_link"] = found[0] if found else None
        try:
            view["pfx"] = launch._kind(fd, "pfx")
        except OSError:
            view["pfx"] = "unknown"
    finally:
        os.close(fd)
    return view


def registry(view):
    """For a marked prefix: "present", "absent" (no system.reg; other content may be left), "link", "other"
    or "unknown" (preparation_launch.registry_state)."""
    state = view["prefix"]
    return "absent" if state in ("takeable", "occupied", "absent") else state


def runtime_traces(view, result):
    """design 6.4 condition 6, as the tool decides it (7.2): config_info and version against the values the
    result recorded. An unreadable result counts as a trace; without a result, any config_info or version
    is one. Read again from the folder (not following links)."""
    if result["status"] == "unreadable":
        return ["result.json cannot be read"]
    data = result["data"] if result["status"] == "ok" and type(result["data"]) is dict else {}
    lib, version = data.get("proton_lib_dir"), data.get("proton_prefix_version")
    try:
        fd = launch.open_folder(view["path"])
    except OSError:
        return ["compatdata cannot be read"]
    try:
        return launch.other_runtime_traces(fd, lib if type(lib) is str else None,
                                           version if type(version) is str else None)
    finally:
        os.close(fd)


def softdenchi_found(compatdata):
    """Whether any of SoftDenchi's folders is in a prefix (read-only, no links followed); None when a folder
    on the way cannot be read or is a link or a file (never taken as absent)."""
    found = False
    for trace in SOFTDENCHI_TRACES:
        folder = compatdata
        for part in trace:
            try:
                with os.scandir(folder) as entries:
                    match = next((entry for entry in entries if entry.name.casefold() == part.casefold()), None)
            except FileNotFoundError:
                match = None
            except OSError:
                return None
            if match is None:
                break
            if not match.is_dir(follow_symlinks=False):
                return None
            folder = os.path.join(folder, match.name)
        else:
            found = True
    return found


# ---- the request place -----------------------------------------------------------------------------

def asset_state(place_fd, spec):
    """"ok", "absent", "differs" or "unreadable" for one asset copy in the place (the table's size and SHA-256)."""
    try:
        fd = os.open(spec["filename"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=place_fd)
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unreadable"
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != spec["size"]:
            return "differs"
        digest, total = hashlib.sha256(), 0
        while chunk := os.read(fd, CHUNK):
            total += len(chunk)
            if total > spec["size"]:
                return "differs"
            digest.update(chunk)
        return "ok" if total == spec["size"] and digest.hexdigest() == spec["sha256"] else "differs"
    except OSError:
        return "unreadable"
    finally:
        os.close(fd)


def place_view(home, key, compatdata, steps=None, assets=True):
    """The request place of ``key`` (launch/<ID>/), read-only and without its lock.

    kind: "absent", "dir", "unsafe" (not this user's private folder), "other" or "unknown". For a folder:
    entries, the request ({"state": "absent" | "valid" | "invalid", ...}), the result ({"status": "absent" |
    "ok" | "unreadable", "data"}), the last stop (stopped.json's code and reason) and, when ``assets``, the
    state of the copies the request (or ``steps``) needs."""
    view = {"kind": "absent", "path": None, "entries": [], "request": {"state": "absent"},
            "result": {"status": "absent", "data": None}, "stopped": None, "assets": {}}
    try:
        root = place_root(home)
        path = root / launch.folder_id(key)
        view["path"] = str(path)
        info = os.lstat(path)
    except FileNotFoundError:
        return view
    except FAILURES:
        view["kind"] = "unknown"
        return view
    if not stat.S_ISDIR(info.st_mode):
        view["kind"] = "other"
        return view
    try:
        fd = launch.open_folder(str(path))
    except OSError:
        view["kind"] = "unknown"
        return view
    try:
        if not _private(os.fstat(fd)):
            view["kind"] = "unsafe"
            return view
        view["kind"] = "dir"
        view["entries"] = sorted(os.listdir(fd))
        view["request"] = _request(fd, compatdata)
        try:
            data = launch.read_json(fd, launch.RESULT, launch.RESULT_LIMIT)
            view["result"] = {"status": "absent" if data is None else "ok", "data": data}
        except (OSError, launch.Invalid):
            view["result"] = {"status": "unreadable", "data": None}
        try:
            stopped = launch.read_json(fd, launch.STOPPED, STOPPED_LIMIT)
            if type(stopped) is dict and type(stopped.get("code")) is str:
                view["stopped"] = {"code": stopped["code"][:64], "reason": str(stopped.get("reason"))[:240],
                                   "at": stopped.get("at") if type(stopped.get("at")) in (int, float) else None}
        except (OSError, launch.Invalid):
            view["stopped"] = {"code": "unreadable", "reason": None, "at": None}
        wanted = view["request"].get("steps") if view["request"]["state"] == "valid" else steps
        if assets:
            for name in wanted or ():
                if name in launch.STEPS:
                    view["assets"][name] = asset_state(fd, launch.STEPS[name])
    except OSError:
        view["kind"] = "unknown"
    finally:
        os.close(fd)
    return view


def _request(place_fd, compatdata):
    try:
        request = launch.read_json(place_fd, launch.REQUEST, launch.REQUEST_LIMIT)
    except (OSError, launch.Invalid) as error:
        return {"state": "invalid", "reason": str(error) if isinstance(error, launch.Invalid) else type(error).__name__}
    if request is None:
        return {"state": "absent"}
    try:
        info = os.stat(launch.REQUEST, dir_fd=place_fd, follow_symlinks=False)
        require(_private(info), "request.json is not this user's private file")
        launch.check_request(request, compatdata, same_place)
    except (OSError, Invalid, launch.Invalid) as error:
        found = {"state": "invalid", "reason": str(error) if isinstance(error, (Invalid, launch.Invalid))
                 else type(error).__name__}
        if type(request) is dict and type(request.get("request_id")) is str and \
                launch.REQUEST_ID.fullmatch(request["request_id"]):
            found["id"] = request["request_id"]
        return found
    return {"state": "valid", "id": request["request_id"], "steps": list(request["steps"]), "after": request["after"]}


# ---- the tool's records ----------------------------------------------------------------------------

def records_of(store, directory, key):
    """Names of the records of ``key`` in one private directory, and the unreadable count. Acceptance records
    (game-identities) are chosen by their file name and never read."""
    try:
        with store.directory((directory,)) as fd:
            listing = sorted(store._names(fd))
    except FileNotFoundError:
        return [], 0
    names, unreadable = [], 0
    for name in listing:
        if name.startswith("tmp-") or not name.endswith(".json"):
            continue
        if directory == "game-identities":
            if name.startswith(key + "-"):
                names.append(name)
            continue
        try:
            record, _ = store.read_record(directory, name)
        except FAILURES:
            unreadable += 1
            continue
        if type(record) is dict and record.get("app_id") == key:
            names.append(name)
    return names, unreadable


def launch_record(store, key):
    """This version's record of what was requested for ``key`` (launch-requests/<ID>.json), or None."""
    try:
        if store.record_hash((LAUNCH_REQUESTS,), key + ".json") is None:
            return None
        record, _ = store.read_record(LAUNCH_REQUESTS, key + ".json")
    except FAILURES:
        return {"unreadable": True}
    return record if type(record) is dict and record.get("app_id") == key else {"unreadable": True}


def legacy_profile(store, key):
    """The profile ID the tool's 1.x initialization record of ``key`` names (the six games), or None."""
    names, _ = records_of(store, "game-prefixes", key)
    found = set()
    for name in names:
        try:
            record, _ = store.read_record("game-prefixes", name)
            profile = record.get("profile") if type(record) is dict else None
            if type(profile) is dict and type(profile.get("profile_id")) is str:
                found.add(profile["profile_id"])
        except FAILURES:
            continue
    return next(iter(found)) if len(found) == 1 else None


def store_view(management, key):
    """{"legacy": {directory: count}, "unreadable": n, "launch": record | None, "legacy_profile": id | None,
    "unfinished": bool (a journal of this ID is still running)}; all empty without a store."""
    from preparation_store import PrivateStore
    view = {"legacy": {}, "unreadable": 0, "launch": None, "legacy_profile": None, "unfinished": False}
    if not os.path.lexists(management):
        return view
    with PrivateStore(management) as store:
        for directory in LEGACY:
            names, unreadable = records_of(store, directory, key)
            view["unreadable"] += unreadable
            if names:
                view["legacy"][directory] = len(names)
        view["launch"] = launch_record(store, key)
        view["legacy_profile"] = legacy_profile(store, key)
        from preparation_redo import unfinished_redo
        view["unfinished"] = unfinished_redo(store, key)
    return view


# ---- one game --------------------------------------------------------------------------------------

def observe(ctx, key, title, settings_view, bundle, stores=None):
    """Everything the decisions below read about one game (read-only, without locks)."""
    compat = compat_view(ctx.steam, key)
    view = {"app_id": key, "title": title, "compat": compat,
            "assignment": assignment(settings_view, key, ctx.steam, bundle),
            "place": place_view(ctx.home, key, compat["path"]) if compat["folder"] != "two" else
            place_view(ctx.home, key, compat["path"], assets=False),
            "store": stores if stores is not None else store_view(ctx.management, key),
            "work": os.path.lexists(ctx.home / WORK_ROOT / key)}
    mark = compat["mark"]
    result = view["place"]["result"]
    view["mark_state"] = mark if type(mark) is str else mark[1]
    view["mark_id"] = None if type(mark) is str else mark[0]
    view["prepared"] = view["mark_state"] == "done" or (
        view["mark_state"] == "preparing" and result["status"] == "ok" and
        launch.result_of(result["data"], view["mark_id"]) == "done")
    view["traces"] = runtime_traces(compat, result) if view["mark_state"] == "preparing" else []
    return view


def has_legacy(view):
    return bool(view["store"]["legacy"])


def result_state(view, request_id):
    result = view["place"]["result"]
    if result["status"] == "unreadable":
        return "unreadable"
    return launch.result_of(result["data"], request_id)


def result_version(view):
    """The preparation Proton version of a readable result ("missing" for a result without it), or None
    when there is no result (taken as the bundle's: design 7.3)."""
    result = view["place"]["result"]
    if result["status"] == "absent":
        return None
    if result["status"] != "ok":
        return "missing"
    return launch.result_proton(result["data"]) or "missing"


def pfx_abnormal(view):
    """pfx is a link, something other than a folder, or cannot be read (design 7.2 condition 2)."""
    return view["compat"]["pfx"] not in ("absent", "dir")


def rerequest_reasons(view, version):
    """design 7.2 condition 3: why a request has to be written (again); empty when the one there serves."""
    place, compat = view["place"], view["compat"]
    request = place["request"]
    reasons = []
    if request["state"] != "valid":
        reasons.append("no-request" if request["state"] == "absent" else "request-invalid")
        return reasons
    if view["mark_state"] == "preparing":
        if request["id"] != view["mark_id"]:
            reasons.append("request-other-id")
        found = result_version(view)
        if found is not None and found != version:
            reasons.append("other-version")
    done = result_state(view, request["id"]) == "done"
    if not done and any(state != "ok" for state in place["assets"].values()):
        reasons.append("assets")
    if view["mark_state"] == "absent" and done and compat["prefix"] in ("absent", "takeable"):
        reasons.append("request-already-done")
    return reasons


def candidate(view, version):
    """design 7.2: {"ok", "reason", "remove", "rerequest"}. ``remove``: an unfinished prefix of this tool's
    request is removed first (a weak confirmation). ``reason`` names why it is not a candidate."""
    compat, assigned = view["compat"], view["assignment"]
    found = {"ok": False, "reason": None, "remove": False, "rerequest": []}

    def refused(reason):
        found["reason"] = reason
        return found
    if compat["folder"] == "two":
        return refused("two-folders")
    if compat["folder"] == "link":
        return refused("compatdata-link")
    if compat["folder"] == "unknown" or view["mark_state"] == "unreadable" or view["place"]["kind"] in ("unknown",):
        return refused("unreadable")
    if view["place"]["kind"] in ("unsafe", "other"):
        return refused("place-unsafe")
    if assigned["kind"] != "this":
        return refused("assignment-" + assigned["kind"])
    if view["store"]["unfinished"]:
        return refused("journal-unfinished")
    if view["mark_state"] == "absent":
        if compat["prefix"] == "unknown":
            return refused("unreadable")
        if compat["prefix"] not in ("absent", "takeable"):
            return refused("prefix-exists")
    elif view["mark_state"] == "done" or view["prepared"]:
        return refused("prepared")
    else:
        if view.get("inside"):
            return refused("game-inside")
        if view["traces"]:
            return refused("used-by-other")
        if pfx_abnormal(view):
            return refused("pfx-abnormal")
        found["remove"] = True
    found["rerequest"] = rerequest_reasons(view, version)
    if not found["rerequest"]:
        found["remove"] = False
        return refused("already-requested")
    found["ok"] = True
    return found


def redo_target(view, management_unreadable=False):
    """design 7.4 (recovery.sh's redo): {"eligible", "reason", "strong", "remove_prefix"}. The prefix folder is
    removed (renamed out of view first) together with the request place's contents and the tool's records."""
    compat, store = view["compat"], view["store"]
    found = {"eligible": False, "reason": None, "strong": False, "softdenchi": None}

    def refused(reason):
        found["reason"] = reason
        return found
    if compat["folder"] == "two":
        return refused("several-prefixes")
    if compat["folder"] == "link":
        return refused("not-a-directory")
    if compat["folder"] == "unknown":
        return refused("prefix-unreadable")
    if store["unfinished"]:
        return refused("redo-unfinished")
    if store["unreadable"] or management_unreadable or (store["launch"] or {}).get("unreadable"):
        return refused("records-unreadable")
    if view["place"]["kind"] in ("unsafe", "other", "unknown"):
        return refused("place-unsafe")
    if view.get("inside"):
        return refused("registered-game-inside")
    mark = view["mark_state"]
    legacy = has_legacy(view)
    if compat["folder"] == "dir" and mark == "absent" and not legacy:
        found["softdenchi"] = softdenchi_found(compat["path"])
        if found["softdenchi"] is None:
            return refused("prefix-unreadable")
        if found["softdenchi"]:
            return refused("softdenchi-in-unprepared-prefix")
    found["strong"] = (mark in ("done", "unreadable") or view["prepared"] or legacy or
                       (mark == "preparing" and bool(view["traces"])) or
                       ((mark != "absent" or legacy) and pfx_abnormal(view)))
    found["eligible"] = True
    return found


def withdraw_target(view):
    """design 7.4 (withdrawing a request and clearing its place): {"eligible", "reason"}. The prefix and the
    mark are never touched."""
    compat = view["compat"]
    place = view["place"]
    if place["kind"] == "absent":
        return {"eligible": False, "reason": "no-place"}
    if place["kind"] != "dir":
        return {"eligible": False, "reason": "place-unsafe"}
    if compat["folder"] == "two":
        return {"eligible": False, "reason": "two-folders"}
    if view["store"]["unfinished"]:
        return {"eligible": False, "reason": "journal-unfinished"}
    if compat["folder"] == "link":
        return {"eligible": True, "reason": None}
    if compat["folder"] == "unknown" or view["mark_state"] == "unreadable":
        return {"eligible": False, "reason": "unreadable"}
    if view["mark_state"] == "preparing":
        if view["prepared"]:
            present = registry(compat) == "present"
            return {"eligible": False, "reason": "prepared-wait" if present else "prepared-without-prefix"}
        return {"eligible": False, "reason": "partial"}
    return {"eligible": True, "reason": None}


def sid_stop_expected(compat, environment=None):
    """Whether the preparation Proton's SID step (r3 and later, softdenchi_sid) stops a launch of this prefix:
    pfx/system.reg is there, the prefix holds no valid SID value and no marker of the current machine-id
    (design 7.3). The tool's own record of a SID is not used here."""
    if compat["folder"] != "dir" or compat["prefix"] != "present":
        return False
    from preparation_user_sid import prefix_view
    found = prefix_view(os.path.join(compat["path"], "pfx"), environment)
    return found["value"] != "valid" and found["marker"] != "current"
