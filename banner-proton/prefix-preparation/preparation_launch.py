"""Shared by the tool and the preparation Proton: the launch preparation request, its place, the
prefix's mark and the checks both sides make on a game's compatdata folder.

The tool writes a request (``request.json``) into the game's place below the home folder; the
preparation Proton reads it inside DroidDeck's ordinary launch of that game, prepares the new
prefix and writes ``result.json`` there. Whether a prefix was prepared is kept by the mark in
the compatdata folder (``.softdenchi-prepared-by``: ``preparing`` or ``done``), not by the place:
a ``done`` prefix is started without reading the request, the result or the place.

The asset table (names, sizes, SHA-256) is fixed here; a request only names the recipe and its
steps. Nothing in this module starts Wine. Readers open files without following a link.
"""

import errno
import json
import os
import re
import stat

from preparation_softdenchi_recipe import SILENT_LAUNCH, softdenchi_recipe

SCHEMA = 1
REQUEST_KIND = "softdenchi-launch-preparation"
RESULT_KIND = "softdenchi-launch-preparation-result"
# Below the home folder of the user DroidDeck runs games as (the tool runs in the same home).
PLACE_ROOT = os.path.join(".local", "state", "droiddeck-prefix-preparation", "launch")
REQUEST = "request.json"
RESULT = "result.json"
STOPPED = "stopped.json"
LOCK = "lock"
ATTEMPTS = "attempts"
LOGS = ("installer.log", "vc-record.log", "wine.log")
WORK_PREFIX = "work-"
ATTEMPTS_KEPT = 5
MARK = ".softdenchi-prepared-by"
MARK_STATES = ("preparing", "done")
REQUEST_LIMIT = 64 * 1024
RESULT_LIMIT = 1024 * 1024
MARK_LIMIT = 128
AFTER = ("game", "exit")
FOLDER = re.compile(r"-?[0-9]{1,20}\Z", re.ASCII)
REQUEST_ID = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)
_MARK_TEXT = re.compile(r"([0-9a-f]{32}) (preparing|done)\n?\Z", re.ASCII)
# DroidDeck's added games: SteamGameId is the 32-bit ID shifted up by 32 bits plus this value.
SHORTCUT_GAME_ID = 0x02000000
BIONIC_MARK = ".droiddeck-bionic"

# The asset table. A request names RECIPE and some of its steps; sizes and hashes are never taken
# from a request. The SoftDenchi runtime installer comes from the tool's own pinned recipe.
_BOOT = softdenchi_recipe()["bootstrap"]
RECIPE = "softdenchi-5090-v1"
STEPS = {
    # The VC6 SP4 package DLL (statically extracted; the hash matches the official package). Put into
    # pfx/drive_c/windows/syswow64 as the tool's prefix-dll handler puts it.
    "mfc42-prefix": {"filename": "mfc42.dll", "size": 995383, "pe_machine": "x86", "version": "6.00.8665.0",
                     "sha256": "ec63a85030c60716acdcf060abfaa95a6a3528631622fa60e7d17fbea2f751f9",
                     "destination": "syswow64"},
    "softdenchi-runtime": {"filename": _BOOT["filename"], "size": _BOOT["size"], "pe_machine": _BOOT["pe_machine"],
                           "sha256": _BOOT["sha256"], "arguments": list(SILENT_LAUNCH["arguments"])},
}
# The order the preparation Proton runs them in (the DLL before the installer, as the tool did).
STEP_ORDER = ("mfc42-prefix", "softdenchi-runtime")


class Invalid(ValueError):
    """Not a request, mark or result this version accepts."""


def _require(condition, message):
    if not condition:
        raise Invalid(message)


def folder_id(name):
    """The registration ID of a compatdata folder name as the place's name: the number modulo
    2^32 in decimal (a folder named with a leading '-' gives the same name), or None."""
    if type(name) is not str or not FOLDER.fullmatch(name):
        return None
    return str(int(name) % (1 << 32))


def launch_id(env):
    """The registration ID DroidDeck (and Steam) give this launch, as folder_id gives it, or None.

    IDs from 2^31 up (DroidDeck's added games): STEAM_COMPAT_APP_ID is 0 and SteamGameId is the ID
    shifted up by 32 bits plus 0x02000000. Below 2^31: both carry the ID itself."""
    game, app = env.get("SteamGameId", ""), env.get("STEAM_COMPAT_APP_ID", "")
    if not (re.fullmatch(r"[0-9]{1,20}", game or "") and re.fullmatch(r"[0-9]{1,20}", app or "")):
        return None
    game, app = int(game), int(app)
    if app == 0:
        if game & 0xFFFFFFFF != SHORTCUT_GAME_ID or game >> 32 == 0 or game >> 64:
            return None
        return str(game >> 32)
    if app != game or app >= (1 << 32):
        return None
    return str(app)


def place_root(env=None):
    env = os.environ if env is None else env
    return os.path.join(env.get("HOME") or os.path.expanduser("~"), PLACE_ROOT)


def parse_mark(data):
    """(request_id, state) of a mark's bytes; Invalid otherwise."""
    try:
        text = data.decode("ascii")
    except (UnicodeDecodeError, AttributeError) as exc:
        raise Invalid("mark is not text") from exc
    match = _MARK_TEXT.fullmatch(text)
    _require(match is not None, "mark has another form")
    return match.group(1), match.group(2)


def mark_bytes(request_id, state):
    _require(REQUEST_ID.fullmatch(request_id or "") is not None and state in MARK_STATES, "invalid mark")
    return (request_id + " " + state + "\n").encode("ascii")


def read_regular(directory_fd, name, limit):
    """The bytes of a regular single-link file in an opened folder; None when absent. Raises OSError
    or Invalid for anything else (a link, a FIFO, several links, too large)."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory_fd)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode), name + " is not a regular file")
        _require(info.st_nlink == 1, name + " has several links")
        _require(info.st_size <= limit, name + " is too large")
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
        _require(len(data) <= limit, name + " is too large")
        return data
    finally:
        os.close(fd)


def read_json(directory_fd, name, limit):
    """A JSON file as read_regular reads it, parsed; None when absent."""
    data = read_regular(directory_fd, name, limit)
    if data is None:
        return None
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise Invalid(name + " is not valid JSON") from exc


def read_mark(compatdata_fd):
    """"absent", or (request_id, state). Raises OSError or Invalid when it cannot be read."""
    data = read_regular(compatdata_fd, MARK, MARK_LIMIT)
    if data is None:
        return "absent"
    return parse_mark(data)


def check_request(request, compatdata, same_place):
    """The request as written by the tool, for the compatdata folder this launch got.

    ``same_place(a, b)`` compares the request's compatdata with this launch's (the caller decides
    how). Raises Invalid with a short reason."""
    _require(type(request) is dict, "request.json is not an object")
    allowed = {"schema", "kind", "request_id", "compatdata", "recipe", "steps", "after", "consent",
               "created_at", "tool", "bundle"}
    _require(set(request) == allowed, "request.json has other fields")
    _require(request["schema"] == SCHEMA and request["kind"] == REQUEST_KIND, "request.json is of another kind")
    _require(type(request["request_id"]) is str and REQUEST_ID.fullmatch(request["request_id"]) is not None,
             "request.json has no valid request_id")
    _require(type(request["compatdata"]) is str and os.path.isabs(request["compatdata"]) and
             same_place(request["compatdata"], compatdata), "request.json names another compatdata folder")
    _require(request["recipe"] == RECIPE, "request.json names another recipe")
    steps = request["steps"]
    _require(type(steps) is list and steps and all(type(item) is str and item in STEPS for item in steps) and
             len(set(steps)) == len(steps) and "softdenchi-runtime" in steps, "request.json has steps outside the table")
    _require(request["after"] in AFTER, "request.json has no valid after")
    _require(request["consent"] == {"license": True, "stop_sdproxy": True, "redo": True},
             "request.json does not carry the three agreements")
    _require(type(request["created_at"]) in (int, float) and type(request["tool"]) is str and
             type(request["bundle"]) is str and len(request["tool"]) <= 64 and len(request["bundle"]) <= 256,
             "request.json has invalid fields")
    return request


def ordered_steps(steps):
    return [name for name in STEP_ORDER if name in steps]


def result_of(result, request_id):
    """The state of a parsed result for one request: "done", "started", "failed", "other" (another
    request's), "none" (no result) or "unreadable" (a result of another form)."""
    if result is None:
        return "none"
    if type(result) is not dict or result.get("schema") != SCHEMA or result.get("kind") != RESULT_KIND:
        return "unreadable"
    if result.get("request_id") != request_id:
        return "other"
    return result.get("state") if result.get("state") in ("started", "failed", "done") else "unreadable"


def result_proton(result):
    """The preparation Proton version a readable result names, or None (missing: taken as another)."""
    if type(result) is dict and type(result.get("proton")) is str:
        return result["proton"]
    return None


def open_folder(name, dir_fd=None):
    """An opened folder (not following a link); OSError (ELOOP, ENOTDIR, ENOENT, ...) otherwise."""
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)


def _kind(directory_fd, name):
    """"absent", "file", "dir", "link" or "other" of a name in an opened folder (not following)."""
    try:
        info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return "absent"
    if stat.S_ISLNK(info.st_mode):
        return "link"
    if stat.S_ISDIR(info.st_mode):
        return "dir"
    if stat.S_ISREG(info.st_mode):
        return "file"
    return "other"


def prefix_state(compatdata_fd, found=None):
    """The pfx folder of an opened compatdata folder, without following links:

    "absent" (no pfx), "takeable" (a pfx holding nothing but drive_c/windows/..., which DroidDeck
    puts before Proton for Windows components), "present" (pfx/system.reg is there), "occupied"
    (no system.reg, other content), "link" (pfx, drive_c or windows is a link, or below windows
    there is a link to anything but a regular file, or one whose target cannot be told: Proton's
    copy_pfx would write through a link to a folder), "other" (pfx is not a folder) or "unknown" (it could not be read). For a link below
    windows, its path from pfx is appended to ``found`` (a list) when one is given."""
    try:
        kind = _kind(compatdata_fd, "pfx")
    except OSError:
        return "unknown"
    if kind == "absent":
        return "absent"
    if kind == "link":
        return "link"
    if kind != "dir":
        return "other"
    try:
        pfx = open_folder("pfx", compatdata_fd)
    except OSError:
        return "unknown"
    try:
        try:
            if _kind(pfx, "system.reg") != "absent":
                return "present"
            entries = os.listdir(pfx)
        except OSError:
            return "unknown"
        if not entries:
            return "takeable"
        if entries != ["drive_c"]:
            return "occupied"
        try:
            kind = _kind(pfx, "drive_c")
            if kind == "link":
                return "link"
            if kind != "dir":
                return "occupied"
            drive = open_folder("drive_c", pfx)
        except OSError:
            return "unknown"
        try:
            try:
                entries = os.listdir(drive)
                if not entries:
                    return "takeable"
                if entries != ["windows"]:
                    return "occupied"
                kind = _kind(drive, "windows")
            except OSError:
                return "unknown"
            if kind == "link":
                return "link"
            if kind != "dir":
                return "occupied"
            # Proton copies the template into these folders following links (copy_pfx): a link to a folder
            # (or one that cannot be told) anywhere below would let the copy write outside the prefix.
            try:
                link = _folder_link(drive, "windows")
            except OSError:
                return "unknown"
            if link is None:
                return "takeable"
            if found is not None:
                found.append("drive_c/" + link)
            return "link"
        finally:
            os.close(drive)
    finally:
        os.close(pfx)


WALK_LIMIT = 100000


WALK_DEPTH = 64


def _folder_link(parent_fd, name, budget=None, depth=0):
    """The path (from ``name``) of the first link to a folder, or link whose target cannot be told, in the
    folder ``name`` (opened without following) at any depth; None when there is none. Raises OSError,
    also past WALK_LIMIT entries or WALK_DEPTH levels."""
    budget = [WALK_LIMIT] if budget is None else budget
    if depth > WALK_DEPTH:
        raise OSError(errno.ELOOP, "too deep")
    fd = open_folder(name, parent_fd)
    try:
        for entry in os.listdir(fd):
            budget[0] -= 1
            if budget[0] < 0:
                raise OSError(errno.E2BIG, "too many entries")
            info = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                try:
                    target = os.stat(entry, dir_fd=fd, follow_symlinks=True)
                except OSError:
                    return name + "/" + entry
                if not stat.S_ISREG(target.st_mode):
                    return name + "/" + entry
            elif stat.S_ISDIR(info.st_mode):
                below = _folder_link(fd, entry, budget, depth + 1)
                if below is not None:
                    return name + "/" + below
        return None
    finally:
        os.close(fd)


def registry_state(compatdata_fd):
    """Whether the prefix exists for a marked prefix: "present" (pfx/system.reg is there), "absent"
    (no pfx, or a pfx folder without system.reg), "link" / "other" (pfx is not a folder) or "unknown"."""
    state = prefix_state(compatdata_fd)
    if state in ("takeable", "occupied", "absent"):
        return "absent"
    return state


def config_lib_line(data):
    """The library path line of a Proton config_info (its third line), or None."""
    try:
        lines = data.decode("utf-8").split("\n")
    except UnicodeDecodeError:
        return None
    return lines[2] if len(lines) > 2 else None


def other_runtime_traces(compatdata_fd, lib_dir, prefix_version):
    """Signs that another runtime used this prefix (design 6.4 condition 6). Each Proton rewrites
    config_info with its own library path when it differs; DroidDeck-Bionic writes no config_info
    but its own version and pfx/.droiddeck-bionic. Anything unreadable counts as a trace.
    ``lib_dir`` and ``prefix_version`` are the values the preparing Proton writes (as strings)."""
    traces = []
    try:
        data = read_regular(compatdata_fd, "config_info", 64 * 1024)
        if data is not None and (type(lib_dir) is not str or config_lib_line(data) != lib_dir):
            traces.append("config_info names another Proton")
    except (OSError, Invalid):
        traces.append("config_info cannot be read")
    try:
        data = read_regular(compatdata_fd, "version", 4096)
        if data is not None:
            try:
                first = data.decode("utf-8").split("\n", 1)[0].strip()
            except UnicodeDecodeError:
                first = None
            if type(prefix_version) is not str or first != prefix_version:
                traces.append("version is not this Proton's")
    except (OSError, Invalid):
        traces.append("version cannot be read")
    try:
        kind = _kind(compatdata_fd, "pfx")
        if kind == "dir":
            pfx = open_folder("pfx", compatdata_fd)
            try:
                if _kind(pfx, BIONIC_MARK) != "absent":
                    traces.append("DroidDeck-Bionic used the prefix")
            finally:
                os.close(pfx)
    except OSError:
        traces.append("pfx cannot be read")
    return traces


def same_ids(compatdata_name, env):
    """The launch's registration ID and the compatdata folder's ID are the same (and both known)."""
    folder = folder_id(compatdata_name)
    return folder is not None and launch_id(env) == folder
