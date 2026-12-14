"""Reading DroidDeck's settings and a tool folder's registration; DroidDeck's settings lock.

Since 2.0.0 the tool writes none of DroidDeck's settings (design 4.2): the assignment is made on
DroidDeck's screen. The binding records of 1.x are only read (their shape, for status and redo).
"""

import contextlib
import copy
import fcntl
import hashlib
import json
import os
import stat

from preparation_common import (
    MAX_JSON,
    SHA256,
    VERSION,
    Invalid,
    app_id,
    bounded,
    checked,
    fields,
    pairs,
    read_bytes,
    require,
    safe_path,
    string,
)
from preparation_vdf import TOOL_ID, Document

STEAM_PATH = ("InstallConfigStore", "Software", "Valve", "Steam")
STOCK_TOOL = "droiddeck-proton-arm64"
FILES = ("games", "config", "state")


def _json(raw, default):
    if raw is None:
        return copy.deepcopy(default)
    try:
        value = json.loads(raw, object_pairs_hook=pairs)
        bounded(value)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise Invalid("invalid binding JSON") from error
    require(type(value) is dict, "binding JSON must be an object")
    return value


def _raw(path):
    safe_path(path)
    return read_bytes(path) if path.exists() else None


def _encoded(before, value, original):
    if before is not None and value == original:
        return before
    bounded(value)
    raw = (json.dumps(value, ensure_ascii=True, indent=2) + "\n").encode()
    require(len(raw) <= MAX_JSON, "binding result too large")
    return raw


def _choice(value):
    if value is None:
        return
    fields(value, ("valve", "dir"), ("name",))
    require(type(value["valve"]) is bool, "invalid choice kind")
    name = string(value["dir"])
    require("/" not in name and name not in (".", ".."), "invalid choice directory")
    if "name" in value:
        require(type(value["name"]) is str and TOOL_ID.fullmatch(value["name"]), "invalid choice tool ID")


def _requests(value):
    require(type(value) is dict and len(value) <= 4096, "invalid game request map")
    for key, choice in value.items():
        require(app_id(key) == key, "noncanonical request ID")
        _choice(choice)


def registered_tool(steam, directory):
    """Only inspect an already registered custom tool; never adopt or execute it."""
    name = string(directory)
    require("/" not in name and name not in (".", ".."), "invalid tool directory")
    root = safe_path(steam / "compatibilitytools.d" / name, steam)
    require(root.is_dir(), "tool directory absent")
    return inspect_registration(root)


def inspect_registration(root):
    """The tool ID a tool folder registers, and its launcher hashes; raises when it is not a usable
    DroidDeck custom tool (one tool, its own folder, the wrapper command, executable launchers)."""
    paths = {key: safe_path(root / filename, root) for key, filename in (
        ("catalog", "compatibilitytool.vdf"), ("manifest", "toolmanifest.vdf"),
        ("wrapper", "droiddeck-proton-wrap"), ("proton", "proton"))}
    raw = {key: checked("binding-tool-read-" + key, read_bytes, path) for key, path in paths.items()}
    tool_id = check_registration_documents(raw["catalog"], raw["manifest"])
    require(os.access(paths["wrapper"], os.X_OK) and os.access(paths["proton"], os.X_OK), "tool launchers not executable")
    return tool_id, {key: hashlib.sha256(data).hexdigest() for key, data in raw.items()}


def check_registration_documents(catalog, manifest_raw):
    """The tool ID the two registration files declare; raises unless DroidDeck can use them as one
    custom tool in its own folder that starts through the wrapper."""
    tools = checked("binding-tool-catalog", lambda: Document(catalog).node(("compatibilitytools", "compat_tools")).value)
    require(type(tools) is dict and len(tools) == 1, "tool catalog must identify exactly one tool")
    tool_id = next(iter(tools))
    require(TOOL_ID.fullmatch(tool_id), "invalid registered tool ID")
    entry = tools[tool_id].value
    require(type(entry) is dict and "install_path" in entry and entry["install_path"].value == ".",
            "custom tool must use its own directory")
    require(all(key in entry and entry[key].value == value for key, value in
                (("from_oslist", "windows"), ("to_oslist", "linux"))), "unsupported tool platforms")
    manifest = checked("binding-tool-manifest", lambda: Document(manifest_raw).node(("manifest",)).value)
    require(type(manifest) is dict and "commandline" in manifest and
            manifest["commandline"].value == "/droiddeck-proton-wrap %verb%", "tool wrapper not registered")
    return tool_id


def _games_document(raw):
    value = _json(raw, {"version": 1, "games": {}})
    fields(value, ("version", "games"))
    require(type(value["version"]) is int and value["version"] == 1, "unknown choices version")
    _requests(value["games"])
    return value


@contextlib.contextmanager
def droiddeck_lock(settings):
    """Same lock filename/flock as DroidDeck 0.7.1, with nonblocking safety checks."""
    settings = safe_path(settings)
    require(settings.is_dir(), "settings directory missing")
    descriptor = os.open(safe_path(settings / "lock", settings), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and
                not stat.S_IMODE(info.st_mode) & 0o022, "invalid DroidDeck lock")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Invalid("DroidDeck settings are locked") from error

        def check():
            safe_path(settings / "lock", settings)
            current = (settings / "lock").stat()
            require((current.st_dev, current.st_ino) == (info.st_dev, info.st_ino) and current.st_nlink == 1
                    and current.st_uid == os.getuid() and not stat.S_IMODE(current.st_mode) & 0o022,
                    "DroidDeck lock replaced or changed")
        check()
        yield check
    finally:
        os.close(descriptor)


def validate_binding_record(record, any_version=False):
    """Shape of a binding record. Writers require this version; history readers accept any version string."""
    bounded(record)
    fields(record, ("schema_version", "tool_version", "binding_id", "app_id", "input_digest", "status",
                    "completed_files", "preparation_complete"))
    require(type(record["schema_version"]) is int and record["schema_version"] == 1 and
            (record["tool_version"] == VERSION if not any_version else
             type(record["tool_version"]) is str and 0 < len(record["tool_version"]) <= 64), "unknown binding record version")
    require(type(record["binding_id"]) is str and record["binding_id"].startswith("binding-") and
            len(record["binding_id"]) == 40 and all(c in "0123456789abcdef" for c in record["binding_id"][8:]), "invalid binding ID")
    require(app_id(record["app_id"]) == record["app_id"], "invalid binding app ID")
    require(type(record["input_digest"]) is str and SHA256.fullmatch(record["input_digest"]), "invalid binding digest")
    require(record["status"] in ("binding-running", "binding-failed", "binding-verified") and
            record["preparation_complete"] is False, "invalid binding status")
    completed = record["completed_files"]
    require(type(completed) is list and len(completed) <= len(FILES) and
            all(name in FILES for name in completed) and len(completed) == len(set(completed)), "invalid binding progress")
