"""The preparation slots on the device and what refers to them (design: lifecycle 4.1, 8.2).

Read-only: lists the ``SoftDenchi-Prep-Proton`` folders, what this tool recorded about each,
and where DroidDeck's settings name each of them.
"""

import os

from preparation_binding import (
    STEAM_PATH,
    _games_document,
    _json,
    _raw,
    registered_tool,
)
from preparation_common import MAX_JSON, Invalid, safe_path
from preparation_slot_manifest import SLOT_PREFIX
from preparation_tool_writer import validate_installation_record
from preparation_vdf import Document

FAILURES = (OSError, Invalid, ValueError, TypeError, KeyError, UnicodeError, StopIteration)
# DroidDeck 0.7.1 ProtonDefault: the parts of state.json that choose a tool. "tools" is the list
# DroidDeck itself makes of installed tools, so it is not a reference.
STATE_REFERENCES = ("games_applied", "default", "pending", "auto")


def listed_folders(steam):
    """Names in compatibilitytools.d that start with the preparation slot prefix."""
    tools = safe_path(safe_path(steam) / "compatibilitytools.d", safe_path(steam))
    try:
        with os.scandir(tools) as entries:
            return sorted(entry.name for entry in entries if entry.name.startswith(SLOT_PREFIX))
    except FileNotFoundError:
        return []


def installation_states(store):
    """({directory: "recorded" | "unfinished"}, unreadable count) from the installation records.

    "recorded" is what makes a slot count as placed by this tool; "unfinished" is a record left
    running or needing inspection. A folder in neither has no record of a placement.
    """
    states, verified = {}, set()
    try:
        with store.directory(("installations",)) as fd:
            names = sorted(store._names(fd))
    except FileNotFoundError:
        return {}, 0
    unreadable = 0
    for name in names:
        if name.startswith("tmp-"):
            continue
        try:
            record, _ = store.read_record("installations", name)
            validate_installation_record(record, any_version=True)
        except FAILURES:
            unreadable += 1
            continue
        if record["status"] in ("running", "needs-inspection"):
            states[record["directory"]] = "unfinished"
        elif record["status"] == "installed-tree-verified" and record["published"]:
            verified.add(record["directory"])
    for directory in verified:
        states.setdefault(directory, "recorded")
    return states, unreadable


def _strings(value, depth=0):
    if type(value) is str:
        yield value
    elif depth < 16 and type(value) is dict:
        for item in value.values():
            yield from _strings(item, depth + 1)
    elif depth < 16 and type(value) is list:
        for item in value:
            yield from _strings(item, depth + 1)


def _app_key(key):
    return key if type(key) is str and key.isascii() and key.lstrip("-").isdigit() and key != "0" else None


def _config_mentions(raw):
    if raw is None:
        raise Invalid("config missing")
    node = Document(raw, value_limit=MAX_JSON).node(STEAM_PATH).value
    mapping = node.get("CompatToolMapping")
    for key, entry in (mapping.value if mapping is not None else {}).items():
        name = entry.value.get("name") if type(entry.value) is dict else None
        if name is not None:
            yield _app_key(key), name.value  # "0" is the default for every game.


def _games_mentions(raw):
    for key, choice in _games_document(raw)["games"].items():
        for text in _strings(choice):
            yield _app_key(key), text


def _state_mentions(raw):
    state = _json(raw, {})
    for field in STATE_REFERENCES:
        value = state.get(field)
        entries = value.items() if type(value) is dict else [(None, value)]
        for key, item in entries:
            for text in _strings(item):
                yield _app_key(key), text


def _request_mentions(raw):
    request = _json(raw, {})
    for text in _strings(request.get("dir")):
        yield None, text


def references(steam, settings, directories):
    """Where DroidDeck's settings name each of ``directories``: its folder name, the tool ID made
    from that name, or the tool ID its folder registers (design: lifecycle 8.2).

    Returns ({directory: [{"file", "app_id" | None}]}, [unreadable file names]). ``app_id`` None is
    a setting that is not one game's (the default for every game, a pending request).
    """
    steam, settings = safe_path(steam), safe_path(settings)
    sources = (("config.vdf", steam / "config/config.vdf", _config_mentions),
               ("games.json", settings / "games.json", _games_mentions),
               ("state.json", settings / "state.json", _state_mentions),
               ("request.json", settings / "request.json", _request_mentions))
    names = {}
    for directory in directories:
        names[directory] = names[directory.replace(" ", "-", 1)] = directory
        try:
            names.setdefault(registered_tool(steam, directory)[0], directory)
        except FAILURES:
            pass  # A folder that registers no usable tool is named only by the forms above.
    found, unreadable = {directory: [] for directory in directories}, []
    for label, path, mentions in sources:
        try:
            for app, text in list(mentions(_raw(safe_path(path)))):
                directory = names.get(text)
                if directory is not None:
                    item = {"file": label, "app_id": app}
                    if item not in found[directory]:
                        found[directory].append(item)
        except (*FAILURES, AttributeError):
            unreadable.append(label)
    return found, unreadable
