"""The records of recovery.sh 10 and what every other operation asks of them (design: lifecycle 8).

Kept apart from the screen (preparation_slot_cleanup) so that the writers which must wait for an
unfinished operation can ask without importing it.
"""

import os
import re

from preparation_common import Invalid, fields, require
from preparation_slot_manifest import slot_name
from preparation_store import PrivateStore

RECORDS = "slot-removals"
DATA = "slot-removal-data"  # The new verification data of a replacement, saved before the exchange.
REMOVING = ".prefix-preparation-removing-"
ASIDE = ".prefix-preparation-aside-"
STAGING = ".prefix-preparation-staging-"
PROBE = ".prefix-preparation-probe-"
OPERATIONS = ("delete", "replace", "leftover")
# "done" and "stopped" end an operation; "running" and "partial" are continued by opening 10.
ENDED = ("done", "stopped")
FAILURES = (OSError, Invalid, ValueError, TypeError, KeyError, UnicodeError)
UNFINISHED_TEXT = ("この準備用Protonは、整理（recovery.sh の10）が途中で止まっています。先に recovery.sh の10を開いて"
                   "続きを終わらせてください。")


def _pin(value):
    fields(value, ("device", "inode"), ("ctime_ns", "mtime_ns"))
    require(all(type(item) is int and item >= 0 for item in value.values()), "invalid folder pin")


def validate(record):
    fields(record, ("schema_version", "kind", "tool_version", "removal_id", "operation", "name", "status",
                    "created_ns", "target"),
           ("installations", "manifest", "installation_id", "data_sha256", "reason"))
    require(record["schema_version"] == 1 and record["kind"] == "slot-removal", "unknown slot removal record")
    token = record["removal_id"]
    require(type(token) is str and re.fullmatch(r"removal-[0-9a-f]{32}", token) is not None, "invalid removal ID")
    require(record["operation"] in OPERATIONS and record["status"] in ("running", "partial", *ENDED),
            "invalid removal state")
    name = record["name"]
    require(type(name) is str and name not in ("", ".", "..") and "/" not in name and len(name.encode()) <= 255,
            "invalid removal name")
    require(type(record["created_ns"]) is int and record["created_ns"] > 0, "invalid removal time")
    _pin(record["target"])
    if record["operation"] == "leftover":
        require(name.startswith((ASIDE, STAGING)), "only a folder an operation left is removed as a leftover")
    else:
        slot_name(name)
        items = record.get("installations")
        require(type(items) is list and len(items) <= 4096, "invalid removal targets")
        for item in [*items, *([record["manifest"]] if record.get("manifest") is not None else [])]:
            fields(item, ("name", "sha256"))
            require(type(item["name"]) is str and type(item["sha256"]) is str, "invalid removal target")
    if record["operation"] == "replace":
        token = record.get("installation_id")
        require(type(token) is str and re.fullmatch(r"installation-[0-9a-f]{32}", token) is not None,
                "invalid replacement installation")
    return record


def hidden_name(prefix, removal_id):
    require(re.fullmatch(r"removal-[0-9a-f]{32}", removal_id) is not None, "invalid removal ID")
    return prefix + removal_id.removeprefix("removal-")


def records(store):
    """Readable removal records as (name, record), oldest first."""
    try:
        with store.directory((RECORDS,)) as fd:
            names = sorted(store._names(fd))
    except FileNotFoundError:
        return []
    found = []
    for name in names:
        if name.startswith("tmp-") or not name.endswith(".json"):
            continue
        try:
            record = validate(store.read_record(RECORDS, name)[0])
            require(record["removal_id"] + ".json" == name, "removal record under another name")
        except FAILURES:
            continue
        found.append((name, record))
    return sorted(found, key=lambda pair: pair[1]["created_ns"])


def unfinished_names(store):
    """Slot names with a removal or replacement that has not ended."""
    return {record["name"] for _, record in records(store)
            if record["operation"] != "leftover" and record["status"] not in ENDED}


def require_finished(store, directory):
    """Before a placement, its record's completion, the slot data or an assignment of ``directory``."""
    if directory in unfinished_names(store):
        error = Invalid("slot cleanup unfinished; open recovery.sh 10")
        error.preparation_check = "unfinished-slot-removal"
        raise error


BLOCKER = "slot-cleanup-unfinished"


def add_blocker(blockers, home, directory):
    """Add the blocker to ``blockers`` when ``directory`` has an unfinished removal or replacement, so a
    screen says so before its confirmation instead of failing after it."""
    if waits_for_removal(home / ".local/state/droiddeck-prefix-preparation/tool-store", directory):
        blockers.append(BLOCKER)


def waits_for_removal(management, directory):
    """Whether ``directory`` has an unfinished removal or replacement (read-only)."""
    if not os.path.lexists(management):
        return False
    with PrivateStore(management) as store:
        return directory in unfinished_names(store)
