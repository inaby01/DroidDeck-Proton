"""Bundle validation, guidance references, report saving and the four emitted scripts.

The emitted scripts (prepare.sh, status.sh, diagnose.sh, recovery.sh) embed trusted code and
the bundle, and preserve input separately from their Python heredoc. The plan-only selection
screen was removed in 1.0.1.
"""

import contextlib
import copy
import hashlib
import json
import os
import re
import secrets
import stat
import unicodedata
from pathlib import Path

from preparation_common import (
    MAX_REPORT,
    VERSION,
    fields,
    load_json,
    read_bytes,
    require,
    safe_path,
    string,
    without_proot,
)
from preparation_store import shut_out
from preparation_target import registrations

# 1.0.x cannot open a store a later tool wrote; 1.1.0 and later only read it, and cannot read every
# record a newer one writes.
UPGRADE_NOTE = "このあと1.0の版は使えなくなり、1.1・1.2の版は書き込めなくなります。状態の表示も正しくないことがあります。"
OLDER_NOTE = "このあと{0}の版は書き込めなくなり、状態の表示も正しくないことがあります。"
_IDENTITY = []  # The bundle identity of the running script (design: lifecycle 4.3), added to each result.


def print_upgrade_note(management, output):
    """Before a confirmation that may be the first write of this version (design: lifecycle 9, 13.5)."""
    older = shut_out(management)
    if older is not None:
        print(UPGRADE_NOTE if older == "1.0" else OLDER_NOTE.format(older), file=output)


def drift_text(item):
    """One difference from the bundle's reference; a library also names the bundle's library when the name
    differs (design: app update 3)."""
    text = item["item"] + ": " + item["name"]
    if item["item"] == "library" and item.get("reference_name") != item["name"]:
        text += "（束: " + (item.get("reference_name") or "なし") + "）"
    return _text(text)


def bundle_identity(config):
    """The tool version and the payload that identifies the bundle (design: lifecycle 4.1, 4.3)."""
    payload = config["payload"]
    return {"tool_version": VERSION, "archive": payload["archive"], "sha512_prefix": payload["sha512"][:12]}


def identity_line(config):
    found = bundle_identity(config)
    return ("ツール " + found["tool_version"] + " / 束: " + _text(found["archive"]) +
            "（SHA-512 " + _text(found["sha512_prefix"]) + "…）")


@contextlib.contextmanager
def identified(config):
    """While a script runs, every result it saves names its bundle."""
    _IDENTITY.append(bundle_identity(config))
    try:
        yield
    finally:
        _IDENTITY.pop()


def describe_error(error, stage):
    """Check name and reason without echoing paths or input content: only this tool's own fixed ``Invalid``
    messages are reported verbatim; other exception texts are reduced to their class."""
    from preparation_common import Invalid
    result = {"check": getattr(error, "preparation_check", stage), "error_class": type(error).__name__,
              "errno": getattr(error, "errno", None), "reason": str(error) if type(error) is Invalid else None}
    for name in ("tree_diagnostic", "installed_tree_diagnostic"):
        if hasattr(error, name):
            result[name] = getattr(error, name)
    return result


def read_payload_inventory(config, directory):
    """The verified payload inventory from the asset folder (every member hashed)."""
    from preparation_installation import CAPTURE
    from preparation_payload import inspect_archive_from_folder
    payload = config["payload"]
    return inspect_archive_from_folder(_archive(safe_path(directory), payload), payload["sha512"], payload["root"],
                                       capture=CAPTURE)


def _text(value):
    return "".join(f"\\u{ord(c):04x}" if unicodedata.category(c).startswith("C") or c in "  " else c
                   for c in str(value)[:240])


AFTER = ("game", "exit", "ask")


def validate_selection_config(config):
    """The 2.0.0 bundle (schema 2): the payload and its build review, the game profiles, the launch
    preparation (the preparation Proton's recipe name and the first launch's form) and the runtime reference
    (measurement only)."""
    import preparation_launch as launch
    fields(config, ("schema_version", "payload", "placement_review", "game_preparation", "launch_preparation",
                    "runtime_reference"))
    require(type(config["schema_version"]) is int and config["schema_version"] == 2, "unknown bundle schema")
    payload = config["payload"]
    fields(payload, ("archive", "sha512", "root", "mode", "tool_slot"), ("alternate_relative_path",))
    name = string(payload["archive"])
    require(re.fullmatch(r"DroidDeck-Proton-[0-9]{1,4}-[0-9]{1,4}\.[0-9]{1,4}-softdenchi-r[1-9][0-9]{0,3}-aarch64\.tar\.gz", name),
            "unsupported archive name")
    require(type(payload["sha512"]) is str and re.fullmatch(r"[0-9a-f]{128}", payload["sha512"]), "expected archive checksum required")
    require(type(payload["mode"]) is str and payload["mode"] == "cleanup", "invalid installation mode")
    require(payload["tool_slot"] == "preparation", "unknown tool slot")
    expected_root = "DroidDeck-Proton " + name.removeprefix("DroidDeck-Proton-").removesuffix("-aarch64.tar.gz")
    require(type(payload["root"]) is str and payload["root"] == expected_root, "archive root differs from filename")
    if "alternate_relative_path" in payload:
        relative = string(payload["alternate_relative_path"])
        parts = relative.split("/")
        require(1 < len(parts) <= 8 and all(part and part not in (".", "..", ".env") and not part.startswith(".env.")
                and not any(c in part for c in "\0\\\r\n") for part in parts) and parts[-1] == name, "invalid archive layout")
    require(type(config["runtime_reference"]) is dict, "runtime reference required")
    from preparation_static_placement import validate_build_review
    validate_build_review(config["placement_review"])
    require(config["placement_review"]["archive_sha512"] == payload["sha512"], "placement review must match the payload")
    from preparation_game_prefix import validate_game_config
    preparation = config["game_preparation"]
    require(type(preparation) is dict and "default_profile" in preparation, "default profile required")
    _, recipes = validate_game_config(preparation)
    for key, recipe in recipes.items():
        if recipe["handler"] == "prefix-dll" and recipe["status"] == "ready":
            # The preparation Proton's table is what is checked at launch; the bundle must say the same.
            step = launch.STEPS.get(key)
            asset = recipe["asset"]
            require(step is not None and (asset["filename"], asset["expected_size"], asset["expected_sha256"],
                                          asset["pe_machine"]) == (step["filename"], step["size"], step["sha256"],
                                                                   step["pe_machine"]),
                    "prefix DLL differs from the preparation Proton's table")
    launch_preparation = config["launch_preparation"]
    fields(launch_preparation, ("recipe", "after"))
    require(launch_preparation["recipe"] == launch.RECIPE, "the preparation Proton's recipe differs")
    require(launch_preparation["after"] in AFTER, "invalid first launch form")
    return config


# Where DroidDeck names the added-games list: 0.7.11 renamed the variable (design: app update 2.3).
CATALOG_NAMES = ("DD_ADDED_GAMES", "BL_ADDED_GAMES")


# Without proot DroidDeck names its own folder by the host path under /data/user/0, a link to
# /data/data on Android (design: app update 8). Only that exact link is followed.
USER_DATA, APP_DATA = "/data/user/0", "/data/data"


def catalog_path(environment):
    """The added-games list one or both names give; two different values are not chosen between."""
    values = {environment.get(name) for name in CATALOG_NAMES if environment.get(name)}
    require(len(values) <= 1, "added games list named twice with different values")
    value = string(next(iter(values), None))
    if without_proot(environment) and value.startswith(USER_DATA + "/"):
        try:
            if os.readlink(USER_DATA) == APP_DATA:
                value = APP_DATA + value[len(USER_DATA):]
        except OSError:
            pass
    return safe_path(value)


def registration_catalog(environment):
    source = catalog_path(environment)
    document, digest = load_json(source)
    games = registrations(document)
    require(games, "no added games")
    return source, digest, games


def _archive(directory, payload):
    candidates = [safe_path(directory / payload["archive"], directory)]
    if payload.get("alternate_relative_path"):
        candidates.append(safe_path(directory / payload["alternate_relative_path"], directory))
    present = [path for path in candidates if os.path.lexists(path)]
    require(len(present) == 1 and present[0].is_file(), "archive missing or ambiguous")
    return present[0]


def save_selection_report(directory, report, protected_roots=()):
    directory = safe_path(directory)
    require(not any(directory == root or directory.is_relative_to(root) for root in map(safe_path, protected_roots)),
            "report folder overlaps protected data")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(before.st_uid == os.getuid() and not before.st_mode & 0o022, "report folder must be owned and private from other writers")
        for _ in range(8):
            name = "plan-" + secrets.token_hex(4) + ".json"
            saved = copy.deepcopy(report)
            if _IDENTITY:
                saved.setdefault("bundle_identity", dict(_IDENTITY[-1]))
            saved["writes"] = list(saved.get("writes", [])) + [{"scope": "report-only", "filename": name}]
            raw = (json.dumps(saved, ensure_ascii=True, indent=2) + "\n").encode()
            require(len(raw) <= MAX_REPORT, "report too large")
            current = safe_path(directory).stat()
            require((current.st_dev, current.st_ino) == (before.st_dev, before.st_ino), "report folder changed")
            try:
                output_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            except FileExistsError:
                continue
            with os.fdopen(output_fd, "wb") as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(fd)
            return name
        raise ValueError("report filename collisions")
    finally:
        os.close(fd)


def _private_report_directory(home, protected_roots):
    home = safe_path(home)
    destination = safe_path(home / ".local/state/droiddeck-prefix-preparation/reports", home)
    require(not any(destination == root or destination.is_relative_to(root) for root in map(safe_path, protected_roots)),
            "private report directory overlaps protected data")
    with contextlib.ExitStack() as stack:
        fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        for name in (None, ".local", "state", "droiddeck-prefix-preparation", "reports"):
            if name is not None:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                stack.callback(os.close, child)
                fd = child
            info = os.fstat(fd)
            require(info.st_uid == os.getuid() and not info.st_mode & 0o022, "private report ancestor unsafe")
        # Saving reopens and revalidates the resolved path; do not chmod existing ancestors.
        safe_path(destination)
    return destination


def _export_report(directory, source, protected_roots):
    """Copy a private result to the explicitly selected launcher folder only.

    Shared filesystem ownership/mode emulation is allowed for this data export,
    never for assets, caches, source readers, private reports or execution paths.
    The original private result remains authoritative. No existing file is opened
    for writing; no existing directory or file permissions are modified.
    """
    directory, source = safe_path(directory), safe_path(source)
    require(not any(directory == root or directory.is_relative_to(root) for root in map(safe_path, protected_roots)),
            "shared report export overlaps protected data")
    raw = read_bytes(source, MAX_REPORT)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        current = safe_path(directory).stat()
        require((before.st_dev, before.st_ino) == (current.st_dev, current.st_ino), "report export folder changed")
        output_fd = os.open(source.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        with os.fdopen(output_fd, "wb") as output:
            info = os.fstat(output.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "invalid newly created report export")
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.fsync(fd)
    finally:
        os.close(fd)


def save_selection_result(directory, home, report, protected_roots):
    try:
        return Path(directory) / save_selection_report(directory, report, protected_roots), None
    except (OSError, ValueError):
        private = _private_report_directory(home, protected_roots)
        # Failed shared/direct save may have left an incomplete new JSON; keep it.
        fallback = copy.deepcopy(report)
        fallback["report_storage"] = {"authoritative": "private-linux-home", "shared_export_privacy": "filesystem-dependent"}
        name = save_selection_report(private, fallback, protected_roots)
        source = private / name
        try:
            _export_report(directory, source, protected_roots)
            return Path(directory) / name, source
        except (OSError, ValueError):
            return source, None


SCRIPT_ENTRIES = ("prepare", "status", "diagnose", "recovery")
# Every module the scripts run (each one's imports at load time come earlier).
EMBEDDED = ("preparation_common", "preparation_assets", "preparation_vdf", "preparation_softdenchi_recipe",
            "preparation_launch", "preparation_publication", "preparation_binding", "preparation_target",
            "preparation_payload", "preparation_customization", "preparation_installation", "preparation_tool_writer",
            "preparation_slot_manifest", "preparation_slot_removal", "preparation_store", "preparation_static_placement",
            "preparation_processes", "preparation_dependency_state", "preparation_vc_record",
            "preparation_prefix_dll_state", "preparation_game_prefix", "preparation_user_sid", "preparation_runtime",
            "preparation_runtime_context", "preparation_slots", "preparation_redo", "preparation_launch_view",
            "preparation_launch_write", "preparation_status", "preparation_batch", "preparation_recovery",
            "preparation_slot_cleanup", "preparation_diagnose", "preparation_selection")


def selection_script(config, entry="prepare"):
    """Embed only trusted distribution sources and optional validated local data.

    ``entry`` is the use of the emitted script (1.0.0): prepare.sh, status.sh, diagnose.sh or
    recovery.sh. Each script embeds the same sources and runs on its own. Only an operational
    bundle is accepted (1.0.1).
    """
    require(entry in SCRIPT_ENTRIES, "unknown script entry")
    validate_selection_config(config)
    require(len(json.dumps(config).encode()) <= MAX_REPORT, "bundle configuration too large")
    parent = Path(__file__).resolve().parent
    names = EMBEDDED
    sources = {name: read_bytes(parent / (name + ".py")).decode("utf-8") for name in names}
    installer = parent.parent / "install-softdenchi.py"
    if not installer.exists():
        installer = parent.parent / "banner-proton/install-softdenchi.py"
    sources["preparation_distributed_installer"] = read_bytes(installer).decode("utf-8")
    code = ("import os, sys, types\n" + "sources = " + ascii(sources) + "\n" +
            "for name, source in sources.items():\n"
            "    module = types.ModuleType(name)\n"
            "    module.__file__ = '/__droiddeck_embedded__/' + name + '.py'\n"
            "    sys.modules[name] = module\n"
            "    exec(compile(source, name, 'exec'), module.__dict__)\n" +
            "with os.fdopen(os.dup(3), 'r', encoding='utf-8') as selection_input:\n"
            "    status, _ = sys.modules['preparation_batch'].interactive_workflow(\n"
            "        sys.argv[1], sys.modules['preparation_distributed_installer'].render_installation,\n"
            "        config=" + ascii(config) + ", input_stream=selection_input, entry=" + ascii(entry) + ")\n"
            "raise SystemExit(status)\n")
    compile(code, "selection-launcher", "exec")
    delimiter = "DROIDDECK_SELECTION_" + hashlib.sha256(code.encode()).hexdigest()[:16]
    return ("#!/bin/bash\n# The prefix preparation tool: lists, asks once, then writes; it never starts Wine.\n"
            "if (( $# != 0 )); then echo 'この起動にはオプションは不要です。' >&2; exit 1; fi\n"
            'script_parent=.\nif [[ ${BASH_SOURCE[0]} == */* ]]; then script_parent=${BASH_SOURCE[0]%/*}; fi\n'
            'script_dir=$(CDPATH=\'\' cd -- "$script_parent" && pwd -P) || exit 1\n'
            '/usr/bin/python3 -I -B - "$script_dir" 3<&0 <<\'' + delimiter + "'\n" + code + delimiter + "\n")
