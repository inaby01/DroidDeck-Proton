"""Game profiles and dependency recipes of a bundle, and the read-only check of a file in a game's folder.

A profile names what a game needs (``dependencies``); a recipe says how each is provided. Since 2.0.0
the preparation Proton provides them inside DroidDeck's launch (preparation_launch's table); this module
only validates the declarations and reads a declared DLL in the registered game's folder.
"""

import os

from preparation_assets import (
    MAX_EXE,
    asset_blockers,
    measure_stream,
    pe_machine,
    validate_manifest,
)
from preparation_common import (
    SHA256,
    fields,
    identifier,
    regular_open,
    require,
    revision,
    safe_path,
    string,
)
from preparation_prefix_dll_state import DESTINATION, LIMIT, NAME

HANDLERS = ("softdenchi-interactive", "mfc-local", "game-folder-file", "prefix-dll")
# Handlers whose recipes may be declared ready: SoftDenchi (installed by the preparation Proton), a
# read-only check of a file already in the registered game's folder, and one declared x86 DLL placed into
# the prefix's syswow64 by the preparation Proton. ``mfc-local`` stays reserved.
READY_HANDLERS = ("softdenchi-interactive", "game-folder-file", "prefix-dll")
GAME_FOLDER_FILE_LIMIT = 64 * 1024 * 1024
PE_MACHINES = ("x86", "x86_64")


def validate_prefix_dll_recipe(item):
    """Recipe fields of a ready or blocked ``prefix-dll`` dependency."""
    fields(item, ("dependency_id", "revision", "handler", "status", "reason", "asset", "destination"))
    identifier(item["dependency_id"])
    revision(item["revision"])
    require(item["handler"] == "prefix-dll" and item["status"] in ("ready", "blocked"), "invalid prefix DLL recipe")
    string(item["reason"])
    require(item["destination"] == DESTINATION, "prefix DLL destination must be syswow64")
    spec = item["asset"]
    validate_manifest({"schema_version": 1, "assets": [spec]})
    require(type(spec["filename"]) is str and NAME.fullmatch(spec["filename"]) is not None, "invalid prefix DLL file name")
    require(spec["format"] == "pe" and spec["pe_machine"] == "x86", "prefix DLL must be an x86 PE")
    require(spec["expected_size"] is None or spec["expected_size"] <= LIMIT, "prefix DLL larger than the copy limit")
    if item["status"] == "ready":
        # Static declaration blockers (provenance, terms, unknown hash or size) keep a recipe from being ready.
        declared = {"sha256": spec["expected_sha256"], "size": spec["expected_size"], "pe_machine": spec["pe_machine"]}
        require(not asset_blockers(spec, declared), "prefix DLL asset is not reviewed for use")
    return item


def validate_game_config(value):
    """Operator-declared profiles and recipes. Declarations never authorize execution by themselves."""
    fields(value, ("profiles", "recipes"), ("default_profile",))
    recipes = {}
    require(type(value["recipes"]) is list and 0 < len(value["recipes"]) <= 64, "invalid recipe list")
    for item in value["recipes"]:
        if type(item) is dict and item.get("handler") == "prefix-dll":
            validate_prefix_dll_recipe(item)
        folder_file = type(item) is dict and item.get("handler") == "game-folder-file"
        prefix_dll = type(item) is dict and item.get("handler") == "prefix-dll"
        fields(item, ("dependency_id", "revision", "handler", "status", "reason") + (("file", "required_by") if folder_file else ()) +
               (("asset", "destination") if prefix_dll else ()))
        key = identifier(item["dependency_id"])
        require(key not in recipes, "duplicate recipe")
        revision(item["revision"])
        require(item["handler"] in HANDLERS and item["status"] in ("ready", "blocked"), "invalid recipe")
        require(item["handler"] in READY_HANDLERS or item["status"] == "blocked", "only SoftDenchi, a game-folder check or a prefix DLL can be ready")
        string(item["reason"])
        if folder_file:
            _validate_game_folder_file(item)
        recipes[key] = item
    profiles = {}
    require(type(value["profiles"]) is list and 0 < len(value["profiles"]) <= 64, "invalid profile list")
    for item in value["profiles"]:
        fields(item, ("profile_id", "revision", "title", "edition", "edition_status", "dependencies", "exe_sha256"))
        key = identifier(item["profile_id"])
        require(key not in profiles, "duplicate profile")
        revision(item["revision"])
        string(item["title"])
        string(item["edition"])
        require(item["edition_status"] in ("unconfirmed", "confirmed"), "invalid edition status")
        # No dependencies: only initialize the prefix and bind it (design: no-SoftDenchi 4.2).
        require(type(item["dependencies"]) is list and len(item["dependencies"]) <= 32 and
                len(set(item["dependencies"])) == len(item["dependencies"]) and
                all(identifier(dep) in recipes for dep in item["dependencies"]), "profile references unknown dependency")
        require(item["exe_sha256"] is None or type(item["exe_sha256"]) is str and SHA256.fullmatch(item["exe_sha256"]),
                "invalid expected EXE hash")
        # A game-folder file is checked for the executable it was derived from; the profile must pin that executable.
        require(all(recipes[dep]["handler"] != "game-folder-file" or
                    item["exe_sha256"] == recipes[dep]["required_by"]["exe_sha256"] for dep in item["dependencies"]),
                "game-folder dependency requires the profile EXE hash it was derived from")
        names = [recipes[dep]["asset"]["filename"].lower() for dep in item["dependencies"] if recipes[dep]["handler"] == "prefix-dll"]
        require(len(names) == len(set(names)), "prefix DLL names repeat within a profile")
        profiles[key] = item
    if "default_profile" in value:
        chosen = value["default_profile"]
        require(type(chosen) is str and chosen in profiles and profiles[chosen]["exe_sha256"] is None,
                "default profile must name a profile without an EXE hash")
    return profiles, recipes


def _validate_game_folder_file(item):
    spec, origin = item["file"], item["required_by"]
    fields(spec, ("name", "size", "sha256", "pe_machine"))
    fields(origin, ("exe_sha256", "import"))
    name = string(spec["name"])
    require(name.isascii() and name == name.strip() and "/" not in name and "\\" not in name and name not in (".", "..") and
            name.lower().endswith(".dll") and len(name) <= 64, "invalid game-folder file name")
    require(type(spec["size"]) is int and 0 < spec["size"] <= GAME_FOLDER_FILE_LIMIT, "invalid game-folder file size")
    require(type(spec["sha256"]) is str and SHA256.fullmatch(spec["sha256"]) is not None, "invalid game-folder file hash")
    require(spec["pe_machine"] in PE_MACHINES, "invalid game-folder file architecture")
    require(type(origin["exe_sha256"]) is str and SHA256.fullmatch(origin["exe_sha256"]) is not None, "invalid game-folder origin")
    require(type(origin["import"]) is str and origin["import"].lower() == name.lower(),
            "game-folder file must be the declared import of the executable")


def inspect_game_folder_file(exe, spec):
    """Read-only: the declared file directly in the registered EXE's folder (ASCII name, case-insensitive).

    ``present-verified`` means exactly one single-link regular file of that name with the
    declared size, SHA-256 and PE architecture, which is also the architecture of the
    registered EXE. It is a match with the declaration only: provenance is not checked, the
    EXE import table is not read, and nothing is copied, moved or loaded; whether the game
    actually loads it is only observable at launch.
    """
    exe = safe_path(exe)
    folder = exe.parent
    wanted = spec["name"].lower()
    try:
        with os.scandir(folder) as entries:
            matches = [entry for entry in entries if entry.name.isascii() and entry.name.lower() == wanted]
        if not matches:
            return {"state": "absent", "reason": "file not found in the game folder"}
        if len(matches) > 1:
            return {"state": "incompatible", "reason": "several files differ only in case"}
        if matches[0].is_symlink():
            return {"state": "incompatible", "reason": "symbolic link"}
        with regular_open(folder / matches[0].name, GAME_FOLDER_FILE_LIMIT) as stream:
            measured = measure_stream(stream, GAME_FOLDER_FILE_LIMIT, "pe")
        with regular_open(exe, MAX_EXE) as stream:
            exe_machine = pe_machine(stream, os.fstat(stream.fileno()).st_size)
    except OSError as error:
        return {"state": "uninspected", "reason": "game folder or file unreadable: " + type(error).__name__}
    except ValueError as error:
        return {"state": "incompatible", "reason": str(error)}
    if (measured["size"], measured["sha256"], measured["pe_machine"]) != (spec["size"], spec["sha256"], spec["pe_machine"]):
        return {"state": "incompatible", "reason": "size, hash or architecture differs"}
    if measured["pe_machine"] != exe_machine:
        return {"state": "incompatible", "reason": "architecture differs from the game executable"}
    return {"state": "present-verified"}
