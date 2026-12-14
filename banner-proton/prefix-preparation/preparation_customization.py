"""The three files the tool adds to a placed preparation Proton (design 7.1); no helper is read or run.

The tool writes ``compatibilitytool.vdf`` (its tool ID ``SoftDenchi-Prep-Proton-<version>`` names the
folder for DroidDeck), ``user_settings.py`` (the observer's cleanup on) and ``softdenchi-install.json``
(the receipt). The archive's ``toolmanifest.vdf`` is placed as it is: DroidDeck adopts the folder on its
next Steam start (copies the manifest to ``toolmanifest.vdf.droiddeck-orig``, writes its wrapper and
rewrites the manifest and the catalog; ``steam-compatibility`` adopt_extras).
"""

import hashlib
import json
from dataclasses import dataclass, field

from preparation_assets import digest_json
from preparation_common import require
from preparation_payload import PayloadInventory
from preparation_vdf import Document

SLOT_PREFIX = "SoftDenchi-Prep-Proton "
FILE_MODE = 0o644
FILES = ("compatibilitytool.vdf", "user_settings.py", "softdenchi-install.json")


def catalog(tool_id, display):
    """The compatibilitytool.vdf of a placed preparation Proton (the shape DroidDeck's tools read)."""
    return ('"compatibilitytools"\n{\n  "compat_tools"\n  {\n'
            f'    "{tool_id}"\n    {{\n'
            '      "install_path" "."\n'
            f'      "display_name" "{display}"\n'
            '      "from_oslist" "windows"\n'
            '      "to_oslist" "linux"\n    }\n  }\n}\n').encode()


def _captured(inventory, name, optional=False):
    entry = inventory.entries.get(name)
    if entry is None and optional:
        return None
    raw = inventory.captured.get(name)
    require(entry is not None and entry["kind"] == "file" and type(raw) is bytes and len(raw) == entry["size"]
            and hashlib.sha256(raw).hexdigest() == entry["sha256"], "captured source metadata absent or changed")
    return raw


@dataclass(frozen=True)
class CustomizationPlan:
    directory: str
    files: dict = field(repr=False)
    overlays: dict = field(repr=False)
    digest: str
    tool_slot: str = "preparation"

    def summary(self):
        return {"directory": self.directory, "tool_slot": self.tool_slot, "expected_files": sorted(self.files),
                "customization_digest": self.digest, "preparation_complete": False, "writes": []}


def plan_customizations(inventory, archive_name, mode, renderer):
    """``renderer`` is the trusted installer's pure render_installation function. Nothing is written."""
    require(isinstance(inventory, PayloadInventory) and inventory.digest ==
            digest_json({"root_mode": inventory.root_mode, "entries": inventory.entries}), "source inventory changed")
    require(callable(renderer), "trusted installer renderer required")
    source_version = _captured(inventory, "version")
    manifest = Document(_captured(inventory, "toolmanifest.vdf")).node(("manifest",)).value
    require("commandline" in manifest and manifest["commandline"].value == "/proton %verb%", "unsupported original launcher")
    files = renderer(archive_name, inventory.archive_sha512, mode, source_version,
                     _captured(inventory, "user_settings.py", optional=True))
    require(type(files) is dict and files.keys() == set(FILES)
            and all(type(raw) is bytes and len(raw) <= 1024 * 1024 for raw in files.values()), "invalid installer render result")
    receipt = json.loads(files["softdenchi-install.json"])
    source = receipt["installed_dir"]
    require(type(source) is str and source.startswith("SoftDenchi-Proton "), "unsupported source tool family")
    version = source.removeprefix("SoftDenchi-Proton ")
    directory = SLOT_PREFIX + version
    tool_id = directory.replace(" ", "-", 1)
    receipt.update(installed_dir=directory, tool_slot="preparation")
    files["softdenchi-install.json"] = (json.dumps(receipt, indent=2) + "\n").encode()
    files["compatibilitytool.vdf"] = catalog(tool_id, directory)
    overlays = {name: {"kind": "file", "mode": inventory.entries[name]["mode"] if name == "user_settings.py" and
                       name in inventory.entries else FILE_MODE, "size": len(raw),
                       "sha256": hashlib.sha256(raw).hexdigest()} for name, raw in files.items()}
    signature = {"archive_sha512": inventory.archive_sha512, "inventory_digest": inventory.digest, "overlays": overlays}
    return CustomizationPlan(directory, files, overlays, digest_json(signature))
