"""Expected installed/adopted metadata from pinned inputs; no helper execution."""

import ast
import hashlib
import json
from dataclasses import dataclass, field

from preparation_assets import digest_json
from preparation_binding import check_registration_documents
from preparation_common import Invalid, read_bytes, require
from preparation_payload import PayloadInventory
from preparation_runtime import binding_counts, helper_strings, helper_tree
from preparation_vdf import Document

TEMPLATES = ("EXTRA_WRAPPER", "EXTRA_WRAPPER_SH", "EXTRA_COMPAT_TOOL_VDF", "EXTRA_MANIFEST_VDF")


def render_templates(raw, tool_id, display):
    """The three files DroidDeck generates for a tool, from its helper source (``raw``). Raises when
    the helper does not have the shape they can be taken from."""
    templates, parts, fills = _templates(raw)
    wrapper = _filled(templates["EXTRA_WRAPPER_SH"], ("proton",) * fills)
    require(wrapper.count(WRAPPER_SLOT) == 1, "wrapper insertion point not found exactly once")
    wrapper = wrapper.replace(WRAPPER_SLOT, WRAPPER_SLOT + "\n" + "".join(templates[name] for name in parts), 1)
    files = {"droiddeck-proton-wrap": wrapper.encode("utf-8"),
             "toolmanifest.vdf": _filled(templates["EXTRA_MANIFEST_VDF"], templates["EXTRA_WRAPPER"]).encode("utf-8"),
             "compatibilitytool.vdf": _filled(templates["EXTRA_COMPAT_TOOL_VDF"], (tool_id, display)).encode("utf-8")}
    # What the check after publication will require, before anything is written.
    require(check_registration_documents(files["compatibilitytool.vdf"], files["toolmanifest.vdf"]) == tool_id,
            "tool registers another name")
    return files


def label_text(label):
    """The runtime label as DroidDeck puts it into a tool's display name; raises when it cannot be."""
    require(type(label) in (bytes, type(None)) and (label is None or len(label) <= 4096), "invalid runtime label")
    text = "" if label is None else label.decode("utf-8").strip().replace('"', "'").replace("\\", "")
    require(not any(ord(c) < 32 for c in text), "unsupported runtime label control character")
    return text


def _captured(inventory, name, optional=False):
    entry = inventory.entries.get(name)
    if entry is None and optional:
        return None
    raw = inventory.captured.get(name)
    require(entry is not None and entry["kind"] == "file" and type(raw) is bytes and len(raw) == entry["size"]
            and hashlib.sha256(raw).hexdigest() == entry["sha256"], "captured source metadata absent or changed")
    return raw


WRAPPER_SLOT = 'here=$(dirname "$0")'  # Where the setup parts are inserted into the wrapper.


def _composition(tree):
    """The names of the setup parts DroidDeck's ``extra_wrapper_sh`` inserts after the slot, in order, and
    how many times the entry fills the wrapper. Only ``(EXTRA_WRAPPER_SH % entry).replace(SLOT, SLOT +
    "\\n" + A + B + ..., 1)`` is accepted, the entry also as a tuple of it, as 0.8.0 fills two places with
    ``% (entry, entry)`` (design: app update 2.1; 1.4.2)."""
    require(binding_counts(tree, ("extra_wrapper_sh",))["extra_wrapper_sh"] == 1, "wrapper composition not found exactly once")
    found = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "extra_wrapper_sh"]
    require(len(found) == 1, "wrapper composition not found exactly once")
    function, arguments = found[0], found[0].args
    require(not function.decorator_list and not function.returns and not getattr(function, "type_params", None) and
            len(arguments.args) == 1 and not (arguments.posonlyargs or arguments.kwonlyargs or arguments.vararg or
            arguments.kwarg or arguments.defaults or arguments.kw_defaults) and len(function.body) == 1 and
            isinstance(function.body[0], ast.Return), "unsupported wrapper composition")
    call = function.body[0].value
    require(isinstance(call, ast.Call) and not call.keywords and len(call.args) == 3 and
            isinstance(call.func, ast.Attribute) and call.func.attr == "replace", "unsupported wrapper composition")
    base = call.func.value
    require(isinstance(base, ast.BinOp) and isinstance(base.op, ast.Mod) and isinstance(base.left, ast.Name) and
            base.left.id == "EXTRA_WRAPPER_SH", "unsupported wrapper composition")
    entries = base.right.elts if isinstance(base.right, ast.Tuple) else [base.right]
    # Not empty: a template without a placeholder would be filled by an empty tuple (Codex review of 1.4.2, low 5).
    require(entries and all(isinstance(entry, ast.Name) and entry.id == arguments.args[0].arg for entry in entries),
            "unsupported wrapper composition")
    old, new, count = call.args
    require(isinstance(old, ast.Constant) and type(old.value) is str and old.value == WRAPPER_SLOT and
            isinstance(count, ast.Constant) and type(count.value) is int and count.value == 1,
            "unsupported wrapper insertion")
    parts = []
    while isinstance(new, ast.BinOp) and isinstance(new.op, ast.Add) and isinstance(new.right, ast.Name):
        parts.insert(0, new.right.id)
        new = new.left
    require(isinstance(new, ast.Constant) and type(new.value) is str and new.value == WRAPPER_SLOT + "\n",
            "unsupported wrapper insertion")
    require(parts and len(set(parts)) == len(parts) and not set(parts) & set(TEMPLATES), "unsupported wrapper parts")
    return parts, len(entries)


def _templates(raw):
    """The wrapper templates of DroidDeck's helper, the parts its composition inserts and how many times the
    entry fills the wrapper, judged by their shape and not by the file's hash (design: lifecycle 3.2, app
    update 2.1). Parsed, never executed."""
    tree = helper_tree(raw)
    parts, fills = _composition(tree)
    values = helper_strings(tree, TEMPLATES + tuple(parts), formatted={"EXTRA_MANIFEST_VDF": "EXTRA_WRAPPER"})
    require(values["EXTRA_WRAPPER"] == "droiddeck-proton-wrap", "runtime templates missing")
    return values, parts, fills


def _filled(template, value):
    try:
        return template % value
    except (TypeError, ValueError, KeyError) as error:
        raise Invalid("runtime template cannot be filled") from error


@dataclass(frozen=True)
class CustomizationPlan:
    directory: str
    helper_sha256: str
    label_sha256: object
    files: dict = field(repr=False)
    overlays: dict = field(repr=False)
    digest: str
    tool_slot: str = "legacy"

    def summary(self):
        return {"directory": self.directory, "tool_slot": self.tool_slot, "helper_sha256": self.helper_sha256, "label_sha256": self.label_sha256,
                "expected_files": sorted(self.files), "customization_digest": self.digest,
                "runtime_equivalence": "unverified", "preparation_complete": False, "writes": []}


def plan_customizations(inventory, archive_name, mode, helper_path, renderer, *, label=None, umask=0o022, tool_slot="legacy"):
    """renderer is the trusted installer's pure render_installation function.

    label=None models an absent label file; b'' models an existing empty file.
    The caller must pin actual label presence/content before using the plan.
    """
    require(isinstance(inventory, PayloadInventory) and inventory.digest ==
            digest_json({"root_mode": inventory.root_mode, "entries": inventory.entries}), "source inventory changed")
    require(type(umask) is int and umask in (0o022, 0o077), "unsupported installation umask")
    require(callable(renderer), "trusted installer renderer required")
    require(tool_slot in ("legacy", "preparation"), "unknown tool slot")
    source_version = _captured(inventory, "version")
    original_manifest = _captured(inventory, "toolmanifest.vdf")
    manifest = Document(original_manifest).node(("manifest",)).value
    require("commandline" in manifest and manifest["commandline"].value == "/proton %verb%", "unsupported original launcher")
    files = renderer(archive_name, inventory.archive_sha512, mode, source_version,
                     _captured(inventory, "user_settings.py", optional=True))
    require(type(files) is dict and files.keys() == {"compatibilitytool.vdf", "user_settings.py", "softdenchi-install.json"}
            and all(type(raw) is bytes and len(raw) <= 1024*1024 for raw in files.values()), "invalid installer render result")
    receipt = json.loads(files["softdenchi-install.json"])
    directory = receipt["installed_dir"]
    tools = Document(files["compatibilitytool.vdf"]).node(("compatibilitytools", "compat_tools")).value
    require(type(tools) is dict and len(tools) == 1, "invalid rendered tool catalog")
    tool_id = next(iter(tools))
    if tool_slot == "preparation":
        require(directory.startswith("SoftDenchi-Proton ") and tool_id == directory.replace(" ", "-", 1), "unsupported source tool family")
        version = directory.removeprefix("SoftDenchi-Proton ")
        directory, tool_id = "SoftDenchi-Prep-Proton " + version, "SoftDenchi-Prep-Proton-" + version
        receipt.update(installed_dir=directory, tool_slot="preparation")
        files["softdenchi-install.json"] = (json.dumps(receipt, indent=2) + "\n").encode()
    text = label_text(label)
    display = directory + " (" + text + ")" if text else directory
    helper = read_bytes(helper_path)
    helper_sha256 = hashlib.sha256(helper).hexdigest()
    generated = render_templates(helper, tool_id, display)
    files["droiddeck-proton-wrap"] = generated["droiddeck-proton-wrap"]
    files["toolmanifest.vdf.droiddeck-orig"] = original_manifest
    files["toolmanifest.vdf"] = generated["toolmanifest.vdf"]
    files["compatibilitytool.vdf"] = generated["compatibilitytool.vdf"]
    overlays = {}
    for name, raw in files.items():
        if name == "droiddeck-proton-wrap":
            file_mode = 0o755
        elif name == "toolmanifest.vdf.droiddeck-orig":
            file_mode = inventory.entries["toolmanifest.vdf"]["mode"]
        elif name == "user_settings.py" and name in inventory.entries:
            file_mode = inventory.entries[name]["mode"]
        else:
            file_mode = 0o666 & ~umask
        overlays[name] = {"kind": "file", "mode": file_mode, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    signature = {"archive_sha512": inventory.archive_sha512, "inventory_digest": inventory.digest,
                 "helper_sha256": helper_sha256, "label_sha256": None if label is None else hashlib.sha256(label).hexdigest(),
                 "overlays": overlays}
    return CustomizationPlan(directory, helper_sha256, signature["label_sha256"], files, overlays, digest_json(signature), tool_slot)
