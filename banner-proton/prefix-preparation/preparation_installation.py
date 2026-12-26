"""Read-only plan to place the bundle's preparation Proton (design 7.1).

The payload is read from the asset folder and every member is hashed; the three files the tool adds
are composed (preparation_customization). Nothing of DroidDeck is read: no helper, no runtime check and
no registered game. A folder already at the destination must match the payload and the three files
(also after DroidDeck adopted it). Filesystem capacity is an estimate for the placement only.
"""

import os
from dataclasses import dataclass, field

from preparation_assets import digest_json
from preparation_common import Invalid, checked, require, safe_path
from preparation_customization import plan_customizations
from preparation_payload import (
    FEX_FOLDER,
    FEX_PAYLOAD_CONTRACT,
    fex_contract,
    inspect_archive,
    private_fex_parent,
    runtime_writes,
    verify_fex_runtime_tree,
    verify_published_tree,
)

# "proton" for its CURRENT_PREFIX_VERSION (shown by status.sh and kept in the slot data).
CAPTURE = ("version", "toolmanifest.vdf", "user_settings.py", "proton")
RESERVE = 64 * 1024**2


def _capacity(destination, inventory, customization, action):
    parent = destination.parent
    while not parent.exists():
        parent = parent.parent
    parent = safe_path(parent)
    require(parent.is_dir(), "installation ancestor must be a directory")
    fs = os.statvfs(parent)
    block = fs.f_frsize or fs.f_bsize
    require(block > 0, "unknown filesystem allocation size")
    rounded = lambda size: ((size + block - 1) // block) * block
    estimated = (sum(rounded(entry["size"]) if entry["kind"] == "file" else block
                     for entry in inventory.entries.values()) + block +
                 sum(rounded(len(raw)) for raw in customization.files.values()) + RESERVE) if action == "install-new" else 0
    available = fs.f_bavail * block
    return {"scope": "tool-installation-only", "estimated_additional_bytes": estimated,
            "reserve_bytes": RESERVE if estimated else 0, "available_bytes": available,
            "estimate_fits": available >= estimated}


@dataclass(frozen=True)
class InstallationPlan:
    digest: str
    report: dict = field(repr=False)
    inventory: object = field(repr=False)
    customization: object = field(repr=False)
    steam: object = field(repr=False)
    archive: object = field(repr=False)

    def summary(self):
        import copy
        return copy.deepcopy(self.report)


def verify_slot(directory, inventory, overlays, collect=False):
    """A published preparation slot: the FEX runtime contract for a payload with FEX's folder, else the plain check.

    The contract is used whether or not FEX made its AppConfig yet: DroidDeck's redist step in the template
    runs on the Steam start that adopts the slot. If the payload ships AppConfig, it must match exactly."""
    if inventory.entries.get(FEX_FOLDER, {}).get("kind") == "directory":
        return verify_fex_runtime_tree(directory, inventory, overlays, collect=collect)
    return verify_published_tree(directory, inventory, overlays, collect=collect)


def fex_placement_blocked(contract, parent):
    """A missing parent is created privately by the writer."""
    return contract == FEX_PAYLOAD_CONTRACT and parent.exists() and not private_fex_parent(parent)


def plan_installation(*, archive, sha512, archive_root, mode, steam, renderer, replacing=False):
    """``replacing`` (recovery.sh 2) plans a new tree for a destination that holds a slot which does not
    match; nothing here compares or changes that slot."""
    require(mode == "cleanup", "unsupported installation mode")
    steam = safe_path(steam)
    require(steam.is_dir(), "existing Steam folder required")
    inventory = checked("payload-archive", inspect_archive, archive, sha512, archive_root, capture=CAPTURE)
    contract = checked("payload-archive", fex_contract, inventory)
    require(inventory.external_links == 0, "external payload links require separate policy")
    customization = checked("expected-customizations", plan_customizations, inventory, safe_path(archive).name, mode, renderer)
    destination = safe_path(steam / "compatibilitytools.d" / customization.directory, steam)
    if fex_placement_blocked(contract, destination.parent):
        error = Invalid("private 0700 compatibilitytools.d required for FEX AppConfig")
        if not replacing and destination.is_dir():
            # Design 4.3: report the difference for an existing slot. No placement or verified reuse.
            error.installed_tree_diagnostic = {"check": "fex-parent"}
        raise error
    action, tool_writes = "install-new", None
    if replacing:
        require(destination.is_dir(), "no slot to replace")
    elif os.path.lexists(destination):
        require(destination.is_dir(), "installation destination must be a directory")
        try:
            tool_writes = runtime_writes(verify_slot(destination, inventory, customization.overlays))
        except (OSError, Invalid) as error:
            raised = Invalid("existing installation differs from the payload")
            raised.installed_tree_diagnostic = getattr(error, "tree_diagnostic", {"error_class": type(error).__name__})
            raise raised from error
        action = "reuse-verified-tree"
    capacity = _capacity(destination, inventory, customization, action)
    signature = {"inventory": inventory.digest, "archive_sha512": sha512, "customization": customization.digest,
                 "destination": str(destination), "action": action, "mode": mode, "tool_slot": "preparation",
                 "replacing": replacing}
    digest = digest_json(signature)
    report = {"input_digest": digest, "action": action, "destination": str(destination), "mode": mode,
              "tool_slot": "preparation", "tool_runtime_writes": tool_writes, "payload": inventory.summary(),
              "customization": customization.summary(), "capacity": capacity,
              "runtime_contract": contract,
              "planned_writes": [] if action == "reuse-verified-tree" else [
                  {"path": str(destination.parent / ".prefix-preparation-staging-<random>"), "action": "create-private-staged-tree"},
                  {"path": str(destination), "action": "publish-new-tree-without-replacement"}],
              "wrapper_written": False, "preparation_complete": False, "writes": []}
    return InstallationPlan(digest, report, inventory, customization, steam, safe_path(archive))
