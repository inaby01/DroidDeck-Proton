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
    FEX_RUNTIME_CONTRACT,
    inspect_archive,
    inspect_archive_from_folder,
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
    # True when the archive is read from the operator's asset folder (timestamps not compared).
    archive_from_folder: bool = False

    def summary(self):
        import copy
        return copy.deepcopy(self.report)


def verify_slot(directory, inventory, overlays, collect=False):
    """A published preparation slot: the FEX runtime contract for a payload with FEX's folder, else the plain check.

    The contract is used whether or not FEX made its AppConfig yet: DroidDeck's redist step in the template
    runs on the Steam start that adopts the slot, before the slot's first game launch makes AppConfig. A
    payload that holds AppConfig itself is refused by the contract (``fex_runtime_layout``), as in 2.0.0."""
    if inventory.entries.get(FEX_FOLDER, {}).get("kind") == "directory":
        return verify_fex_runtime_tree(directory, inventory, overlays, collect=collect)
    return verify_published_tree(directory, inventory, overlays, collect=collect)


# TO REMOVE (decided 2026-12-17, prefix preparation 2.0.4 left it for lack of review budget): the only caller
# (preparation_batch.plan_placement) passes archive_from_folder=True; the strict read (False, timestamps
# compared) is reached by tests only. Fix it to the asset-folder read here and in InstallationPlan, let
# preparation_tool_writer stream without timestamps, and drop the tests of the strict read.
def plan_installation(*, archive, sha512, archive_root, mode, steam, renderer, archive_from_folder=False,
                      replacing=False):
    """``replacing`` (recovery.sh 3) plans a new tree for a destination that holds a slot which does not
    match; nothing here compares or changes that slot."""
    require(mode == "cleanup", "unsupported installation mode")
    steam = safe_path(steam)
    require(steam.is_dir(), "existing Steam folder required")
    read_archive = inspect_archive_from_folder if archive_from_folder else inspect_archive
    inventory = checked("payload-archive", read_archive, archive, sha512, archive_root, capture=CAPTURE)
    require(inventory.external_links == 0, "external payload links require separate policy")
    customization = checked("expected-customizations", plan_customizations, inventory, safe_path(archive).name, mode, renderer)
    destination = safe_path(steam / "compatibilitytools.d" / customization.directory, steam)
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
              "runtime_contract": FEX_RUNTIME_CONTRACT,
              "planned_writes": [] if action == "reuse-verified-tree" else [
                  {"path": str(destination.parent / ".prefix-preparation-staging-<random>"), "action": "create-private-staged-tree"},
                  {"path": str(destination), "action": "publish-new-tree-without-replacement"}],
              "wrapper_written": False, "preparation_complete": False, "writes": []}
    return InstallationPlan(digest, report, inventory, customization, steam, safe_path(archive), archive_from_folder)
