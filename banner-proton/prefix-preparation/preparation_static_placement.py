"""Scoped static placement of a new preparation slot, never execution readiness.

A distribution-pinned build review and explicit confirmation authorize copying
only the reviewed tree into a new slot. The full installation/launch readiness
API remains unchanged; no stopped/runtime-execution flags are fabricated here.
"""

import copy
import hashlib
import os
import re
from dataclasses import dataclass, field

from preparation_assets import digest_json
from preparation_common import (
    VERSION,
    checked,
    fields,
    require,
    safe_path,
)
from preparation_installation import InstallationPlan
from preparation_payload import verify_published_tree
from preparation_slot_manifest import save_after_verification
from preparation_tool_writer import _PrivateXaliaModes, _write_installation_tree


def validate_build_review(review):
    fields(review, ("schema_version", "basis", "archive_sha512", "source_commit", "run_id", "artifact_id",
                    "artifact_zip_sha256", "build_info_sha256"), ("private_xalia_files",))
    require(type(review["schema_version"]) is int and review["schema_version"] == 1 and
            review["basis"] == "github-artifact-zip-and-inner-sha512", "unsupported build review")
    for name, length in (("archive_sha512", 128), ("source_commit", 40), ("artifact_zip_sha256", 64), ("build_info_sha256", 64)):
        require(type(review[name]) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", review[name]), "invalid build review digest")
    for name in ("run_id", "artifact_id"):
        require(type(review[name]) is str and re.fullmatch(r"[1-9][0-9]{0,19}", review[name]), "invalid build reference")
    files = review.get("private_xalia_files", [])
    require(type(files) is list and len(files) <= 128 and all(type(name) is str and
            re.fullmatch(r"files/share/xalia/[A-Za-z0-9_.-]+", name) and name.rsplit("/", 1)[-1] not in (".", "..", ".env")
            for name in files) and len(set(files)) == len(files), "invalid reviewed Xalia file list")
    return review


@dataclass(frozen=True)
class StaticPlacementPlan:
    digest: str
    installation: object = field(repr=False)
    review: dict = field(repr=False)
    store_root: object = field(repr=False)
    settings: object = field(repr=False)

    def summary(self):
        summary = self.installation.summary()
        return {"mode": "static-preparation-tool-plan", "input_digest": self.digest, "scope": "static-preparation-slot-only",
                "action": summary["action"], "destination": summary["destination"], "capacity": summary["capacity"],
                "review": dict(self.review),
                "planned_writes": summary["planned_writes"] + ([] if summary["action"] == "reuse-verified-tree" else [
                    {"path": str(self.store_root), "action": "private-installation-journal-and-locks"},
                    {"path": str(self.settings / "lock"), "action": "cooperative-settings-lock-only"}]),
                "private_xalia_context": {"reviewed_files": len(self.review.get("private_xalia_files", [])),
                                          "required_tool_parent_mode": "0700" if self.review.get("private_xalia_files") else None,
                                          "payload_modes_changed": False},
                "wrapper_written": False, "binding_written": False, "preparation_complete": False, "writes": []}


def _signature(installation, review, store_root, settings):
    report = installation.summary()
    fixed = {name: report[name] for name in ("action", "destination", "mode", "tool_slot")}
    fixed["capacity"] = {name: report["capacity"][name] for name in ("scope", "estimated_additional_bytes", "reserve_bytes")}
    return digest_json({"tool_version": VERSION, "scope": "static-preparation-slot-only", "installation": installation.digest,
                        "fixed_plan": fixed, "review": review, "store": str(store_root), "settings": str(settings)})


def slot_lock_key(destination):
    """The tool's lock of one slot folder (placing, replacing and removing take it)."""
    return hashlib.sha256(str(safe_path(destination)).encode()).hexdigest()


def _private_xalia_context(installation, review):
    return reviewed_payload_permissions(installation.inventory, installation.steam, review)


def reviewed_payload_permissions(inventory, steam, review):
    entries = inventory.entries
    require(not inventory.root_mode & 0o022 and inventory.root_mode & 0o500 == 0o500,
            "unsupported payload root permissions")
    unsupported = {name for name, entry in entries.items() if entry["kind"] in ("file", "directory", "hardlink") and
                   (entry["mode"] & 0o022 or not entry["mode"] & 0o400 or entry["kind"] == "directory" and not entry["mode"] & 0o100)}
    approved = set(review.get("private_xalia_files", []))
    require(unsupported == approved and all(entries[name]["kind"] == "file" and entries[name]["mode"] == 0o666 for name in approved),
            "payload permissions have not been reviewed for this archive")
    if not approved:
        return None
    parent = safe_path(steam / "compatibilitytools.d", steam)
    policy = _PrivateXaliaModes(inventory.digest, frozenset(approved), parent)
    if parent.exists():
        policy.guard()
    return policy


MANIFEST_TEXT = {
    "created": "このProtonの照合情報を保存しました（あとでこのProtonへ戻せるようにするため）。",
    "same": "このProtonの照合情報は保存済みです。",
    "mismatch": "保存済みの照合情報が今の中身と違うため、書き換えていません。このProtonへはツールでは戻せません。",
    "broken": "保存済みの照合情報が読めないため、書き換えていません。このProtonへはツールでは戻せません。",
    "rules-differ": "保存済みの照合情報は照合規則の版が違うため、書き換えていません。このProtonへはツールでは戻せません。",
    "failed": "照合情報を保存できませんでした。配置はそのままです。このProtonへはツールでは戻せません。",
}


def plan_placement(installation, review, store_root, settings):
    """Placement of the bundle slot (design 7.1). Nothing of a registered game is read."""
    require(isinstance(installation, InstallationPlan), "trusted installation plan required")
    review = copy.deepcopy(validate_build_review(review))
    store_root, settings = safe_path(store_root), safe_path(settings)
    report = installation.summary()
    require(report["tool_slot"] == "preparation" and installation.inventory.archive_sha512 == review["archive_sha512"] and
            report["payload"]["archive_sha512"] == review["archive_sha512"], "reviewed preparation slot required")
    require(settings.is_dir(), "existing settings directory required")
    steam = safe_path(installation.steam)
    expected_destination = safe_path(steam / "compatibilitytools.d" / installation.customization.directory, steam)
    require(report["destination"] == str(expected_destination), "placement destination differs from generated slot")
    require(steam != settings and not steam.is_relative_to(settings) and not settings.is_relative_to(steam), "settings overlap Steam")
    for root in (steam, settings):
        require(not (store_root == root or store_root.is_relative_to(root) or root.is_relative_to(store_root)), "placement store overlaps inputs")
    _private_xalia_context(installation, review)
    return StaticPlacementPlan(_signature(installation, review, store_root, settings), installation, review, store_root, settings)


def _same_plan(current, expected):
    if not isinstance(current, StaticPlacementPlan):
        return False
    a, b = current.installation, expected.installation
    return (current.digest == expected.digest and current.review == expected.review and
            current.store_root == expected.store_root and current.settings == expected.settings and a.digest == b.digest and
            a.steam == b.steam and a.inventory == b.inventory and a.customization == b.customization and a.archive == b.archive)


def apply_static_placement(plan, refresh, store, confirmed_digest, replacing=None):
    """Only this narrow operation can omit launch readiness; it cannot launch.

    ``replacing`` publishes over an existing slot (recovery.sh 2; see the writer). The slot data
    of the new tree is then saved by the caller, after the old data was retired."""
    require(isinstance(plan, StaticPlacementPlan) and callable(refresh), "trusted static placement plan required")
    store._guard()
    require(confirmed_digest == plan.digest and plan.digest == _signature(plan.installation, plan.review,
            plan.store_root, plan.settings), "exact placement confirmation required")
    installation = plan.installation
    private_xalia = _private_xalia_context(installation, plan.review)
    require(store.root == plan.store_root and store._held_target == slot_lock_key(installation.summary()["destination"]),
            "matching placement locks required")
    fresh = refresh()
    require(_same_plan(fresh, plan), "static placement plan changed")
    if installation.summary()["action"] == "reuse-verified-tree":
        # The slot was verified against this payload by the refreshed plan (design: Proton update 4.7).
        return {**plan.summary(), "mode": "static-matching-tool-observed", "material_installed_now": False,
                "slot_manifest": save_after_verification(store, installation)}
    require(fresh.installation.summary()["capacity"]["estimate_fits"], "insufficient static placement capacity")
    destination_path = safe_path(installation.summary()["destination"])
    require(os.path.lexists(destination_path) == (replacing is not None), "new slot must be absent")

    def ready(published=False):
        store._guard()
        if private_xalia is not None and private_xalia.parent.exists():
            private_xalia.guard()
        destination = safe_path(installation.summary()["destination"])
        if published:
            verify_published_tree(destination, installation.inventory, installation.customization.overlays)
        elif replacing is None:
            require(not os.path.lexists(destination), "static placement destination appeared")
        else:
            replacing.require_old_in_place(destination)

    def current_installation():
        current = refresh()
        require(_same_plan(current, plan), "static placement inputs changed")
        return current.installation

    result = checked("placement-filesystem-transaction", _write_installation_tree, installation, current_installation,
                     store, plan.settings, ready, private_xalia, replacing)
    return {"mode": "static-preparation-tool-installed", "scope": "static-preparation-slot-only", "installation": result,
            "destination": installation.summary()["destination"], "review_digest": digest_json(plan.review),
            "material_installed_now": True, "wrapper_written": False,
            "private_xalia_context": plan.summary()["private_xalia_context"],
            "writes": [{"path": installation.summary()["destination"], "scope": "new-static-preparation-tool-tree"},
                       {"path": str(store.root), "scope": "private-installation-journal-and-locks"},
                       {"path": str(plan.settings / "lock"), "scope": "cooperative-settings-lock-only"}],
            "prefix_created": False, "binding_written": False, "wine_executed": False, "preparation_complete": False,
            "slot_manifest": save_after_verification(store, installation) if replacing is None else None}
