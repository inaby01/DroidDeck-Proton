"""Interactive SoftDenchi bootstrap on one rechecked managed trial prefix only.

The ordinary execution readiness is unchanged. A visible Wine builtin window is
shown first; the original bootstrap starts only after the operator confirms the
window appeared and the visible process view is clear again. No silent
arguments, no MSI-only launch, no forced termination, no repair, no retry on
another prefix. The final state is decided by the offline inspection, never by
the Unix exit status alone.
"""

import hashlib
import ntpath
import os
import re
import secrets
import select
import signal
import stat
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from preparation_assets import (
    INPUT_LIMITS,
    digest_json,
    inspect_assets_from_folder,
    measure_stream,
    validate_manifest,
)
from preparation_common import (
    SHA256,
    VERSION,
    Invalid,
    app_id,
    fields,
    pidfd_open,
    pidfd_send_signal,
    regular_open,
    require,
    safe_path,
    unchanged,
    without_proot,
)
from preparation_dependency_state import inspect_dependency_state
from preparation_execution import plan_launch, require_no_bytecode_cache
from preparation_payload import MAX_MEMBERS
from preparation_processes import (
    SYSTEM_DIRECTORIES,
    WINE_INFRASTRUCTURE,
    ProcessStopCheck,
    descends_from,
    describe_image,
    inventory_processes,
    process_parents,
    process_start_time,
    xalia_images,
)
from preparation_recheck import RecheckSession, check_game_identity, plan_recheck
from preparation_softdenchi_recipe import (
    HANDLER,
    bind_asset,
    recipe_digest,
    silent_arguments,
    softdenchi_recipe,
    validate_recipe,
)
from preparation_store import PrivateStore
from preparation_trial import _new_private

SCOPE = "managed-prefix-dependency-installation"
RECORDS = "dependency-installs"
RESERVE = 1024**3
STOP_GRACE = 60
RELEASE_WAIT = 120  # Child (cmd.exe) of the inherited VC record release (design: inherited VC record 4).
DEBUGLOG_ARGUMENT = re.compile(r"/debuglogC:\\windows\\temp\\droiddeck-setup-depinstall-[0-9a-f]{32}\.log")
DEBUGLOG_STATE = re.compile(r"requested|collected|absent|name-taken|failed:[A-Za-z0-9_]{1,64}")
MFC_KINDS = ("absent", "native", "wine-builtin", "wine-placeholder", "other")
GUI_COMMAND = ("runinprefix", "winver.exe")
STATUSES = ("running", "needs-user", "failed", "stopped-before-installer", "cancelled-absent", "partial",
            "incompatible", "installed-unverified", "present-verified")
PHASES = ("planned", "gui-check-spawned", "gui-check-exited", "gui-check-stopped", "gui-check-not-confirmed",
          "installer-staged", "installer-spawned", "installer-exited", "stop-observed", "post-inspected")
PRE_INSTALLER = frozenset(("planned", "gui-check-spawned", "gui-check-exited", "gui-check-stopped", "gui-check-not-confirmed",
                           "installer-staged"))
SERVICE_IMAGE = r"c:\program files (x86)\softdenchi\ucmansvc.exe"
PROXY_IMAGE = r"c:\program files (x86)\softdenchi\sdproxy.exe"
SERVICES_IMAGE = r"c:\windows\system32\services.exe"
PROXY_STOP_WAIT = 30
# After each SIGTERM: wait this long for the signaled SdProxy to exit, then up to this long
# for the prefix view to be fully readable and explained again before the next send.
SIGNAL_EXIT_WAIT = 5
SIGNAL_SETTLE_WAIT = 5
SIGNAL_SETTLE_INTERVAL = 0.25
MAX_REPORTED_PIDS = 16
INSTALLER_OBSERVATION_INTERVAL = 0.5
# The installer window needs the operator's attention; ask "wait again?" only after this long,
# so the SdProxy attribution keeps observing while the operator works in that window.
INSTALLER_QUIET_WAIT = 600
INSTALLER_MODES = ("interactive", "silent")
# The operator's license decision in a silent run is the one-pass confirmation itself.
SILENT_LICENSE_CONSENT = "one-pass-confirmation"
POST_STATUS = {"present-verified": "present-verified", "present-unverified": "installed-unverified", "partial": "partial",
               "incompatible": "incompatible", "absent": "cancelled-absent", "uninspected": "needs-user"}


@dataclass(frozen=True)
class StopScope:
    """What explains processes of one prefix beyond the fixed Wine and SoftDenchi images.

    ``xalia_images``: DOS forms of the selected tool's xalia.exe. ``installer_proxies``:
    (pid, start) of SdProxy observed as descendants of this tool's installer process.
    """
    xalia_images: frozenset = frozenset()
    installer_proxies: frozenset = frozenset()


NO_SCOPE = StopScope()
MAX_INSTALLER_PROXIES = 64


def classify_process(process, scope=NO_SCOPE):
    image = process["image"]
    directory, name = ntpath.split(image)
    if image == PROXY_IMAGE:
        return "softdenchi-proxy"
    if image == SERVICE_IMAGE:
        return "softdenchi-service"
    if directory in SYSTEM_DIRECTORIES and name in WINE_INFRASTRUCTURE:
        return "wine-infrastructure"
    if image.startswith("\\") and not image.startswith("\\\\") and name == "wineserver":
        return "wineserver"
    if image in scope.xalia_images:
        return "proton-xalia"
    return "other"


def summarize_lingering(inventory, scope=NO_SCOPE):
    """Exportable view: identity, parent, role and image basename/place only."""
    processes = [{"pid": p["pid"], "started": p["started"], "parent": p["parent"], "role": classify_process(p, scope),
                  "prefix_consistent": p["prefix_consistent"], "executable_id_known": p["executable_id"] is not None,
                  **describe_image(p["image"])} for p in inventory["processes"]]
    roles = {}
    for item in processes:
        roles[item["role"]] = roles.get(item["role"], 0) + 1
    return {"processes": processes, "roles": roles, "unreadable_count": inventory["unreadable_count"],
            "unreadable_pids": list(inventory.get("unreadable_pids", [])), "scope": inventory["scope"],
            "device_namespace_verified": False}


def proxy_stop_origins(first, second, scope=NO_SCOPE):
    """Each stoppable SdProxy with its origin: ``ucmansvc`` or ``installer-run``.

    Two identical consecutive inventories are required. Any unreadable or
    unclassified process of this prefix refuses the stop instead of guessing.
    A chain must reach UCManSvc under services.exe; or, when its first SdProxy has no
    parent left in the view, that SdProxy must have been observed as a descendant of
    this tool's installer process while the installer ran (``scope.installer_proxies``).
    Every chain must share the executable identity of this prefix's services.exe.
    """
    require(first["processes"] == second["processes"], "process inventory unstable")
    require(first["unreadable_count"] == 0 and second["unreadable_count"] == 0, "unreadable process in prefix view")
    processes = second["processes"]
    by_pid = {p["pid"]: p for p in processes}
    _view_is_explained(second, scope)
    proxies = [p for p in processes if classify_process(p, scope) == "softdenchi-proxy"]
    require(proxies, "no SdProxy remaining")
    services_images = [p for p in processes if p["image"] == SERVICES_IMAGE]
    origins = {}
    for proxy in proxies:
        cursor, seen, chain = proxy, set(), []
        while classify_process(cursor, scope) == "softdenchi-proxy":
            require(cursor["pid"] not in seen, "proxy origin not confirmed")
            seen.add(cursor["pid"])
            chain.append(cursor)
            parent = by_pid.get(cursor["parent"])
            if parent is None:
                break
            require(parent["started"] <= cursor["started"], "proxy origin not confirmed")
            cursor = parent
        if classify_process(cursor, scope) == "softdenchi-proxy":
            # Its starter is gone from the view: only a SdProxy attributed to this installer run is explained.
            require((cursor["pid"], cursor["started"]) in scope.installer_proxies, "proxy origin not confirmed")
            require(len(services_images) == 1, "service origin not confirmed")
            chain.append(services_images[0])
            origin = "installer-run"
        else:
            require(classify_process(cursor, scope) == "softdenchi-service", "proxy origin not confirmed")
            services = by_pid.get(cursor["parent"])
            require(services is not None and services["started"] <= cursor["started"] and services["image"] == SERVICES_IMAGE,
                    "service origin not confirmed")
            chain += [cursor, services]
            origin = "ucmansvc"
        # The Windows processes of one prefix share the loader; an unreadable or different
        # executable identity is not explained by this tree.
        identities = {item["executable_id"] for item in chain}
        require(None not in identities and len(identities) == 1, "executable identity not confirmed")
        origins[(proxy["pid"], proxy["started"])] = origin
    return dict(sorted(origins.items(), key=lambda item: item[0][1]))


def proxy_stop_targets(first, second, scope=NO_SCOPE):
    return list(proxy_stop_origins(first, second, scope))


def count_origins(origins):
    counts = {}
    for origin in origins.values():
        counts[origin] = counts.get(origin, 0) + 1
    return counts


def _view_is_explained(inventory, scope=NO_SCOPE):
    """Nothing unreadable, unclassified or with a conflicting prefix environment."""
    require(inventory["unreadable_count"] == 0, "unreadable process in prefix view")
    processes = inventory["processes"]
    require(all(p["prefix_consistent"] for p in processes), "conflicting prefix environment")
    require(all(classify_process(p, scope) != "other" for p in processes), "unclassified process in prefix view")
    # The selected tool's xalia.exe is explained only as a child of explorer.exe in this view.
    by_pid = {p["pid"]: p for p in processes}
    for process in processes:
        if classify_process(process, scope) == "proton-xalia":
            parent = by_pid.get(process["parent"])
            require(parent is not None and parent["started"] <= process["started"] and
                    classify_process(parent, scope) == "wine-infrastructure" and
                    ntpath.basename(parent["image"]) == "explorer.exe", "unclassified process in prefix view")


def _await_exit(descriptor, timeout):
    """Wait until the pinned process has exited (its pidfd turns readable) or the timeout passes."""
    try:
        poller = select.poll()
        poller.register(descriptor, select.POLLIN)
        poller.poll(int(timeout * 1000))
    except (OSError, ValueError):
        pass  # The settle loop below still decides from fresh views.


def signal_proxies(compatdata, targets, proc_root, sender=None, log=None, scope=NO_SCOPE, detail=None):
    """Pin the confirmed batch with pidfds, revalidate everything, then send SIGTERM one by one.

    After pinning, two fresh inventories must yield exactly the confirmed batch under
    the full stop conditions. After each send the signaled SdProxy is given time to
    exit, and before the next send a fresh view must be fully readable and explained:
    nothing unreadable, unclassified, with a conflicting prefix, or a SdProxy outside
    the batch (a view is read before every later send, even when the previous target was
    already gone). A view that is not yet so is read again for a bounded time only while it
    merely shrinks (every readable process is in the confirmed view with the same image,
    prefix consistency and executable identity, and every unreadable PID was in it; the
    working hypothesis is that an exiting process is briefly unreadable); anything new or
    changed, or no
    qualifying view in time, aborts and the unreadable PIDs of the last view go to
    ``detail`` with the abort kind (``timeout`` or ``not-shrinking``), the number of reads
    and the PIDs that were not in the confirmed view. Each later log entry carries its reads
    and the unreadable PIDs seen while settling. A pinned target that has already
    exited is recorded as gone. ``log`` is filled per target as it happens, so a partial
    result survives an exception. ``sender`` replaces the kernel call in tests;
    production always uses pidfds.
    """
    log = [] if log is None else log
    detail = {} if detail is None else detail
    # Python's pidfd calls answer ENOSYS without proot; glibc's are tried then (preparation_common).
    require(sender is not None or (callable(getattr(os, "pidfd_open", None)) and
                                   callable(getattr(signal, "pidfd_send_signal", None))), "pidfd API unavailable")
    batch = sorted(targets, key=lambda key: key[1])
    descriptors = {}

    def revalidate(current, key):
        _view_is_explained(current, scope)
        by_key = {(p["pid"], p["started"]): p for p in current["processes"]}
        proxies = {k for k, p in by_key.items() if classify_process(p, scope) == "softdenchi-proxy"}
        require(proxies <= set(batch), "new SdProxy appeared")
        if key not in by_key:
            return None
        # Only the parent may change (re-parenting after the parent exited); the
        # image, prefix consistency and executable identity must be as confirmed.
        now, then = by_key[key], confirmed[key]
        require(now["image"] == then["image"] == PROXY_IMAGE and now["prefix_consistent"] and
                now["executable_id"] is not None and now["executable_id"] == then["executable_id"],
                "target changed before signal")
        return now

    try:
        if sender is None:
            for key in batch:
                descriptors[key] = pidfd_open(key[0])
        first, second = inventory_processes(compatdata, proc_root), inventory_processes(compatdata, proc_root)
        require(proxy_stop_targets(first, second, scope) == batch, "stop candidates changed")
        confirmed = {(p["pid"], p["started"]): p for p in second["processes"] if (p["pid"], p["started"]) in batch}
        confirmed_view = {(p["pid"], p["started"]): p for p in second["processes"]}
        confirmed_pids = {p["pid"] for p in second["processes"]}

        def changed(p):
            # A confirmed process may only lose its parent; any other change counts as new.
            then = confirmed_view.get((p["pid"], p["started"]))
            return then is None or any(p[name] != then[name] for name in ("image", "prefix_consistent", "executable_id"))
        last_sent = None
        for index, key in enumerate(batch):
            if index:
                # Every later send is preceded by a fresh view, also when nothing was sent yet.
                if last_sent is not None and sender is None:
                    _await_exit(descriptors[last_sent], SIGNAL_EXIT_WAIT)
                deadline, reads = time.monotonic() + SIGNAL_SETTLE_WAIT, 0
                unreadable_seen = set()
                while True:
                    current = inventory_processes(compatdata, proc_root)
                    reads += 1
                    unreadable_seen.update(current["unreadable_pids"])
                    # The view may only shrink: every readable process and every unreadable PID was in
                    # the confirmed view, unchanged. Anything new or changed aborts at once, even when the
                    # view would otherwise pass (a restarted service, another launch).
                    new_pids = sorted({p["pid"] for p in current["processes"] if changed(p)} |
                                      (set(current["unreadable_pids"]) - confirmed_pids))
                    settling = current["unreadable_count"] == len(current["unreadable_pids"]) and not new_pids
                    try:
                        present = revalidate(current, key)
                        require(settling, "new or changed process in prefix view")
                        break
                    except Invalid:
                        if not settling or time.monotonic() >= deadline:
                            detail["revalidation"] = {
                                "result": "timeout" if settling else "not-shrinking", "reads": reads,
                                "target": {"pid": key[0], "started": key[1]},
                                "new_pids": new_pids[:MAX_REPORTED_PIDS],
                                "unreadable_count": current["unreadable_count"],
                                "processes": len(current["processes"])}
                            if current["unreadable_pids"]:
                                detail["unreadable_pids"] = list(current["unreadable_pids"])
                            raise
                        time.sleep(SIGNAL_SETTLE_INTERVAL)
                revalidated = {"reads": reads, "unreadable_seen": sorted(unreadable_seen)[:MAX_REPORTED_PIDS]}
                if present is None:
                    log.append({"pid": key[0], "started": key[1], "result": "gone-before-signal", **revalidated})
                    continue
            else:
                revalidated = {}
            try:
                if sender is None:
                    pidfd_send_signal(descriptors[key], signal.SIGTERM)
                else:
                    sender(key)
            except ProcessLookupError:
                log.append({"pid": key[0], "started": key[1], "result": "gone-before-signal", **revalidated})
                continue
            log.append({"pid": key[0], "started": key[1], "result": "sigterm-sent", **revalidated})
            last_sent = key
    finally:
        for descriptor in descriptors.values():
            os.close(descriptor)
    return sum(item["result"] == "sigterm-sent" for item in log)


def validate_dependency_config(value):
    fields(value, ("handler", "recipe_revision", "asset"))
    require(value["handler"] == HANDLER, "only the SoftDenchi interactive handler is supported")
    require(type(value["recipe_revision"]) is int and value["recipe_revision"] >= 1, "invalid recipe revision")
    validate_manifest({"schema_version": 1, "assets": [value["asset"]]})
    return value


def _install_id(value):
    require(type(value) is str and value.startswith("depinstall-") and len(value) == 43 and
            all(c in "0123456789abcdef" for c in value[11:]), "invalid installation ID")
    return value


def validate_install_record(record):
    fields(record, ("schema_version", "tool_version", "scope", "install_id", "created_ns", "trial_id", "recheck_id", "app_id",
                    "handler", "recipe_revision", "recipe_digest", "asset_sha256", "input_digest", "previous_install_id",
                    "phase", "status", "gui_check", "installer", "pre_state", "post_state", "runtime_execution_verified",
                    "device_namespace_verified", "preparation_complete"),
           ("post_inspection", "stop_observation", "settings_identity_unchanged", "prefix_allocation", "lingering", "error",
            "license_consent", "inherited_vc_record", "installer_debuglog", "vc_after_install"))
    require(type(record["schema_version"]) is int and record["schema_version"] == 1 and record["scope"] == SCOPE,
            "unsupported installation record")
    require(type(record["tool_version"]) is str and 0 < len(record["tool_version"]) <= 64, "invalid installation version")
    _install_id(record["install_id"])
    require(type(record["created_ns"]) is int and record["created_ns"] > 0, "invalid installation time")
    require(app_id(record["app_id"]) == record["app_id"] and record["handler"] == HANDLER, "invalid installation target")
    require(type(record["recipe_revision"]) is int and record["recipe_revision"] >= 1, "invalid recipe revision")
    require(all(type(record[name]) is str and SHA256.fullmatch(record[name]) for name in
                ("recipe_digest", "asset_sha256", "input_digest")), "invalid installation digests")
    require(record["previous_install_id"] is None or _install_id(record["previous_install_id"]), "invalid previous installation")
    require(record["phase"] in PHASES and record["status"] in STATUSES, "invalid installation state")
    for section in ("gui_check", "installer"):
        fields(record[section], ("status", "unix_exit_status"), ("display_confirmed", "staged_unchanged", "spawned_started",
                                                               "installer_proxies", "mode", "arguments"))
        require(record[section]["unix_exit_status"] is None or type(record[section]["unix_exit_status"]) is int,
                "invalid exit status")
    require("spawned_started" not in record["gui_check"] and
            ("spawned_started" not in record["installer"] or
             type(record["installer"]["spawned_started"]) is int and record["installer"]["spawned_started"] >= 0),
            "invalid installer start time")
    attributed = record["installer"].get("installer_proxies")
    require("installer_proxies" not in record["gui_check"] and
            (attributed is None or "spawned_started" in record["installer"] and type(attributed) is list and
             0 < len(attributed) <= MAX_INSTALLER_PROXIES and
             all(type(item) is list and len(item) == 2 and all(type(v) is int and v >= 0 for v in item) for item in attributed) and
             len({tuple(item) for item in attributed}) == len(attributed)), "invalid installer SdProxy attribution")
    require("mode" not in record["gui_check"] and "arguments" not in record["gui_check"], "invalid GUI check record")
    mode = record["installer"].get("mode", "interactive")
    arguments = record["installer"].get("arguments", [])
    require(mode in INSTALLER_MODES and type(arguments) is list and len(arguments) <= 8 and
            all(type(a) is str and 0 < len(a) <= 64 for a in arguments) and (mode == "silent") == bool(arguments),
            "invalid installer mode")
    # A silent run never shows or confirms a window; the GUI check is recorded as not applicable, not as confirmed.
    require((mode == "silent") == (record["gui_check"]["status"] == "not-applicable") and
            (mode != "silent" or "display_confirmed" not in record["gui_check"]) and
            (mode == "silent") == (record.get("license_consent") == SILENT_LICENSE_CONSENT) and
            ("license_consent" not in record or record["license_consent"] == SILENT_LICENSE_CONSENT),
            "invalid silent installation record")
    require(record["pre_state"] in ("absent",) and record["post_state"] in (None, "uninspected", "absent", "partial", "incompatible",
            "present-unverified", "present-verified"), "invalid dependency state")
    require(all(record[name] is False for name in ("runtime_execution_verified", "device_namespace_verified",
                                                   "preparation_complete")), "installation cannot grant full readiness")
    if "inherited_vc_record" in record:
        from preparation_vc_record import validate_record as validate_vc_record
        validate_vc_record(record["inherited_vc_record"])
    if "installer_debuglog" in record:
        debuglog = record["installer_debuglog"]
        fields(debuglog, ("argument", "state"), ("bytes", "sha256"))
        require(type(debuglog["argument"]) is str and DEBUGLOG_ARGUMENT.fullmatch(debuglog["argument"]) and
                type(debuglog["state"]) is str and DEBUGLOG_STATE.fullmatch(debuglog["state"]) and
                (debuglog.get("bytes") is None or type(debuglog["bytes"]) is int and debuglog["bytes"] >= 0) and
                (debuglog.get("sha256") is None or type(debuglog["sha256"]) is str and SHA256.fullmatch(debuglog["sha256"])),
                "invalid installer debug log record")
    if "vc_after_install" in record:
        after = record["vc_after_install"]
        fields(after, ("mfc140", "runtime_versions"), ("error_class",))
        require(type(after["mfc140"]) is dict and set(after["mfc140"]) <= {"syswow64", "system32"} and
                all(kind in MFC_KINDS for kind in after["mfc140"].values()) and type(after["runtime_versions"]) is dict and
                all(type(v) is str and len(v) <= 40 for v in after["runtime_versions"].values()), "invalid VC after install")
    return record


def _tool_directory(recheck):
    return safe_path(recheck.target.steam / "compatibilitytools.d" / recheck.customization.directory)


def _capacity(needs):
    """Group required bytes by filesystem; unknown growth beyond the reserve is reported, not estimated."""
    groups = {}
    for path, need in needs:
        nearest = safe_path(path)
        while not nearest.exists():
            nearest = nearest.parent
        safe_path(nearest)
        info, fs = nearest.stat(), os.statvfs(nearest)
        available = fs.f_bavail * (fs.f_frsize or fs.f_bsize)
        entry = groups.setdefault(info.st_dev, {"available_bytes": available, "required_bytes": 0})
        entry["required_bytes"] += need
    sufficient = all(entry["available_bytes"] >= entry["required_bytes"] for entry in groups.values())
    return {"sufficient": sufficient, "filesystems": sorted(groups.values(), key=lambda item: item["required_bytes"]),
            "reserve_bytes": RESERVE, "growth_upper_bound_known": False}


def capacity_needs(base, spec, home, installer_log=False):
    """Bytes the installation needs per path: the private cache, the work input copy and the prefix reserve.

    With the diagnostic installer log, the log budget is added to the private work folder.
    """
    from preparation_installer_log import LOG_BUDGET
    inputs_root = safe_path(base.work.parent / "inputs", safe_path(home))
    size = spec["expected_size"]
    needs = ((base.store_root, size), (inputs_root, size), (base.compatdata, RESERVE))
    return needs + ((base.work.parent, LOG_BUDGET),) if installer_log else needs


def _installations(store_root, key):
    """Valid records of this registration (oldest first) and the count of unreadable records."""
    with PrivateStore(store_root) as store:
        listed = store.inventory()["dependency_installs"]
    invalid = sum(item.get("status") == "invalid" for item in listed)
    items = [item for item in listed if item.get("status") != "invalid" and item.get("app_id") == key]
    return sorted(items, key=lambda item: item["created_ns"]), invalid


def _vc_final_stop(store_root, trial_id):
    """A release stop of this initialization that running again cannot clear (Fable L4), or None."""
    return vc_latest(store_root, trial_id)[1]


def vc_latest(store_root, trial_id):
    """(the newest evaluated release of this initialization or None, its final stop reason or None)."""
    from preparation_vc_record import final_stop
    history = []
    with PrivateStore(store_root) as store:
        for item in store.inventory()["dependency_installs"]:
            if item.get("status") == "invalid" or item.get("trial_id") != trial_id:
                continue
            full, _ = store.read_record(RECORDS, item["install_id"] + ".json")
            validate_install_record(full)
            history.append(full)
    history.sort(key=lambda record: record["created_ns"])
    evaluated = [record["inherited_vc_record"] for record in history
                 if record.get("inherited_vc_record", {}).get("state") not in (None, "not-evaluated")]
    latest = {name: evaluated[-1].get(name) for name in ("state", "reason", "retryable")} if evaluated else None
    return latest, final_stop(history)


def retry_blockers(latest, invalid):
    """A new attempt follows only a cancelled, pre-installer or interrupted record (design section 7)."""
    if invalid:
        return ["invalid-installation-record-present"]
    if latest is None or latest["status"] in ("cancelled-absent", "stopped-before-installer"):
        return []
    if latest["phase"] in PRE_INSTALLER or latest["status"] in ("running", "needs-user"):
        return []
    return ["previous-installation-" + latest["status"] + "-review-required"]


@dataclass(frozen=True)
class InstallPlan:
    digest: str
    recheck: object = field(repr=False)
    recheck_id: str
    recheck_sha256: str
    recipe: dict = field(repr=False)
    spec: dict = field(repr=False)
    asset_root: object = field(repr=False)
    measured: dict = field(repr=False)
    pre_state: dict = field(repr=False)
    previous: object = field(repr=False)
    inputs_root: object = field(repr=False)
    capacity: dict = field(repr=False)
    blockers: tuple
    installer_mode: str = "interactive"
    installer_arguments: tuple = ()
    installer_log: bool = False  # Diagnostic mode of the bundle (design: installer log).
    home: object = field(default=None, repr=False)  # The Linux home, for the private log folder.

    def summary(self):
        p = self.recheck
        silent = self.installer_mode == "silent"
        return {"scope": SCOPE, "input_digest": self.digest, "trial_id": p.record["trial_id"], "recheck_id": self.recheck_id,
                "app_id": p.record["app_id"], "prefix": str(p.compatdata), "handler": HANDLER,
                "recipe_revision": self.recipe["revision"], "asset": {"filename": self.spec["filename"],
                "sha256": self.measured["sha256"] if self.measured else None, "size": self.measured["size"] if self.measured else None},
                "pre_state": self.pre_state["state"], "pre_groups": self.pre_state["groups"],
                "previous_installation": self.previous, "capacity": self.capacity,
                "installer_mode": self.installer_mode, "installer_log": self.installer_log,
                "steps": [*([] if silent else [{"step": "gui-check", "command": list(GUI_COMMAND)}]),
                          {"step": "release-inherited-vc-record", "conditional": True,
                           "command": ["runinprefix", "cmd.exe", "/d", "/c", "<reg.exe delete of the inherited VC++ 14.51 record>"]},
                          {"step": "original-bootstrap", "command": ["runinprefix", "<private copy of " + self.spec["filename"] + ">"],
                           "arguments": list(self.installer_arguments), "silent_arguments_inferred": False,
                           "silent_arguments_source": "pinned-installshield-basic-msi" if silent else None, "msi_only_bypass": False},
                          {"step": "offline-postconditions", "wine_started": False}],
                "license_decision": SILENT_LICENSE_CONSENT if silent else "operator-in-installer-window",
                "authentication_performed": False,
                "network_blocked": False, "forced_termination": False, "blockers": list(self.blockers),
                "execution_authorized": False, "device_namespace_verified": False, "preparation_complete": False, "writes": []}


def plan_dependency_install(**kwargs):
    """Read-only plan. Blockers are reported, never cleared by later steps.

    A failure carries the name of the check that stopped it (``preparation_check``).
    """
    progress = ["dependency-config"]
    try:
        return _plan_dependency_install(progress, **kwargs)
    except (OSError, ValueError, TypeError, KeyError) as error:
        if not hasattr(error, "preparation_check"):
            error.preparation_check = progress[-1]
        raise


def _plan_dependency_install(progress, *, record, record_sha256, config, directory, renderer, source, games, steam, settings,
                             home, environment, runtime_root, recipe=None, installer_mode="interactive", silent_launch=None,
                             inventory=None):
    from preparation_installer_log import enabled as installer_log_enabled
    recipe = softdenchi_recipe() if recipe is None else validate_recipe(recipe)
    require(installer_mode in INSTALLER_MODES, "invalid installer mode")
    arguments = tuple(silent_arguments(recipe, silent_launch)) if installer_mode == "silent" else ()
    installer_log = installer_log_enabled(config)
    dependency = validate_dependency_config(config.get("dependency_installation"))
    require(dependency["recipe_revision"] == recipe["revision"], "configured recipe revision differs")
    progress.append("managed-recheck-plan")
    base = plan_recheck(record=record, record_sha256=record_sha256, config=config, directory=directory, renderer=renderer,
                        source=source, games=games, steam=steam, settings=settings, home=home, environment=environment,
                        runtime_root=runtime_root, inventory=inventory)
    progress.append("recheck-evidence")
    # A registered-game prefix carries its own initialization evidence (initialized-unverified,
    # exit 0, unchanged settings), revalidated by the managed plan above.
    recheck_id, recheck_sha256 = record["trial_id"], record_sha256
    progress.append("asset-inspection")
    spec = dependency["asset"]
    directory = safe_path(directory)
    report = inspect_assets_from_folder({"schema_version": 1, "assets": [spec]}, directory)[0]
    blockers = ["asset:" + reason for reason in report["blockers"]]
    try:
        binding = bind_asset(recipe, spec, report["measured"])
    except Invalid:
        binding = None
        blockers.append("asset-not-recipe-bootstrap")
    progress.append("dependency-state")
    pre = inspect_dependency_state(base.compatdata, recipe)
    if pre["state"] != "absent":
        blockers.append("dependency-state-" + pre["state"] + "-preserve-and-inspect")
    # Design: Proton update 4.4. A game prefix still linked into another slot is not run with this Proton.
    progress.append("prefix-layout")
    from preparation_prefix_dll import require_own_layout
    try:
        require_own_layout(base.compatdata, base.inventory, _tool_directory(base))
    except (OSError, Invalid):
        blockers.append("prefix-layout-not-this-proton")
    progress.append("installation-history")
    previous, invalid = _installations(base.store_root, record["app_id"])
    latest = previous[-1] if previous else None
    blockers.extend(retry_blockers(latest, invalid))
    progress.append("inherited-vc-record")
    stop = _vc_final_stop(base.store_root, record["trial_id"])
    if stop is not None:
        blockers.append("inherited-vc-record-" + stop.split(":", 1)[0])
    progress.append("capacity")
    home = safe_path(home)
    inputs_root = safe_path(base.work.parent / "inputs", home)
    capacity = _capacity(capacity_needs(base, spec, home, installer_log))
    if not capacity["sufficient"]:
        blockers.append("insufficient-capacity")
    signature = {"version": VERSION, "scope": SCOPE, "recheck_plan": base.digest, "recheck": recheck_sha256,
                 "recipe": recipe_digest(recipe), "binding": binding, "spec": digest_json(spec), "measured": report["measured"],
                 # The history is shown, not pinned: this session's own record must not invalidate its plan.
                 "pre_state": digest_json(pre), "inputs": str(inputs_root),
                 "capacity_sufficient": capacity["sufficient"], "blockers": sorted(blockers),
                 "installer_mode": installer_mode, "installer_arguments": list(arguments),
                 # Recorded behaviour of 0.32.0: release the inherited VC record before the installer.
                 "inherited_vc_record": "release-v1"}
    if installer_log:
        signature["installer_log"] = True
        signature["installer_debuglog"] = True
    return InstallPlan(digest_json(signature), base, recheck_id, recheck_sha256, recipe, spec, directory, report["measured"],
                       pre, latest, inputs_root, capacity, tuple(sorted(blockers)), installer_mode, arguments, installer_log, home)


class DependencyInstallSession:
    def __init__(self, plan, store, refresh, confirmation, stop_check):
        require(isinstance(plan, InstallPlan), "trusted dependency installation plan required")
        self.plan, self.store, self.refresh, self.confirmation, self.stop = plan, store, refresh, confirmation, stop_check
        # Reuse the managed recheck guard: trial history, payload/FEX tree, runtime,
        # target, prefix version, settings identity and private paths.
        self.base_guard = RecheckSession(plan.recheck, store, stop_check)
        self.process, self.hash, self.staged = None, None, None
        self.log, self.log_record = None, None  # Diagnostic installer log (design: installer log).
        p = plan.recheck
        self.record = {"schema_version": 1, "tool_version": VERSION, "scope": SCOPE,
                       "install_id": "depinstall-" + secrets.token_hex(16), "created_ns": time.time_ns(),
                       "trial_id": p.record["trial_id"], "recheck_id": plan.recheck_id, "app_id": p.record["app_id"],
                       "handler": HANDLER, "recipe_revision": plan.recipe["revision"], "recipe_digest": recipe_digest(plan.recipe),
                       "asset_sha256": plan.recipe["bootstrap"]["sha256"], "input_digest": plan.digest,
                       "previous_install_id": plan.previous and plan.previous["install_id"], "phase": "planned",
                       "status": "running", "gui_check": {"status": "not-started", "unix_exit_status": None},
                       "installer": {"status": "not-started", "unix_exit_status": None}, "pre_state": plan.pre_state["state"],
                       "post_state": None, "runtime_execution_verified": False, "device_namespace_verified": False,
                       "preparation_complete": False}
        self.record["inherited_vc_record"] = {"state": "not-evaluated"}
        self.release_stopped = None  # The reason when the release before the installer stopped (design: inherited VC record).
        if plan.installer_mode == "silent":
            self.record["gui_check"] = {"status": "not-applicable", "unix_exit_status": None}
            self.record["installer"].update(mode="silent", arguments=list(plan.installer_arguments))
            self.record["license_consent"] = SILENT_LICENSE_CONSENT

    def _save(self):
        validate_install_record(self.record)
        self.hash = self.store.write_record(RECORDS, self.record["install_id"] + ".json", self.record, expected_hash=self.hash)
        return dict(self.record)

    def _guard(self):
        self.base_guard._guard()
        require(self.store.read_record(self.plan.recheck.records, self.plan.recheck_id + ".json")[1] == self.plan.recheck_sha256,
                "managed recheck evidence changed")

    def _fail(self, check, error):
        self.record.update(status="failed", error={"check": check, "error_class": type(error).__name__,
                                                   "errno": getattr(error, "errno", None)})
        return self._save()

    def _launch(self):
        p = self.plan.recheck
        # Checked again right before every Wine start, winver included (design: Proton update 4.4).
        from preparation_prefix_dll import require_own_layout
        require_own_layout(p.compatdata, p.inventory, _tool_directory(p))
        entries = {**p.inventory.entries, **p.customization.overlays}
        hashes = {name: entries[name]["sha256"] if name in entries else None for name in ("proton", "version", "user_settings.py")}
        return plan_launch(tool=_tool_directory(p),
            steam=p.target.steam, registration_id=p.record["app_id"], install=p.target.exe.parent, work=p.work, home=p.private_home,
            runtime_environment=p.runtime.environment, expected_hashes=hashes, payload_inventory=p.inventory,
            payload_overlays=p.customization.overlays, target_pin=p.target, runtime_plan=p.runtime, operation="probe",
            prefix_version_sha256=p.prefix_version, trial_recheck_id=p.record["trial_id"])

    def _clear(self):
        require(isinstance(self.stop, ProcessStopCheck) and self.stop.compatdata == self.plan.recheck.compatdata,
                "matching process observation required")
        require(self.stop.check()["clear_in_view"], "target process view not clear")

    def _spawn(self, launch, tail, log=None):
        """``log``: the diagnostic log's write end; only then are Wine's err/msi-warn channels on."""
        require_no_bytecode_cache(launch)
        from preparation_installer_log import launch_environment
        environment = launch.environment if log is None else launch_environment(launch.environment)
        return subprocess.Popen((launch.argv[0], *tail), cwd=self.plan.recheck.work, env=environment, shell=False,
                                close_fds=True, start_new_session=True, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL if log is None else log)

    def start_gui_check(self):
        require(self.plan.installer_mode == "interactive", "GUI check belongs to the interactive installer")
        require(self.hash is None and self.process is None and self.confirmation == self.plan.digest,
                "exact unused confirmation required")
        require(not self.plan.blockers, "dependency installation blocked")
        require(self.refresh().digest == self.plan.digest, "dependency installation plan changed")
        self._guard()
        self._clear()
        launch = self._launch()
        self.record.update(phase="gui-check-spawned")
        self.record["gui_check"]["status"] = "running"
        self._save()
        try:
            self._guard()
            self._clear()
            self.process = self._spawn(launch, GUI_COMMAND)
        except (OSError, ValueError, TypeError, KeyError) as error:
            self._fail("gui-check-spawn", error)
            raise
        return self

    def _vc_after_install(self):
        """Read-only, after the installer (Fable M6): mfc140.dll and the Runtimes versions now."""
        import preparation_vc_record as vc
        try:
            scan = vc.scan_file(self.plan.recheck.compatdata / "pfx/system.reg")
            versions = {ident: entry["values"]["Version"][1] for ident, entry in scan["keys"].items()
                        if "Version" in entry["values"] and entry["values"]["Version"][0] == "sz"
                        and len(entry["values"]["Version"][1]) <= 40}
            return {"mfc140": vc.mfc140(self.plan.recheck.compatdata), "runtime_versions": versions}
        except (OSError, Invalid, ValueError, UnicodeError, TypeError, KeyError) as error:
            return {"mfc140": {}, "runtime_versions": {}, "error_class": type(error).__name__}

    def _settings_unchanged(self):
        from preparation_recheck import _settings
        p = self.plan.recheck
        return _settings(p.target.steam, p.settings) == self.base_guard.settings_identity

    def _observe_installer_tree(self):
        """While the installer runs, remember SdProxy whose ancestry reaches the spawned installer process.

        Only these may later be stopped after their starter has exited. Observation gaps
        leave a SdProxy unattributed, which refuses rather than widens the stop.
        """
        started = self.record["installer"].get("spawned_started")
        if started is None or self.process is None:
            return
        try:
            parents = process_parents(self.stop.proc_root)
            view = inventory_processes(self.plan.recheck.compatdata, self.stop.proc_root)
        except (OSError, ValueError):
            return
        known = {tuple(item) for item in self.record["installer"].get("installer_proxies", [])}
        root = (self.process.pid, started)
        found = {(p["pid"], p["started"]) for p in view["processes"] if classify_process(p) == "softdenchi-proxy" and
                 descends_from(parents, (p["pid"], p["started"]), root)}
        if found - known and len(known | found) <= MAX_INSTALLER_PROXIES:
            self.record["installer"]["installer_proxies"] = sorted([list(key) for key in known | found],
                                                                   key=lambda key: (key[1], key[0]))
            self._save()

    def _wait_child(self, section, timeout):
        require(type(timeout) is int and 1 <= timeout <= 120 and self.process is not None, "bounded wait required")
        deadline = time.monotonic() + timeout
        while True:
            if section == "installer":
                self._observe_installer_tree()
            code = self.process.poll()
            if code is not None:
                break
            if time.monotonic() >= deadline:
                self.record[section]["status"] = "waiting"
                self.record["status"] = "needs-user"
                self._save()
                return False
            time.sleep(min(INSTALLER_OBSERVATION_INTERVAL, max(0, deadline - time.monotonic())))
        self.record[section].update(status="exited", unix_exit_status=code)
        self.record.update(phase="gui-check-exited" if section == "gui_check" else "installer-exited", status="running")
        self._save()
        observation = self.stop.check()
        deadline = time.monotonic() + STOP_GRACE
        while not observation["clear_in_view"] and time.monotonic() < deadline:
            time.sleep(min(0.5, max(0, deadline - time.monotonic())))
            observation = self.stop.check()
        self.record["stop_observation"] = observation
        self.record["settings_identity_unchanged"] = self._settings_unchanged()
        if not observation["clear_in_view"]:
            self.record[section]["status"] = "exited-processes-remain"
            self.record["status"] = "needs-user"
            try:
                self.record["lingering"] = {"section": section, "observed": self.lingering()}
            except (OSError, ValueError) as error:
                self.record["lingering"] = {"section": section, "observed": describe_error(error, "process-inventory")}
            self._save()
            return False
        self.process = None
        return True

    def stop_scope(self):
        return StopScope(xalia_images=xalia_images(_tool_directory(self.plan.recheck)),
                         installer_proxies=frozenset(tuple(item) for item in self.record["installer"].get("installer_proxies", [])))

    def lingering(self):
        return summarize_lingering(inventory_processes(self.plan.recheck.compatdata, self.stop.proc_root), self.stop_scope())

    def preview_proxy_stop(self):
        """Read-only: the targets a confirmed stop would signal (with their origins), or the refusal reason."""
        scope = self.stop_scope()
        first = inventory_processes(self.plan.recheck.compatdata, self.stop.proc_root)
        second = inventory_processes(self.plan.recheck.compatdata, self.stop.proc_root)
        summary = summarize_lingering(second, scope)
        try:
            origins = proxy_stop_origins(first, second, scope)
        except Invalid as error:
            return summary, None, str(error)
        summary["stop_origins"] = count_origins(origins)
        return summary, list(origins), None

    def stop_lingering_proxies(self, sender=None, confirmation="operator-prompt"):
        """Operator-confirmed: SIGTERM only to SdProxy explained by proxy_stop_targets, then post-checks.

        ``confirmation`` records how the operator agreed: at the prompt (recovery.sh 5 or 6), or in the
        one-pass confirmation before the run (recovery.sh 1 or prepare.sh). The targets and conditions are the same.
        """
        require(confirmation in ("operator-prompt", "one-pass-preapproved"), "invalid stop confirmation")
        require(self.record["phase"] == "installer-exited" and self.record["installer"]["status"] == "exited-processes-remain",
                "no lingering installer processes recorded")
        entry = self.record.setdefault("lingering", {"section": "installer"})
        try:
            self._guard()
            compatdata, proc_root = self.plan.recheck.compatdata, self.stop.proc_root
            first, second = inventory_processes(compatdata, proc_root), inventory_processes(compatdata, proc_root)
            scope = self.stop_scope()
            entry["before_stop"] = summarize_lingering(second, scope)
            try:
                origins = proxy_stop_origins(first, second, scope)
            except Invalid as error:
                entry["stop"] = {"result": "refused", "reason": str(error)}
                return self._save()
            targets = list(origins)
            entry["stop"] = {"result": "sending", "planned": len(targets), "origins": count_origins(origins), "signals": [],
                             "signal": "SIGTERM", "forced_kill": False, "confirmation": confirmation}
            self._save()
            try:
                entry["stop"]["sent"] = signal_proxies(compatdata, targets, proc_root, sender, entry["stop"]["signals"], scope,
                                                     entry["stop"])
            except (OSError, ValueError) as error:
                entry["stop"].update(result="aborted", **describe_error(error, "lingering-proxy-signal"))
                return self._save()
            entry["stop"]["result"] = "sigterm-sent"
            self._save()
            observation = self.stop.check()
            deadline = time.monotonic() + PROXY_STOP_WAIT
            while not observation["clear_in_view"] and time.monotonic() < deadline:
                time.sleep(min(0.5, max(0, deadline - time.monotonic())))
                observation = self.stop.check()
            self.record["stop_observation"] = observation
            if not observation["clear_in_view"]:
                entry["stop"]["result"] = "sigterm-sent-processes-remain"
                entry["after_stop"] = self.lingering()
                return self._save()
            self.record["settings_identity_unchanged"] = self._settings_unchanged()
            self.process = None
            self.record.update(phase="stop-observed", status="running")
            self.record["installer"]["status"] = "exited"
            self._save()
        except (OSError, ValueError, TypeError, KeyError) as error:
            return self._fail("lingering-proxy-stop", error)
        return self._post_inspect()

    def wait_gui_check(self, timeout=30):
        require(self.record["phase"] in ("gui-check-spawned", "gui-check-exited"), "GUI check not running")
        try:
            if not self._wait_child("gui_check", timeout):
                return dict(self.record)
            require(self.record["settings_identity_unchanged"], "settings changed during GUI check")
            self._guard()
            self.record.update(phase="gui-check-stopped", status="running")
        except (OSError, ValueError, TypeError, KeyError) as error:
            return self._fail("gui-check-postconditions", error)
        return self._save()

    def confirm_display(self, confirmed):
        require(self.record["phase"] == "gui-check-stopped" and type(confirmed) is bool, "GUI check result not ready")
        self.record["gui_check"]["display_confirmed"] = confirmed
        if not confirmed:
            self.record.update(phase="gui-check-not-confirmed", status="stopped-before-installer")
        return self._save()

    def decline_installer(self):
        require(self.record["phase"] == "gui-check-stopped", "installer step not pending")
        self.record["status"] = "stopped-before-installer"
        return self._save()

    def _stage(self):
        """Copy the verified private cache to a new private input under the bootstrap's distributed name."""
        p, spec = self.plan.recheck, self.plan.spec
        home = p.work.parents[4]
        directory = safe_path(self.plan.inputs_root / self.record["install_id"], home)
        _new_private(directory, home)
        limit = INPUT_LIMITS[spec["format"]]
        target = safe_path(directory / spec["filename"], directory)
        with self.store.directory(("assets", PrivateStore.cache_name(spec))) as cache, \
                PrivateStore._existing(cache, "payload.bin", limit) as source:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as destination:
                info = os.fstat(destination.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "invalid staged input")
                measured = measure_stream(source, limit, spec["format"], destination)
                destination.flush()
                os.fsync(destination.fileno())
        self._check_staged(target, measured)
        return target

    def _measure(self):
        """Metadata-only prefix allocation; an unmeasurable prefix is recorded, never fatal."""
        try:
            value = measure_prefix(self.plan.recheck.compatdata)
            return {key: value[key] for key in ("entries", "regular_files", "symlinks_not_followed",
                                                "logical_file_bytes", "allocated_file_bytes")}
        except (OSError, ValueError) as error:
            return {"status": "uninspected", "error_class": type(error).__name__}

    def _check_staged(self, target, measured=None):
        boot = self.plan.recipe["bootstrap"]
        with regular_open(target, INPUT_LIMITS["pe"]) as stream:
            current = measure_stream(stream, INPUT_LIMITS["pe"], "pe")
        expected = {"sha256": boot["sha256"], "size": boot["size"], "pe_machine": boot["pe_machine"]}
        require(current == expected and (measured is None or measured == expected), "staged input differs from recipe bootstrap")
        return True

    def start_installer(self):
        require(self.plan.installer_mode == "interactive", "interactive plan required")
        require(self.record["phase"] == "gui-check-stopped" and self.record["gui_check"].get("display_confirmed") is True and
                self.process is None and self.record["status"] == "running", "confirmed GUI check required first")
        return self._start_installer(("runinprefix",))

    def start_silent_installer(self):
        """One-pass only: the pinned silent bootstrap launch, after the same checks start_gui_check makes."""
        require(self.plan.installer_mode == "silent" and self.plan.installer_arguments, "silent plan required")
        require(self.hash is None and self.process is None and self.confirmation == self.plan.digest,
                "exact unused confirmation required")
        require(not self.plan.blockers, "dependency installation blocked")
        require(self.refresh().digest == self.plan.digest, "dependency installation plan changed")
        self._guard()
        self._clear()
        return self._start_installer(("runinprefix",))

    def _history(self):
        """Valid installation records of this initialization (same trial_id), oldest first."""
        found = []
        for item in self.store.inventory()["dependency_installs"]:
            if item.get("status") == "invalid" or item.get("trial_id") != self.record["trial_id"] or \
                    item.get("install_id") == self.record["install_id"]:
                continue
            record, _ = self.store.read_record(RECORDS, item["install_id"] + ".json")
            validate_install_record(record)
            found.append(record)
        return sorted(found, key=lambda record: record["created_ns"])

    def _release_stop(self, decision):
        self.record["inherited_vc_record"] = decision
        self.record["status"] = "stopped-before-installer"
        self.release_stopped = decision["reason"]
        try:
            self._save()
        except (OSError, Invalid, ValueError):
            pass  # Still a stop before the installer; an unsaved "releasing" record is resumed next time.
        return decision["reason"]

    def _release_inherited_vc(self):
        """Design: inherited VC record. None to continue with the installer, else the stop reason (saved).

        Reads only, except one Wine run of reg.exe that deletes the inherited values (and keys that
        become empty). Never signals; a timeout only stops waiting. Any error becomes a stop with a
        reason (Fable code review L3), never an escape that skips the stop handling.
        """
        import preparation_vc_record as vc
        try:
            return self._release_inherited_vc_steps(vc)
        except (OSError, Invalid, ValueError, UnicodeError, TypeError, KeyError) as error:
            return self._release_stop({**(self.record.get("inherited_vc_record") or {}),
                                       **vc.failed("registry-unreadable:" + type(error).__name__)})

    def _release_inherited_vc_steps(self, vc):
        p = self.plan.recheck
        registry = p.compatdata / "pfx/system.reg"
        try:
            scan = vc.scan_file(registry)
            mfc = vc.mfc140(p.compatdata)
            history = self._history()
        except (OSError, Invalid, ValueError, UnicodeError, TypeError, KeyError) as error:
            return self._release_stop(vc.failed("registry-unreadable:" + type(error).__name__))
        previous = vc.unfinished(history)
        done = vc.completed(history) if previous is None else None
        if done is not None and vc.verify(done["inherited_vc_record"]["keys"], scan) is None and \
                not scan["uninstall"]["unreadable"] and not scan["uninstall"]["vc14"]:
            # The same VC++ registration checks as a resume (Codex final recheck L2); otherwise the usual decision runs.
            # Already released and still as the release left it: nothing to do (Codex final recheck M).
            item = done["inherited_vc_record"]
            self.record["inherited_vc_record"] = {"state": "absent-after-release", "values": 0, "keys": item["keys"],
                                                  "resumed_from": done["install_id"], **({"version": item["version"]}
                                                                                          if item.get("version") else {})}
            self._save()
            return None
        if previous is not None:
            original = previous["inherited_vc_record"]
            if not original.get("keys"):
                return self._release_stop(vc.failed("investigation-required"))  # Nothing to compare with.
            decision = vc.resume(scan, mfc, original["keys"])
            decision.update(resumed_from=previous["install_id"])
            if "version" in original and original["version"] is not None:
                decision.setdefault("version", original["version"])
            keys = original["keys"]
        else:
            writes = p.tool_writes or {}
            tail_sha256 = (writes.get("droiddeck_redist") or {}).get("registry_tail_sha256")
            from preparation_payload import REDIST_REGISTRY
            shipped = p.inventory.entries.get(REDIST_REGISTRY) or {}
            try:
                template = vc.read_template(_tool_directory(p) / REDIST_REGISTRY, shipped.get("size"), tail_sha256)
            except (OSError, Invalid, ValueError, UnicodeError, TypeError, KeyError) as error:
                template = error
            original = None
            if not vc.touched(history):  # Released before: the values are Wine's because the tool wrote them (L3).
                try:
                    # The template's own values, with or without DroidDeck's tail (design 14).
                    original = vc.read_template_original(_tool_directory(p) / REDIST_REGISTRY, shipped.get("size"),
                                                         shipped.get("sha256"))
                except (OSError, Invalid, ValueError, UnicodeError, TypeError, KeyError) as error:
                    original = error  # A read error or a change while reading may pass (Fable L1, Codex M).
            decision = vc.evaluate(scan, mfc, template, p.record.get("vc_runtime_fingerprint"), tail_sha256,
                                   original=original)
            keys = decision.get("keys")
        if decision["state"] == "failed":
            if previous is not None:
                decision["keys"] = keys  # Keep what a later run needs to continue (design 4, Codex M3).
            return self._release_stop(decision)
        if decision["state"] != "release":
            if previous is not None and decision["state"] == "absent-after-release":
                decision["keys"] = keys  # The plan stays with the record for a later run.
            self.record["inherited_vc_record"] = decision
            self._save()
            return None
        work = decision.pop("keys")
        record = {**decision, "state": "releasing", "keys": keys}
        self.record["inherited_vc_record"] = record
        self._save()
        outcome = self._run_release(work, lambda: vc.same_state(scan, vc.scan_file(registry)))
        record = {**record, **outcome}
        if record.get("reason") is None:
            try:
                after = vc.scan_file(registry)
                reason = vc.verify(keys, after)  # The whole original plan, also after a resume (Codex final M3).
            except (OSError, Invalid, ValueError, UnicodeError, TypeError, KeyError) as error:
                reason = "registry-unreadable:" + type(error).__name__
            if reason is None:
                record.update(state="released")
                record.pop("reason", None)
                record.pop("retryable", None)
                self.record["inherited_vc_record"] = record
                self._save()
                return None
            record.update(vc.failed(reason))
        else:
            record.update(state="failed")
        return self._release_stop(record)

    def _run_release(self, work, unchanged_since_decision):
        """One Wine run of reg.exe; returns exit_code, observation flags and a reason when it stopped."""
        import preparation_vc_record as vc
        result = {"exit_code": None, "wineserver_observed": False, "wineserver_gone_before_read": False}
        output = None
        try:
            if self.plan.installer_log:
                output = self._release_log()
            self._guard()
            self._clear()
            launch = self._launch()
            require_no_bytecode_cache(launch)
            # The last read right before Wine (design 4, Fable code review L2): what was decided on is still there.
            if not unchanged_since_decision():
                return {**result, **vc.failed("changed-before-release")}
            child = subprocess.Popen((launch.argv[0], "runinprefix", *vc.command(work)), cwd=self.plan.recheck.work,
                                     env=launch.environment, shell=False, close_fds=True, start_new_session=True,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL if output is None else output,
                                     stderr=subprocess.DEVNULL if output is None else output)
        except (OSError, Invalid, ValueError, TypeError, KeyError) as error:
            return {**result, **vc.failed("wine-start:" + type(error).__name__)}
        finally:
            if output is not None:
                os.close(output)

        def look():
            try:
                view = inventory_processes(self.plan.recheck.compatdata, self.stop.proc_root)
                if any(classify_process(process) == "wineserver" for process in view["processes"]):
                    result["wineserver_observed"] = True
            except (OSError, ValueError):
                pass

        deadline = time.monotonic() + RELEASE_WAIT
        while child.poll() is None:
            look()
            if time.monotonic() >= deadline:
                return {**result, **vc.failed("wait-timeout")}  # Stop waiting only; nothing is signalled.
            time.sleep(0.25)
        result["exit_code"] = child.returncode
        deadline = time.monotonic() + STOP_GRACE
        try:
            observation = self.stop.check()
            while not observation["clear_in_view"] and time.monotonic() < deadline:
                look()
                time.sleep(0.5)
                observation = self.stop.check()
        except (OSError, ValueError, TypeError, KeyError):
            return {**result, **vc.failed("persistence-unconfirmed")}
        if not observation["clear_in_view"]:
            reason = "persistence-unconfirmed" if observation["unknown_count"] and not observation["active_count"] else "wait-timeout"
            return {**result, **vc.failed(reason)}
        result["wineserver_gone_before_read"] = True
        return result

    def _release_log(self):
        """Diagnostic mode: reg.exe's output into a private folder beside the installer log (Fable L5)."""
        from preparation_installer_log import work_parent
        parent = work_parent(self.plan.home, self.record["app_id"])
        folder = safe_path(parent / "logs" / (self.record["install_id"] + "-release"), safe_path(self.plan.home))
        _new_private(folder, parent)
        return os.open(folder / "release.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)

    def _debuglog_argument(self):
        """Diagnostic mode: InstallShield's own log of its prerequisites (design: inherited VC record 6)."""
        import preparation_vc_record as vc
        name = "droiddeck-setup-" + self.record["install_id"] + ".log"
        argument = "/debuglogC:\\windows\\temp\\" + name
        state = "requested"
        try:
            fd = vc._windows_dir(self.plan.recheck.compatdata, "temp")
            if fd is not None:
                try:
                    if any(entry.name.casefold() == name for entry in os.scandir(fd)):
                        state = "name-taken"
                finally:
                    os.close(fd)
        except (OSError, Invalid, ValueError) as error:
            state = "failed:" + type(error).__name__
        self.record["installer_debuglog"] = {"argument": argument, "state": state}
        return () if state != "requested" else (argument,)

    def collect_debuglog(self):
        """After the installer: copy this run's InstallShield log into the private log folder; never raises."""
        import preparation_vc_record as vc
        entry = self.record.get("installer_debuglog")
        if entry is None or entry["state"] != "requested":
            return
        name = "droiddeck-setup-" + self.record["install_id"] + ".log"
        try:
            from preparation_installer_log import log_folder
            fd = vc._windows_dir(self.plan.recheck.compatdata, "temp")
            if fd is None:
                entry["state"] = "absent"
            else:
                try:
                    names = [item.name for item in os.scandir(fd) if item.name.casefold() == name]
                    if not names:
                        entry["state"] = "absent"
                    else:
                        source = os.open(names[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                        with os.fdopen(source, "rb") as stream:
                            info = os.fstat(stream.fileno())
                            require(stat.S_ISREG(info.st_mode) and info.st_size <= 64 * 1024**2, "invalid debug log")
                            data = stream.read(info.st_size + 1)
                        folder = log_folder(self.plan.home, self.record["app_id"], self.record["install_id"])
                        if not folder.exists():
                            from preparation_installer_log import work_parent
                            _new_private(folder, work_parent(self.plan.home, self.record["app_id"]))
                        target = os.open(folder / "setup-debug.log",
                                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                        with os.fdopen(target, "wb") as out:
                            out.write(data)
                            out.flush()
                            os.fsync(out.fileno())
                        entry.update(state="collected", bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                finally:
                    os.close(fd)
        except (OSError, Invalid, ValueError) as error:
            entry["state"] = "failed:" + type(error).__name__
        try:
            self._save()
        except (OSError, Invalid, ValueError):
            pass

    def _start_installer(self, head):
        try:
            # Before anything is written, as before 0.32.0 (Fable code review L1).
            require(self.refresh().digest == self.plan.digest, "dependency installation plan changed")
        except (OSError, ValueError, TypeError, KeyError) as error:
            self._fail("installer-start", error)
            raise
        if self._release_inherited_vc() is not None:
            return self  # Stopped before the installer; the caller reads release_stopped (Codex M5).
        try:
            require(self.refresh().digest == self.plan.digest, "dependency installation plan changed")
            self._guard()
            self._clear()
            # The installer is read from the folder of prepare.sh (operator asset folder).
            self.store.cache_asset(self.plan.spec, self.plan.asset_root, timestamps=False)
            self.staged = self._stage()
            self.record["prefix_allocation"] = {"before": self._measure(), "after": None}
            self.record.update(phase="installer-staged")
            self.record["installer"]["status"] = "staged"
            self._save()
            launch = self._launch()
            self._guard()
            self._clear()
            self._check_staged(self.staged)
            self.record.update(phase="installer-spawned")
            self.record["installer"]["status"] = "running"
            self._save()
            if self.plan.installer_log:
                from preparation_installer_log import open_log
                self.log, _ = open_log(self.store, self.record["install_id"], self.record["app_id"], self.plan.home)
            try:
                extra = self._debuglog_argument() if self.plan.installer_log else ()
                self.process = self._spawn(launch, (*head, str(self.staged), *self.plan.installer_arguments, *extra),
                                           None if self.log is None else self.log.write_fd)
            except BaseException:
                if self.log is not None:
                    from preparation_installer_log import abandon
                    self.log_record, self.log = abandon(self.store, self.log, self.record["install_id"]), None
                raise
            if self.log is not None:
                try:
                    self.log.close_write()  # The installer holds its own copy; the tool keeps only the read end.
                except OSError:
                    pass  # The installer is running; it must still be waited for and its SdProxy handled.
        except (OSError, ValueError, TypeError, KeyError) as error:
            self._fail("installer-start", error)
            raise
        try:
            # Lower bound for processes started by this installer run; without it only
            # UCManSvc-descended SdProxy can be stopped.
            self.record["installer"]["spawned_started"] = process_start_time(self.process.pid, self.stop.proc_root)
            self._save()
        except (OSError, ValueError):
            pass
        return self

    def finalize_log(self):
        """Fix the diagnostic log once the installer stage is over; never raises into the caller."""
        if self.log is None:
            return self.log_record
        from preparation_installer_log import finalize
        try:
            self.log_record = finalize(self.store, self.log, self.record, self.stop, self.stop.proc_root)
        except (OSError, ValueError, TypeError, KeyError):
            self.log_record = None
        if self.log_record is None or self.log_record["state"] != "open":
            self.log = None
        return self.log_record

    def wait_installer(self, timeout=30):
        require(self.record["phase"] in ("installer-spawned", "installer-exited"), "installer not running")
        try:
            if not self._wait_child("installer", timeout):
                return dict(self.record)
            self.record["phase"] = "stop-observed"
            self._save()
        except (OSError, ValueError, TypeError, KeyError) as error:
            return self._fail("installer-stop-observation", error)
        return self._post_inspect()

    def _post_inspect(self):
        self.collect_debuglog()
        # Independent post-checks: each is collected even if another fails.
        errors = {}
        for name, check in (("inputs", self._guard), ("staged-input", lambda: self._check_staged(self.staged))):
            try:
                check()
                if name == "staged-input":
                    self.record["installer"]["staged_unchanged"] = True
            except (OSError, ValueError, TypeError, KeyError) as error:
                errors[name] = type(error).__name__
                if name == "staged-input":
                    self.record["installer"]["staged_unchanged"] = False
        try:
            post = inspect_dependency_state(self.plan.recheck.compatdata, self.plan.recipe)
            after = self.stop.check()
            if not after["clear_in_view"]:
                post = {**post, "state": "uninspected", "concurrent_process_observed": True}
        except (OSError, ValueError, TypeError, KeyError) as error:
            post = {"state": "uninspected", "error_class": type(error).__name__}
        allocation = self.record.get("prefix_allocation") or {"before": None}
        allocation["after"] = self._measure()
        before, after = allocation["before"], allocation["after"]
        allocation["growth_bytes"] = (after["allocated_file_bytes"] - before["allocated_file_bytes"]
                                      if before and after and "allocated_file_bytes" in before and "allocated_file_bytes" in after
                                      else None)
        self.record["prefix_allocation"] = allocation
        self.record.update(phase="post-inspected", post_state=post["state"], post_inspection=post)
        self.record["vc_after_install"] = self._vc_after_install()
        status = POST_STATUS[post["state"]]
        if errors or self.record["settings_identity_unchanged"] is not True:
            self.record["error"] = {"check": "installer-postconditions", "error_class": ",".join(sorted(errors)) or "SettingsChanged",
                                    "errno": None}
            status = "failed"
        self.record["status"] = status
        return self._save()


def inspect_managed_dependency(plan_base, store, stop_check, recipe=None):
    """Read-only reinspection under the managed locks; never starts Wine or installs."""
    guard = RecheckSession(plan_base, store, stop_check)
    guard._guard()
    return read_dependency_state(plan_base.compatdata, stop_check, recipe)


def read_dependency_state(compatdata, stop_check, recipe=None):
    """The SoftDenchi state of a prefix between two process observations (read-only, no Proton check)."""
    recipe = softdenchi_recipe() if recipe is None else validate_recipe(recipe)
    before = stop_check.check()
    if not before["clear_in_view"]:
        return {"state": "uninspected", "reason": "target-process-view-not-clear", "stop_observation": before}
    result = inspect_dependency_state(compatdata, recipe)
    after = stop_check.check()
    if not after["clear_in_view"]:
        result = {**result, "state": "uninspected", "concurrent_process_observed": True}
    result["stop_observation"] = after
    return result


def describe_error(error, stage):
    """Check name and reason without echoing paths or input content.

    Only this tool's own fixed ``Invalid`` messages are reported verbatim; other
    exception texts can contain paths or data and are reduced to their class.
    """
    result = {"check": getattr(error, "preparation_check", stage), "error_class": type(error).__name__,
              "errno": getattr(error, "errno", None), "reason": str(error) if type(error) is Invalid else None}
    for name in ("tree_diagnostic", "installed_tree_diagnostic"):
        if hasattr(error, name):
            result[name] = getattr(error, name)
    return result


def _isolated(function):
    try:
        return {"status": "accepted", **function()}
    except (OSError, ValueError, TypeError, KeyError, UnicodeError) as error:
        return {"status": "rejected", **describe_error(error, None)}


def collect_diagnostics(*, record, config, directory, renderer, environment, steam, settings, home, runtime_root, recipe=None):
    """Independent read-only observations kept in the same report when planning stops.

    No Wine, no locks, no writes. Environment values are reduced to presence booleans.
    The dependency state is read without a process stop observation and is diagnostic only.
    """
    import preparation_selection as selection

    recipe = softdenchi_recipe() if recipe is None else validate_recipe(recipe)
    directory, steam, settings, home = map(safe_path, (directory, steam, settings, home))
    key = record["app_id"]
    compatdata = safe_path(steam / "steamapps/compatdata" / key, steam)
    store_root = safe_path(home / ".local/state/droiddeck-prefix-preparation/tool-store", home)

    def presence():
        reference = config["runtime_reference"]["environment_presence"]
        differing = {name: {"reference": bool(value), "current": bool(environment.get(name))}
                     for name, value in sorted(reference.items()) if bool(value) != bool(environment.get(name))}
        return {"differing": differing, "values_exported": False}

    def registration():
        _, _, games = selection.registration_catalog(environment)
        return {"registered": key in games}

    def recheck_plan():
        source, _, games = selection.registration_catalog(environment)
        with PrivateStore(store_root) as store:
            digest = store.read_record("game-prefixes", record["trial_id"] + ".json")[1]
        plan_recheck(record=record, record_sha256=digest, config=config, directory=directory, renderer=renderer,
                     source=source, games=games, steam=steam, settings=settings, home=home, environment=environment,
                     runtime_root=runtime_root)
        return {}

    def asset():
        spec = config["dependency_installation"]["asset"]
        path = safe_path(directory / spec["filename"], directory)
        present = os.path.lexists(path)
        result = {"present": present, "metadata": selection._input_metadata(path) if present else None}
        if present:
            # Metadata above is kept even when the strict read below refuses the file.
            try:
                report = inspect_assets_from_folder({"schema_version": 1, "assets": [spec]}, directory)[0]
            except (OSError, ValueError) as error:
                result["inspection"] = describe_error(error, "asset-inspection")
                return result
            result.update(blockers=report["blockers"], measured=report["measured"])
            try:
                bind_asset(recipe, spec, report["measured"])
                result["recipe_bootstrap"] = True
            except Invalid:
                result["recipe_bootstrap"] = False
        return result

    def prefix():
        # The prefix on its own: present with its structure and the version recorded at initialization.
        from preparation_execution import _prefix
        return {"version_matches_record": _prefix(compatdata) == record["prefix_version_sha256"]}

    def state():
        found = inspect_dependency_state(compatdata, recipe)
        return {"state": found["state"], "groups": found["groups"], "trace_directories": found["trace_directories"],
                "product_traces": found["product_traces"], "process_view_checked": False}

    def history():
        previous, invalid = _installations(store_root, key)
        return {"records": previous, "invalid_records": invalid}

    checks = {name: _isolated(function) for name, function in (
        ("environment-presence", presence), ("registration", registration), ("managed-recheck-plan", recheck_plan),
        ("prefix", prefix), ("asset-file", asset), ("dependency-state", state), ("installation-history", history))}
    return {"scope": "independent-read-only-diagnostics", "checks": checks, "wine_started": False, "writes": []}


def _select_trial(store, stream, output, prompt):
    listed = store.inventory()
    records = [("game-prefixes", item) for item in listed["game_prefixes"] if item["status"] != "invalid"]
    require(records, "no managed prefix records")
    for index, (kind, item) in enumerate(records, 1):
        label = "実ゲーム " + str(item.get("profile_id"))
        print(f"{index}. {label} / ID {item['app_id']} / {item['status']} / {item['trial_id']}", file=output)
    print(prompt, end="", file=output, flush=True)
    answer = stream.readline(32).strip()
    if answer == "q":
        return None, None
    require(answer.isascii() and answer.isdecimal() and 1 <= int(answer) <= len(records), "invalid trial selection")
    kind, item = records[int(answer) - 1]
    return store.read_record(kind, item["trial_id"] + ".json")


def _context(directory, environment, steam, settings, home):
    home = safe_path(home if home is not None else Path.home())
    steam = safe_path(steam if steam is not None else home / ".local/share/Steam")
    settings = safe_path(settings if settings is not None else home / ".local/share/droiddeck-compat")
    return safe_path(directory), environment, steam, settings, home


def _print_plan(plan, output, text):
    summary = plan.summary()
    asset = summary["asset"]
    print("対象prefix: " + text(summary["prefix"]), file=output)
    print("資材: " + text(asset["filename"]) + (f"（SHA-256 {asset['sha256'][:16]}…、{asset['size'] / 1024**2:.1f} MiB）"
                                               if asset["sha256"] else "（見つかりません）"), file=output)
    print("導入前の状態: " + summary["pre_state"], file=output)
    previous = summary["previous_installation"]
    print("前回の導入記録: " + ("なし" if previous is None else text(previous["status"] + " / " + previous["install_id"])), file=output)
    for item in summary["capacity"]["filesystems"]:
        print(f"容量: 必要下限 {item['required_bytes'] / 1024**2:.1f} MiB / 空き {item['available_bytes'] / 1024**3:.1f} GiB", file=output)
    print("展開一時領域とprefix増分の上限は未知です。", file=output)
    print("手順: 1) Wine内蔵winverの画面を表示 → 閉じる  2) 表示を確認後、正規インストーラを起動（ライセンス同意は画面であなたが操作）", file=output)
    print("      3) 終了後に停止を確認し、ファイル・登録・サービス・COMをWineを起動せず読み取り検査", file=output)
    print("書込範囲: このprefix内（Program Files、windows\\system32・syswow64・ucharge、レジストリ）。VC++2019前提資材も入り得ます。", file=output)
    print("          私有キャッシュ・私有入力コピー・導入記録・lock・結果JSON。ゲーム・割り当て設定・他prefixは変更しません。", file=output)
    from preparation_vc_record import RELEASE_TEXT
    print(RELEASE_TEXT, file=output)
    print("ゲームの認証はしません。インストーラの通信は遮断していません。他namespaceの停止保証はありません。強制終了はしません。", file=output)


def interactive_dependency_install(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                                   steam=None, settings=None, home=None, runtime_root=Path("/"), recipe=None):
    import sys

    import preparation_selection as selection
    from preparation_binding import droiddeck_lock

    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    directory, environment, steam, settings, home = _context(directory, os.environ if environment is None else environment,
                                                             steam, settings, home)
    management = home / ".local/state/droiddeck-prefix-preparation/tool-store"
    protected, session, started, stage, record = [steam, settings], None, False, "selection-config", None
    report = None
    try:
        selection.validate_selection_config(config)
        require(config.get("initialization_trial") is True and "dependency_installation" in config, "dependency installation not enabled")
        stage = "trial-selection"
        with PrivateStore(management) as store:
            record, digest = _select_trial(store, stream, output, "ソフト電池を導入する管理済みprefixの番号（qで取消）: ")
        if record is None:
            return 0, None
        from preparation_redo import UNFINISHED_TEXT, unfinished_redo, waits_for_redo
        if waits_for_redo(management, record["app_id"]):
            print(UNFINISHED_TEXT, file=output)
            return 0, None
        stage = "registration-catalog"
        source, _, games = selection.registration_catalog(environment)
        protected.extend(Path(game["exe"]).parent for game in games.values())

        def refresh():
            current, _, now = selection.registration_catalog(environment)
            require(current == source, "registration source changed")
            return plan_dependency_install(record=record, record_sha256=digest, config=config, directory=directory,
                renderer=renderer, source=source, games=now, steam=steam, settings=settings, home=home,
                environment=environment, runtime_root=runtime_root, recipe=recipe)

        print("管理済みprefix・tool・資材・導入前状態を照合しています（Wineは起動しません）。", file=output, flush=True)
        stage = "dependency-plan"
        plan = refresh()
        _print_plan(plan, output, selection._text)
        # Wine starts here outside a preparation: the kept SID value, and without proot a value the Proton
        # reads (design: app update 7). Checked again under the lock before Wine starts.
        from preparation_user_sid import launch_blockers, print_notes

        def sid_blockers():
            return launch_blockers(record, plan.recheck.compatdata / "pfx", _tool_directory(plan.recheck), environment)
        blockers = [*plan.blockers, *sid_blockers()]
        report = {"mode": "managed-dependency-installation-result", "scope": SCOPE, "plan": plan.summary(),
                  "runtime_drift": list(plan.recheck.runtime.drift),
                  "preparation_complete": False, "binding_written": False}
        if blockers:
            report["plan"]["blockers"] = sorted(blockers)
            for blocker in blockers:
                print("停止理由: " + selection._text(blocker), file=output)
            print_notes(blockers, output)
            print("変更せずに結果を保存します。", file=output)
            report["writes"] = []
        else:
            selection.print_drift(plan.recheck.runtime.drift, output)
            selection.print_upgrade_note(management, output)
            print("1) 画面確認（winver）を開始する場合は1、取消はq: ", end="", file=output, flush=True)
            if stream.readline(32).strip() != "1":
                return 0, None
            started, stage = True, "dependency-gui-check"
            selection._private_report_directory(home, protected)
            lock = hashlib.sha256(str(plan.recheck.compatdata).encode()).hexdigest()
            with PrivateStore(management) as store, store.locked(lock), droiddeck_lock(settings):
                require(not unfinished_redo(store, record["app_id"]), "redo of this game unfinished; open recovery.sh 7")
                require(not sid_blockers(), "user SID value changed")
                session = DependencyInstallSession(plan, store, refresh, plan.digest, ProcessStopCheck(plan.recheck.compatdata))
                session.start_gui_check()
                print("winverの画面が出たら、内容を確認して閉じてください。", file=output, flush=True)
                outcome = _wait_loop(session.wait_gui_check, stream, output, "gui_check")
                if outcome["phase"] == "gui-check-stopped":
                    print("winverの画面が表示され、閉じられましたか？ 表示された場合は1、表示されなかった場合はq: ", end="", file=output, flush=True)
                    if session.confirm_display(stream.readline(32).strip() == "1")["phase"] == "gui-check-stopped":
                        from preparation_vc_record import RELEASE_TEXT
                        print(RELEASE_TEXT, file=output)
                        print("2) 正規インストーラを起動する場合は1、取消はq: ", end="", file=output, flush=True)
                        if stream.readline(32).strip() == "1":
                            stage = "dependency-installer"
                            session.start_installer()
                            if session.release_stopped is not None:
                                from preparation_selection import menu_ref
                                from preparation_vc_record import text_reason
                                item = session.record.get("inherited_vc_record") or {}
                                head = ("ソフト電池は導入していません（受け継いだVC++の記録を外す段で止まりました：" +
                                        text_reason(session.release_stopped) + "）。")
                                if item.get("retryable") is False:  # Per reason, as the one pass (Codex final L2).
                                    from preparation_one_pass import redo_ref
                                    head += ("もう一度実行しても進みません。結果JSONを戻してください。やり直すときは " +
                                             redo_ref(config) + " を使います。")
                                elif session.release_stopped.startswith(("wait-timeout", "persistence-unconfirmed")):
                                    head += ("ゲームとWineをすべて終了し、DroidDeckを起動し直してから、" +
                                             menu_ref(config, 8) + "をもう一度実行してください。")
                                else:
                                    head += menu_ref(config, 8) + "をもう一度実行すると、外す段からやり直します。"
                                print(head, file=output)
                            else:
                                print("インストーラの画面で操作してください。完了を待っています"
                                      f"（最初の{INSTALLER_QUIET_WAIT // 60}分は確認なしで待ちます）。", file=output, flush=True)
                                def note_log():
                                    from preparation_installer_log import report_view
                                    log_view = report_view(session.finalize_log())
                                    if log_view is not None:
                                        report["steps"] = [{"step": "softdenchi-interactive", "installer_log": log_view,
                                                            "record": {"status": session.record["status"]}}]
                                        if log_view["state"] == "final" and log_view.get("writers_remaining"):
                                            print(f"導入のログに、まだ書き手が残っています（{log_view['writers_remaining']}件）。"
                                                  "プロセスには何もしていません。", file=output)
                                try:
                                    _wait_loop(session.wait_installer, stream, output, "installer", INSTALLER_QUIET_WAIT)
                                    if session.record["installer"]["status"] == "exited-processes-remain":
                                        _offer_session_proxy_stop(session, stream, output, selection._text,
                                                                  next_step=restart_then_menu9(config))
                                except Exception:
                                    # Also when the wait or the stop raised; not Ctrl+C (design: installer log 3.5).
                                    note_log()
                                    raise
                                note_log()
                        else:
                            session.decline_installer()
            report.update(installation=dict(session.record), writes=[
                {"scope": "managed-trial-prefix-by-wine-processes"}, {"scope": "private-cache-input-journal-and-locks"},
                {"scope": "cooperative-settings-lock-only"}])
    except (OSError, ValueError, TypeError, KeyError) as error:
        steps = report.get("steps") if isinstance(report, dict) else None  # The installer log view, if any.
        drift = report.get("runtime_drift") if isinstance(report, dict) else None
        report = {"mode": "managed-dependency-installation-result", "scope": SCOPE, "tool_version": VERSION, "stage": stage,
                  **describe_error(error, stage), "preparation_complete": False,
                  "writes": [] if not started else [{"scope": "partial-managed-installation-preserve"}]}
        if steps:
            report["steps"] = steps
        if drift is not None:
            report["runtime_drift"] = drift
        if session is not None:
            report["installation"] = dict(session.record)
        print("検査停止: " + selection._text(report["check"]) + " / " + selection._text(report["reason"] or report["error_class"]),
              file=output)
        if record is not None and not started:
            print("独立した読み取り診断を集めています（Wineは起動しません）。", file=output, flush=True)
            report["diagnostics"] = collect_diagnostics(record=record, config=config, directory=directory, renderer=renderer,
                environment=environment, steam=steam, settings=settings, home=home, runtime_root=runtime_root, recipe=recipe)
        print("導入処理は停止しました。prefix・記録・資材を削除せず結果を保存します。", file=output)
    status, saved = _save_result(selection, directory, home, report, protected, output)
    if saved is not None and report.get("steps"):
        from preparation_one_pass import offer_log_copies
        offer_log_copies(report, saved, directory, home, stream, output, selection._text)
    return status, saved


def _wait_loop(wait, stream, output, section, quiet=0):
    waited = 0
    while True:
        step = 30 if waited >= quiet else min(120, quiet - waited)
        outcome = wait(step)
        waited += step
        if outcome["status"] != "needs-user" or outcome[section]["status"] == "exited-processes-remain":
            return outcome
        if waited < quiet:
            continue
        print("未完了です。強制終了していません。1で再待機、qで記録を残して戻る: ", end="", file=output, flush=True)
        if stream.readline(32).strip() != "1":
            return outcome


def _print_lingering(summary, output, text):
    print(f"このprefixのプロセスが{len(summary['processes'])}件残っています（読めなかったもの {summary['unreadable_count']}件）。",
          file=output)
    for item in summary["processes"]:
        print("  " + text(item["role"] + " / " + item["name"] + " [" + item["place"] + "] pid " + str(item["pid"])), file=output)


def restart_then_menu9(config):
    from preparation_selection import menu_ref
    return "DroidDeckを完全に終了して起動し直してから、" + menu_ref(config, 9) + "でこのprefixの導入状態を確認してください。"

ORIGIN_TEXT = {"ucmansvc": "UCManSvcから起動されたもの", "installer-run": "今回のインストーラーの実行中にその子孫と確認したもの"}


def _confirm_proxy_stop(count, stream, output, origins=None):
    origins = origins or {"ucmansvc": count}
    detail = "、".join(f"{ORIGIN_TEXT[name]} {number}件" for name, number in sorted(origins.items()))
    print(f"このprefixのSdProxy {count}件（{detail}）だけにSIGTERMを送り、Wineの終了を待ちます。", file=output)
    print("ほかのプロセス・ほかのprefix・ゲームには送りません。強制終了（SIGKILL）はしません。", file=output)
    print("送る場合は1、何もしないで記録を残す場合はq: ", end="", file=output, flush=True)
    return stream.readline(32).strip() == "1"


def _offer_session_proxy_stop(session, stream, output, text, preapproved=False, next_step=None):
    summary, targets, reason = session.preview_proxy_stop()
    _print_lingering(summary, output, text)
    if targets is None:
        print("SdProxy限定の停止条件を満たしません: " + text(reason) + "。何もしません。", file=output)
        session.record.setdefault("lingering", {"section": "installer"})["stop"] = {"result": "refused", "reason": reason}
        session._save()
        return
    if preapproved:
        origins = summary.get("stop_origins") or {"ucmansvc": len(targets)}
        detail = "、".join(f"{ORIGIN_TEXT[name]} {number}件" for name, number in sorted(origins.items()))
        print(f"最初の確認に基づき、このprefixのSdProxy {len(targets)}件（{detail}）だけにSIGTERMを送ります。"
              "強制終了（SIGKILL）はしません。", file=output, flush=True)
    elif not _confirm_proxy_stop(len(targets), stream, output, summary.get("stop_origins")):
        session.record.setdefault("lingering", {"section": "installer"})["stop"] = {"result": "declined"}
        session._save()
        return
    result = session.stop_lingering_proxies(confirmation="one-pass-preapproved") if preapproved else session.stop_lingering_proxies()
    stop = (result.get("lingering") or {}).get("stop") or {}
    sent = sum(item["result"] == "sigterm-sent" for item in stop.get("signals", []))
    if stop.get("result") == "refused":
        print("SdProxy限定の停止条件を満たしません: " + text(stop["reason"]) + "。何もしません。", file=output)
    elif stop.get("result") == "aborted":
        print(f"停止を中止しました（{text(stop.get('reason') or stop.get('error_class') or '')}）。送信済み {sent}件。", file=output)
    elif stop.get("result") == "sigterm-sent-processes-remain":
        print(f"SIGTERMを{sent}件送りましたが、待機時間内にこのprefixのプロセスが終了しませんでした。", file=output)
    elif sent:
        print(f"SIGTERMは{sent}件送信済みです。", file=output)
    print("停止後の状態: " + text(result["status"]), file=output)
    if result.get("post_state") in (None, "uninspected") and next_step:
        print("導入後の検査は済んでいません。" + next_step, file=output)


def offer_reinspection_proxy_stop(base, store, stop, stream, output, text, sender=None):
    """recovery.sh 6: when the prefix view is not clear, optionally stop UCManSvc-descended SdProxy only."""
    if stop.check()["clear_in_view"]:
        return None
    scope = StopScope(xalia_images=xalia_images(_tool_directory(base)))
    first, second = inventory_processes(base.compatdata, stop.proc_root), inventory_processes(base.compatdata, stop.proc_root)
    entry = {"observed": summarize_lingering(second, scope)}
    _print_lingering(entry["observed"], output, text)
    try:
        targets = proxy_stop_targets(first, second, scope)
    except Invalid as error:
        entry["stop"] = {"result": "refused", "reason": str(error)}
        print("SdProxy限定の停止条件を満たしません: " + text(str(error)) + "。何もしません。", file=output)
        return entry
    if not _confirm_proxy_stop(len(targets), stream, output):
        entry["stop"] = {"result": "declined"}
        return entry
    entry["stop"] = {"result": "sending", "planned": len(targets), "signals": [], "signal": "SIGTERM", "forced_kill": False}
    try:
        RecheckSession(base, store, stop)._guard()
        entry["stop"]["sent"] = signal_proxies(base.compatdata, targets, stop.proc_root, sender, entry["stop"]["signals"],
                                               scope, entry["stop"])
    except (OSError, ValueError) as error:
        entry["stop"].update(result="aborted", **describe_error(error, "lingering-proxy-signal"))
        sent = sum(item["result"] == "sigterm-sent" for item in entry["stop"]["signals"])
        print(f"停止を中止しました（{text(entry['stop']['reason'] or entry['stop']['error_class'])}）。送信済み {sent}件。", file=output)
        return entry
    entry["stop"]["result"] = "sigterm-sent"
    try:
        observation = stop.check()
        deadline = time.monotonic() + PROXY_STOP_WAIT
        while not observation["clear_in_view"] and time.monotonic() < deadline:
            time.sleep(min(0.5, max(0, deadline - time.monotonic())))
            observation = stop.check()
        entry["stop"]["result"] = "stopped" if observation["clear_in_view"] else "sigterm-sent-processes-remain"
        if not observation["clear_in_view"]:
            entry["after_stop"] = summarize_lingering(inventory_processes(base.compatdata, stop.proc_root), scope)
    except (OSError, ValueError) as error:
        entry["stop"]["observation_error"] = describe_error(error, "lingering-proxy-observation")
    return entry


def signals_sent(lingering):
    return sum(item["result"] == "sigterm-sent" for item in ((lingering or {}).get("stop") or {}).get("signals", []))


def _save_result(selection, directory, home, report, protected, output):
    try:
        saved, _ = selection.save_selection_result(directory, home, report, protected)
    except (OSError, ValueError):
        print("結果JSONを保存できませんでした。私有記録とprefixは削除していません。", file=output)
        return 1, None
    state = report.get("installation", {}).get("status") or report.get("inspection", {}).get("state")
    if state:
        print("結果: " + state, file=output)
    print("結果を保存しました: " + selection._text(str(saved)), file=output)
    return 2, str(saved)


def interactive_dependency_reinspect(directory, renderer, config, *, input_stream=None, output_stream=None, environment=None,
                                     steam=None, settings=None, home=None, runtime_root=Path("/"), recipe=None):
    import sys

    import preparation_selection as selection

    stream = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    directory, environment, steam, settings, home = _context(directory, os.environ if environment is None else environment,
                                                             steam, settings, home)
    management = home / ".local/state/droiddeck-prefix-preparation/tool-store"
    protected, lingering, base = [steam, settings], None, None
    try:
        selection.validate_selection_config(config)
        require(config.get("initialization_trial") is True and "dependency_installation" in config, "dependency installation not enabled")
        with PrivateStore(management) as store:
            record, digest = _select_trial(store, stream, output, "導入状態を読み取り検査するprefixの番号（qで取消）: ")
        if record is None:
            return 0, None
        source, _, games = selection.registration_catalog(environment)
        protected.extend(Path(game["exe"]).parent for game in games.values())
        print("Wineを起動せず、決まった登録キーとファイルだけを読み取ります。", file=output, flush=True)
        # The state needs only the record, the game identity and the prefix (design: lifecycle 4.2).
        identity = check_game_identity(record=record, record_sha256=digest, source=source, games=games, steam=steam,
                                       home=home)
        compatdata = identity["compatdata"]
        stop = ProcessStopCheck(compatdata)
        recheck_error = None
        try:
            # Without proot only the state is read, as when the runtime check stopped it up to 1.4.1: no
            # lock and no stop signal until running without proot is designed for writes (1.4.2).
            require(not without_proot(environment), "running without proot: the state is only read")
            base = plan_recheck(record=record, record_sha256=digest, config=config, directory=directory, renderer=renderer,
                                source=source, games=games, steam=steam, settings=settings, home=home,
                                environment=environment, runtime_root=runtime_root)
            with PrivateStore(management) as store:
                store.require_writable()  # A store a newer tool wrote is only read (design: lifecycle 9).
        except (OSError, ValueError, TypeError, KeyError) as error:
            base, recheck_error = None, describe_error(error, "dependency-reinspection-recheck")
        if base is not None:
            selection._private_report_directory(home, protected)
            lock = hashlib.sha256(str(base.compatdata).encode()).hexdigest()
            with PrivateStore(management) as store, store.locked(lock):
                stop = ProcessStopCheck(base.compatdata)
                if not stop.check()["clear_in_view"]:
                    selection.print_drift(base.runtime.drift, output)
                lingering = offer_reinspection_proxy_stop(base, store, stop, stream, output, selection._text)
                inspection = inspect_managed_dependency(base, store, stop, recipe)
        else:
            print("今の環境・Protonの照合が通らないため、終了の合図は出さず、状態だけを読みます（" +
                  selection._text(str(recheck_error["reason"] or recheck_error["error_class"])) + "）。", file=output)
            inspection = read_dependency_state(compatdata, stop, recipe)
        with PrivateStore(management) as store:
            history = [item for item in store.inventory()["dependency_installs"] if item.get("app_id") == record["app_id"]]
        if inspection.get("state") == "uninspected":
            print(restart_then_menu9(config), file=output)
        from preparation_installer_log import logs_of
        unfinished_logs = [item["install_id"] for item in logs_of(management, record["app_id"]) if item["state"] == "open"]
        if unfinished_logs:
            # Design: installer log 3.5. An attempt left before its end is not fixed later.
            print(f"導入のログ（未確定）があります（{len(unfinished_logs)}件、私有の場所。導入の途中で抜けた回の分です）。",
                  file=output)
        report = {"mode": "managed-dependency-reinspection-result", "scope": SCOPE, "tool_version": VERSION,
                  "app_id": record["app_id"], "lingering": lingering, "installer_logs_open": unfinished_logs,
                  "inspection": inspection, "installation_history": history, "wine_started": False,
                  "recheck_error": recheck_error, "runtime_drift": [] if base is None else list(base.runtime.drift),
                  "installation_records_updated": False, "preparation_complete": False,
                  "writes": [{"scope": "private-locks-and-result-json" if base is not None else "result-json"}] +
                            ([{"scope": "sigterm-to-confirmed-sdproxy", "count": signals_sent(lingering)}]
                             if signals_sent(lingering) else [])}
    except (OSError, ValueError, TypeError, KeyError) as error:
        sent = signals_sent(lingering)
        report = {"mode": "managed-dependency-reinspection-result", "scope": SCOPE, "tool_version": VERSION,
                  **describe_error(error, "dependency-reinspection"), "lingering": lingering, "preparation_complete": False,
                  "writes": [{"scope": "sigterm-to-confirmed-sdproxy", "count": sent}] if sent else []}
        if base is not None:
            report["runtime_drift"] = list(base.runtime.drift)
        print("検査停止: " + selection._text(report["check"]) + " / " + selection._text(report["reason"] or report["error_class"]),
              file=output)
        print(f"読み取り検査は停止しました。SdProxyへのSIGTERMは{sent}件送信済み、それ以外の変更はしていません。" if sent
              else "読み取り検査は停止しました。変更はしていません。", file=output)
    return _save_result(selection, directory, home, report, protected, output)


def measure_prefix(root):
    """Count metadata only, without following Wine's drive or user symlinks."""
    root = safe_path(root)
    result = {"entries": 0, "regular_files": 0, "symlinks_not_followed": 0,
              "logical_file_bytes": 0, "allocated_file_bytes": 0, "contents_read": False}
    seen = set()

    def walk(fd):
        before = os.fstat(fd)
        with os.scandir(fd) as children:
            for child in children:
                result["entries"] += 1
                require(result["entries"] <= MAX_MEMBERS, "prefix measurement limit exceeded")
                info = os.stat(child.name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    result["symlinks_not_followed"] += 1
                elif stat.S_ISREG(info.st_mode):
                    result["regular_files"] += 1
                    identity = (info.st_dev, info.st_ino)
                    if identity not in seen:
                        seen.add(identity)
                        result["logical_file_bytes"] += info.st_size
                        result["allocated_file_bytes"] += info.st_blocks * 512
                elif stat.S_ISDIR(info.st_mode):
                    nested = os.open(child.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        unchanged(info, os.fstat(nested))
                        walk(nested)
                    finally:
                        os.close(nested)
        unchanged(before, os.fstat(fd))

    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        walk(fd)
        unchanged(before, safe_path(root).stat())
    finally:
        os.close(fd)
    return result
