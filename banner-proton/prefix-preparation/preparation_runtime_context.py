"""Minimum preparation environment; never loads hooks or starts programs.

What the tool really uses is required; what only differs from the bundle's reference is
reported as ``drift`` for the confirmation of a write (design: lifecycle 3.1, 3.4). The
identity is measured here, so a change during one run still stops it. Identity is distinct
from runtime compatibility and Android process visibility. Environment values and label
bytes stay private in memory, not public summaries.
"""

import copy
import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from preparation_assets import digest_json
from preparation_common import (
    NATIVE_HOOK,
    NATIVE_LSE_EMULATOR,
    guest_path,
    read_bytes,
    require,
    safe_path,
    without_proot,
)
from preparation_runtime import ROLES, SOURCES, inspect_runtime

PARENT_KEYS = frozenset(("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "PULSE_SERVER", "DBUS_SESSION_BUS_ADDRESS",
                         "XAUTHORITY", "LANG", "LC_ALL", "TZ", "FEX_ROOTFS", "FEX_APP_CONFIG_LOCATION", "PROOT_FP_KEY"))
HOOK_KEYS = frozenset(("LD_PRELOAD", "LD_AUDIT", "PROOT_FP_KEY", "PROTON_USE_PIPEWIRE"))


def _mask(report):
    basis = report["process_observation_basis"]
    candidates = [basis.get("umask"),basis.get("shell_umask")]
    for name in ("numeric_pid_fd_reader","proc_self_fd_reader"):
        probe = basis.get(name,{})
        if probe.get("status") == "read":
            candidates.append(probe.get("umask"))
    masks = {value for value in candidates if value is not None}
    require(len(masks) == 1 and masks <= {"0022","0077"}, "matching supported runtime umask required")
    return next(iter(masks))


TEMPLATE_SOURCE = "usr/local/bin/steam-compatibility"  # The wrapper templates are read from it.
PRESENCE_NAMES = ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "PULSE_SERVER", "PROOT_FP_KEY")


def _entry(report, group, name):
    value = report.get(group)
    value = value.get(name) if type(value) is dict else None
    return value if type(value) is dict else {}


# The bundle's reference names its libraries by path; their role follows from the name (design: app
# update 3). A name with no role here is one the bundle does not have.
_REFERENCE_ROLES = {"input": re.compile(r"usr/local/lib/libfakeinput\.so"),
                    "session": re.compile(r"usr/local/lib/lib(?:bl|dd)session\.so"),
                    "audit": re.compile(r"usr/local/lib/lib(?:bl|dd)audit\.so")}


def reference_libraries(reference):
    """{role: (name, entry)} of the bundle's reference; two names for one role are a broken bundle."""
    libraries = reference.get("libraries") if type(reference.get("libraries")) is dict else {}
    found = {}
    for name, entry in libraries.items():
        roles = [role for role, pattern in _REFERENCE_ROLES.items() if type(name) is str and pattern.fullmatch(name)]
        if roles:
            require(roles[0] not in found, "bundle runtime reference names two libraries for one role")
            found[roles[0]] = (name, entry if type(entry) is dict else {})
    return found


def measured_libraries(report):
    """{role: (name, entry)} of a measurement; the role is the one the wrapper template gave the name."""
    libraries = report.get("libraries") if type(report.get("libraries")) is dict else {}
    found = {}
    for name, entry in libraries.items():
        if type(entry) is dict and entry.get("role") in ROLES and entry["role"] not in found:
            found[entry["role"]] = (name, entry)
    return found


def _compared(report, reference=False):
    """The compared values of an audit, as {(item, name): public value}; hashes, OS fields and flags."""
    release = report.get("os_release") if type(report.get("os_release")) is dict else {}
    found = {("os", "os_release"): {key: release.get(key) for key in ("ID", "VERSION_ID")}}
    for name in SOURCES:
        source = _entry(report, "runtime_sources", name)
        digest = source.get("sha256")
        found["script", name] = {"sha256": digest, "executable": source.get("executable") if digest else None}
    for role, (_, entry) in (reference_libraries if reference else measured_libraries)(report).items():
        found["library", role] = {"sha256": entry.get("sha256")}
    label = report.get("label") if type(report.get("label")) is dict else {}
    # An unreadable label counts as none (design: lifecycle 3.1).
    found["label", "etc/steam-compatibility-label"] = {"sha256": label.get("sha256")}
    presence = report.get("environment_presence") if type(report.get("environment_presence")) is dict else {}
    for name in PRESENCE_NAMES:
        found["environment", name] = bool(presence.get(name))
    return found


def differences(reference, fresh):
    """What differs from the bundle's reference: [{"item", "name", "reference", "measured"}]. A library
    is compared by its role and also names the reference's library ("reference_name", None when the
    bundle has none for the role) and the role (design: app update 3)."""
    expected, measured = _compared(reference, reference=True), _compared(fresh)
    names = {role: name for role, (name, _) in measured_libraries(fresh).items()}
    reference_names = {role: name for role, (name, _) in reference_libraries(reference).items()}
    found = []
    for (item, name), value in measured.items():
        want = expected.get((item, name), {"sha256": None} if item == "library" else None)
        if want == value:
            continue
        if item == "library":
            found.append({"item": item, "name": names[name], "reference": want, "measured": value, "role": name,
                          "reference_name": reference_names.get(name)})
        else:
            found.append({"item": item, "name": name, "reference": want, "measured": value})
    return tuple(found)


def category(report, item, name):
    """"required" when this measured item stops every write (or any change of it does), else "difference"."""
    if item in ("architecture", "umask"):
        return "required"
    if item == "library":
        found = _entry(report, "libraries", name)
        return "required" if found.get("status") != "measured" or found.get("elf_arm64") is not True else "difference"
    if item == "script" and name == TEMPLATE_SOURCE:
        return "required" if _entry(report, "runtime_sources", name).get("status") != "measured" else "difference"
    return "difference"


def require_templates(plan):
    """The rest of what a write needs from DroidDeck: the wrapper templates can be taken from its helper
    and its label can name a tool (design: lifecycle 3.1, 3.2)."""
    from preparation_customization import label_text, render_templates
    label_text(plan.label)
    render_templates(read_bytes(plan.root / TEMPLATE_SOURCE), "tool", "tool")


def blocking_items(root, report):
    """[(item, name)] that were measured and still stop a write because of their contents: the helper
    the wrapper templates come from and the label (design: lifecycle 3.1, 3.2). Read-only."""
    from preparation_customization import label_text, render_templates
    label = report.get("label") if type(report.get("label")) is dict else {}
    checks = (("script", TEMPLATE_SOURCE, _entry(report, "runtime_sources", TEMPLATE_SOURCE), None,
               lambda raw: render_templates(raw, "tool", "tool")),
              ("label", "etc/steam-compatibility-label", label, 4096, label_text))
    found = []
    for item, name, entry, limit, check in checks:
        if entry.get("status") != "measured":
            continue
        try:
            path = safe_path(root) / name
            check(read_bytes(path) if limit is None else read_bytes(path, limit))
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            found.append((item, name))
    return found


def write_check(root, reference, parent_environment=None):
    """(plan, None) when every required item of a write holds, else (None, the reason). Read-only."""
    try:
        plan = plan_runtime_environment(root, reference, parent_environment)
        require_templates(plan)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        return None, error
    return plan, None


def require_usable(report):
    """What a write really needs from the measured runtime, whatever the reference says."""
    require(_entry(report, "runtime_sources", TEMPLATE_SOURCE).get("status") == "measured",
            "runtime helper source unavailable")
    names = report["library_names"]
    reason = names.get("reason")
    # The reason is one of the fixed messages of the helper parser (design: app update 2.2).
    require(names["status"] == "read", "runtime hook library names unreadable" +
            (" (" + reason + ")" if type(reason) is str and re.fullmatch(r"[a-z ]{1,80}", reason) else ""))
    libraries = measured_libraries(report)
    require(libraries.keys() == set(ROLES) and
            all(entry["status"] == "measured" and entry["elf_arm64"] is True for _, entry in libraries.values()),
            "runtime hook library unavailable")


def _identity(report):
    return {"os_release": report["os_release"], "sources": {name: report["runtime_sources"][name] for name in SOURCES},
            "libraries": {role: [name, entry["sha256"]] for role, (name, entry) in measured_libraries(report).items()},
            "label": report["label"],
            "presence": {name: bool(report["environment_presence"].get(name)) for name in PRESENCE_NAMES}}


@dataclass(frozen=True)
class RuntimeEnvironmentPlan:
    identity_digest: str
    umask: str
    view: str
    root: object = field(repr=False)
    environment: dict = field(repr=False)
    label: object = field(repr=False)
    reference: dict = field(repr=False)
    private_environment_pairs: tuple = field(repr=False)
    drift: tuple = field(default=(), repr=False)

    def summary(self):
        return {"runtime_identity_digest":self.identity_digest,"view":self.view,"umask":self.umask,
                "runtime_drift":copy.deepcopy(list(self.drift)),
                "environment_names":sorted(self.environment),"environment_values":"private",
                "runtime_execution_verified":False,"device_namespace_verified":False,
                "preparation_complete":False,"writes":[]}

    def verify(self, parent_environment=None):
        fresh = plan_runtime_environment(self.root,self.reference,parent_environment)
        require(fresh.identity_digest == self.identity_digest and fresh.private_environment_pairs == self.private_environment_pairs
                and tuple(sorted(self.environment.items())) == self.private_environment_pairs, "runtime environment changed")
        return True


def plan_runtime_environment(root, audited_report, parent_environment=None):
    root = safe_path(root)
    reference = copy.deepcopy(audited_report)
    require(reference["view"] == "current-root" and reference["auditor_architecture"] == "aarch64", "live arm64 audit reference required")
    mask = _mask(reference)
    parent = os.environ if parent_environment is None else parent_environment
    fresh = inspect_runtime(root,parent)
    require_usable(fresh)
    if root == Path("/"):
        require(fresh["auditor_architecture"] == "aarch64" and _mask(fresh) == mask, "live runtime architecture or umask changed")
    measured = _identity(fresh)
    selected = {key:parent[key] for key in PARENT_KEYS if parent.get(key)}
    require(all(type(value) is str and len(value.encode()) <= 4096 and not any(c in value for c in "\0\r\n")
                for value in selected.values()), "invalid selected runtime value")
    libraries = measured_libraries(fresh)
    input_library, session_library, audit_library = (str(root / libraries[role][0]) for role in ROLES)
    inherited = parent.get("LD_PRELOAD","")
    require(type(inherited) is str, "unknown inherited preload")
    items = inherited.split(":") if inherited else []
    if without_proot(parent):
        # Without proot the runtime names host paths and adds its hook, which re-adds itself in
        # every child (design: app update 8). What is passed on stays the same.
        # 0.8.0 may list its LSE emulator too, which the hook also adds in every child: first in the
        # runtime's spelling, and again in DDNATV_ROOT's when the session's list stays (1.4.2).
        items = [item for item in (guest_path(item, parent) for item in items)
                 if item not in (NATIVE_HOOK, NATIVE_LSE_EMULATOR)]
    require(set(items) <= {input_library,session_library}, "unknown inherited preload")
    inherited_audit = parent.get("LD_AUDIT","")
    require(not inherited_audit or selected.get("PROOT_FP_KEY") and inherited_audit == audit_library, "unknown inherited audit hook")
    # Match fixed wrapper prepending order, without forwarding arbitrary loader inputs.
    selected["LD_PRELOAD"] = session_library+":"+input_library
    if selected.get("PROOT_FP_KEY"):
        selected["LD_AUDIT"] = audit_library
    pipewire = parent.get("PROTON_USE_PIPEWIRE","0")
    require(pipewire in ("0","1"), "unsupported PipeWire selection")
    selected["PROTON_USE_PIPEWIRE"] = pipewire
    label = None
    if measured["label"]["status"] == "measured":
        label = read_bytes(root / "etc/steam-compatibility-label",4096)
        require(hashlib.sha256(label).hexdigest() == measured["label"]["sha256"], "runtime label changed")
    signature = {"root":str(root),"identity":measured,"umask":mask,"hook_paths":[session_library,input_library,audit_library]}
    return RuntimeEnvironmentPlan(digest_json(signature),mask,fresh["view"],root,selected,label,reference,tuple(sorted(selected.items())),
                                  differences(reference,fresh))
