"""DroidDeck's runtime against the bundle's reference: what differs, for display only (2.0.0).

Since 2.0.0 the tool starts no Wine and reads no wrapper template, so nothing measured here is
required by a write; differences are shown by status.sh and diagnose.sh (design 4.2, 12.2).
"""

import re

from preparation_common import (
    require,
)
from preparation_runtime import ROLES, SOURCES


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
