"""Process observations and SdProxy cleanup (on unless PROTON_SOFTDENCHI_CLEANUP is "0")."""

import errno
import json
import ntpath
import os
import secrets
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

SOFTDENCHI_PROXY = r"c:\program files (x86)\softdenchi\sdproxy.exe"
SOFTDENCHI_SERVICE = r"c:\program files (x86)\softdenchi\ucmansvc.exe"
INFRASTRUCTURE = {
    "steam.exe", "umu.exe", "services.exe", "winedevice.exe", "explorer.exe",
    "plugplay.exe", "svchost.exe", "rpcss.exe", "conhost.exe", "wineserver",
}
# Classification by a system directory and known implementation, not basename alone.
# lsass: patches/game-patches/ace-lsass-samss-service-stub.patch uses the service
# dispatcher, which calls ProcessWineMakeProcessSystem. tabtip does so directly.
SYSTEM_HELPERS = {"lsass.exe", "tabtip.exe"}
SYSTEM_DIRECTORIES = {r"c:\windows\system32", r"c:\windows\syswow64"}
# Images in the launch directory with these extensions are the game's side: the launcher's EXE,
# the payload it hands off to (Title.log, Title.bin) and a second EXE. An image of the game's side
# other than the launched EXE proves the handoff past authentication (Tracker.handoff_image,
# ProxyCleanup.readiness): a .exe or .log, or the launched EXE's own name with .bin.
GAME_PAYLOAD_EXTENSIONS = {".exe", ".log", ".bin"}
HANDOFF_EXTENSIONS = {".exe", ".log"}
NATIVE_AUXILIARIES = {
    "/usr/bin/dbus-launch": "/usr/bin/dbus-launch",
    "/usr/bin/dbus-daemon": "/usr/bin/dbus-daemon",
}


def image_path(value):
    """Normalize an absolute DOS image or Proton's Z: mapping, without arguments."""
    value = value.replace("/", "\\")
    value = value.removeprefix("\\??\\")
    value = value.removeprefix("\\\\?\\")
    return ntpath.normpath(value).casefold()


def target_path(value):
    if os.path.isabs(value):
        return image_path("z:" + os.path.realpath(value))
    if ntpath.isabs(value) and ntpath.splitdrive(value)[0]:
        return image_path(value)
    return None


@dataclass(frozen=True)
class Process:
    pid: int
    started: int
    parent: int
    state: str
    image: str
    game_id: str
    executable: str = ""
    native_program: str = ""
    executable_error: str = ""
    executable_id: str = ""
    # LAUNCH_KEY's value in the process's environment; never written to the log.
    launch: str = ""

    @property
    def identity(self):
        return self.pid, self.started


# DroidDeck 0.8.0 and later hand a forked program named in DD_HANDOFF (wine, wineserver, dbus-launch
# and more) to an Android app process of its own, which execs it under the same pid. /proc/PID/stat
# then shows zygote as the parent of every such process, so the lineage this observer proves its
# cleanup with (this Proton -> steam.exe -> services.exe -> UCManSvc or the game -> SdProxy) is not
# visible. The handoff keeps the environment, so when it is on, this launch gives the Wine launcher
# a random value under LAUNCH_KEY: every Wine process and helper of this launch inherits it, and
# processes of earlier launches or of other games do not have it.
LAUNCH_KEY = "PROTON_SOFTDENCHI_LAUNCH"


def handoff_active(env):
    """DroidDeck's handoff runs only when both DD_SPAWN and DD_HANDOFF are in the environment."""
    return bool(env.get("DD_SPAWN")) and bool(env.get("DD_HANDOFF"))


def mark_launch(env):
    """Put this launch's value into env (the environment the Wine launcher starts with) when the
    handoff is on, and return it; None (env unchanged) when it is off."""
    if not handoff_active(env):
        return None
    value = secrets.token_hex(16)
    env[LAUNCH_KEY] = value
    return value


def stat_fields(text):
    # comm can contain spaces and ')' characters. Fields after the final ')' are fixed:
    # [0] state, [1] ppid, [11] utime, [12] stime, [17] num_threads, [19] starttime.
    return text[text.rindex(")") + 2:].split()


def read_stat(text):
    fields = stat_fields(text)
    return fields[0], int(fields[1]), int(fields[19])


def stat_of(path):
    """Read /proc stat as bytes: comm is a truncated executable name and may not be valid UTF-8."""
    return path.read_bytes().decode("utf-8", "replace")


OBSERVATION_LIMIT = 64
IMAGE_LIMIT = 260
SUMMARY_BYTES = 16384
# Seconds without game processes before helper cleanup. Recorded launches showed
# no helper changes after the game had gone, so this only absorbs a short gap
# between game processes and polling jitter.
GAME_ABSENCE_GRACE = 2


# DroidDeck's run without proot ("NativeGuest") starts every guest program through the
# runtime's loader (or DDNATV_EXEC on Android 10 and later), so /proc/PID/exe stats as the
# loader for every process. Its hook reports the program path from readlink when that program
# is mapped, so under DDNATV_ROOT the identity is the stat of that path, and a path that is a
# loader itself means the program is not known.
GUEST_LOADERS = ("/lib/ld-linux-aarch64.so.1", "/usr/lib/ld-linux-aarch64.so.1")


def loader_identities(env):
    """The loaders' stats when running without proot, or None when not."""
    if "DDNATV_ROOT" not in env:
        return None
    found = []
    for path in (*GUEST_LOADERS, env.get("DDNATV_EXEC", "")):
        if not path:
            continue
        try:
            found.append(os.stat(path))
        except OSError:
            continue
    return found


def executable_identity(entry, references, loaders=None):
    """Verify a native helper by executable inode, never by argv[0] alone."""
    executable = entry / "exe"
    try:
        path = os.readlink(executable)
        identity = executable.stat() if loaders is None else os.stat(path)
    except OSError as exc:
        return "", "", type(exc).__name__, ""
    if loaders is not None and any(os.path.samestat(identity, loader) for loader in loaders):
        return path, "", "executable_is_loader", ""
    executable_id = f"{identity.st_dev}:{identity.st_ino}"
    for program, reference in references.items():
        try:
            if os.path.samestat(identity, Path(reference).stat()):
                return path, program, "", executable_id
        except OSError:
            continue
    return path, "", "", executable_id


def native_reference_status():
    result = {}
    for program, reference in NATIVE_AUXILIARIES.items():
        try:
            identity = Path(reference).stat()
            result[program] = {"executable_id": f"{identity.st_dev}:{identity.st_ino}"}
        except OSError as exc:
            result[program] = {"error": type(exc).__name__}
    return result


def _libc(name, argtypes):
    """glibc's own wrapper, or None. Python's pidfd calls use syscall(), which DroidDeck's hook
    answers with ENOSYS when it runs without proot; glibc's functions go through."""
    import ctypes
    try:
        function = getattr(ctypes.CDLL(None, use_errno=True), name)
    except (OSError, AttributeError):
        return None, ctypes
    function.argtypes = argtypes(ctypes)
    function.restype = ctypes.c_int
    return function, ctypes


def _native_call(name, argtypes, arguments, error):
    function, ctypes = _libc(name, argtypes)
    if function is None:
        raise error
    result = function(*arguments)
    if result < 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    return result


def pidfd_open(pid):
    """os.pidfd_open, and glibc's pidfd_open only when Python's answers ENOSYS."""
    try:
        return os.pidfd_open(pid, 0)
    except OSError as exc:
        if exc.errno != errno.ENOSYS:
            raise
        return _native_call("pidfd_open", lambda c: (c.c_int, c.c_uint), (pid, 0), exc)


def pidfd_send_signal(descriptor, signum):
    """signal.pidfd_send_signal, and glibc's only when Python's answers ENOSYS."""
    try:
        signal.pidfd_send_signal(descriptor, signum, None, 0)
    except OSError as exc:
        if exc.errno != errno.ENOSYS:
            raise
        _native_call("pidfd_send_signal", lambda c: (c.c_int, c.c_int, c.c_void_p, c.c_uint),
                     (descriptor, signum, None, 0), exc)


def pidfd_preflight():
    # Isolate unsupported/blocked syscalls (including a possible SIGSYS) from
    # Proton. The helper probes only itself with signal 0, then exits.
    if not callable(getattr(os, "pidfd_open", None)) or not callable(getattr(signal, "pidfd_send_signal", None)):
        return {"available": False, "reason": "pidfd_api_unavailable"}
    code = ("import os,sys; sys.path.insert(0," + repr(os.path.dirname(os.path.abspath(__file__)))
            + "); import softdenchi_observer as o; fd=o.pidfd_open(os.getpid()); "
            "o.pidfd_send_signal(fd,0); os.close(fd)")
    try:
        result = subprocess.run([sys.executable, "-c", code], timeout=5,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": False, "reason": type(exc).__name__}
    return {"available": result.returncode == 0, "returncode": result.returncode}


def _directory_owner(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return os.fstat(descriptor).st_uid
    finally:
        os.close(descriptor)


def snapshot(prefix, proc=Path("/proc"), native_references=None, loaders=None):
    """Read only selected env keys and argv[0]; never log full env or arguments.

    loaders is loader_identities() when running without proot. There getuid() is 0 and stat
    reports owner 0 for every process, so /proc entries are compared by fstat with this
    process's own entry instead (fstat reports the real owner)."""
    found = {}
    unreadable = 0
    expected = os.path.realpath(prefix)
    references = NATIVE_AUXILIARIES if native_references is None else native_references
    owner = _directory_owner(proc / str(os.getpid())) if loaders is not None else os.getuid()
    for entry in proc.iterdir():
        if not entry.name.isdecimal() or int(entry.name) == os.getpid():
            continue
        try:
            if (entry.stat().st_uid if loaders is None else _directory_owner(entry)) != owner:
                continue
            before = read_stat(stat_of(entry / "stat"))
            if before[0] in {"Z", "X"}:
                continue
            env = {}
            for item in (entry / "environ").read_bytes().split(b"\0"):
                key, sep, value = item.partition(b"=")
                if sep and key in {b"WINEPREFIX", b"SteamGameId", LAUNCH_KEY.encode()}:
                    env[key] = os.fsdecode(value)
            if b"WINEPREFIX" not in env or os.path.realpath(env[b"WINEPREFIX"]) != expected:
                continue
            raw = (entry / "cmdline").read_bytes().split(b"\0", 1)[0]
            executable, native_program, executable_error, executable_id = executable_identity(entry, references, loaders)
            after = read_stat(stat_of(entry / "stat"))
            if after[2] != before[2] or after[0] in {"Z", "X"} or not raw:
                unreadable += 1
                continue
            process = Process(int(entry.name), after[2], after[1], after[0],
                              image_path(os.fsdecode(raw)), env.get(b"SteamGameId", ""),
                              executable, native_program, executable_error, executable_id,
                              env.get(LAUNCH_KEY.encode(), ""))
            found[process.identity] = process
        except (FileNotFoundError, ProcessLookupError):
            # A process disappearing during observation is normal.
            continue
        except (OSError, ValueError, IndexError):
            unreadable += 1
    return found, unreadable


class Tracker:
    def __init__(self, target, game_id, grace=GAME_ABSENCE_GRACE, launch=None):
        self.target = target_path(target)
        self.directory = ntpath.dirname(self.target) if self.target else None
        self.payload = ntpath.splitext(self.target)[0] + ".bin" if self.target else None
        self.game_id = game_id
        self.grace = grace
        # This launch's LAUNCH_KEY value (mark_launch), or None when DroidDeck's handoff is off.
        self.launch = launch
        self.previous = {}
        self.baseline = None
        self.seen_game = False
        self.seen_handoff = False
        self.gone_since = None
        self.last_decision = None
        self.tracked_game = set()
        self.native_origins = {}
        self.last_proxy_state = None

    def in_launch(self, process):
        """Started by this launch under DroidDeck's handoff: it carries this launch's value and was
        not there before the launch. Always False when the handoff is off."""
        return (self.launch is not None and self.baseline is not None
                and process.launch == self.launch and process.identity not in self.baseline)

    def handed_off(self, process, processes):
        """A process of this launch whose parent is not a process of this prefix (under the handoff,
        Android's zygote): the parent proves nothing, and the launch value stands in for it."""
        return self.in_launch(process) and all(p.pid != process.parent for p in processes.values())

    def handoff_image(self, process):
        """Whether this process of the game's side proves the handoff past authentication. Under
        DroidDeck's handoff only a process of this launch does (Codex review of r5, high 1)."""
        image = process.image
        if image == self.target or not ntpath.splitdrive(image)[0]:
            return False
        if ntpath.splitext(image)[1] not in HANDOFF_EXTENSIONS and image != self.payload:
            return False
        return self.launch is None or self.in_launch(process)

    def role(self, process):
        image = process.image
        if image == SOFTDENCHI_PROXY:
            return "softdenchi_proxy"
        if image == SOFTDENCHI_SERVICE:
            return "softdenchi_service"
        # The launcher's first image is not necessarily the game's lasting image.
        # Treat executable payloads in the launch directory as game-side evidence.
        if self.target and (image == self.target or (
                ntpath.dirname(image) == self.directory
                and ntpath.splitext(image)[1] in GAME_PAYLOAD_EXTENSIONS)):
            return "game_image"
        if ntpath.basename(image) in INFRASTRUCTURE:
            return "infrastructure_name_only"
        if (ntpath.dirname(image) in SYSTEM_DIRECTORIES
                and ntpath.basename(image) in SYSTEM_HELPERS):
            return "infrastructure_name_only"
        return "unclassified"

    def update(self, processes, unreadable, now):
        events = []
        if self.baseline is None:
            self.baseline = set(processes)
        roles = {key: self.role(p) for key, p in processes.items()}
        # Propagate game lineage to other directories too. Never use an old PID
        # alone: inheritance is established while both parent and child are live.
        self.tracked_game.intersection_update(processes)
        for key, role in roles.items():
            if role == "game_image" and key not in self.baseline:
                self.tracked_game.add(key)
        changed = True
        while changed:
            changed = False
            parents = {processes[key].pid: processes[key] for key in self.tracked_game}
            for key, p in processes.items():
                if (p.parent in parents and parents[p.parent].started <= p.started
                        and key not in self.tracked_game
                        and key not in self.baseline
                        and roles[key] not in {"softdenchi_proxy", "softdenchi_service"}):
                    self.tracked_game.add(key)
                    changed = True
        for key in self.tracked_game:
            if roles[key] != "game_image":
                roles[key] = "game_descendant"
            if self.handoff_image(processes[key]):
                self.seen_handoff = True

        # A verified native binary is not sufficient: establish its origin while
        # its parent is visible. Game descendants continue to block game exit.
        self.native_origins = {
            key: origin for key, origin in self.native_origins.items()
            if key in processes and roles[key] == "unclassified"
            and processes[key].native_program == origin["native_program"]
            and processes[key].executable_id == origin["executable_id"]
        }
        for key in self.native_origins:
            roles[key] = "native_session_auxiliary"
        by_pid = {p.pid: p for p in processes.values()}
        changed = True
        while changed:
            changed = False
            for key, p in processes.items():
                if (roles[key] != "unclassified" or p.native_program not in NATIVE_AUXILIARIES
                        or not p.executable_id):
                    continue
                parent = by_pid.get(p.parent)
                if parent is None and self.handed_off(p, processes):
                    # Handed off by DroidDeck (dbus-launch from winedevice.exe): its parent is zygote.
                    self.native_origins[key] = {
                        "proof": "proc_exe_samefile", "native_program": p.native_program,
                        "executable_id": p.executable_id, "basis": "launch_environment",
                        "parent_identity": [p.parent, None], "parent_image": None, "wine_anchor": None,
                    }
                    roles[key] = "native_session_auxiliary"
                    changed = True
                    continue
                if parent is None or parent.started > p.started:
                    continue
                parent_role = roles[parent.identity]
                windows_parent = (parent_role == "infrastructure_name_only"
                                  and ntpath.dirname(parent.image) in SYSTEM_DIRECTORIES)
                if not windows_parent and parent_role != "native_session_auxiliary":
                    continue
                anchor = ([parent.pid, parent.started] if windows_parent
                          else self.native_origins[parent.identity]["wine_anchor"])
                self.native_origins[key] = {
                    "proof": "proc_exe_samefile", "native_program": p.native_program,
                    "executable_id": p.executable_id, "basis": "parent",
                    "parent_identity": [parent.pid, parent.started], "parent_image": parent.image,
                    "wine_anchor": anchor,
                }
                roles[key] = "native_session_auxiliary"
                changed = True

        for key, p in processes.items():
            previous = self.previous.get(key)
            record = {**self.process_record(p, roles[key]),
                      "preexisting": key in self.baseline,
                      "game_id_match": bool(self.game_id) and p.game_id == self.game_id}
            if record != previous:
                events.append({"event": "process", **record})
        for key, record in self.previous.items():
            if key not in processes:
                events.append({"event": "no_longer_observed", "pid": record["pid"],
                               "started": record["started"], "role": record["role"]})

        game = [p for key, p in processes.items() if key in self.tracked_game]
        proxies = [p for key, p in processes.items() if roles[key] == "softdenchi_proxy"]
        proxy_state = frozenset((p.identity, p.executable_id, p.game_id) for p in proxies)
        if self.last_proxy_state is not None and proxy_state != self.last_proxy_state:
            self.gone_since = None
        self.last_proxy_state = proxy_state
        blockers = []
        if not self.target:
            blockers.append("unsupported_target_path")
        if unreadable:
            blockers.append("incomplete_proc_snapshot")
        if any(key in self.baseline and role == "game_image" for key, role in roles.items()):
            blockers.append("preexisting_game_image")
        if any(p.game_id and self.game_id and p.game_id != self.game_id for p in processes.values()):
            blockers.append("different_game_id_in_prefix")
        if any(role == "unclassified" for role in roles.values()):
            blockers.append("unclassified_prefix_process")
        if any(p.identity in self.baseline for p in proxies):
            blockers.append("preexisting_proxy")
        if game:
            self.seen_game = True
            self.gone_since = None
            phase = "game_processes_present"
        elif not self.seen_game:
            phase = "awaiting_game_observation"
        elif blockers:
            self.gone_since = None
            phase = "indeterminate"
        else:
            if self.gone_since is None:
                self.gone_since = now
            phase = "game_absence_grace"
            if now - self.gone_since >= self.grace:
                phase = "helpers_remaining_candidate" if proxies else "no_proxy_observed"
        decision = {"phase": phase, "blockers": sorted(blockers),
                    "proxy_candidates": [[p.pid, p.started] for p in sorted(proxies, key=lambda p: p.pid)],
                    "unclassified_processes": [self.process_record(p, roles[p.identity])
                                               for p in sorted(processes.values(), key=lambda p: p.pid)
                                               if roles[p.identity] == "unclassified"],
                    "game_processes": [self.process_record(p, roles[p.identity])
                                       for p in sorted(game, key=lambda p: p.pid)],
                    "proxy_processes": [self.process_record(p, "softdenchi_proxy")
                                        for p in sorted(proxies, key=lambda p: p.pid)],
                    "native_auxiliary_processes": [self.process_record(p, roles[p.identity])
                                                   for p in sorted(processes.values(), key=lambda p: p.pid)
                                                   if roles[p.identity] == "native_session_auxiliary"],
                    "session_exit_verified": False,
                    "game_handoff_observed": self.seen_handoff,
                    "unreadable_processes": unreadable, "cleanup_requires_revalidation": True}
        if decision != self.last_decision:
            events.append({"event": "decision", **decision})
        self.last_decision = decision
        self.previous = {
            key: {**self.process_record(p, roles[key]), "preexisting": key in self.baseline,
                  "game_id_match": bool(self.game_id) and p.game_id == self.game_id}
            for key, p in processes.items()
        }
        return events

    def process_record(self, process, role):
        return {"pid": process.pid, "started": process.started, "parent": process.parent,
                "image": process.image, "role": role, "executable": process.executable,
                "native_program": process.native_program, "executable_error": process.executable_error,
                "executable_id": process.executable_id,
                "native_origin": self.native_origins.get(process.identity),
                # Whether it carries this launch's value; None when the handoff is off (no value given).
                "launch_match": None if self.launch is None else process.launch == self.launch}


class ProxyCleanup:
    """One SIGTERM batch per launch; no PID-based fallback or auxiliary cleanup."""

    def __init__(self, prefix, tracker, emit, stopped, reader=None, launcher_pid=None, wineserver_path=None):
        self.prefix = prefix
        self.tracker = tracker
        self.emit = emit
        self.stopped = stopped
        self.reader = snapshot if reader is None else reader
        self.launcher_pid = os.getpid() if launcher_pid is None else launcher_pid
        self.wineserver_path = wineserver_path
        self.attempted = False
        self.unavailable = False
        self.last_rejection = None
        self.signalled = []
        self.sent_at = None
        self.reported = False
        self.game_origins = {}

    @staticmethod
    def fingerprint(process):
        return (process.identity, process.image, process.game_id, process.executable,
                process.executable_id, process.executable_error, process.native_program)

    def launcher(self, processes):
        # This Proton's direct child, or under DroidDeck's handoff this launch's handed-off one.
        found = [p for p in processes.values()
                 if ntpath.dirname(p.image) in SYSTEM_DIRECTORIES
                 and ntpath.basename(p.image) in {"steam.exe", "umu.exe"}
                 and (p.parent == self.launcher_pid or self.tracker.handed_off(p, processes))
                 and p.game_id == self.tracker.game_id
                 and p.executable_id and p.executable and not p.executable_error and not p.native_program]
        return found[0] if len(found) == 1 else None

    @staticmethod
    def same_wine(process, launcher):
        return (process.game_id == launcher.game_id and process.executable_id == launcher.executable_id
                and process.executable == launcher.executable
                and not process.executable_error and not process.native_program)

    def observe_origins(self, processes, unreadable):
        """Remember only concurrently observed game ancestry under this Wine launcher."""
        launcher = self.launcher(processes)
        if launcher is None:
            self.game_origins.clear()
            return
        signature = self.fingerprint(launcher)
        self.game_origins = {
            key: proof for key, proof in self.game_origins.items()
            if key in processes and self.fingerprint(processes[key]) == proof["fingerprint"]
            and proof["launcher"] == signature
        }
        if unreadable or not self.tracker.game_id:
            return
        by_pid = {p.pid: p for p in processes.values()}
        games = {p.pid: p for p in processes.values()
                 if p.identity in self.tracker.tracked_game and p.identity not in self.tracker.baseline
                 and self.same_wine(p, launcher)}
        anchors = {}
        for game in games.values():
            cursor = game
            visited = set()
            while cursor.pid in games and cursor.identity not in visited:
                visited.add(cursor.identity)
                parent = by_pid.get(cursor.parent)
                if parent is None or parent.started > cursor.started:
                    break
                if parent.identity == launcher.identity:
                    anchors[game.pid] = game
                    break
                cursor = parent
        self.observe_launch_origins(processes, launcher, signature, games)
        # New proof is acquired only while a verified game process is still live.
        if not anchors:
            return
        changed = True
        while changed:
            changed = False
            for p in processes.values():
                if (p.image != SOFTDENCHI_PROXY or p.identity in self.game_origins
                        or p.identity in self.tracker.baseline or not self.same_wine(p, launcher)
                        or (self.tracker.launch is not None and not self.tracker.in_launch(p))):
                    # Under the handoff a proxy without this launch's value is never inherited into
                    # (Codex review of 1.4.3, 3rd medium 1).
                    continue
                parent = by_pid.get(p.parent)
                if parent is None or parent.started > p.started:
                    continue
                inherited = self.game_origins.get(parent.identity)
                if parent.pid in anchors:
                    anchor = anchors[parent.pid]
                    game_anchor = {"pid": anchor.pid, "started": anchor.started,
                                   "image": anchor.image, "executable_id": anchor.executable_id}
                elif inherited is not None:
                    game_anchor = inherited["game_anchor"]
                else:
                    continue
                proof = {"fingerprint": self.fingerprint(p), "launcher": signature,
                         "game_anchor": game_anchor, "parent_identity": list(parent.identity)}
                self.game_origins[p.identity] = proof
                self.emit({"event": "proxy_game_origin_observed", "pid": p.pid, "started": p.started,
                           "parent_identity": proof["parent_identity"], "game_anchor": game_anchor,
                           "executable_id": p.executable_id})
                changed = True

    def observe_launch_origins(self, processes, launcher, signature, games):
        """Under DroidDeck's handoff the lineage of an SdProxy is not visible. An SdProxy of this launch
        (its value, same Wine and game ID as the launcher, not there before the launch) gets proof only
        while a game process of this launch (its value) is live beside it. Either may be handed off or
        not, as the handoff can fall back to an ordinary exec for one program (Codex review of 1.4.3)."""
        if self.tracker.launch is None:
            return
        live = [game for game in games.values() if self.tracker.in_launch(game)]
        if not live:
            return
        anchor = min(live, key=lambda game: game.identity)
        game_anchor = {"pid": anchor.pid, "started": anchor.started, "image": anchor.image,
                       "executable_id": anchor.executable_id}
        for p in processes.values():
            if (p.image != SOFTDENCHI_PROXY or p.identity in self.game_origins
                    or not self.tracker.in_launch(p) or not self.same_wine(p, launcher)):
                continue
            proof = {"fingerprint": self.fingerprint(p), "launcher": signature, "game_anchor": game_anchor,
                     "parent_identity": [p.parent, None], "basis": "launch_environment"}
            self.game_origins[p.identity] = proof
            self.emit({"event": "proxy_game_origin_observed", "pid": p.pid, "started": p.started,
                       "parent_identity": proof["parent_identity"], "game_anchor": game_anchor,
                       "executable_id": p.executable_id, "basis": "launch_environment"})

    def game_origin_confirmed(self, process, processes, launcher):
        proof = self.game_origins.get(process.identity)
        if proof is not None and proof.get("basis") == "launch_environment":
            # Still this launch's proxy with the same identity, under the same launcher.
            return (proof["fingerprint"] == self.fingerprint(process)
                    and proof["launcher"] == self.fingerprint(launcher)
                    and self.tracker.in_launch(process))
        by_pid = {p.pid: p for p in processes.values()}
        cursor = process
        visited = set()
        while cursor.image == SOFTDENCHI_PROXY:
            proof = self.game_origins.get(cursor.identity)
            if (cursor.identity in visited or proof is None
                    or proof["fingerprint"] != self.fingerprint(cursor)
                    or proof["launcher"] != self.fingerprint(launcher)):
                return False
            visited.add(cursor.identity)
            parent = by_pid.get(cursor.parent)
            if parent is None or parent.started > cursor.started:
                return False
            if parent.identity == launcher.identity:
                return True
            cursor = parent
        return False

    def origin_of(self, key):
        """How the proxy was tied to this launch, for the log: lineage seen beside the game, this launch's
        value under the handoff (no lineage seen), or the service path / the pinned batch."""
        proof = self.game_origins.get(key)
        if proof is None:
            return "service_or_pinned_batch"
        return "launch_environment" if proof.get("basis") == "launch_environment" else "observed_game_ancestry"

    def reject(self, reason):
        if reason != self.last_rejection:
            self.emit({"event": "cleanup_skipped", "reason": reason})
            self.last_rejection = reason

    def readiness(self, continuing=False):
        if self.stopped():
            return "observer_stopping"
        decision = self.tracker.last_decision or {}
        allowed = {"helpers_remaining_candidate"}
        if continuing and self.signalled:
            # Removing a parent ourselves changes the candidate set and resets
            # the tracker grace. Finish only the already pinned, rechecked batch.
            allowed.add("game_absence_grace")
        if decision.get("phase") not in allowed or decision.get("blockers") or decision.get("game_processes"):
            return "candidate_conditions_changed"
        if not self.tracker.seen_handoff:
            return "game_handoff_not_observed"
        if not self.tracker.game_id:
            return "missing_game_id"
        return None

    def targets(self, processes):
        launcher = self.launcher(processes)
        if launcher is None:
            return {}, "launcher_identity_not_confirmed"
        for p in processes.values():
            if (self.tracker.role(p) != "infrastructure_name_only"
                    or ntpath.dirname(p.image) in SYSTEM_DIRECTORIES):
                continue
            # Under the handoff the first wineserver's parent is zygote and the one it forks has that
            # first one as its parent: the launch value stands in for the launcher as the parent.
            if (ntpath.basename(p.image) != "wineserver"
                    or (p.parent != launcher.pid and not self.tracker.in_launch(p))
                    or p.game_id != self.tracker.game_id or p.executable_error or not self.wineserver_path):
                return {}, "unverified_infrastructure_process"
            try:
                identity = Path(self.wineserver_path).stat()
            except OSError:
                return {}, "wineserver_reference_unavailable"
            if p.executable_id != f"{identity.st_dev}:{identity.st_ino}":
                return {}, "wineserver_identity_not_confirmed"
        by_pid = {p.pid: p for p in processes.values()}
        targets = {p.identity: p for p in processes.values() if p.image == SOFTDENCHI_PROXY}
        if not targets:
            return {}, "no_proxy_remaining"
        for p in targets.values():
            # Under the handoff every proxy of the batch carries this launch's value, whatever proves it.
            if (p.identity in self.tracker.baseline or p.game_id != self.tracker.game_id
                    or p.executable_id != launcher.executable_id or not p.executable
                    or p.executable_error or p.native_program
                    or (self.tracker.launch is not None and not self.tracker.in_launch(p))):
                return {}, "proxy_identity_not_confirmed"
            if self.game_origin_confirmed(p, processes, launcher):
                continue
            cursor = p
            visited = set()
            while cursor.image == SOFTDENCHI_PROXY:
                if cursor.identity in visited:
                    return {}, "proxy_origin_not_confirmed"
                visited.add(cursor.identity)
                parent = by_pid.get(cursor.parent)
                if parent is None or parent.started > cursor.started:
                    return {}, "proxy_origin_not_confirmed"
                cursor = parent
            if (cursor.image != SOFTDENCHI_SERVICE or cursor.game_id != self.tracker.game_id
                    or cursor.executable_id != launcher.executable_id
                    or cursor.executable_error or cursor.native_program):
                return {}, "proxy_origin_not_confirmed"
            service_parent = by_pid.get(cursor.parent)
            if (service_parent is None or service_parent.started > cursor.started
                    or ntpath.dirname(service_parent.image) not in SYSTEM_DIRECTORIES
                    or ntpath.basename(service_parent.image) != "services.exe"
                    or service_parent.parent != launcher.pid
                    or service_parent.game_id != self.tracker.game_id
                    or service_parent.executable_id != launcher.executable_id):
                return {}, "service_origin_not_confirmed"
        return targets, None

    def attempt(self, processes, now):
        if self.attempted or self.unavailable:
            return
        reason = self.readiness()
        if reason:
            self.reject(reason)
            return
        targets, reason = self.targets(processes)
        if reason:
            self.reject(reason)
            return
        if not callable(getattr(os, "pidfd_open", None)) or not callable(getattr(signal, "pidfd_send_signal", None)):
            self.unavailable = True
            self.reject("pidfd_api_unavailable")
            return
        descriptors = {}
        try:
            # Pin every selected kernel process, then re-read /proc. PID reuse
            # after that read cannot redirect a pidfd to a replacement process.
            for key, p in targets.items():
                descriptors[key] = pidfd_open(p.pid)
            for key, p in targets.items():
                fresh, unreadable = self.reader(self.prefix)
                for event in self.tracker.update(fresh, unreadable, time.monotonic()):
                    self.emit(event)
                self.observe_origins(fresh, unreadable)
                current = fresh.get(key)
                if current is None:
                    self.emit({"event": "cleanup_target_gone", "pid": p.pid, "started": p.started})
                    continue
                reason = self.readiness(continuing=True)
                active = {q.identity for q in fresh.values() if q.image == SOFTDENCHI_PROXY}
                if reason or not active.issubset(targets):
                    self.reject(reason or "new_proxy_appeared")
                    break
                if not self.signalled:
                    verified, reason = self.targets(fresh)
                    if reason or set(verified) != set(targets):
                        self.reject(reason or "proxy_batch_changed")
                        break
                if (current.image != p.image or current.executable_id != p.executable_id
                        or current.executable != p.executable or current.executable_error
                        or current.native_program or current.game_id != p.game_id
                        or current.launch != p.launch):
                    self.reject("proxy_changed_before_signal")
                    break
                if self.stopped():
                    self.reject("observer_stopping")
                    break
                pidfd_send_signal(descriptors[key], signal.SIGTERM)
                self.attempted = True
                self.sent_at = now
                self.signalled.append(key)
                self.emit({"event": "cleanup_sigterm_sent", "pid": p.pid, "started": p.started,
                           "executable_id": p.executable_id, "method": "pidfd",
                           "origin": self.origin_of(key)})
        except ProcessLookupError:
            self.reject("target_exited_during_cleanup")
        except (OSError, NotImplementedError) as exc:
            self.unavailable = True
            self.emit({"event": "cleanup_failed", "error_type": type(exc).__name__,
                       "errno": getattr(exc, "errno", errno.ENOSYS)})
        finally:
            for descriptor in descriptors.values():
                os.close(descriptor)

    def report(self, processes, now):
        if self.sent_at is None or self.reported or now - self.sent_at < 5:
            return
        self.reported = True
        self.emit({"event": "cleanup_followup", "remaining_signalled": [list(key) for key in self.signalled
                                                                        if key in processes],
                   "decision": self.tracker.last_decision})


def cleanup_enabled(env):
    return env.get("PROTON_SOFTDENCHI_CLEANUP", "1") != "0"


# PROTON_SOFTDENCHI_DIAG=1, set only for a launch under investigation (a game whose window does not
# open after authentication): proton gives Wine these channels unless WINEDEBUG is already set, so
# each process's modules show whether it got past Wine's start-up (Wine's err messages stay on, its
# fixme messages are off), and the observer samples the state of this prefix's processes once the
# game has been seen: every DIAGNOSTIC_SECONDS for DIAGNOSTIC_DENSE_SECONDS, then every
# DIAGNOSTIC_SPARSE_SECONDS, so a long session grows the log more slowly (still without a limit).
DIAGNOSTIC_KEY = "PROTON_SOFTDENCHI_DIAG"
DIAGNOSTIC_WINEDEBUG = "+timestamp,+pid,+tid,+loaddll,fixme-all"
DIAGNOSTIC_SECONDS = 10
DIAGNOSTIC_DENSE_SECONDS = 300
DIAGNOSTIC_SPARSE_SECONDS = 60
WCHAN_LIMIT = 64
# Threads read per process for a sample, so a sample's reads stay bounded beside the observation.
THREAD_LIMIT = 128
# Seconds stop() waits for a sample still being read.
DIAGNOSTIC_STOP_WAIT = 1


def diagnostics_wanted(env):
    return env.get(DIAGNOSTIC_KEY) == "1"


def observer_wanted(env):
    """proton starts the observer when cleanup is on, or when only observing or diagnostics are asked for."""
    return cleanup_enabled(env) or env.get("PROTON_SOFTDENCHI_OBSERVE") == "1" or diagnostics_wanted(env)


def process_detail(pid, started, proc=Path("/proc")):
    """State, threads, their states and CPU time of one process, for the diagnostic sample. None when
    the PID is gone or now names another process (its start time changed)."""
    entry = proc / str(pid)
    try:
        fields = stat_fields(stat_of(entry / "stat"))
        if int(fields[19]) != started:
            return None
        detail = {"state": fields[0], "threads": int(fields[17]),
                  "cpu_ticks": int(fields[11]) + int(fields[12])}
    except (FileNotFoundError, ProcessLookupError):
        return None
    except (OSError, ValueError, IndexError) as exc:
        return {"error": type(exc).__name__}
    states = {}
    try:
        for count, task in enumerate((entry / "task").iterdir()):
            if count == THREAD_LIMIT:
                detail["thread_states_omitted"] = True
                break
            try:
                state = stat_fields(stat_of(task / "stat"))[0]
            except (OSError, ValueError, IndexError):
                state = "?"
            states[state] = states.get(state, 0) + 1
        detail["thread_states"] = dict(sorted(states.items()))
    except OSError as exc:
        detail["thread_states_error"] = type(exc).__name__
    try:
        detail["wchan"] = (entry / "wchan").read_bytes().decode("ascii", "replace")[:WCHAN_LIMIT]
    except OSError as exc:
        detail["wchan_error"] = type(exc).__name__
    return detail


class Observer:
    def __init__(self, env, target, output, mirror=None, wineserver_path=None):
        self.prefix = env["WINEPREFIX"]
        # env is the environment the Wine launcher starts with: under DroidDeck's handoff this
        # launch's value goes into it here, before the baseline is read and Wine starts.
        self.tracker = Tracker(target, env.get("SteamGameId", ""), launch=mark_launch(env))
        self.output = output
        self.outputs = [output] if mirror is None or mirror is output else [output, mirror]
        self.stop_event = threading.Event()
        self.thread = None
        self.started = time.monotonic()
        self.launcher_returned_at = None
        # (processes, unreadable, wall, elapsed, kind), replaced as one value after each read.
        self.last_observation = None
        # Cleanup is on unless PROTON_SOFTDENCHI_CLEANUP is "0" (proton starts the observer
        # under the same condition).
        self.cleanup_enabled = cleanup_enabled(env)
        self.diagnostics = diagnostics_wanted(env)
        # Whether Wine got the diagnostic channels (not the value: a WINEDEBUG set elsewhere is not logged).
        self.winedebug = (env.get("WINEDEBUG") == DIAGNOSTIC_WINEDEBUG) if self.diagnostics else None
        self.diagnostic_at = None
        self.diagnostic_first = None
        # A sample is read and written by a worker of its own, so it never delays the next observation;
        # while one still runs, the next is skipped (Codex review of r5, medium). emit() is shared.
        self.diagnostic_worker = None
        self.emit_lock = threading.Lock()
        self.diagnostic_cpu = {}
        self.loaders = loader_identities(env)
        self.cleaner = (ProxyCleanup(self.prefix, self.tracker, self.emit, self.stop_event.is_set,
                                    reader=lambda prefix: self.observe(prefix, "pre_send"),
                                    wineserver_path=wineserver_path)
                        if self.cleanup_enabled else None)

    def observe(self, prefix, kind):
        processes, unreadable = snapshot(prefix, loaders=self.loaders)
        self.last_observation = (processes, unreadable, time.time(), time.monotonic(), kind)
        return processes, unreadable

    def emit(self, event):
        event = {"schema": 6, "elapsed": round(time.monotonic() - self.started, 3),
                 "wall": round(time.time(), 3), **event}
        line = "softdenchi-observer " + json.dumps(event, ensure_ascii=True) + "\n"
        with self.emit_lock:
            for output in self.outputs:
                try:
                    output.write(line)
                    output.flush()
                except (OSError, ValueError):
                    # Still write the other destination if one log is unavailable.
                    pass

    def poll(self):
        processes, unreadable = self.observe(self.prefix, "periodic")
        for event in self.tracker.update(processes, unreadable, time.monotonic()):
            self.emit(event)
        if self.cleaner is not None:
            self.cleaner.observe_origins(processes, unreadable)
            now = time.monotonic()
            if self.tracker.last_decision["phase"] == "helpers_remaining_candidate":
                self.cleaner.attempt(processes, now)
            self.cleaner.report(processes, now)

    def start(self):
        preflight = pidfd_preflight() if self.cleanup_enabled else {"available": False, "reason": "observe_only"}
        if self.cleaner is not None and not preflight["available"]:
            self.cleaner.unavailable = True
        self.emit({"event": "start", "observe_only": not self.cleanup_enabled, "poll_seconds": 1,
                   "cleanup_enabled": self.cleanup_enabled,
                   "without_proot": self.loaders is not None,
                   "handoff_launch_value": self.tracker.launch is not None,
                   "cleanup_preflight": preflight,
                   "pidfd_available": callable(getattr(os, "pidfd_open", None))
                                      and callable(getattr(signal, "pidfd_send_signal", None)),
                   "grace_seconds": self.tracker.grace,
                   "diagnostics": self.diagnostics,
                   "diagnostic_winedebug_default": self.winedebug,
                   "native_reference_status": native_reference_status(),
                   "limits": ["sampled_proc_not_wine_system_flags", "authentication_state_unknown",
                              "prefix_membership_not_session_ownership",
                              "processes_without_readable_wineprefix_not_associated",
                              "argv0_not_verified_executable_image",
                              "native_auxiliary_lifetime_not_cleaned_up",
                              "unobserved_short_lived_processes_and_handoffs"]})
        if self.cleaner is not None and self.cleaner.unavailable:
            self.emit({"event": "cleanup_skipped", "reason": "pidfd_preflight_failed"})
        # Capture baseline before starting the game.
        self.poll()
        self.thread = threading.Thread(target=self.run, name="softdenchi-observer", daemon=True)
        self.thread.start()

    def run(self):
        try:
            heartbeat = time.monotonic()
            while not self.stop_event.wait(1):
                self.poll()
                if self.diagnostics:
                    self.diagnose(time.monotonic())
                if time.monotonic() - heartbeat >= 30:
                    self.emit({"event": "heartbeat", "decision": self.tracker.last_decision})
                    heartbeat = time.monotonic()
        except Exception as exc:  # noqa: BLE001 -- diagnostics must not affect game execution
            self.emit({"event": "observation_failed", "error_type": type(exc).__name__})

    def diagnose(self, now):
        """After the game was first seen, the state of each process of the last read (intervals above).
        Written while the launch runs, as a session stopped from the notification writes no stop."""
        if not self.tracker.seen_game:
            return
        if self.diagnostic_at is not None:
            dense = now - self.diagnostic_first < DIAGNOSTIC_DENSE_SECONDS
            if now - self.diagnostic_at < (DIAGNOSTIC_SECONDS if dense else DIAGNOSTIC_SPARSE_SECONDS):
                return
        else:
            self.diagnostic_first = now
        self.diagnostic_at = now
        if self.diagnostic_worker is not None and self.diagnostic_worker.is_alive():
            self.emit({"event": "diagnostic_skipped", "reason": "previous_sample_running"})
            return
        try:
            # What the worker reads of the observation, taken here (the observation thread changes the rest).
            view = (self.last_observation, frozenset(self.tracker.tracked_game),
                    self.tracker.last_decision["phase"])
            self.diagnostic_worker = threading.Thread(target=self.diagnostic_run, args=(view,),
                                                      name="softdenchi-diagnostics", daemon=True)
            self.diagnostic_worker.start()
        except Exception as exc:  # noqa: BLE001 -- diagnostics must not stop the observation
            self.diagnostic_worker = None
            self.emit({"event": "diagnostic_failed", "error_type": type(exc).__name__})

    def diagnostic_run(self, view):
        try:
            self.emit({"event": "diagnostic_sample", **self.diagnostic_sample(view)})
        except Exception as exc:  # noqa: BLE001 -- diagnostics must not stop the observation
            self.emit({"event": "diagnostic_failed", "error_type": type(exc).__name__})

    def diagnostic_sample(self, view):
        (processes, unreadable, _wall, monotonic, _kind), game, phase = view
        listed = sorted(processes.values(), key=lambda p: p.pid)
        entries, size, cpu = [], 0, {}
        for p in listed[:OBSERVATION_LIMIT]:
            detail = process_detail(p.pid, p.started)
            item = {"pid": p.pid, "started": p.started, "image": p.image[:IMAGE_LIMIT],
                    "static_role": self.tracker.role(p), "game": p.identity in game}
            if detail is None:
                item["gone"] = True
            else:
                item.update(detail)
                if "cpu_ticks" in detail:
                    cpu[p.identity] = detail["cpu_ticks"]
                    previous = self.diagnostic_cpu.get(p.identity)
                    item["cpu_ticks_since_last"] = None if previous is None else detail["cpu_ticks"] - previous
            size += len(json.dumps(item, ensure_ascii=True))
            if size > SUMMARY_BYTES:
                break
            entries.append(item)
        self.diagnostic_cpu = cpu
        return {"observed_elapsed": round(monotonic - self.started, 3), "phase": phase,
                "unreadable_processes": unreadable, "omitted": len(listed) - len(entries), "processes": entries}

    def launcher_returned(self):
        """Called by Proton right after the Wine launcher returned a value (not on exceptions)."""
        self.launcher_returned_at = (time.time(), time.monotonic())

    def observation_summary(self):
        observation = self.last_observation
        if observation is None:
            return None
        processes, unreadable, wall, monotonic, kind = observation
        listed = sorted(processes.values(), key=lambda p: p.pid)
        # static_role is the image-only classification, not the lineage-aware role of decisions.
        # Bounded in count and bytes: this is written synchronously on the exit path.
        entries, size = [], 0
        for p in listed[:OBSERVATION_LIMIT]:
            item = {"pid": p.pid, "started": p.started, "image": p.image[:IMAGE_LIMIT],
                    "static_role": self.tracker.role(p)}
            size += len(json.dumps(item, ensure_ascii=True))
            if size > SUMMARY_BYTES:
                break
            entries.append(item)
        return {"kind": kind, "wall": round(wall, 3), "elapsed": round(monotonic - self.started, 3),
                "unreadable_processes": unreadable, "omitted": len(listed) - len(entries), "processes": entries}

    def stop(self, returncode=None):
        returned = self.launcher_returned_at
        self.stop_event.set()
        timed_out = False
        if self.thread is not None and self.thread.ident is not None:
            self.thread.join(timeout=2)
            timed_out = self.thread.is_alive()
        # A diagnostic sample still being read gets a short wait, so it is written before the stop line.
        diagnostic_timed_out = None
        if self.diagnostic_worker is not None:
            self.diagnostic_worker.join(timeout=DIAGNOSTIC_STOP_WAIT)
            diagnostic_timed_out = self.diagnostic_worker.is_alive()
        try:
            summary = self.observation_summary()
        except Exception as exc:  # noqa: BLE001 -- diagnostics must not affect game execution
            summary = {"error_type": type(exc).__name__}
        self.emit({"event": "stop", "observe_only": not self.cleanup_enabled,
                   "launcher_returncode": returncode,
                   "launcher_returned_wall": None if returned is None else round(returned[0], 3),
                   "launcher_returned_elapsed": None if returned is None else round(returned[1] - self.started, 3),
                   "observer_join_timed_out": timed_out,
                   "diagnostic_join_timed_out": diagnostic_timed_out,
                   "last_observation": summary,
                   "cleanup_signalled": [list(key) for key in self.cleaner.signalled] if self.cleaner else []})
