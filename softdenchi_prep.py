"""Prepare a new prefix for SoftDenchi inside DroidDeck's ordinary launch of the game.

The prefix preparation tool (``prepare.sh``) writes a request into the game's place
(~/.local/state/droiddeck-prefix-preparation/launch/<ID>/, preparation_launch.py). This Proton
reads it in the next launch of that game, before the prefix is made, and prepares the new prefix
in that launch: the asset copies are checked against the table fixed in this Proton, MFC42 is put
into syswow64, DroidDeck's VC++ "installed" record inherited from this Proton's template is
released, the SoftDenchi runtime is installed with its silent arguments, the SdProxy processes
this preparation started are sent SIGTERM through a pidfd, and the prefix is checked offline with
the tool's own inspection. Then the game starts ("game") or the launch ends with status 0 ("exit").

Whether a prefix was prepared is kept by the mark in its compatdata folder (``preparing`` when the
request is taken, before the prefix is made; ``done`` once it is checked). A launch without a mark
and without a place reads nothing more (every game this Proton runs that was never requested,
such as the games the tool prepared before). A ``done`` prefix starts without reading the request.
A launch after a stopped preparation removes that unfinished prefix and prepares again, but only
when the request, the mark, the result and the prefix say it is this Proton's own unfinished
prefix and nothing else used it (design 6.4). Any other unclear state stops the launch, removes
nothing and writes the reason to stopped.json and the session log.
"""

import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# Installed: the tool's shared modules lie beside this file. In the source tree: below banner-proton.
for _folder in (HERE, os.path.join(HERE, "banner-proton", "prefix-preparation")):
    if os.path.isfile(os.path.join(_folder, "preparation_launch.py")) and _folder not in sys.path:
        sys.path.insert(0, _folder)
        break

import preparation_launch as launch

VERSION_FILE = "softdenchi_prep_version"
TEMPLATE_FILE = "softdenchi_template.json"
VERBS = ("waitforexitandrun", "run")
VERSION_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
# The installer's MSI log lines, as the tool's installer log (preparation_installer_log.py).
INSTALLER_DEBUG = "fixme-all,warn+msi"
# Seconds. The installer itself is waited for without a limit.
WAIT_RELEASE = 180  # reg.exe and the prefix's Wine stopping after it
WAIT_STOP = 180  # SdProxy and the prefix's Wine stopping after the installer
WAIT_CONFIRM = 60  # wineserver -w once no process of the prefix is seen
POLL = 0.5
STOP_KIND = "softdenchi-launch-preparation-stop"


class Stop(Exception):
    """A reason to stop the launch; the game is not started. ``code`` names the case for the tool."""

    def __init__(self, reason, code="stopped"):
        super().__init__(reason)
        self.code = code


def own_version(here=None):
    """This Proton's version name, as the tool names its folder (SoftDenchi-Prep-Proton <name>)."""
    here = HERE if here is None else here
    try:
        with open(os.path.join(here, VERSION_FILE), "rb") as stream:
            text = stream.read(128).decode("ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return text if VERSION_NAME.fullmatch(text) else None


def same_place(a, b):
    try:
        return os.path.realpath(a) == os.path.realpath(b)
    except (OSError, ValueError):
        return False


def _own(info):
    # Without proot DroidDeck's hook reports getuid() as 0 while fstat shows the real owner.
    return info.st_uid in {os.getuid(), os.getresuid()[0]}


def _private(info):
    return _own(info) and not info.st_mode & 0o022


def _without_trailing(path):
    """The path without trailing "/" and "/." parts, so that O_NOFOLLOW applies to the compatdata
    folder itself (a link stays a link). Nothing else is normalised: a path ending in ".." gives a
    name that is not a number, which this module leaves alone."""
    if type(path) is not str:
        return path
    while True:
        trimmed = path.rstrip("/")
        if trimmed.endswith("/."):
            trimmed = trimmed[:-2]
        elif trimmed == ".":
            trimmed = ""
        if trimmed == path:
            return path or "/"
        path = trimmed


def native_handoff(env):
    return "DDNATV_ROOT" in env and bool(env.get("DD_SPAWN")) and bool(env.get("DD_HANDOFF"))


def _write_new(directory_fd, name, data, mode=0o600):
    """Write ``name`` through a new temporary file and a rename (replacing ``name``)."""
    temporary = name + ".tmp-" + secrets.token_hex(4)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=directory_fd)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
    except BaseException:
        try:
            os.unlink(temporary, dir_fd=directory_fd)
        except OSError:
            pass
        raise
    os.fsync(directory_fd)


def _json_bytes(data):
    return (json.dumps(data, indent=1, sort_keys=True) + "\n").encode("utf-8")


# -- the decision of each launch (design 6.2) ------------------------------------------------------


class Launch:
    """One launch's view of its compatdata folder and request place."""

    def __init__(self, verb, env, compatdata, exe, lib_dir, prefix_version, default_pfx_dir, log,
                 here=None, observer=None):
        compatdata = _without_trailing(compatdata)
        self.verb, self.env, self.compatdata, self.exe = verb, env, compatdata, exe
        self.lib_dir, self.prefix_version, self.default_pfx_dir = lib_dir, prefix_version, default_pfx_dir
        self.log, self.here = log, HERE if here is None else here
        self._observer = observer
        self.name = os.path.basename(compatdata) if type(compatdata) is str else ""
        self.id = launch.folder_id(self.name)
        self.place = None if self.id is None else os.path.join(launch.place_root(env), self.id)
        self.place_fd = self.compat_fd = self.lock_fd = None
        self.request = self.record = self.template = None

    @property
    def observer(self):
        if self._observer is None:
            import softdenchi_observer
            self._observer = softdenchi_observer
        return self._observer

    def note(self, text):
        try:
            self.log("SoftDenchi preparation: " + text)
        except Exception:  # noqa: BLE001, S110 -- a log line must not change the launch
            pass

    def close(self):
        for name in ("lock_fd", "place_fd", "compat_fd"):
            fd = getattr(self, name)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, name, None)

    # The checks are written in the order of design 6.2's table: the first row that applies decides.

    def decide(self):
        """None: go on to the game (nothing to do). "claimed": a request was taken and the prefix is to
        be prepared (after init_session). Raises Stop otherwise."""
        if self.verb not in VERBS or self.id is None:
            return None
        place = self._place_kind()
        try:
            self.compat_fd = launch.open_folder(self.compatdata)
        except FileNotFoundError:
            self.compat_fd = None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                # A compatdata folder that is a link: no mark is read through it, nothing is taken or removed.
                if place in ("absent", "unknown"):
                    return self._ignored(place)
                raise self._stop("the compatdata folder is a link; the request is not taken", "compatdata-link")
            if place in ("absent", "unknown"):
                return self._ignored(place)
            raise self._stop("cannot open the compatdata folder (" + type(exc).__name__ + ")", "mark-unreadable") from exc
        mark = "absent"
        if self.compat_fd is not None:
            try:
                mark = launch.read_mark(self.compat_fd)
            except (OSError, launch.Invalid) as exc:
                if place in ("absent", "unknown"):
                    self.note("cannot read the mark (" + type(exc).__name__ + "); nothing done")
                    return None
                raise self._stop("the mark cannot be read (" + str(exc) + ")", "mark-unreadable") from exc
        if mark == "absent":
            if place in ("absent", "unknown"):
                return self._ignored(place)
            return self._unmarked(place)
        request_id, state = mark
        if state == "done":
            prefix = launch.registry_state(self.compat_fd)
            if prefix == "present":
                return None
            if prefix == "absent":
                raise self._stop("the prefix is marked as prepared but has no system.reg",
                                 "done-without-prefix")
            raise self._stop("the prefix of a prepared game cannot be checked (" + prefix + ")", "prefix-unknown")
        return self._preparing(place, request_id)

    def _place_kind(self):
        try:
            info = os.lstat(self.place)
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "unknown"
        return "dir" if stat.S_ISDIR(info.st_mode) else "other"

    def _ignored(self, place):
        if place == "unknown":
            # Not knowing whether a request exists must not stop other games' launches.
            self.note("cannot look for a request; nothing done")

    def _stop(self, reason, code):
        """A Stop, with its reason kept in stopped.json when the place is this user's folder."""
        self._note_stop(reason, code)
        return Stop(reason, code)

    def _note_stop(self, reason, code):
        fd = self.place_fd
        opened = False
        if fd is None and self.place is not None:
            try:
                fd = launch.open_folder(self.place)
                opened = True
            except OSError:
                return
        try:
            if not _private(os.fstat(fd)):
                return
            data = {"schema": launch.SCHEMA, "kind": STOP_KIND, "code": code, "reason": reason, "at": time.time(),
                    "proton": own_version(self.here)}
            _write_new(fd, launch.STOPPED, _json_bytes(data))
        except OSError:
            pass  # The launch stops either way; the reason is also in the session log.
        finally:
            if opened:
                os.close(fd)

    def _open_place(self):
        """The place as this user's private folder, locked (not waiting). Raises Stop."""
        try:
            self.place_fd = launch.open_folder(self.place)
        except OSError as exc:
            raise Stop("cannot open the request place (" + type(exc).__name__ + ")", "place-unsafe") from exc
        if not _private(os.fstat(self.place_fd)):
            os.close(self.place_fd)
            self.place_fd = None
            raise Stop("the request place is not this user's private folder", "place-unsafe")
        try:
            self.lock_fd = os.open(launch.LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                                   dir_fd=self.place_fd)
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise self._stop("the tool or another launch of this game holds the request place", "busy") from exc
        except OSError as exc:
            raise self._stop("cannot lock the request place (" + type(exc).__name__ + ")", "place-unsafe") from exc

    def _read_request(self):
        """The valid request, or None (absent or not valid; the reason is returned as the second item)."""
        try:
            request = launch.read_json(self.place_fd, launch.REQUEST, launch.REQUEST_LIMIT)
        except (OSError, launch.Invalid) as exc:
            return None, "request.json cannot be read (" + (str(exc) if isinstance(exc, launch.Invalid)
                                                            else type(exc).__name__) + ")"
        if request is None:
            return None, "no request is waiting"
        try:
            info = os.stat(launch.REQUEST, dir_fd=self.place_fd, follow_symlinks=False)
            if not _private(info):
                return None, "request.json is not this user's private file"
            return launch.check_request(request, self.compatdata, same_place), None
        except (OSError, launch.Invalid) as exc:
            return None, str(exc) if isinstance(exc, launch.Invalid) else type(exc).__name__

    def _read_result(self):
        """(parsed result or None, "ok" | "absent" | "unreadable")."""
        try:
            result = launch.read_json(self.place_fd, launch.RESULT, launch.RESULT_LIMIT)
        except (OSError, launch.Invalid):
            return None, "unreadable"
        return result, "absent" if result is None else "ok"

    def _require_launch_id(self):
        if not launch.same_ids(self.name, self.env):
            raise self._stop("the registration ID of this launch is not known or is not the compatdata folder's; "
                             "the request is not taken", "launch-id")

    def _require_native(self):
        if not native_handoff(self.env):
            raise self._stop("preparing runs only under DroidDeck without proot (DDNATV_ROOT, DD_SPAWN, DD_HANDOFF)",
                             "not-native")

    def _unmarked(self, place):
        """No mark, a place: take a valid request for a prefix that is not there yet."""
        if place != "dir":
            raise self._stop("the request place is not a folder", "place-unsafe")
        self._open_place()
        found = []
        prefix = launch.prefix_state(self.compat_fd, found) if self.compat_fd is not None else "absent"
        request, problem = self._read_request()
        if prefix not in ("absent", "takeable"):
            what = prefix + (": pfx/" + found[0] if found else "")
            raise self._stop("a request is waiting, but this prefix was there before it (" + what + "); "
                             "nothing is removed", "prefix-before-request")
        if request is None:
            raise self._stop("the request place has no valid request (" + problem + ")", "request-invalid")
        result, _ = self._read_result()
        if launch.result_of(result, request["request_id"]) == "done":
            raise self._stop("this request was already run and its prefix is gone",
                             "request-already-done")
        self._require_launch_id()
        self._require_native()
        self.request = request
        if self.compat_fd is None:
            # DroidDeck's wrapper makes the folder before Proton; make it as Proton would.
            os.makedirs(self.compatdata, exist_ok=True)
            self.compat_fd = launch.open_folder(self.compatdata)
        self._begin(result, "claimed")
        try:
            self._place_mark()
        except OSError as exc:
            self.record.fail("cannot put the mark in compatdata (" + type(exc).__name__ + ")")
            raise Stop("cannot mark this prefix (" + type(exc).__name__ + ")", "mark-unwritable") from exc
        self.note("request " + request["request_id"][:8] + " taken for this new prefix")
        return "claimed"

    def _preparing(self, place, request_id):
        """A mark "preparing": finish the mark, prepare again or stop."""
        if place != "dir":
            raise self._stop("the prefix is being prepared but its request place is missing",
                             "partial-without-request")
        self._open_place()
        result, result_state = self._read_result()
        prefix = launch.registry_state(self.compat_fd)
        if launch.result_of(result, request_id) == "done":
            if prefix == "present":
                # The last launch stopped while writing "done": the preparation is complete.
                self._write_mark(request_id, "done")
                self.note("the preparation had finished; mark set to done")
                return None
            if prefix == "absent":
                raise self._stop("the preparation finished but the prefix is gone",
                                 "prepared-without-prefix")
            raise self._stop("the prefix cannot be checked (" + prefix + ")", "prefix-unknown")
        request, problem = self._read_request()
        if request is None or request["request_id"] != request_id:
            raise self._stop("the unfinished prefix is not this request's (" + (problem or "another request id") + "); "
                             "nothing is removed", "partial-other-request")
        self.request = request
        # Design 6.4: every condition before anything is removed.
        if prefix not in ("present", "absent"):
            raise self._stop("the unfinished prefix cannot be checked (" + prefix + "); nothing is removed", "partial-unclear")
        traces = launch.other_runtime_traces(self.compat_fd, self.lib_dir, self.prefix_version)
        if traces:
            raise self._stop("another runtime used the unfinished prefix (" + "; ".join(traces) + "); nothing is removed",
                             "partial-used")
        self._require_launch_id()
        inside = self._exe_inside()
        if inside == "unknown":
            raise self._stop("the game's program is not given as an absolute path; nothing is removed", "partial-exe-unknown")
        if inside:
            raise self._stop("the game's program is inside its compatdata folder; nothing is removed", "partial-exe-inside")
        if result_state == "ok" and launch.result_proton(result) != own_version(self.here):
            raise self._stop("another version of the preparation Proton made the unfinished prefix; nothing is removed",
                             "partial-other-version")
        self._require_native()
        processes, unreadable = self.observer.snapshot(os.path.realpath(os.path.join(self.compatdata, "pfx")),
                                                       loaders=self.observer.loader_identities(self.env))
        if processes or unreadable:
            raise self._stop(f"Wine of this prefix is running ({len(processes)}, {unreadable} unreadable); "
                             "nothing is removed", "partial-in-use")
        self._begin(result, "redo")
        try:
            removed = self._remove_partial()
        except OSError as exc:
            self.record.fail("cannot remove the unfinished prefix (" + type(exc).__name__ + ")")
            raise Stop("cannot remove the unfinished prefix (" + type(exc).__name__ + ")", "partial-unremovable") from exc
        self.record.data["removed"] = removed
        self.record.save()
        self.note("removed the unfinished prefix of request " + request_id[:8] + " (" + ", ".join(removed) +
                  "); preparing again")
        return "claimed"

    def _exe_inside(self):
        """True when the launch's program is inside the compatdata folder, "unknown" when that cannot be told."""
        if type(self.exe) is not str or not os.path.isabs(self.exe):
            return "unknown"
        try:
            exe, base = os.path.realpath(self.exe), os.path.realpath(self.compatdata)
        except (OSError, ValueError):
            return "unknown"
        return exe == base or exe.startswith(base.rstrip("/") + "/")

    def _place_mark(self):
        """The first mark, written whole under another name and then linked to its name (never replacing
        one), then synced. With a real hard link a stop leaves either no mark or a complete one. Without
        proot DroidDeck's hook makes the link a copy (Android allows no hard links there), created under the
        mark's name and filled afterwards, so the mark is opened and synced once it is there."""
        temporary = launch.MARK + ".tmp-" + secrets.token_hex(4)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=self.compat_fd)
        try:
            try:
                os.write(fd, launch.mark_bytes(self.request["request_id"], "preparing"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.link(temporary, launch.MARK, src_dir_fd=self.compat_fd, dst_dir_fd=self.compat_fd, follow_symlinks=False)
            placed = os.open(launch.MARK, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=self.compat_fd)
            try:
                os.fsync(placed)
            finally:
                os.close(placed)
        finally:
            try:
                os.unlink(temporary, dir_fd=self.compat_fd)
            except OSError:
                pass
        os.fsync(self.compat_fd)

    def _write_mark(self, request_id, state):
        _write_new(self.compat_fd, launch.MARK, launch.mark_bytes(request_id, state))

    def _begin(self, previous, how):
        """Keep the previous result in attempts/, start this attempt's result, clear the last attempt's
        logs, work folders and stop note."""
        attempts = self._attempts_fd()
        try:
            numbers = self._attempt_numbers(attempts)
            if previous is not None or self._exists(launch.RESULT):
                number = previous.get("attempt") if type(previous) is dict else None
                if type(number) is not int or number < 1 or number in numbers:
                    number = max(numbers, default=0) + 1
                os.rename(launch.RESULT, f"attempt-{number}.json", src_dir_fd=self.place_fd, dst_dir_fd=attempts)
                numbers.add(number)
                for old in sorted(numbers)[:-launch.ATTEMPTS_KEPT]:
                    try:
                        os.unlink(f"attempt-{old}.json", dir_fd=attempts)
                    except FileNotFoundError:
                        pass
            attempt = max(numbers, default=0) + 1
        finally:
            os.close(attempts)
        before = None
        if type(previous) is dict:
            before = {key: previous.get(key) for key in ("request_id", "attempt", "state", "stage", "reason", "proton")}
        for name in launch.LOGS + (launch.STOPPED,):
            try:
                os.unlink(name, dir_fd=self.place_fd)
            except FileNotFoundError:
                pass
        for entry in os.listdir(self.place_fd):
            if entry.startswith(launch.WORK_PREFIX):
                shutil.rmtree(entry, dir_fd=self.place_fd)
        self.record = Record(self.place_fd, self.request["request_id"], attempt, own_version(self.here),
                             self.lib_dir, self.prefix_version, how)
        self.record.data["previous"] = before
        self.record.save()
        if self.record.data["proton"] is None:
            self.record.fail("the preparation Proton cannot read its own version name")
            raise Stop("the preparation Proton cannot read its own version name", "version-unknown")

    def _exists(self, name):
        try:
            os.stat(name, dir_fd=self.place_fd, follow_symlinks=False)
            return True
        except FileNotFoundError:
            return False

    def _attempts_fd(self):
        try:
            os.mkdir(launch.ATTEMPTS, 0o700, dir_fd=self.place_fd)
        except FileExistsError:
            pass
        return launch.open_folder(launch.ATTEMPTS, self.place_fd)

    @staticmethod
    def _attempt_numbers(attempts):
        found = set()
        for entry in os.listdir(attempts):
            match = re.fullmatch(r"attempt-([1-9][0-9]{0,8})\.json", entry)
            if match:
                found.add(int(match.group(1)))
        return found

    def _remove_partial(self):
        """pfx (a folder, never followed through a link), version, config_info and tracked_files of the
        compatdata folder. The mark stays: a launch stopped while removing comes back to this redo."""
        removed = []
        kind = launch._kind(self.compat_fd, "pfx")
        if kind == "dir":
            shutil.rmtree("pfx", dir_fd=self.compat_fd)
            removed.append("pfx")
        elif kind != "absent":
            raise OSError(errno.ENOTDIR, "pfx is not a folder")
        for name in ("version", "config_info", "tracked_files"):
            try:
                os.unlink(name, dir_fd=self.compat_fd)
                removed.append(name)
            except FileNotFoundError:
                pass
        os.fsync(self.compat_fd)
        return removed

    # -- before the prefix is made ------------------------------------------------------------------

    def read_template(self):
        """The template's VC++ record before the prefix is copied from it (design 6.5 step 1)."""
        import preparation_vc_record as vc
        detail = {}
        try:
            with open(os.path.join(self.here, TEMPLATE_FILE), "rb") as stream:
                recorded = json.loads(stream.read(65536).decode("utf-8"))
            built = recorded[os.path.basename(os.path.normpath(self.default_pfx_dir))]
            size, sha256 = built["size"], built["sha256"]
            if type(size) is not int or size <= 0 or type(sha256) is not str:
                raise ValueError("invalid template record")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise Stop("the template's build record cannot be read (" + type(exc).__name__ + ")", "template") from exc
        registry = os.path.join(os.path.realpath(self.default_pfx_dir), "system.reg")
        try:
            with open(registry, "rb") as stream:
                data = stream.read(vc.MAX_REGISTRY + 1)
        except OSError as exc:
            raise Stop("the template's system.reg cannot be read (" + type(exc).__name__ + ")", "template") from exc
        if len(data) < size or hashlib.sha256(data[:size]).hexdigest() != sha256:
            raise Stop("the template's system.reg is not as this Proton was built", "template")
        tail = data[size:]
        tail_sha256 = hashlib.sha256(tail).hexdigest() if tail else None
        try:
            original = vc.read_template_original(registry, size, sha256)
        except (OSError, vc.Invalid) as exc:
            original = exc
        template = None
        if tail:
            try:
                template = vc.read_template(registry, size, tail_sha256)
            except (OSError, vc.Invalid) as exc:
                template = exc
        detail.update(template_size=size, appended=len(tail), appended_sha256=tail_sha256)
        self.template = {"template": template, "original": original, "tail_sha256": tail_sha256, "detail": detail}

    def fail(self, reason):
        """The SID step or the prefix creation stopped the launch after the request was taken."""
        if self.record is not None and self.record.data["state"] == "started":
            self.record.fail(reason)

    # -- after the prefix is made -----------------------------------------------------------------------

    def prepare(self, env, prefix_dir, wine, wineserver):
        """The stages (design 6.3). Returns the request's ``after``; raises Stop."""
        try:
            Preparation(self, env, prefix_dir, wine, wineserver).run()
        except Stop as exc:
            self._failed(str(exc))
            raise
        except Exception as exc:
            self._failed(type(exc).__name__ + ": " + str(exc))
            if self.record.data["state"] == "done":
                raise Stop("the preparation is done but its mark could not be set (" + type(exc).__name__ + ": " +
                           str(exc)[:200] + "); the next launch sets it", "unexpected") from exc
            raise Stop("unexpected " + type(exc).__name__ + " (see result.json)", "unexpected") from exc
        after = self.request["after"]
        seconds = time.time() - self.record.data["started_at"]
        self.note("done in {:.0f} s; {}".format(seconds, "starting the game" if after == "game" else
                                          "the game starts from the next launch"))
        self.close()
        return after

    def _failed(self, reason):
        """A stop after the stages: a result already "done" stays "done" (the prefix was checked; only the
        mark could not be set, and the next launch sets it), anything else becomes "failed"."""
        if self.record.data["state"] != "done":
            self.record.fail(reason)
        self._clean_work()
        self.close()

    def _clean_work(self):
        try:
            for entry in os.listdir(self.place_fd):
                if entry.startswith(launch.WORK_PREFIX):
                    shutil.rmtree(entry, dir_fd=self.place_fd)
        except OSError:
            pass


class Record:
    """result.json of this attempt, replaced whole at each change (design 5.3)."""

    def __init__(self, place_fd, request_id, attempt, proton, lib_dir, prefix_version, how):
        self.fd = place_fd
        self.data = {"schema": launch.SCHEMA, "kind": launch.RESULT_KIND, "request_id": request_id, "attempt": attempt,
                     "state": "started", "stage": None, "stages": [], "reason": None, "how": how,
                     "proton": proton, "proton_lib_dir": lib_dir, "proton_prefix_version": prefix_version,
                     "started_at": time.time(), "ended_at": None}

    def save(self):
        _write_new(self.fd, launch.RESULT, _json_bytes(self.data))

    def begin(self, name):
        self.data["stage"] = name
        self.data["stages"].append({"name": name, "start": time.time(), "end": None, "detail": {}})
        self.save()
        return self.data["stages"][-1]["detail"]

    def end(self):
        self.data["stages"][-1]["end"] = time.time()
        self.save()

    def fail(self, reason):
        self.data.update(state="failed", reason=reason, ended_at=time.time())
        try:
            self.save()
        except OSError:
            pass

    def finish(self):
        before = {key: self.data[key] for key in ("state", "stage", "ended_at")}
        self.data.update(state="done", stage=None, ended_at=time.time())
        try:
            self.save()
        except BaseException:
            # Not saved: what is on disk is still "started", and the stop's reason is written over it.
            self.data.update(before)
            raise


class Preparation:
    def __init__(self, owner, env, prefix_dir, wine, wineserver):
        self.owner, self.record, self.fd = owner, owner.record, owner.place_fd
        self.request, self.observer = owner.request, owner.observer
        self.steps = launch.ordered_steps(self.request["steps"])
        # Resolved once: the tool's readers refuse a link anywhere in the path they are given.
        self.compatdata = os.path.realpath(owner.compatdata)
        self.prefix = os.path.realpath(prefix_dir)
        self.wine, self.wineserver = wine, wineserver
        # Every Wine process of the preparation carries this value; the game's launch gets another.
        self.env = dict(env)
        self.value = secrets.token_hex(16)
        self.env[self.observer.LAUNCH_KEY] = self.value
        # No session bus for the preparation's Wine: otherwise dbus-launch and dbus-daemon start and stay
        # after Wine carrying this value (DroidDeck's precedent: droiddeck-game-env).
        self.bus_disabled = not self.env.get("DBUS_SESSION_BUS_ADDRESS")
        if self.bus_disabled:
            self.env["DBUS_SESSION_BUS_ADDRESS"] = "disabled:"
        self.loaders = self.observer.loader_identities(self.env)

    def run(self):
        template = self.owner.template
        detail = self.record.begin("asset")
        copies = self.stage_asset(detail)
        self.record.end()
        if "mfc42-prefix" in self.steps:
            detail = self.record.begin("mfc42")
            self.stage_mfc42(copies["mfc42-prefix"], detail)
            self.record.end()
        detail = self.record.begin("vc-record")
        detail.update(template["detail"])
        self.stage_vc_record(detail)
        self.record.end()
        detail = self.record.begin("installer")
        self.stage_installer(copies["softdenchi-runtime"], detail)
        self.record.end()
        detail = self.record.begin("stop")
        self.stage_stop(detail)
        self.record.end()
        detail = self.record.begin("verify")
        self.stage_verify(detail)
        self.record.end()
        self.finish()

    # -- asset ------------------------------------------------------------------------------

    def stage_asset(self, detail):
        """Each step's asset copy, copied into a private folder while it is hashed (design 6.3 step 1)."""
        work = launch.WORK_PREFIX + secrets.token_hex(4)
        os.mkdir(work, 0o700, dir_fd=self.fd)
        copies = {}
        for name in self.steps:
            spec = launch.STEPS[name]
            copies[name] = self.copy_asset(work, spec)
            detail[name] = {"filename": spec["filename"], "size": spec["size"], "sha256": spec["sha256"]}
        return copies

    def copy_asset(self, work, spec):
        try:
            source = os.open(spec["filename"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=self.fd)
        except OSError as exc:
            raise Stop("cannot open the copy of " + spec["filename"] + " (" + type(exc).__name__ + ")", "asset") from exc
        work_fd = launch.open_folder(work, self.fd)
        try:
            info = os.fstat(source)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != spec["size"]:
                raise Stop("the copy of " + spec["filename"] + " is not the expected file (type, links or size)", "asset")
            target = os.open(spec["filename"], os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=work_fd)
            digest, size = hashlib.sha256(), 0
            try:
                while True:
                    chunk = os.read(source, 1 << 20)
                    if not chunk:
                        break
                    digest.update(chunk)
                    size += len(chunk)
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(target, view):]
                os.fchmod(target, 0o400)
                os.fsync(target)
                placed = os.fstat(target)
            finally:
                os.close(target)
            if size != spec["size"] or digest.hexdigest() != spec["sha256"]:
                raise Stop("the copy of " + spec["filename"] + " does not have the fixed SHA-256", "asset")
        finally:
            os.close(source)
            os.close(work_fd)
        return os.path.join(self.owner.place, work, spec["filename"]), (placed.st_dev, placed.st_ino), spec

    def recheck(self, copy):
        """Right before use: the same private file, still with the fixed SHA-256. Returns its bytes'
        path and, for a small file, the bytes."""
        path, identity, spec = copy
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as exc:
            raise Stop("the private copy of " + spec["filename"] + " is gone (" + type(exc).__name__ + ")", "asset") from exc
        try:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != identity or info.st_nlink != 1 or info.st_size != spec["size"]:
                raise Stop("the private copy of " + spec["filename"] + " was replaced", "asset")
            digest, data = hashlib.sha256(), bytearray()
            keep = spec["size"] <= 16 * 1024 * 1024
            for chunk in iter(lambda: os.read(fd, 1 << 20), b""):
                digest.update(chunk)
                if keep:
                    data += chunk
            if digest.hexdigest() != spec["sha256"] or (keep and len(data) != spec["size"]):
                raise Stop("the private copy of " + spec["filename"] + " changed", "asset")
        finally:
            os.close(fd)
        return path, bytes(data) if keep else None

    # -- MFC42 (design 6.6) ---------------------------------------------------------------------

    def stage_mfc42(self, copy, detail):
        import preparation_prefix_dll_state as dll
        spec = launch.STEPS["mfc42-prefix"]
        name = spec["filename"].lower()
        own_builtin = os.path.join(self.owner.lib_dir, "wine", "i386-windows", dll.REFERENCE)
        if os.path.lexists(os.path.join(self.owner.lib_dir, "wine", "i386-windows", name)):
            raise Stop("this Proton ships a builtin " + name + "; a native copy would hide it", "mfc42")
        _, data = self.recheck(copy)
        try:
            system = launch.open_folder(os.path.join(self.prefix, "drive_c", "windows", dll.DESTINATION))
        except OSError as exc:
            raise Stop("cannot open syswow64 (" + type(exc).__name__ + ")", "mfc42") from exc
        try:
            try:
                detail["layout"] = dll.reference_layout(system, own_builtin)
                facts = dll.examine(system, name)
            except (OSError, dll.Invalid) as exc:
                raise Stop("syswow64 is not this Proton's x86 system folder (" +
                           (str(exc) if isinstance(exc, dll.Invalid) else type(exc).__name__) + ")", "mfc42") from exc
            if facts["kind"] != "none":
                raise Stop("syswow64 already has " + name + " (" + facts["kind"] + ")", "mfc42")
            try:
                detail["identity"] = dll.place_new(system, name, data)
            except (OSError, dll.Invalid) as exc:
                raise Stop("cannot put " + name + " into syswow64 (" + type(exc).__name__ + ")", "mfc42") from exc
        finally:
            os.close(system)

    # -- Wine ---------------------------------------------------------------------------------

    def call(self, args, log_name, timeout=None, env=None, cwd=None):
        """Run a Wine program of the prefix and wait; returns its status (None when it outlived timeout)."""
        log_fd = os.open(log_name, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=self.fd)
        try:
            process = subprocess.Popen(args, env=self.env if env is None else env, stdin=subprocess.DEVNULL,
                                       stdout=log_fd, stderr=log_fd, cwd=cwd)
        finally:
            os.close(log_fd)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            return None

    def snapshot(self):
        return self.observer.snapshot(self.prefix, loaders=self.loaders)

    @staticmethod
    def names(processes):
        return sorted({os.path.basename(p.image.replace("\\", "/")) or p.image for p in processes.values()})

    def wait_stopped(self, timeout, detail, key):
        """wineserver -w, bounded; Stop with the names still running when it does not return."""
        started = time.monotonic()
        status = self.call([self.wineserver, "-w"], "wine.log", timeout=timeout)
        detail[key + "_seconds"] = round(time.monotonic() - started, 1)
        detail[key + "_status"] = status
        if status is not None and status != 0:
            # Not 0: whether the prefix's Wine is gone is decided by looking, not by the status.
            processes, unreadable = self.snapshot()
            left = {k: p for k, p in processes.items() if p.native_program not in self.observer.NATIVE_AUXILIARIES}
            if left or unreadable:
                detail[key + "_left"] = self.names(left)
                names = ", ".join(self.names(left)) or f"{unreadable} unreadable"
                raise Stop(f"wineserver -w ended with status {status} and the prefix's Wine is still there ({names})",
                           "stop")
        if status is None:
            processes, unreadable = self.snapshot()
            detail[key + "_left"] = self.names(processes)
            names = ", ".join(self.names(processes)) or f"none seen, {unreadable} unreadable"
            raise Stop(f"the prefix's Wine did not stop within {timeout} s ({names})",
                       "stop")

    # -- VC++ record (design 6.5) -------------------------------------------------------------------

    def stage_vc_record(self, detail):
        """The prefix is this launch's copy of the template and no Wine has run in it yet (Proton only
        rewrote its MachineGuid line). It is judged against the template's values (evaluate_fresh), which
        takes the template's own block followed by DroidDeck's appended one; values are compared, not
        bytes. reg.exe makes Wine write the registry back once (design 6.5)."""
        import preparation_vc_record as vc
        template = self.owner.template
        registry = os.path.join(self.compatdata, "pfx", "system.reg")
        try:
            scan = vc.scan_file(registry)
            decision = vc.evaluate_fresh(scan, vc.mfc140(self.compatdata), template["template"], template["original"])
        except (OSError, vc.Invalid) as exc:
            raise Stop("the VC++ record cannot be read (" + type(exc).__name__ + ")", "vc-record") from exc
        detail.update(decision=decision["state"], values=decision.get("values"))
        if decision["state"] == "failed":
            raise Stop("the VC++ record inherited from the template cannot be released (" + decision["reason"] + ")",
                       "vc-record")
        if decision["state"] != "release":
            return
        plan = decision["keys"]
        detail["keys"] = sorted(plan)
        status = self.call([self.wine] + list(vc.command(plan)), "vc-record.log", timeout=WAIT_RELEASE)
        detail["reg_status"] = status
        if status is None:
            raise Stop(f"reg.exe did not finish within {WAIT_RELEASE} s", "vc-record")
        self.wait_stopped(WAIT_RELEASE, detail, "stop")
        try:
            problem = vc.verify(plan, vc.scan_file(registry))
        except (OSError, vc.Invalid) as exc:
            raise Stop("the VC++ record cannot be read after the release (" + type(exc).__name__ + ")",
                       "vc-record") from exc
        if problem:
            raise Stop("the VC++ record was not released as planned (" + problem + ")", "vc-record")
        detail["verified"] = True

    # -- installer ----------------------------------------------------------------------------

    def stage_installer(self, copy, detail):
        path, _ = self.recheck(copy)
        env = dict(self.env, WINEDEBUG=INSTALLER_DEBUG)
        started = time.monotonic()
        self.owner.note("installing the SoftDenchi runtime; keep the screen on")
        arguments = launch.STEPS["softdenchi-runtime"]["arguments"]
        status = self.call([self.wine, path] + list(arguments), "installer.log", env=env, cwd=os.path.dirname(path))
        detail.update(status=status, seconds=round(time.monotonic() - started, 1))

    # -- stop ---------------------------------------------------------------------------------

    def stage_stop(self, detail):
        """SIGTERM through a pidfd to each SdProxy carrying this preparation's value, until no Wine
        process of the prefix is seen twice in a row; then wineserver -w to confirm. D-Bus helpers
        proved by their executable (the observer's native auxiliaries) are only recorded."""
        started = time.monotonic()
        detail["bus_disabled"] = self.bus_disabled
        seen, signalled, gone = {}, [], []
        detail["reappeared"] = []
        while True:
            self.observe_until_quiet(started, detail, seen, signalled, gone)
            self.wait_stopped(WAIT_CONFIRM, detail, "confirm")
            # Once more after wineserver -w: something that came up after the last look is not missed.
            processes, unreadable = self.snapshot()
            helpers = {key for key, p in processes.items() if p.native_program in self.observer.NATIVE_AUXILIARIES}
            if set(processes) <= helpers and unreadable == 0:
                break
            detail["reappeared"].append(self.names({k: p for k, p in processes.items() if k not in helpers}))
            if time.monotonic() - started > WAIT_STOP:
                raise Stop("the prefix's Wine came back after wineserver -w ({})".format(", ".join(detail["reappeared"][-1])),
                           "stop")
        detail["seconds"] = round(time.monotonic() - started, 1)

    def observe_until_quiet(self, started, detail, seen, signalled, gone):
        quiet = 0
        loops = 0
        while True:
            loops += 1
            if loops % 10 == 0:
                self.record.save()  # every 5 s: a stop from outside keeps what was seen so far
            now = round(time.monotonic() - started, 1)
            processes, unreadable = self.snapshot()
            for name in self.names(processes):
                seen.setdefault(name, {"first": now, "last": now})["last"] = now
            helpers = {key for key, p in processes.items() if p.native_program in self.observer.NATIVE_AUXILIARIES}
            detail["helpers_left"] = sorted(processes[key].native_program for key in helpers)
            detail.update(seen=seen, signalled=signalled, gone_before_signal=gone,
                          without_value=sorted(p.pid for p in processes.values() if p.launch != self.value))
            proxies = [p for p in processes.values() if p.image == self.observer.SOFTDENCHI_PROXY]
            if any(p.launch != self.value for p in proxies):
                raise Stop("an SdProxy without this preparation's value is running; nothing was signalled to it", "stop")
            for proxy in proxies:
                if proxy.identity in {tuple(item[:2]) for item in signalled}:
                    continue
                self.signal(proxy, signalled, gone, now)
            if set(processes) <= helpers and unreadable == 0:
                quiet += 1
                if quiet >= 2:
                    break
            else:
                quiet = 0
            if now > WAIT_STOP:
                detail["left"] = self.names(processes)
                names = ", ".join(self.names(processes)) or f"{unreadable} unreadable"
                raise Stop(f"the prefix's Wine did not stop within {WAIT_STOP} s after the installer ({names})", "stop")
            time.sleep(POLL)

    def signal(self, proxy, signalled, gone, now):
        observer = self.observer
        try:
            descriptor = observer.pidfd_open(proxy.pid)
        except ProcessLookupError:
            gone.append([proxy.pid, proxy.started])
            return
        try:
            # Pinned first, then read again: a reused pid cannot redirect the pidfd.
            fresh, _ = self.snapshot()
            current = fresh.get(proxy.identity)
            if current is None:
                gone.append([proxy.pid, proxy.started])
                return
            if current.image != observer.SOFTDENCHI_PROXY or current.launch != self.value:
                raise Stop("an SdProxy changed before it was signalled", "stop")
            observer.pidfd_send_signal(descriptor, signal.SIGTERM)
            signalled.append([proxy.pid, proxy.started, now])
        except ProcessLookupError:
            gone.append([proxy.pid, proxy.started])
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                gone.append([proxy.pid, proxy.started])
            else:
                raise Stop("cannot signal SdProxy (" + type(exc).__name__ + ")", "stop") from exc
        finally:
            os.close(descriptor)

    # -- verify ---------------------------------------------------------------------------------

    def stage_verify(self, detail):
        import preparation_dependency_state as state
        import preparation_softdenchi_recipe as recipe
        result = state.inspect_dependency_state(self.compatdata, recipe.softdenchi_recipe())
        detail.update(state=result["state"], groups=result["groups"])
        if result["state"] != "present-verified":
            raise Stop("the runtime is not present-verified after the installer (" + result["state"] + ")", "verify")
        if "mfc42-prefix" in self.steps:
            import preparation_prefix_dll_state as dll
            spec = launch.STEPS["mfc42-prefix"]
            want = {"expected_size": spec["size"], "expected_sha256": spec["sha256"], "pe_machine": spec["pe_machine"]}
            try:
                system = launch.open_folder(os.path.join(self.prefix, "drive_c", "windows", dll.DESTINATION))
                try:
                    found = dll.state_of(dll.examine(system, spec["filename"].lower()), want)
                finally:
                    os.close(system)
            except (OSError, dll.Invalid) as exc:
                raise Stop("syswow64 cannot be read after the installer (" + type(exc).__name__ + ")", "verify") from exc
            detail["mfc42"] = found
            if found["state"] != "present-verified":
                raise Stop("mfc42.dll is not present-verified (" + found.get("reason", found["state"]) + ")", "verify")

    # -- done (design 6.3 step 7) -------------------------------------------------------------------

    def finish(self):
        """result.json "done", then the mark "done", then the work folder and the asset copies go. A stop
        between the first two is finished by the next launch (design 6.2)."""
        self.record.finish()
        self.owner._write_mark(self.request["request_id"], "done")
        self.owner._clean_work()
        for name in self.steps:
            try:
                os.unlink(launch.STEPS[name]["filename"], dir_fd=self.fd)
            except OSError:
                pass  # left copies are tidied by the tool (design 9)


# -- the calls from proton ---------------------------------------------------------------------------


def before_session(verb, env, compatdata, exe, lib_dir, prefix_version, default_pfx_dir, log):
    """Called by proton before the SID step and init_session. Returns a Launch to prepare after
    init_session, or None (go on). Raises Stop."""
    state = Launch(verb, env, compatdata, exe, lib_dir, prefix_version, default_pfx_dir, log)
    try:
        try:
            if state.decide() != "claimed":
                state.close()
                return None
            state.read_template()
        except OSError as exc:
            # An input/output error while deciding (no space, a name of another type in the place): nothing more
            # is removed; the reason is kept where the tool reads it.
            reason = "unexpected " + type(exc).__name__ + (" (" + exc.strerror + ")" if exc.strerror else "")
            if state.record is None:
                raise state._stop(reason, "unexpected") from exc
            raise Stop(reason, "unexpected") from exc
    except Stop as exc:
        if state.record is not None:
            state.record.fail(str(exc))
        state.close()
        raise
    except BaseException:
        state.close()
        raise
    return state


def record_template(share_dir, output):
    """At build time: the size and SHA-256 of each default prefix's system.reg, as made."""
    found = {}
    for name in sorted(os.listdir(share_dir)):
        registry = os.path.join(share_dir, name, "system.reg")
        if name.startswith("default_pfx") and os.path.isfile(registry):
            with open(registry, "rb") as stream:
                data = stream.read()
            found[name] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    if not found:
        raise SystemExit("no default prefix in " + share_dir)
    with open(output, "w", encoding="utf-8") as stream:
        json.dump(found, stream, indent=1, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--record-template":
        record_template(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit("usage: softdenchi_prep.py --record-template <files/share> <output>")
