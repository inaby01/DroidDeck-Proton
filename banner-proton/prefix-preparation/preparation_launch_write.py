"""Writing a launch preparation request, removing an unfinished prefix, withdrawing a request (design 7.2,
7.4) and the journal that lets an interrupted run go on the next time the tool opens.

One run of a game (``prepare.sh``'s request, ``recovery.sh``'s redo or its withdrawal) is recorded in the
tool's private store (``redos/redo-<32 hex>.json``, schema 2) before anything outside the store changes:

0. the request to write, the state that was confirmed and whether the run made the place; then the old
   request.json is moved to the store's ``retired`` folder (a launch now stops with "no request");
1. an unfinished prefix (or, for a redo, the game's prefix) is renamed out of view and removed, as the
   1.x redo did, and for a redo the tool's records of the game are retired;
2. the place's earlier result, attempts, stop note and logs go to ``retired``;
3. the asset copies are written and checked against the preparation Proton's table;
4. what was requested is recorded (``launch-requests/<ID>.json``);
5. request.json is written last.

The request place is changed only with its lock held (the lock the preparation Proton takes). A place
this run made is removed again when the run ends before the prefix moved, so that a game with a prefix
(the six games) is never left with an empty place, which would stop its launches.
"""

import contextlib
import json
import os
import secrets
import stat
import time

import preparation_launch as launch
import preparation_launch_view as view_of
from preparation_common import VERSION, Invalid, folder_pin, require, safe_path

JOURNAL_SCHEMA = 2
REDOS = "redos"
RETIRED_PLACE = "launch-place"
# The reason a redo 2.0.2 began for a game 1.x prepared waits for 2.0.2 (2.0.3 does not read 1.x's records).
NEEDS_2_0_2 = "needs-2.0.2"
LAST_1X_READER = (2, 0, 2)  # the last version that read 1.x's records, and the store versions it can still write
# What step 2 moves out of the place (the preparation Proton writes them; design 5.1).
PLACE_HISTORY = (launch.RESULT, launch.ATTEMPTS, launch.STOPPED) + launch.LOGS
RESERVE = 64 * 1024 * 1024
FAILURES = view_of.FAILURES


class Busy(Exception):
    """The place is locked: a launch of the game (or another tool run) holds it."""


# ---- the place -------------------------------------------------------------------------------------

def _open_private(name, dir_fd=None, create=False):
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=dir_fd)
            if dir_fd is not None:
                os.fsync(dir_fd)
        except FileExistsError:
            pass
    fd = launch.open_folder(name, dir_fd)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.getuid() and not info.st_mode & 0o022, "request place ancestor unsafe")
    except BaseException:
        os.close(fd)
        raise
    return fd


def ensure_place(home, key):
    """The place of ``key`` (made 0700 with its missing parents); returns (path, made now)."""
    home = safe_path(home)
    parts = launch.PLACE_ROOT.split(os.sep) + [launch.folder_id(key)]
    fd = _open_private(str(home))
    made = False
    try:
        for index, name in enumerate(parts):
            last = index == len(parts) - 1
            if last:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                    os.fsync(fd)
                    made = True
                except FileExistsError:
                    pass
            child = _open_private(name, fd, create=not last)
            os.close(fd)
            fd = child
    finally:
        os.close(fd)
    return view_of.place_root(home) / launch.folder_id(key), made


@contextlib.contextmanager
def place_locked(path):
    """The place opened (not following a link, this user's private folder) with its lock held (not waiting)."""
    fd = _open_private(str(path))
    lock = None
    try:
        lock = os.open(launch.LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600,
                       dir_fd=fd)
        info = os.fstat(lock)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid(), "invalid place lock")
        try:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Busy() from error
        yield fd
    finally:
        if lock is not None:
            os.close(lock)
        os.close(fd)


def remove_place(path, fd):
    """Remove a place that holds nothing but its lock (with the lock held). Returns whether it went."""
    names = [name for name in os.listdir(fd) if name != launch.LOCK]
    if names:
        return False
    try:
        os.unlink(launch.LOCK, dir_fd=fd)
    except FileNotFoundError:
        pass
    parent = _open_private(str(path.parent))
    try:
        os.rmdir(path.name, dir_fd=parent)
        os.fsync(parent)
    except OSError:
        return False
    finally:
        os.close(parent)
    return True


def _retire_names(store, redo_id, place_fd, names):
    """Move ``names`` of the place to the store's retired/<run>/launch-place/ (same file system, renamed)."""
    moved = []
    present = [name for name in names if _exists(place_fd, name)]
    if not present:
        return moved
    store._claim()
    with store.directory(("retired", redo_id, RETIRED_PLACE), create=True) as target:
        for name in present:
            store._guard()
            os.rename(name, name, src_dir_fd=place_fd, dst_dir_fd=target)
            moved.append(name)
        os.fsync(target)
    os.fsync(place_fd)
    return moved


def _exists(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _history(place_fd):
    """The preparation Proton's records of the place, its work folders, and what an interrupted write of the
    tool or of the preparation Proton left (``<name>.tmp-<hex>``)."""
    names = [name for name in PLACE_HISTORY if _exists(place_fd, name)]
    temporary = tuple(name + ".tmp-" for name in (launch.REQUEST, launch.RESULT, launch.STOPPED, launch.MARK) +
                      tuple(spec["filename"] for spec in launch.STEPS.values()))
    names += sorted(name for name in os.listdir(place_fd) if name.startswith((launch.WORK_PREFIX,) + temporary))
    return names


def _asset_names(steps):
    return [launch.STEPS[name]["filename"] for name in launch.ordered_steps(steps)]


def _remove_assets(place_fd):
    for spec in launch.STEPS.values():
        try:
            info = os.stat(spec["filename"], dir_fd=place_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            os.unlink(spec["filename"], dir_fd=place_fd)
    os.fsync(place_fd)


def source_assets(directory, steps):
    """{step: "ok" | "absent" | "differs" | "unreadable"} of the asset files beside the scripts (read-only)."""
    from preparation_assets import measure_stream
    from preparation_common import regular_open
    found = {}
    for name in launch.ordered_steps(steps):
        spec = launch.STEPS[name]
        try:
            path = safe_path(safe_path(directory) / spec["filename"], safe_path(directory))
            with regular_open(path, view_of.ASSET_LIMIT) as stream:
                measured = measure_stream(stream, view_of.ASSET_LIMIT, "pe", timestamps=False)
            found[name] = "ok" if (measured["size"], measured["sha256"], measured["pe_machine"]) == \
                (spec["size"], spec["sha256"], spec["pe_machine"]) else "differs"
        except FileNotFoundError:
            found[name] = "absent"
        except FAILURES:
            found[name] = "unreadable"
    return found


def capacity_fits(home, steps):
    """Whether the place's file system has room for the asset copies and a reserve (design 7.2)."""
    try:
        fs = os.statvfs(safe_path(home))
    except FAILURES:
        return False
    needed = sum(launch.STEPS[name]["size"] for name in steps) + RESERVE
    return fs.f_bavail * (fs.f_frsize or fs.f_bsize) >= needed


def _copy_assets(directory, place_fd, steps):
    """Write each asset copy (a new file, checked while it is copied, then renamed over any older copy)."""
    from preparation_assets import measure_stream
    from preparation_common import regular_open
    for name in launch.ordered_steps(steps):
        spec = launch.STEPS[name]
        if view_of.asset_state(place_fd, spec) == "ok":
            continue
        source = safe_path(safe_path(directory) / spec["filename"], safe_path(directory))
        temporary = spec["filename"] + ".tmp-" + secrets.token_hex(4)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=place_fd)
        try:
            with os.fdopen(fd, "wb") as output, regular_open(source, view_of.ASSET_LIMIT) as stream:
                measured = measure_stream(stream, view_of.ASSET_LIMIT, "pe", destination=output, timestamps=False)
                output.flush()
                os.fsync(output.fileno())
            require((measured["size"], measured["sha256"], measured["pe_machine"]) ==
                    (spec["size"], spec["sha256"], spec["pe_machine"]), "asset differs from the table: " + spec["filename"])
            require(view_of.asset_state(place_fd, {**spec, "filename": temporary}) == "ok", "asset copy differs")
            os.replace(temporary, spec["filename"], src_dir_fd=place_fd, dst_dir_fd=place_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=place_fd)
            except FileNotFoundError:
                pass
        os.fsync(place_fd)


def _write_request(place_fd, request):
    raw = (json.dumps(request, indent=1, sort_keys=True) + "\n").encode("utf-8")
    temporary = launch.REQUEST + ".tmp-" + secrets.token_hex(4)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=place_fd)
    try:
        try:
            view = memoryview(raw)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, launch.REQUEST, src_dir_fd=place_fd, dst_dir_fd=place_fd)
    finally:
        try:
            os.unlink(temporary, dir_fd=place_fd)
        except FileNotFoundError:
            pass
    os.fsync(place_fd)


# ---- what is requested -----------------------------------------------------------------------------

STEP_OF = {"softdenchi-interactive": "softdenchi-runtime", "prefix-dll": None}


def plan_request(config, game):
    """The profile and steps a request for ``game`` (its registration) would carry (design 7.2):
    {"ok", "reason", "profile_id", "revision", "steps", "game_folder": [{dependency_id, state}], "note"}.

    The bundle's default profile, unless the EXE's SHA-256 matches exactly one profile with an EXE hash
    and every game-folder file that profile needs is in the game's folder as declared (read only)."""
    from preparation_assets import exe_identity
    from preparation_game_prefix import inspect_game_folder_file, validate_game_config
    preparation = config["game_preparation"]
    profiles, recipes = validate_game_config(preparation)
    found = {"ok": False, "reason": None, "profile_id": preparation["default_profile"], "revision": None,
             "steps": [], "game_folder": [], "note": None}
    try:
        exe_sha256 = exe_identity(safe_path(game["exe"]))["sha256"]
    except FAILURES:
        found["reason"] = "exe-unreadable"
        return found
    matched = [item for item in profiles.values() if item["exe_sha256"] == exe_sha256]
    if len(matched) == 1:
        checks = []
        for dependency in matched[0]["dependencies"]:
            recipe = recipes[dependency]
            if recipe["handler"] == "game-folder-file":
                checks.append({"dependency_id": dependency,
                               "state": inspect_game_folder_file(game["exe"], recipe["file"])["state"]})
        if all(item["state"] == "present-verified" for item in checks):
            found.update(profile_id=matched[0]["profile_id"], game_folder=checks)
        else:
            found["note"] = "matched-profile-without-game-folder-file"
    profile = profiles[found["profile_id"]]
    found["revision"] = profile["revision"]
    steps = []
    for dependency in profile["dependencies"]:
        recipe = recipes[dependency]
        if recipe["status"] != "ready":
            found["reason"] = "recipe-blocked"
            return found
        if recipe["handler"] == "softdenchi-interactive":
            steps.append("softdenchi-runtime")
        elif recipe["handler"] == "prefix-dll":
            require(dependency in launch.STEPS, "prefix DLL outside the preparation Proton's table")
            steps.append(dependency)
    if not profile["dependencies"]:
        found["reason"] = "no-dependencies"
        return found
    if "softdenchi-runtime" not in steps:
        found["reason"] = "no-softdenchi"
        return found
    found.update(ok=True, steps=launch.ordered_steps(steps))
    return found


def request_body(config, compatdata, request_id, steps, after, created_at):
    payload = config["payload"]
    return {"schema": launch.SCHEMA, "kind": launch.REQUEST_KIND, "request_id": request_id,
            "compatdata": str(compatdata), "recipe": launch.RECIPE, "steps": launch.ordered_steps(steps),
            "after": after, "consent": {"license": True, "stop_sdproxy": True, "redo": True},
            "created_at": created_at, "tool": VERSION,
            "bundle": (payload["archive"] + " " + payload["sha512"][:16])[:256]}


# ---- the confirmed state ---------------------------------------------------------------------------

def snapshot(view):
    """What a run compares under its locks with what was confirmed (design 7.2): the mark, the result,
    the old request, the compatdata folder's identity and the prefix state."""
    compat, place = view["compat"], view["place"]
    request = place["request"]
    result = place["result"]
    data = result["data"] if result["status"] == "ok" and type(result["data"]) is dict else {}
    return {"folder": compat["folder"], "name": compat["name"], "pin": compat["pin"], "mark": view["mark_state"],
            "mark_id": view["mark_id"], "prefix": compat["prefix"], "pfx": compat["pfx"],
            "place": place["kind"], "old_request": request.get("id") if request["state"] == "valid" else None,
            "request_state": request["state"],
            "result": result["status"], "result_id": data.get("request_id"), "result_state": data.get("state"),
            "result_attempt": data.get("attempt")}


def _pins(ctx, view, operation, records):
    compat = view["compat"]
    base = view_of.compatdata_base(ctx.steam)
    prefix = None
    if compat["folder"] == "dir" and (operation == "redo" or view["mark_state"] == "preparing"):
        prefix = {"name": compat["name"], "folder": folder_pin(base / compat["name"]),
                  "pfx": folder_pin(base / compat["name"] / "pfx")}
    work = folder_pin(ctx.home / view_of.WORK_ROOT / view["app_id"]) if operation == "redo" else None
    return {"prefix": prefix, "records": records, "work": work}


def _records(store, key):
    """The tool's record of ``key`` a redo retires (this version's request record; 1.x's are left, 2.0.3)."""
    name = key + ".json"
    found = store.record_hash((view_of.LAUNCH_REQUESTS,), name)
    return [] if found is None else [{"directory": view_of.LAUNCH_REQUESTS, "name": name, "sha256": found}]


# ---- one run ---------------------------------------------------------------------------------------

def _stopped_view(ctx, key):
    from preparation_processes import ProcessStopCheck
    base = view_of.compatdata_base(ctx.steam)
    return all(ProcessStopCheck(base / name).check()["clear_in_view"] for name in view_of.prefix_names(key))


def _again(ctx, key, title, bundle, games):
    """The game observed again (under the locks)."""
    from preparation_target import registered_inside
    settings_view = view_of.read_settings(ctx.steam, ctx.settings)
    found = view_of.observe(ctx, key, title, settings_view, bundle)
    found["inside"] = inside_of(ctx, found, games, registered_inside)
    return found


def inside_of(ctx, found, games, registered_inside=None):
    """Registered games whose EXE lies in the compatdata folder (or the 1.x work folder) of this game."""
    if registered_inside is None:
        from preparation_target import registered_inside
    base = view_of.compatdata_base(ctx.steam)
    folders = [base / name for name in view_of.prefix_names(found["app_id"])]
    if found["work"]:
        folders.append(ctx.home / view_of.WORK_ROOT / found["app_id"])
    return registered_inside(games, folders)


def run(ctx, key, title, operation, confirmed, plan, *, after, ending="request", games=None):
    """``operation``: "request" (prepare.sh: write a request, removing this tool's unfinished prefix first
    when ``confirmed`` says so), "redo" (recovery.sh: remove the prefix and the tool's records, then request
    or stop there) or "withdraw" (clear the place). ``confirmed``: the view shown at the confirmation.

    Returns {"status": "done" | "stopped" | "closed", "reason", "redo_id", ...}. "stopped": nothing outside
    the store changed (and a place made by this run was removed again)."""
    import preparation_selection as selection
    from preparation_store import PrivateStore
    require(operation in ("request", "redo", "withdraw"), "unknown operation")
    if games is None:
        games = selection.registration_catalog(ctx.environment)[2]
    # A withdrawal may clear the place of a registration that is gone (design 7.4).
    require(key in games or operation == "withdraw", "registration missing")
    bundle = view_of.bundle_slot(ctx.config)
    report = {"status": "stopped", "app_id": key, "operation": operation, "ending": ending}
    with PrivateStore(ctx.management, create=True) as store, store.locked(view_of.lock_key(ctx.steam, key)):
        place = view_of.place_root(ctx.home) / launch.folder_id(key)
        made = False
        if operation != "withdraw" and not os.path.lexists(place):
            if not _stopped_view(ctx, key):
                report["reason"] = "game-or-wine-running"
                return report
            place, made = ensure_place(ctx.home, key)
        report["place_created"] = made
        try:
            with place_locked(place) as place_fd:
                return _locked_run(ctx, store, key, title, operation, confirmed, plan, after, ending, games, bundle,
                                   place, place_fd, made, report)
        except Busy:
            # A launch took the place right after it was made: it stays, the next opening clears it (7.2).
            report["reason"] = "busy"
            return report


def _changed(confirmed, again, operation):
    keys = ("folder", "name", "pin", "mark", "mark_id", "prefix", "pfx", "old_request", "request_state",
            "result", "result_id", "result_state", "result_attempt")
    if operation == "withdraw":
        keys = ("folder", "name", "mark", "mark_id", "place", "old_request")
    before, now = snapshot(confirmed), snapshot(again)
    if operation != "withdraw" and before["place"] == "absent":
        before["place"] = now["place"]  # The place this run made.
    return [key for key in keys if before[key] != now[key]]


def _still_eligible(operation, again, version):
    if operation == "request":
        found = view_of.candidate(again, version)
        return found["ok"], found["reason"]
    if operation == "redo":
        found = view_of.redo_target(again)
        return found["eligible"], found["reason"]
    found = view_of.withdraw_target(again)
    return found["eligible"], found["reason"]


def _locked_run(ctx, store, key, title, operation, confirmed, plan, after, ending, games, bundle, place, place_fd, made,
                report):
    import preparation_selection as selection
    version = view_of.bundle_version(ctx.config)
    # The registrations are read again under the locks: a game registered meanwhile inside the prefix counts.
    games = selection.registration_catalog(ctx.environment)[2]
    require(key in games or operation == "withdraw", "registration missing")
    again = _again(ctx, key, title, bundle, games)

    def stop(reason, **extra):
        report.update(reason=reason, **extra)
        if made:
            report["place_removed"] = remove_place(place, place_fd)
        return report
    changed = _changed(confirmed, again, operation)
    if changed:
        return stop("changed-since-confirmation", changed=changed)
    eligible, reason = _still_eligible(operation, again, version)
    if not eligible:
        return stop(reason or "not-eligible")
    if operation == "redo" and view_of.redo_target(again)["strong"] != view_of.redo_target(confirmed)["strong"]:
        return stop("changed-since-confirmation", changed=["strong"])
    if ending == "request":
        # What the confirmation said follows the removal (a request) must still hold (Codex review, medium 2).
        if again["assignment"]["kind"] != "this":
            return stop("changed-since-confirmation", changed=["assignment"])
        now = plan_request(ctx.config, games[key])
        if not now["ok"] or (now["profile_id"], now["steps"]) != (plan["profile_id"], plan["steps"]):
            return stop("changed-since-confirmation", changed=["plan"])
    # A withdrawal touches only the place, which a preparing launch holds locked; the rest moves a prefix.
    if operation != "withdraw" and not _stopped_view(ctx, key):
        return stop("game-or-wine-running")
    if ending == "request":
        sources = source_assets(ctx.directory, plan["steps"])
        if any(state != "ok" for state in sources.values()):
            return stop("assets", assets=sources)
        if not capacity_fits(ctx.home, plan["steps"]):
            return stop("no-space")
    redo_id = "redo-" + secrets.token_hex(16)
    request = None
    if ending == "request":
        request = {"request_id": secrets.token_hex(16), "profile_id": plan["profile_id"], "revision": plan["revision"],
                   "steps": plan["steps"], "game_folder": plan["game_folder"], "after": after,
                   "created_at": int(time.time())}
    records = _records(store, key) if operation == "redo" else []
    record = {"schema_version": JOURNAL_SCHEMA, "kind": "launch-journal", "tool_version": VERSION, "redo_id": redo_id,
              "app_id": key, "created_ns": time.time_ns(), "operation": operation, "ending": ending,
              "status": "running", "request": request, "confirmed": snapshot(again), "place_created": made,
              "compatdata": again["compat"]["path"], "targets": _pins(ctx, again, operation, records),
              "strong": view_of.redo_target(again)["strong"] if operation == "redo" else None,
              "retired": {}, "records": "kept", "stages": {}}
    if operation == "withdraw":
        record["targets"] = {"prefix": None, "records": [], "work": None}
        record["ending"] = "remove-only"
    record["prefix"] = "present" if record["targets"]["prefix"] else "absent"
    if record["targets"]["prefix"]:
        record["prefix_name"] = record["targets"]["prefix"]["name"]
    digest = [store.write_record(REDOS, redo_id + ".json", record)]
    report["redo_id"] = redo_id
    try:
        _carry(ctx, store, record, digest, place, place_fd)
    except FAILURES as error:
        record.update(status="closed", reason="failed", error_class=type(error).__name__,
                      error=str(error)[:240] if isinstance(error, Invalid) else None)
    try:
        digest[0] = store.write_record(REDOS, redo_id + ".json", record, digest[0])
    except FAILURES:
        pass
    report.update({name: record.get(name) for name in ("status", "reason", "prefix", "records", "stages",
                                                        "error_class", "error", "leftover", "left")})
    if request is not None:
        report["request_id"] = request["request_id"]
    return report


def _carry(ctx, store, record, digest, place, place_fd):
    """Steps 0-5 from wherever ``record`` stands (also for a continued run)."""
    import preparation_redo as redo
    name = record["redo_id"] + ".json"
    stages = record["stages"]

    def save():
        digest[0] = store.write_record(REDOS, name, record, digest[0])
    if not stages.get("old_request"):
        stages["retired_request"] = _retire_names(store, record["redo_id"], place_fd, [launch.REQUEST])
        stages["old_request"] = True
        save()
    if record["records"] != "retired":
        states = redo._states(ctx, store, record)
        if states["prefix"] == "changed":
            record.update(status="closed", reason="prefix-changed", prefix="kept")
            return
        if record["targets"]["prefix"] is not None and states["prefix"] in ("pending", "moved"):
            store.claim()
        redo._carry_out(ctx, store, record, digest, states)
        if record.get("skipped"):
            record.update(status="closed", reason="records-changed")
            return
    elif record.get("prefix") in ("moved", "in-use", "removal-incomplete"):
        redo._remove_prefix(ctx, record)
    record["status"] = "running"
    if not stages.get("place"):
        stages["moved"] = _retire_names(store, record["redo_id"], place_fd, _history(place_fd))
        stages["place"] = True
        save()
    if record["ending"] != "request":
        _remove_assets(place_fd)
        stages["place_removed"] = remove_place(place, place_fd)
        if not stages["place_removed"]:
            # Something else is in the place (or it could not be removed): said so, not reported as done.
            record.update(status="closed", reason="place-left", left=sorted(os.listdir(place_fd))[:16])
            return
        record["status"] = "done"
        return
    request = record["request"]
    if not stages.get("assets"):
        _copy_assets(ctx.directory, place_fd, request["steps"])
        stages["assets"] = True
        save()
    if not stages.get("recorded"):
        entry = {"schema_version": 1, "tool_version": VERSION, "app_id": record["app_id"],
                 "request_id": request["request_id"], "profile_id": request["profile_id"],
                 "profile_revision": request["revision"], "steps": request["steps"],
                 "game_folder": request["game_folder"], "after": request["after"],
                 "created_at": request["created_at"], "redo_id": record["redo_id"]}
        store.write_record(view_of.LAUNCH_REQUESTS, record["app_id"] + ".json", entry,
                           store.record_hash((view_of.LAUNCH_REQUESTS,), record["app_id"] + ".json"))
        stages["recorded"] = True
        save()
    # The folder DroidDeck will choose now (design 5.2): the one left of the ID, else the unsigned name, as a
    # removed unfinished prefix may have had the signed name.
    now = view_of.compat_view(ctx.steam, record["app_id"])
    require(now["folder"] in ("absent", "dir"), "compatdata changed before the request")
    record["compatdata"] = now["path"]
    body = request_body(ctx.config, record["compatdata"], request["request_id"], request["steps"], request["after"],
                        request["created_at"])
    _write_request(place_fd, body)
    stages["requested"] = True
    record["status"] = "done"


# ---- continuing and tidying when the tool opens ----------------------------------------------------

def unfinished(store):
    """The running schema-2 journals as (name, record)."""
    import preparation_redo as redo
    return [(name, record) for name, record in redo._redo_records(store)
            if record.get("schema_version") == JOURNAL_SCHEMA and record.get("status") == "running"]


def continue_runs(ctx):
    """Go on with every interrupted run (design 7.2, the continuation). Returns one entry per run."""
    import preparation_selection as selection
    from preparation_store import PrivateStore
    found = []
    if not os.path.lexists(ctx.management):
        return found
    games = None
    with PrivateStore(ctx.management) as store:
        for name, record in unfinished(store):
            key = record["app_id"]
            entry = {"app_id": key, "redo_id": record["redo_id"], "operation": record.get("operation")}
            try:
                if games is None:
                    games = selection.registration_catalog(ctx.environment)[2]
                with store.locked(view_of.lock_key(ctx.steam, key)):
                    entry.update(_continue(ctx, store, name, games))
            except Busy:
                entry.update(outcome="waiting", reason="busy")
            except FAILURES as error:
                entry.update(outcome="waiting", reason=type(error).__name__)
            found.append(entry)
    return found


def _continue(ctx, store, name, games):
    import preparation_redo as redo
    import preparation_selection as selection
    from preparation_target import registered_inside
    games = selection.registration_catalog(ctx.environment)[2]  # Read again under the game's lock.
    record, found = store.read_record(REDOS, name)
    require(record.get("status") == "running", "journal changed")
    key = record["app_id"]
    digest = [found]
    place = view_of.place_root(ctx.home) / launch.folder_id(key)

    moved = False

    def close(outcome, reason=None, place_fd=None):
        record.update(status="closed" if outcome != "done" else "done", reason=reason)
        # A place this run made goes again only while nothing outside it moved (design 7.2).
        if place_fd is not None and record.get("place_created") and not moved and record["ending"] == "request":
            record["stages"]["place_removed"] = remove_place(place, place_fd)
        digest[0] = store.write_record(REDOS, name, record, digest[0])
        return {"outcome": outcome, "reason": reason}
    if not os.path.lexists(place):
        return close("closed", "place-gone")
    with place_locked(place) as place_fd:
        request = record.get("request")
        wanted = None if request is None else request["request_id"]
        current = view_of._request(place_fd, record["compatdata"])
        if wanted is not None and current["state"] == "valid" and current["id"] == wanted:
            return close("done")
        title = games.get(key, {}).get("title", "ID " + key)
        # Whether anything outside the place moved, from the record and from what is there: the prefix may have
        # been renamed right before the record could say so (Fable review 4, M1).
        base = view_of.compatdata_base(ctx.steam)
        hidden = base / redo._moving_name(record["redo_id"])
        reached = []
        if record["records"] != "retired":
            states = redo._states(ctx, store, record)
            reached = [state for _, state in states["records"]] + [states["prefix"], states["work"]]
        moved = (record.get("prefix") not in ("present", "absent") or record["records"] == "retired" or
                 os.path.lexists(hidden) or "moved" in reached)
        if moved:
            # No registered game may lie in what is still to be moved or removed: the run waits, as the 1.x redo
            # did (Codex review, medium 1). Before anything moved, the checks below close the run instead.
            # Only what this run still moves or removes: nothing, for a withdrawal or once all is done (Fable 4, L1).
            folders = [hidden] if os.path.lexists(hidden) else []
            if record["records"] != "retired":
                if states["prefix"] == "pending":
                    folders += [base / folder for folder in view_of.prefix_names(key)]
                if states["work"] == "pending":
                    folders.append(ctx.home / view_of.WORK_ROOT / key)
            inside = registered_inside(games, folders) if folders else []
            if inside:
                return {"outcome": "waiting", "reason": "registered-game-inside", "inside": inside}
        else:
            # Before anything outside the place moved: the confirmed state, the eligibility (a registered game inside
            # included) and the confirmation's strength are checked again, this run's own record not counted as one
            # in progress; a change closes the run and a place it made goes again.
            again = _again(ctx, key, title, view_of.bundle_slot(ctx.config), games)
            again["store"]["unfinished"] = False
            now = snapshot(again)
            changed = [item for item in ("folder", "name", "pin", "mark", "mark_id", "prefix", "result_id", "result_state")
                       if record["confirmed"][item] != now[item]]
            if not record["stages"].get("old_request") and record["confirmed"]["old_request"] != now["old_request"]:
                changed.append("old_request")
            operation = record["operation"]
            eligible, reason = _still_eligible(operation, again, view_of.bundle_version(ctx.config))
            writer = store.writer()
            if operation == "redo" and reason == "softdenchi-in-unprepared-prefix" and \
                    (writer is None or writer <= LAST_1X_READER):
                # A redo 2.0.2 confirmed for a game 1.x prepared (its old records exempted it then), stopped before
                # anything moved: while an earlier version still wrote the store last, 2.0.3 neither closes it nor
                # writes, so 2.0.2 can go on with it (Codex review of 2.0.3, medium 1). Once a later version wrote to
                # the store, 2.0.2 cannot, so the run is closed as before and its place goes (Fable review 2, M1;
                # "2.0.2 can still write", not "not this version", so a later tool keeps it: Fable review 3, L3).
                return {"outcome": "waiting", "reason": NEEDS_2_0_2}
            if operation == "redo" and record.get("strong") is not None and \
                    view_of.redo_target(again)["strong"] != record["strong"]:
                changed.append("strong")
            if record["ending"] == "request" and again["assignment"]["kind"] != "this":
                changed.append("assignment")
            if changed or not eligible:
                return close("closed", "changed-since-confirmation", place_fd)
        if record["operation"] != "withdraw" and not _stopped_view(ctx, key):
            return close("closed", "game-or-wine-running", place_fd)
        if record["ending"] == "request":
            sources = source_assets(ctx.directory, request["steps"])
            if any(state != "ok" for state in sources.values()) or not capacity_fits(ctx.home, request["steps"]):
                return close("closed", "assets", place_fd)
        _carry(ctx, store, record, digest, place, place_fd)
        digest[0] = store.write_record(REDOS, name, record, digest[0])
        return {"outcome": record["status"], "reason": record.get("reason")}


def sweep_places(ctx):
    """Remove request places a run made and left right after making them (design 7.2, on opening): no
    journal of the ID is running, the place holds nothing but ``lock`` and ``stopped.json``, there is one
    compatdata folder that is not a link, it has no mark (read), and its prefix is there or not takeable.
    Returns the IDs removed."""
    from preparation_store import PrivateStore
    removed = []
    try:
        root = view_of.place_root(ctx.home)
        names = sorted(os.listdir(root))
    except (FileNotFoundError, NotADirectoryError):
        return removed
    except FAILURES:
        return removed
    store = PrivateStore(ctx.management) if os.path.lexists(ctx.management) else None
    try:
        running = {record["app_id"] for _, record in unfinished(store)} if store is not None else set()
        import preparation_redo as redo
        if store is not None:
            running |= {record["app_id"] for _, record in redo._redo_records(store) if redo._unfinished(record)}
        for name in names:
            if launch.folder_id(name) != name or name in running:
                continue
            try:
                if _sweepable(ctx, root / name, name):
                    removed.append(name)
            except (Busy,) + FAILURES:
                continue
    finally:
        if store is not None:
            store.__exit__()
    return removed


def _sweepable(ctx, path, key):
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode):
        return False
    compat = view_of.compat_view(ctx.steam, key)
    if compat["folder"] != "dir" or compat["mark"] != "absent" or compat["prefix"] in ("absent", "takeable", "unknown"):
        return False
    with place_locked(path) as fd:
        if any(entry not in (launch.LOCK, launch.STOPPED) for entry in os.listdir(fd)):
            return False
        again = view_of.compat_view(ctx.steam, key)
        if again["folder"] != "dir" or again["mark"] != "absent" or again["prefix"] in ("absent", "takeable", "unknown"):
            return False
        try:
            os.unlink(launch.STOPPED, dir_fd=fd)
        except FileNotFoundError:
            pass
        return remove_place(path, fd)
