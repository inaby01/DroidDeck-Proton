#!/usr/bin/env python3
"""Tests for softdenchi_prep.py (the launch preparation) and where proton calls it; no Wine required.

Pass a distribution folder to test the shipped files instead of the checkout."""

import ast
import hashlib
import json
import os
import shutil
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).resolve().parent.parent
DIST = Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else SOURCE
sys.dont_write_bytecode = True
sys.path.insert(0, str(DIST))
if not (DIST / "preparation_launch.py").exists():
    # The checkout, or the test container's layout (prefix-preparation/ beside banner-proton/).
    for folder in (DIST / "banner-proton" / "prefix-preparation", DIST / "prefix-preparation"):
        if (folder / "preparation_launch.py").exists():
            sys.path.insert(0, str(folder))
            break
import preparation_launch as launch

import softdenchi_prep as prep

VERSION = "11-19.9-softdenchi-r1"
LIB = "files/lib/"
PREFIX_VERSION = "11.0-100"
# An added game's registration ID (from 2^31 up), never written as a literal.
GAME = (1 << 31) + 12345
OTHER = (1 << 31) + 54321


def pe(machine=0x14C, filler=b""):
    """A minimal PE image for the given machine."""
    head = bytearray(0x80)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x80)
    magic = 0x10B if machine == 0x14C else 0x20B
    return bytes(head) + b"PE\0\0" + struct.pack("<HHIIIHH", machine, 0, 0, 0, 0, 2, 0) + struct.pack("<H", magic) + filler


def env_for(game=GAME, home="/nonexistent", native=True):
    env = {"HOME": home, "SteamGameId": str((game << 32) + launch.SHORTCUT_GAME_ID), "STEAM_COMPAT_APP_ID": "0"}
    if native:
        env.update(DDNATV_ROOT="/data/runtime", DD_SPAWN="1", DD_HANDOFF="1")
    return env


def tree(root):
    """Every path, type and content under root, to show what changed."""
    result = {}
    for directory, folders, files in os.walk(root):
        for name in folders + files:
            path = Path(directory) / name
            if path.is_symlink():
                result[str(path)] = ("link", os.readlink(path))
            elif path.is_dir():
                result[str(path)] = ("dir", None)
            else:
                result[str(path)] = ("file", path.read_bytes())
    return result


class FakeObserver:
    LAUNCH_KEY = "PROTON_SOFTDENCHI_LAUNCH"
    NATIVE_AUXILIARIES = frozenset({"dbus-launch", "dbus-daemon"})
    SOFTDENCHI_PROXY = r"c:\program files (x86)\softdenchi\sdproxy.exe"

    def __init__(self, processes=None, unreadable=0):
        self.processes, self.unreadable = processes or {}, unreadable

    def snapshot(self, prefix, loaders=None):
        return dict(self.processes), self.unreadable

    def loader_identities(self, env):
        return None


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.home = self.root / "home"
        self.home.mkdir()
        self.proton = self.root / "proton"
        (self.proton / "files/lib/wine/i386-windows").mkdir(parents=True)
        (self.proton / "files/lib/wine/i386-windows/kernel32.dll").write_bytes(pe())
        (self.proton / prep.VERSION_FILE).write_text(VERSION + "\n")
        template = self.proton / "files/share/default_pfx_arm64"
        template.mkdir(parents=True)
        (template / "system.reg").write_bytes(b"WINE REGISTRY Version 2\n;; All keys relative to \\\\Machine\n\n")
        prep.record_template(str(self.proton / "files/share"), str(self.proton / prep.TEMPLATE_FILE))
        self.compat_root = self.root / "steamapps/compatdata"
        self.compat_root.mkdir(parents=True)
        self.lib_dir = str(self.proton / "files/lib") + "/"
        # Small assets standing in for the real ones; the table is patched to their values.
        self.assets = {"mfc42-prefix": pe(filler=b"mfc" * 100), "softdenchi-runtime": pe(filler=b"setup" * 100)}
        steps = {}
        for name, data in self.assets.items():
            spec = dict(launch.STEPS[name])
            spec.update(size=len(data), sha256=hashlib.sha256(data).hexdigest())
            steps[name] = spec
        patcher = mock.patch.dict(launch.STEPS, steps)
        patcher.start()
        self.addCleanup(patcher.stop)

    def compat(self, game=GAME, name=None):
        path = self.compat_root / (name or str(game))
        path.mkdir(exist_ok=True)
        return path

    def place(self, game=GAME):
        path = Path(launch.place_root({"HOME": str(self.home)})) / str(game)
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path, 0o700)
        return path

    def request(self, compat, game=GAME, after="game", request_id="a" * 32, steps=("mfc42-prefix", "softdenchi-runtime"),
                assets=True, **changes):
        place = self.place(game)
        data = {"schema": 1, "kind": launch.REQUEST_KIND, "request_id": request_id, "compatdata": str(compat),
                "recipe": launch.RECIPE, "steps": list(steps), "after": after,
                "consent": {"license": True, "stop_sdproxy": True, "redo": True}, "created_at": 1.0, "tool": "2.0.0",
                "bundle": "test"}
        data.update(changes)
        (place / launch.REQUEST).write_text(json.dumps(data))
        os.chmod(place / launch.REQUEST, 0o600)
        if assets:
            for name in (step for step in steps if step in launch.STEPS):
                (place / launch.STEPS[name]["filename"]).write_bytes(self.assets[name])
        return place

    def launch_of(self, compat, env=None, exe=None, observer=None, verb="waitforexitandrun"):
        env = env_for(home=str(self.home)) if env is None else env
        exe = str(self.root / "games/game/game.exe") if exe is None else exe
        return prep.Launch(verb, env, str(compat), exe, self.lib_dir, PREFIX_VERSION,
                           str(self.proton / "files/share/default_pfx_arm64") + "/", lambda text: None,
                           here=str(self.proton), observer=observer or FakeObserver())

    def decide(self, compat, **keywords):
        state = self.launch_of(compat, **keywords)
        try:
            decision = state.decide()
        except BaseException:
            state.close()  # the process ends after a stop
            raise
        if state.record is None:
            state.close()
        return decision, state

    def make_prefix(self, compat, lib_dir=None, version=PREFIX_VERSION):
        """What init_session leaves: the template's registry, syswow64 with a link to the builtin, the
        version and config_info."""
        pfx = compat / "pfx"
        (pfx / "drive_c/windows/syswow64").mkdir(parents=True, exist_ok=True)
        shutil.copy(self.proton / "files/share/default_pfx_arm64/system.reg", pfx / "system.reg")
        link = pfx / "drive_c/windows/syswow64/kernel32.dll"
        if not link.is_symlink():
            link.symlink_to(self.proton / "files/lib/wine/i386-windows/kernel32.dll")
        (compat / "version").write_text(version + "\n")
        (compat / "config_info").write_text("\n".join((version, "/fonts", lib_dir or self.lib_dir, "/steam")) + "\n")

    def mark(self, compat, state, request_id="a" * 32):
        (compat / launch.MARK).write_bytes(launch.mark_bytes(request_id, state))

    def result(self, place, state, request_id="a" * 32, proton=VERSION, attempt=1):
        data = {"schema": 1, "kind": launch.RESULT_KIND, "request_id": request_id, "state": state, "attempt": attempt}
        if proton is not None:
            data["proton"] = proton
        (place / launch.RESULT).write_text(json.dumps(data))

    def stopped_code(self, place):
        return json.loads((place / launch.STOPPED).read_text())["code"]


class SharedModuleTests(unittest.TestCase):
    def test_folder_id_takes_the_number_modulo_2_32(self):
        self.assertEqual(launch.folder_id(str(GAME)), str(GAME))
        self.assertEqual(launch.folder_id(str(GAME - (1 << 32))), str(GAME))
        for name in ("", "12a", "1" * 21, None, "+5"):
            self.assertIsNone(launch.folder_id(name))

    def test_launch_id_of_both_forms(self):
        self.assertEqual(launch.launch_id(env_for()), str(GAME))
        self.assertEqual(launch.launch_id({"SteamGameId": "4000", "STEAM_COMPAT_APP_ID": "4000"}), "4000")
        for env in ({}, {"SteamGameId": "4000", "STEAM_COMPAT_APP_ID": "4001"},
                    {"SteamGameId": str((GAME << 32) + 1), "STEAM_COMPAT_APP_ID": "0"},
                    {"SteamGameId": "x", "STEAM_COMPAT_APP_ID": "0"}):
            self.assertIsNone(launch.launch_id(env))

    def test_mark_form(self):
        self.assertEqual(launch.parse_mark(launch.mark_bytes("b" * 32, "done")), ("b" * 32, "done"))
        for data in (b"", b"b" * 32 + b" other\n", b"B" * 32 + b" done\n", b"\xff"):
            with self.assertRaises(launch.Invalid):
                launch.parse_mark(data)

    def test_steps_carry_the_fixed_values(self):
        self.assertEqual(launch.STEPS["softdenchi-runtime"]["sha256"],
                         "b29f5e2a374bbfd07d723563989655ea9efec2c8878c0ef479bbf20ff075fa89")
        self.assertEqual((launch.STEPS["mfc42-prefix"]["size"], launch.STEPS["mfc42-prefix"]["sha256"]),
                         (995383, "ec63a85030c60716acdcf060abfaa95a6a3528631622fa60e7d17fbea2f751f9"))


class PrefixStateTests(Base):
    def state(self, compat):
        fd = launch.open_folder(str(compat))
        try:
            return launch.prefix_state(fd)
        finally:
            os.close(fd)

    def test_states(self):
        compat = self.compat()
        self.assertEqual(self.state(compat), "absent")
        (compat / "pfx/drive_c/windows/system32").mkdir(parents=True)
        (compat / "pfx/drive_c/windows/system32/component.dll").write_bytes(b"x")
        self.assertEqual(self.state(compat), "takeable")
        (compat / "pfx/drive_c/users").mkdir()
        self.assertEqual(self.state(compat), "occupied")
        shutil.rmtree(compat / "pfx/drive_c/users")
        (compat / "pfx/user.reg").write_text("x")
        self.assertEqual(self.state(compat), "occupied")
        (compat / "pfx/system.reg").write_text("x")
        self.assertEqual(self.state(compat), "present")
        shutil.rmtree(compat / "pfx")
        (compat / "pfx").symlink_to(self.root)
        self.assertEqual(self.state(compat), "link")
        (compat / "pfx").unlink()
        (compat / "pfx").write_text("x")
        self.assertEqual(self.state(compat), "other")

    def test_links_below_windows(self):
        compat = self.compat()
        system = compat / "pfx/drive_c/windows/system32"
        system.mkdir(parents=True)
        (system / "real.dll").write_bytes(b"x")
        (system / "alias.dll").symlink_to("real.dll")
        self.assertEqual(self.state(compat), "takeable")  # a link to a file: copy_pfx leaves an existing name
        outside = self.root / "outside"
        outside.mkdir()
        (compat / "pfx/drive_c/windows/syswow64").symlink_to(outside)
        self.assertEqual(self.state(compat), "link")
        found = []
        fd = launch.open_folder(str(compat))
        try:
            self.assertEqual(launch.prefix_state(fd, found), "link")
        finally:
            os.close(fd)
        self.assertEqual(found, ["drive_c/windows/syswow64"])
        (compat / "pfx/drive_c/windows/syswow64").unlink()
        (system / "gone.dll").symlink_to(self.root / "missing")
        self.assertEqual(self.state(compat), "link")

    def test_windows_folder_as_a_link_is_not_takeable(self):
        compat = self.compat()
        (compat / "pfx/drive_c").mkdir(parents=True)
        (compat / "pfx/drive_c/windows").symlink_to(self.root)
        self.assertEqual(self.state(compat), "link")


class DecisionTests(Base):
    """Design 6.2, row by row."""

    def test_no_mark_and_no_place_reads_and_writes_nothing(self):
        # As the six games the tool prepared before: a SID file, no mark, no place.
        compat = self.compat()
        self.make_prefix(compat)
        (compat / "pfx/.softdenchi-user-sid").write_text("S-1-5-21-1-2-3-1000\n")
        before = tree(self.root)
        with mock.patch.object(launch, "read_json", side_effect=AssertionError("read")):
            decision, _ = self.decide(compat)
        self.assertIsNone(decision)
        self.assertEqual(tree(self.root), before)

    def test_other_verbs_and_folder_names_do_nothing(self):
        compat = self.compat()
        self.request(compat)
        before = tree(self.root)
        self.assertIsNone(self.decide(compat, verb="runinprefix")[0])
        self.assertEqual(tree(self.root), before)
        self.assertIsNone(self.decide(self.compat(name="notanumber"))[0])

    def test_done_with_a_prefix_goes_on_whatever_the_place_says(self):
        compat = self.compat()
        self.make_prefix(compat)
        self.mark(compat, "done")
        place = self.request(compat, request_id="c" * 32, recipe="other")
        self.result(place, "failed", request_id="d" * 32, proton="other")
        before = tree(self.root)
        self.assertIsNone(self.decide(compat)[0])
        self.assertEqual(tree(self.root), before)
        shutil.rmtree(place)
        self.assertIsNone(self.decide(compat)[0])

    def test_a_done_prefix_from_the_previous_build_is_not_prepared_again(self):
        compat = self.compat()
        self.make_prefix(compat, lib_dir="/previous/files/lib/")
        self.mark(compat, "done")
        self.result(self.request(compat), "done", proton="11-14.8-softdenchi-r6")
        (compat / "pfx/.softdenchi-user-sid").write_text("S-1-5-21-1-2-0-1000\n")
        before = tree(self.root)
        self.assertIsNone(self.decide(compat)[0])
        self.assertEqual(tree(self.root), before)

    def test_done_without_a_prefix_stops(self):
        compat = self.compat()
        self.mark(compat, "done")
        with self.assertRaises(prep.Stop) as caught:
            self.decide(compat)
        self.assertEqual(caught.exception.code, "done-without-prefix")

    def test_a_valid_request_for_a_new_prefix_is_taken(self):
        compat = self.compat()
        place = self.request(compat)
        (place / launch.STOPPED).write_text("{}")
        decision, state = self.decide(compat)
        self.addCleanup(state.close)
        self.assertEqual(decision, "claimed")
        self.assertEqual((compat / launch.MARK).read_bytes(), launch.mark_bytes("a" * 32, "preparing"))
        result = json.loads((place / launch.RESULT).read_text())
        self.assertEqual((result["state"], result["attempt"], result["proton"]), ("started", 1, VERSION))
        self.assertEqual((result["proton_lib_dir"], result["proton_prefix_version"]), (self.lib_dir, PREFIX_VERSION))
        self.assertFalse((place / launch.STOPPED).exists())

    def test_a_request_is_taken_over_droiddecks_windows_components(self):
        compat = self.compat()
        (compat / "pfx/drive_c/windows/system32").mkdir(parents=True)
        self.request(compat)
        decision, state = self.decide(compat)
        self.addCleanup(state.close)
        self.assertEqual(decision, "claimed")

    def test_a_done_request_without_a_prefix_stops(self):
        compat = self.compat()
        place = self.request(compat)
        self.result(place, "done")
        with self.assertRaises(prep.Stop) as caught:
            self.decide(compat)
        self.assertEqual(caught.exception.code, "request-already-done")
        self.assertEqual(self.stopped_code(place), "request-already-done")

    def test_a_mark_that_cannot_be_linked_leaves_no_mark(self):
        compat = self.compat()
        place = self.request(compat)
        with mock.patch.object(prep.os, "link", side_effect=OSError(28, "No space left on device")), \
                self.assertRaises(prep.Stop) as caught:
            self.decide(compat)
        self.assertEqual(caught.exception.code, "mark-unwritable")
        self.assertEqual(sorted(os.listdir(compat)), [])
        self.assertEqual(json.loads((place / launch.RESULT).read_text())["state"], "failed")
        decision, state = self.decide(compat)  # the next launch takes the request again
        self.addCleanup(state.close)
        self.assertEqual(decision, "claimed")

    def test_a_previous_result_goes_to_attempts(self):
        compat = self.compat()
        place = self.request(compat)
        self.result(place, "failed", request_id="b" * 32, attempt=3)
        decision, state = self.decide(compat)
        self.addCleanup(state.close)
        self.assertEqual(decision, "claimed")
        self.assertEqual(json.loads((place / "attempts/attempt-3.json").read_text())["request_id"], "b" * 32)
        result = json.loads((place / launch.RESULT).read_text())
        self.assertEqual((result["attempt"], result["previous"]["state"]), (4, "failed"))

    def test_invalid_requests_stop(self):
        for changes in ({"recipe": "other"}, {"steps": ["other"]}, {"steps": ["mfc42-prefix"]}, {"after": "later"},
                        {"consent": {"license": True, "stop_sdproxy": True, "redo": False}},
                        {"compatdata": "/elsewhere"}, {"extra": 1}):
            with self.subTest(changes=changes):
                compat = self.compat()
                place = self.request(compat, **changes)
                with self.assertRaises(prep.Stop) as caught:
                    self.decide(compat)
                self.assertEqual(caught.exception.code, "request-invalid")
                self.assertFalse((compat / launch.MARK).exists())
                shutil.rmtree(place)

    def test_a_place_without_a_request_stops(self):
        compat = self.compat()
        self.place()
        with self.assertRaises(prep.Stop) as caught:
            self.decide(compat)
        self.assertEqual(caught.exception.code, "request-invalid")

    def test_a_prefix_from_before_the_request_is_never_removed(self):
        for number, setup in enumerate(("present", "occupied", "link")):
            with self.subTest(setup=setup):
                game = GAME + 100 + number
                compat = self.compat(game=game)
                if setup == "present":
                    self.make_prefix(compat)
                elif setup == "occupied":
                    (compat / "pfx/drive_c/users").mkdir(parents=True)
                else:
                    (compat / "pfx").symlink_to(self.root / "home")
                self.request(compat, game=game)
                before = tree(compat)
                with self.assertRaises(prep.Stop) as caught:
                    self.decide(compat, env=env_for(game=game, home=str(self.home)))
                self.assertEqual(caught.exception.code, "prefix-before-request")
                self.assertEqual(tree(compat), before)

    def test_another_registration_id_is_not_taken(self):
        compat = self.compat()
        place = self.request(compat)
        for env in (env_for(game=OTHER, home=str(self.home)), {"HOME": str(self.home), "DDNATV_ROOT": "/r", "DD_SPAWN": "1",
                                                              "DD_HANDOFF": "1"}):
            with self.assertRaises(prep.Stop) as caught:
                self.decide(compat, env=env)
            self.assertEqual(caught.exception.code, "launch-id")
            self.assertEqual(self.stopped_code(place), "launch-id")
        self.assertFalse((compat / launch.MARK).exists())

    def test_without_droiddecks_handoff_nothing_is_taken(self):
        compat = self.compat()
        self.request(compat)
        with self.assertRaises(prep.Stop) as caught:
            self.decide(compat, env=env_for(home=str(self.home), native=False))
        self.assertEqual(caught.exception.code, "not-native")
        self.assertFalse((compat / launch.MARK).exists())

    def test_a_linked_compatdata_is_never_read_through(self):
        target = self.root / "elsewhere"
        target.mkdir()
        self.mark(target, "preparing")
        (target / "pfx").mkdir()
        link = self.compat_root / str(GAME)
        link.symlink_to(target)
        before = tree(target)
        self.assertIsNone(self.decide(link)[0])  # no place: nothing at all
        place = self.request(link)
        with self.assertRaises(prep.Stop) as caught:
            self.decide(link)
        self.assertEqual(caught.exception.code, "compatdata-link")
        self.assertEqual(tree(target), before)
        self.assertEqual(self.stopped_code(place), "compatdata-link")

    def test_a_trailing_slash_does_not_follow_a_linked_compatdata(self):
        target = self.root / "elsewhere"
        target.mkdir()
        self.mark(target, "preparing")
        (target / "pfx/drive_c").mkdir(parents=True)
        link = self.compat_root / str(GAME)
        link.symlink_to(target)
        self.request(link)
        before = tree(target)
        for suffix in ("/", "/.", "//./"):
            with self.subTest(suffix=suffix), self.assertRaises(prep.Stop) as caught:
                self.decide(str(link) + suffix)
            self.assertEqual(caught.exception.code, "compatdata-link")
        self.assertEqual(tree(target), before)

    def test_an_input_output_error_keeps_its_reason(self):
        compat = self.compat()
        place = self.request(compat)
        (place / launch.ATTEMPTS).write_text("not a folder")
        self.result(place, "failed", request_id="b" * 32)
        with mock.patch.object(prep, "HERE", str(self.proton)), self.assertRaises(prep.Stop) as caught:
            prep.before_session("waitforexitandrun", env_for(home=str(self.home)), str(compat),
                                str(self.root / "games/game.exe"), self.lib_dir, PREFIX_VERSION,
                                str(self.proton / "files/share/default_pfx_arm64") + "/", lambda text: None)
        self.assertEqual(caught.exception.code, "unexpected")
        self.assertEqual(self.stopped_code(place), "unexpected")

    def test_an_unreadable_mark(self):
        compat = self.compat()
        (compat / launch.MARK).write_text("something else\n")
        self.assertIsNone(self.decide(compat)[0])  # no place: other games are not stopped
        self.request(compat)
        with self.assertRaises(prep.Stop) as caught:
            self.decide(compat)
        self.assertEqual(caught.exception.code, "mark-unreadable")

    def test_a_locked_place_stops(self):
        compat = self.compat()
        place = self.request(compat)
        import fcntl
        fd = os.open(place / launch.LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with self.assertRaises(prep.Stop) as caught:
            self.decide(compat)
        self.assertEqual(caught.exception.code, "busy")
        self.assertFalse((compat / launch.MARK).exists())

    def test_a_place_of_another_shape_stops(self):
        compat = self.compat()
        place = self.request(compat)
        os.chmod(place, 0o777)
        with self.assertRaises(prep.Stop) as caught:
            self.decide(compat)
        self.assertEqual(caught.exception.code, "place-unsafe")


class PreparingTests(Base):
    """A mark "preparing": finish, redo (design 6.4) or stop."""

    def partial(self, prefix=True, proton=VERSION, result="started", lib_dir=None, version=PREFIX_VERSION):
        compat = self.compat()
        place = self.request(compat)
        self.mark(compat, "preparing")
        if prefix:
            self.make_prefix(compat, lib_dir=lib_dir, version=version)
            (compat / "pfx/drive_c/users/user").mkdir(parents=True)
            (compat / "pfx/user.reg").write_text("x")
        if result is not None:
            self.result(place, result, proton=proton)
        return compat, place

    def test_a_finished_result_sets_the_mark_to_done(self):
        compat, _place = self.partial(result="done")
        self.assertIsNone(self.decide(compat)[0])
        self.assertEqual((compat / launch.MARK).read_bytes(), launch.mark_bytes("a" * 32, "done"))
        self.assertTrue((compat / "pfx/system.reg").exists())

    def test_a_finished_result_without_a_prefix_stops(self):
        compat, _place = self.partial(prefix=False, result="done")
        (compat / "pfx/drive_c").mkdir(parents=True)
        with self.assertRaises(prep.Stop) as caught:
            self.decide(compat)
        self.assertEqual(caught.exception.code, "prepared-without-prefix")
        self.assertTrue((compat / "pfx/drive_c").exists())

    def test_redo_removes_only_the_unfinished_prefix(self):
        compat, place = self.partial()
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "keep").write_text("keep")
        (compat / "pfx/dosdevices").mkdir()
        (compat / "pfx/dosdevices/z:").symlink_to(outside)
        (compat / "pfx.lock").write_text("")
        (compat / ".droiddeck-wincomponents.json").write_text("{}")
        (compat / "tracked_files").write_text("x")
        decision, state = self.decide(compat)
        self.addCleanup(state.close)
        self.assertEqual(decision, "claimed")
        self.assertFalse((compat / "pfx").exists())
        for name in ("version", "config_info", "tracked_files"):
            self.assertFalse((compat / name).exists())
        self.assertTrue((compat / "pfx.lock").exists() and (compat / ".droiddeck-wincomponents.json").exists())
        self.assertEqual((outside / "keep").read_text(), "keep")
        self.assertEqual((compat / launch.MARK).read_bytes(), launch.mark_bytes("a" * 32, "preparing"))
        result = json.loads((place / launch.RESULT).read_text())
        self.assertEqual((result["state"], result["attempt"], result["how"], result["proton"]), ("started", 2, "redo", VERSION))
        self.assertEqual(result["removed"], ["pfx", "version", "config_info", "tracked_files"])
        self.assertTrue((place / "attempts/attempt-1.json").exists())

    def test_redo_without_a_prefix_goes_on(self):
        compat, _place = self.partial(prefix=False, result=None)
        decision, state = self.decide(compat)
        self.addCleanup(state.close)
        self.assertEqual(decision, "claimed")

    def test_redo_of_the_same_version_twice(self):
        # Every result carries the version name, also "started": a redo is not stopped by condition 9.
        compat, place = self.partial()
        decision, state = self.decide(compat)
        state.close()
        self.make_prefix(compat)
        decision, state = self.decide(compat)
        self.addCleanup(state.close)
        self.assertEqual(decision, "claimed")
        self.assertEqual(json.loads((place / launch.RESULT).read_text())["attempt"], 3)

    def test_attempts_keep_the_newest_five(self):
        compat, place = self.partial(prefix=False)
        for number in range(1, 9):
            (place / "attempts").mkdir(exist_ok=True)
            (place / (f"attempts/attempt-{number}.json")).write_text("{}")
        self.result(place, "failed", attempt=9)
        _decision, state = self.decide(compat)
        self.addCleanup(state.close)
        self.assertEqual(sorted(os.listdir(place / "attempts")),
                         [f"attempt-{n}.json" for n in (5, 6, 7, 8, 9)])
        self.assertEqual(json.loads((place / launch.RESULT).read_text())["attempt"], 10)

    def assert_kept(self, compat, code, **keywords):
        before = tree(compat)
        with self.assertRaises(prep.Stop) as caught:
            self.decide(compat, **keywords)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(tree(compat), before)

    def test_another_proton_used_it(self):
        compat, _ = self.partial(lib_dir="/other/proton/files/lib/")
        self.assert_kept(compat, "partial-used")

    def test_another_version_file(self):
        compat, _ = self.partial(version="9.0-1")
        self.assert_kept(compat, "partial-used")

    def test_droiddeck_bionic_used_it(self):
        compat, _ = self.partial()
        (compat / "pfx/.droiddeck-bionic").write_text("")
        self.assert_kept(compat, "partial-used")

    def test_unreadable_config_info(self):
        compat, _ = self.partial()
        (compat / "config_info").unlink()
        (compat / "config_info").mkdir()
        self.assert_kept(compat, "partial-used")

    def test_another_registration_id(self):
        compat, _ = self.partial()
        self.assert_kept(compat, "launch-id", env=env_for(game=OTHER, home=str(self.home)))

    def test_the_game_inside_compatdata(self):
        compat, _ = self.partial()
        self.assert_kept(compat, "partial-exe-inside", exe=str(compat / "pfx/drive_c/game/game.exe"))
        self.assert_kept(compat, "partial-exe-unknown", exe="C:\\game\\game.exe")
        self.assert_kept(compat, "partial-exe-unknown", exe="game.exe")

    def test_a_previous_version_made_it(self):
        for proton in ("11-12.8-softdenchi-r9", None):
            with self.subTest(proton=proton):
                compat, place = self.partial(proton=proton)
                self.assert_kept(compat, "partial-other-version")
                shutil.rmtree(compat)
                shutil.rmtree(place)

    def test_pfx_not_a_folder(self):
        compat, _ = self.partial(prefix=False)
        (compat / "pfx").symlink_to(self.root / "home")
        self.assert_kept(compat, "partial-unclear")

    def test_wine_running(self):
        compat, _ = self.partial()
        self.assert_kept(compat, "partial-in-use", observer=FakeObserver(processes={1: object()}))
        self.assert_kept(compat, "partial-in-use", observer=FakeObserver(unreadable=1))

    def test_another_request_or_none(self):
        compat, place = self.partial()
        (place / launch.REQUEST).unlink()
        self.assert_kept(compat, "partial-other-request")
        self.request(compat, request_id="b" * 32)
        self.assert_kept(compat, "partial-other-request")

    def test_no_place(self):
        compat, place = self.partial()
        shutil.rmtree(place)
        self.assert_kept(compat, "partial-without-request")

    def test_without_handoff(self):
        compat, _ = self.partial()
        self.assert_kept(compat, "not-native", env=env_for(home=str(self.home), native=False))


class FakeWine:
    """A wine and a wineserver that only write what they were given. With ``rewrite`` (source, target),
    a cmd.exe run (reg.exe) replaces target with source, as Wine writes the registry back once."""

    def __init__(self, root, rewrite=None):
        self.log = root / "wine-calls"
        self.wine = root / "wine"
        self.wineserver = root / "wineserver"
        extra = f"[ \"$1\" = cmd.exe ] && cp '{rewrite[0]}' '{rewrite[1]}'\n" if rewrite else ""
        for path, body in ((self.wine, extra), (self.wineserver, "")):
            path.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> '{self.log}'\n{body}exit 0\n")
            path.chmod(0o755)

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []


class StageTests(Base):
    """Design 6.3 with a stand-in Wine; the runtime's inspection is patched."""

    def setUp(self):
        super().setUp()
        self.fake = FakeWine(self.root)
        verified = mock.patch("preparation_dependency_state.inspect_dependency_state",
                              return_value={"state": "present-verified", "groups": {}})
        verified.start()
        self.addCleanup(verified.stop)

    def run_launch(self, compat, game=GAME, after="game", tamper=None):
        place = self.request(compat, game=game, after=after)
        if tamper:
            tamper(place)
        env = env_for(game=game, home=str(self.home))
        with mock.patch.object(prep, "HERE", str(self.proton)):
            state = prep.before_session("waitforexitandrun", env, str(compat), str(self.root / "games/game.exe"),
                                        self.lib_dir, PREFIX_VERSION, str(self.proton / "files/share/default_pfx_arm64") + "/",
                                        lambda text: None)
        self.assertIsNotNone(state)
        state._observer = FakeObserver()
        self.make_prefix(compat)  # init_session
        return place, state, state.prepare(env, str(compat / "pfx") + "/", str(self.fake.wine), str(self.fake.wineserver))

    def test_a_whole_preparation(self):
        for after in ("game", "exit"):
            with self.subTest(after=after):
                game = GAME if after == "game" else OTHER
                compat = self.compat(game=game)
                place, _state, returned = self.run_launch(compat, game=game, after=after)
                self.assertEqual(returned, after)
                self.assertEqual((compat / launch.MARK).read_bytes(), launch.mark_bytes("a" * 32, "done"))
                result = json.loads((place / launch.RESULT).read_text())
                self.assertEqual(result["state"], "done")
                self.assertEqual([stage["name"] for stage in result["stages"]],
                                 ["asset", "mfc42", "vc-record", "installer", "stop", "verify"])
                placed = compat / "pfx/drive_c/windows/syswow64/mfc42.dll"
                self.assertEqual(placed.read_bytes(), self.assets["mfc42-prefix"])
                self.assertEqual(stat.S_IMODE(placed.stat().st_mode), 0o644)
                self.assertFalse(any(name.startswith(launch.WORK_PREFIX) for name in os.listdir(place)))
                for name in launch.STEPS:
                    self.assertFalse((place / launch.STEPS[name]["filename"]).exists())
                self.assertTrue(any("/v/qn" in call for call in self.fake.calls()))
                # The next launch reads nothing and goes on.
                with mock.patch.object(launch, "read_json", side_effect=AssertionError("read")):
                    self.assertIsNone(self.decide(compat)[0])

    def test_a_done_result_stays_done_when_the_mark_cannot_be_set(self):
        compat = self.compat()
        original = prep.Launch._write_mark

        def failing(launch_state, request_id, state):
            if state == "done":
                raise OSError(28, "No space left on device")
            return original(launch_state, request_id, state)
        with mock.patch.object(prep.Launch, "_write_mark", failing), self.assertRaises(prep.Stop) as caught:
            self.run_launch(compat)
        self.assertEqual(caught.exception.code, "unexpected")
        self.assertIn("No space left on device", str(caught.exception))
        self.assertIn("the next launch sets it", str(caught.exception))
        place = self.place()
        self.assertEqual(json.loads((place / launch.RESULT).read_text())["state"], "done")
        self.assertEqual((compat / launch.MARK).read_bytes(), launch.mark_bytes("a" * 32, "preparing"))
        # The next launch finishes the mark and keeps the checked prefix.
        self.assertIsNone(self.decide(compat)[0])
        self.assertEqual((compat / launch.MARK).read_bytes(), launch.mark_bytes("a" * 32, "done"))
        self.assertTrue((compat / "pfx/drive_c/windows/syswow64/mfc42.dll").exists())

    def test_a_done_result_that_cannot_be_saved_keeps_the_reason(self):
        compat = self.compat()
        original = prep.Record.save

        def failing(record):
            if record.data["state"] == "done":
                raise OSError(28, "No space left on device")
            return original(record)
        with mock.patch.object(prep.Record, "save", failing), self.assertRaises(prep.Stop):
            self.run_launch(compat)
        result = json.loads((self.place() / launch.RESULT).read_text())
        self.assertEqual(result["state"], "failed")
        self.assertIn("No space left on device", result["reason"])
        self.assertEqual((compat / launch.MARK).read_bytes(), launch.mark_bytes("a" * 32, "preparing"))

    def test_one_byte_off_stops_before_wine(self):
        compat = self.compat()

        def tamper(place):
            path = place / launch.STEPS["softdenchi-runtime"]["filename"]
            data = bytearray(path.read_bytes())
            data[-1] ^= 1
            path.write_bytes(bytes(data))
        with self.assertRaises(prep.Stop) as caught:
            self.run_launch(compat, tamper=tamper)
        self.assertEqual(caught.exception.code, "asset")
        place = self.place()
        result = json.loads((place / launch.RESULT).read_text())
        self.assertEqual(result["state"], "failed")
        self.assertEqual(self.fake.calls(), [])
        self.assertEqual((compat / launch.MARK).read_bytes(), launch.mark_bytes("a" * 32, "preparing"))
        self.assertFalse(any(name.startswith(launch.WORK_PREFIX) for name in os.listdir(place)))

    def test_an_existing_mfc42_stops(self):
        compat = self.compat()
        (compat / "pfx/drive_c/windows/syswow64").mkdir(parents=True)
        (compat / "pfx/drive_c/windows/syswow64/MFC42.DLL").write_bytes(b"x")
        with self.assertRaises(prep.Stop) as caught:
            self.run_launch(compat)
        self.assertEqual(caught.exception.code, "mfc42")

    def test_a_template_not_as_built_stops_before_the_prefix(self):
        compat = self.compat()
        (self.proton / "files/share/default_pfx_arm64/system.reg").write_bytes(b"WINE REGISTRY Version 2\nchanged\n")
        self.request(compat)
        with mock.patch.object(prep, "HERE", str(self.proton)), self.assertRaises(prep.Stop) as caught:
            prep.before_session("waitforexitandrun", env_for(home=str(self.home)), str(compat),
                                str(self.root / "games/game.exe"), self.lib_dir, PREFIX_VERSION,
                                str(self.proton / "files/share/default_pfx_arm64") + "/", lambda text: None)
        self.assertEqual(caught.exception.code, "template")
        self.assertEqual(json.loads((self.place() / launch.RESULT).read_text())["state"], "failed")

    def test_droiddecks_appended_vc_record_is_released(self):
        self.check_vc_template(42, 34433, "14.42.34433.0", appended=True)

    def test_same_numeric_version_still_restores_the_four_original_keys(self):
        self.check_vc_template(51, 36247, "14.51.36247.00", appended=True)

    def test_same_numeric_version_without_droiddeck_values_is_kept(self):
        self.check_vc_template(51, 36247, "14.51.36247.00", appended=False)

    def check_vc_template(self, minor, build, version, appended):
        import preparation_vc_record as vc

        def key(ident, minor, build, version):
            path = vc.KEYS[ident].replace("\\", "\\\\")
            return (f"[{path}] 1795176401\n#time=1dc5a4b2c3d4e5f\n\"Bld\"=dword:{build:08x}\n\"Installed\"=dword:00000001\n"
                    f"\"Major\"=dword:0000000e\n\"Minor\"=dword:{minor:08x}\n\"Rbld\"=dword:00000000\n"
                    f"\"Version\"=\"{version}\"\n")
        own = ("native-arm64", "native-x64", "wow-x64", "wow-x86")
        archive = "WINE REGISTRY Version 2\n" + "".join(key(ident, minor, build, version) for ident in own)
        registry = self.proton / "files/share/default_pfx_arm64/system.reg"
        registry.write_text(archive)
        prep.record_template(str(self.proton / "files/share"), str(self.proton / prep.TEMPLATE_FILE))
        # DroidDeck appends to the template at a Steam start (droiddeck-seed-redists).
        if appended:
            with open(registry, "a") as stream:
                stream.write("\n" + "\n".join(key(ident, 51, 36247, "v14.51.36247.00") for ident in vc.KEYS))
        after = self.root / "after.reg"
        after.write_text(archive)
        compat = self.compat()
        self.fake = FakeWine(self.root, rewrite=(after, compat / "pfx/system.reg"))
        place, _, returned = self.run_launch(compat)
        self.assertEqual(returned, "game")
        stage = next(item for item in json.loads((place / launch.RESULT).read_text())["stages"] if item["name"] == "vc-record")
        commands = [call for call in self.fake.calls() if " cmd.exe /d /c " in call]
        if appended:
            self.assertEqual((stage["detail"]["decision"], stage["detail"]["verified"]), ("release", True))
            self.assertEqual(stage["detail"]["values"], 36)
            self.assertEqual(len(commands), 1)
            for ident in own:
                self.assertIn(f"add HKLM\\{vc.KEYS[ident]} /v Version /t REG_SZ /d {version} /reg:64 /f", commands[0])
        else:
            self.assertEqual(stage["detail"]["decision"], "template-original")
            self.assertEqual(stage["detail"]["values"], 24)
            self.assertEqual(commands, [])

    def test_an_appended_template_tail_is_read(self):
        compat = self.compat()
        with open(self.proton / "files/share/default_pfx_arm64/system.reg", "ab") as stream:
            stream.write(b"\n[Software\\\\Wow6432Node\\\\Other] 1\n")
        self.request(compat)
        with mock.patch.object(prep, "HERE", str(self.proton)):
            state = prep.before_session("waitforexitandrun", env_for(home=str(self.home)), str(compat),
                                        str(self.root / "games/game.exe"), self.lib_dir, PREFIX_VERSION,
                                        str(self.proton / "files/share/default_pfx_arm64") + "/", lambda text: None)
        self.addCleanup(state.close)
        tail = b"\n[Software\\\\Wow6432Node\\\\Other] 1\n"
        self.assertEqual(state.template["detail"]["appended_sha256"], hashlib.sha256(tail).hexdigest())


class ProtonCallTests(unittest.TestCase):
    """Where proton calls the preparation."""

    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse((DIST / "proton").read_text())

    @staticmethod
    def calls(nodes):
        found = []
        for node in nodes:
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    found.append(ast.unparse(child))
        return found

    def main_calls(self):
        main = next(node for node in self.tree.body if isinstance(node, ast.If) and "__main__" in ast.unparse(node.test))
        return self.calls(main.body)

    def test_order(self):
        calls = self.main_calls()
        before = calls.index("softdenchi_prep_before()")
        sid = calls.index("softdenchi_sid_step('before-session', softdenchi_prep_launch)")
        init = calls.index("g_session.init_session(sys.argv[1] != 'runinprefix')")
        after = calls.index("softdenchi_prep_after(softdenchi_prep_launch)")
        fixes = calls.index("protonfixes.setup(g_session.env, 'PATH', ld_path_var, prepend_to_env_str)")
        self.assertLess(before, sid)
        self.assertLess(sid, init)
        self.assertLess(init, after)
        self.assertLess(after, fixes)

    @staticmethod
    def execute(nodes, scope):
        # Only run selected nodes from the trusted checkout or the packaged launcher.
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "proton", "exec"), scope)  # noqa: S102

    def test_known_dll_setup_before_launch_and_after_wait(self):
        main = next(node for node in self.tree.body if isinstance(node, ast.If) and "__main__" in ast.unparse(node.test))
        dispatch = next(node for node in main.body if isinstance(node, ast.If)
                        and ast.unparse(node.test) == "sys.argv[1] == 'run'")
        for verb in ("run", "waitforexitandrun"):
            calls = mock.Mock()
            scope = {"sys": sys, "g_session": calls, "g_compatdata": calls,
                     "g_proton": mock.Mock(wineserver_bin="server"), "setup_game_dir_drive": mock.Mock(),
                     "setup_steam_dir_drive": mock.Mock()}
            with mock.patch.object(sys, "argv", ["proton", verb]):
                self.execute([dispatch], scope)
            wait = [mock.call.run_proc(["server", "-w"])] if verb == "waitforexitandrun" else []
            self.assertEqual(calls.method_calls, wait + [mock.call.setup_known_dlls(), mock.call.run()])

    def test_runinprefix_defers_fex_cache_removal(self):
        session = next(c for c in self.tree.body if isinstance(c, ast.ClassDef) and c.name == "Session")
        init = next(f for f in session.body if isinstance(f, ast.FunctionDef) and f.name == "init_session")
        fex = next(n for n in ast.walk(init) if isinstance(n, ast.If) and "FEX_DISKCACHEANONCACHING" in ast.unparse(n.test))
        for update in (False, True):
            compat = mock.Mock()
            scope = {"self": mock.Mock(env={}), "update_prefix_files": update, "g_compatdata": compat}
            self.execute([fex], scope)
            self.assertEqual(compat.drop_fex_cache_with_runtime_code.call_count, int(update))

    def test_builtin_links_recognize_an_alias_but_not_a_different_install(self):
        compat = next(c for c in self.tree.body if isinstance(c, ast.ClassDef) and c.name == "CompatData")
        functions = [f for f in self.tree.body if isinstance(f, ast.FunctionDef)
                     and f.name in ("file_exists", "file_is_wine_builtin_dll", "path_is_inside")]
        functions.append(next(f for f in compat.body if isinstance(f, ast.FunctionDef)
                              and f.name == "replace_foreign_builtin_links"))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            lib = base / "current/lib"
            alias = base / "alias"
            old = base / "previous/lib"
            arch = "wine/i386-windows"
            for root in (lib, old):
                (root / arch).mkdir(parents=True)
            alias.symlink_to(lib.parent, target_is_directory=True)
            windows = base / "pfx/drive_c/windows/system32"
            windows.mkdir(parents=True)
            (lib / arch / "local.dll").write_bytes(b"current")
            (windows / "local.dll").symlink_to(alias / "lib" / arch / "local.dll")
            (old / arch / "foreign.dll").write_bytes(b"previous")
            (lib / arch / "foreign.dll").write_bytes(b"replacement")
            (windows / "foreign.dll").symlink_to(old / arch / "foreign.dll")
            (windows / "native.dll").write_bytes(b"native")
            scope = {"os": os, "log": mock.Mock(), "g_proton": mock.Mock(lib_dir=str(lib)),
                     "try_copyfile": shutil.copyfile}
            self.execute(functions, scope)
            scope["replace_foreign_builtin_links"](mock.Mock(prefix_dir=str(base / "pfx")))
            self.assertTrue((windows / "local.dll").is_symlink())
            self.assertEqual((windows / "local.dll").read_bytes(), b"current")
            self.assertFalse((windows / "foreign.dll").is_symlink())
            self.assertEqual((windows / "foreign.dll").read_bytes(), b"replacement")
            self.assertEqual((windows / "native.dll").read_bytes(), b"native")


class TemplateRecordTests(unittest.TestCase):
    def test_record(self):
        with tempfile.TemporaryDirectory() as root:
            share = Path(root) / "share"
            (share / "default_pfx_arm64").mkdir(parents=True)
            (share / "default_pfx_arm64/system.reg").write_bytes(b"abc")
            (share / "other").mkdir()
            prep.record_template(str(share), str(Path(root) / "out.json"))
            self.assertEqual(json.loads((Path(root) / "out.json").read_text()),
                             {"default_pfx_arm64": {"size": 3, "sha256": hashlib.sha256(b"abc").hexdigest()}})


class DistributionTests(unittest.TestCase):
    """Only with a distribution folder: the files the launch preparation needs are shipped."""

    def test_shipped(self):
        if DIST == SOURCE:
            self.skipTest("checkout")
        for name in ("softdenchi_prep.py", prep.VERSION_FILE, prep.TEMPLATE_FILE, "preparation_launch.py",
                     "preparation_common.py", "preparation_assets.py", "preparation_softdenchi_recipe.py",
                     "preparation_dependency_state.py", "preparation_vc_record.py", "preparation_prefix_dll_state.py"):
            self.assertTrue((DIST / name).is_file(), name)
        self.assertIsNotNone(prep.own_version(str(DIST)))
        record = json.loads((DIST / prep.TEMPLATE_FILE).read_text())
        self.assertIn("default_pfx_arm64", record)


if __name__ == "__main__":
    unittest.main()
