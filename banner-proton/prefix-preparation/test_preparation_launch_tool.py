#!/usr/bin/env python3
"""The tool's side of the launch preparation (design 7.1-7.5, 8, 12.2): placing without the wrapper,
requests, status.sh's rows and exits, the redo, the withdrawal, the journal and the tidying on opening.
Synthetic archives, games and assets (the asset table is replaced by synthetic files); no Wine."""

import copy
import hashlib
import io
import json
import os
import runpy
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
INSTALL = runpy.run_path(str(HERE / "test_preparation_installation.py"))
CUSTOM = INSTALL["CUSTOM"]
GAME = INSTALL["GAME"]
import preparation_batch as batch
import preparation_common as common
import preparation_launch as launch
import preparation_launch_view as view_of
import preparation_launch_write as write
import preparation_redo as redo
import preparation_selection as selection
import preparation_status as status
import preparation_user_sid as user_sid
from preparation_common import Invalid
from preparation_store import PrivateStore

VERSION = CUSTOM["VERSION"]
# The preparation Proton's own step: beside this folder in the container's input, one further up in the repository.
SID_STEP = next(path for path in (HERE.parent / "softdenchi_sid.py", HERE.parents[1] / "softdenchi_sid.py") if path.is_file())
SLOT = "SoftDenchi-Prep-Proton " + VERSION
TOOL = "SoftDenchi-Prep-Proton-" + VERSION
KEY = "42"
LARGE = "4294967295"


def asset_bytes(label):
    return GAME["pe"]() + label.encode() * 50


INSTALLER_DATA, DLL_DATA = asset_bytes("installer"), asset_bytes("dll")
STEPS = {"mfc42-prefix": {"filename": "mfc42.dll", "size": len(DLL_DATA), "pe_machine": "x86", "version": "1",
                          "sha256": hashlib.sha256(DLL_DATA).hexdigest(), "destination": "syswow64"},
         "softdenchi-runtime": {"filename": "sdrt5090_x64.exe", "size": len(INSTALLER_DATA), "pe_machine": "x86",
                                "sha256": hashlib.sha256(INSTALLER_DATA).hexdigest(), "arguments": ["/s"]}}


def asset_spec(data, filename, asset_id):
    return {"asset_id": asset_id, "revision": 1, "version": "1", "purpose": "synthetic", "filename": filename,
            "format": "pe", "pe_machine": "x86", "expected_size": len(data), "expected_sha256": hashlib.sha256(data).hexdigest(),
            "hash_kind": "external-reference", "hash_reference": "synthetic", "source_kind": "official",
            "source_reference": "synthetic", "acquired_on": "2026-11-19", "provenance_status": "operator-reviewed",
            "terms_status": "personal-use-reviewed"}


def bundle(archive, sha512, after="game", folder_exe=None):
    """A 2.0.0 bundle (schema 2) for a synthetic archive."""
    profiles = [{"profile_id": "softdenchi-mfc42", "revision": 1, "title": "common", "edition": "common",
                 "edition_status": "unconfirmed", "dependencies": ["softdenchi-runtime", "mfc42-prefix"], "exe_sha256": None},
                {"profile_id": "no-softdenchi", "revision": 1, "title": "none", "edition": "common",
                 "edition_status": "unconfirmed", "dependencies": [], "exe_sha256": None}]
    recipes = [{"dependency_id": "softdenchi-runtime", "revision": 1, "handler": "softdenchi-interactive", "status": "ready",
                "reason": "synthetic"},
               {"dependency_id": "mfc42-prefix", "revision": 1, "handler": "prefix-dll", "status": "ready",
                "reason": "synthetic", "destination": "syswow64", "asset": asset_spec(DLL_DATA, "mfc42.dll", "mfc42-x86")}]
    if folder_exe is not None:
        recipes.append({"dependency_id": "mfc42-game-folder", "revision": 1, "handler": "game-folder-file", "status": "ready",
                        "reason": "synthetic", "file": {"name": "mfc42.dll", "size": len(DLL_DATA),
                                                         "sha256": hashlib.sha256(DLL_DATA).hexdigest(), "pe_machine": "x86"},
                        "required_by": {"exe_sha256": folder_exe, "import": "MFC42.DLL"}})
        profiles.append({"profile_id": "game-one", "revision": 2, "title": "game", "edition": "x", "edition_status": "unconfirmed",
                         "dependencies": ["softdenchi-runtime", "mfc42-game-folder"], "exe_sha256": folder_exe})
    root = "DroidDeck-Proton " + VERSION
    return {"schema_version": 2,
            "payload": {"archive": archive, "sha512": sha512, "root": root, "mode": "cleanup", "tool_slot": "preparation"},
            "placement_review": {"schema_version": 1, "basis": "github-artifact-zip-and-inner-sha512", "archive_sha512": sha512,
                                 "source_commit": "a" * 40, "run_id": "123", "artifact_id": "456",
                                 "artifact_zip_sha256": "b" * 64, "build_info_sha256": "c" * 64},
            "game_preparation": {"default_profile": "softdenchi-mfc42", "profiles": profiles, "recipes": recipes},
            "launch_preparation": {"recipe": launch.RECIPE, "after": after}, "runtime_reference": {}}


def config_vdf(mapping):
    entries = "".join('\t\t\t\t\t"' + key + '"\n\t\t\t\t\t{\n\t\t\t\t\t\t"name" "' + name + '"\n\t\t\t\t\t\t"config" ""\n'
                      '\t\t\t\t\t\t"priority" "250"\n\t\t\t\t\t}\n' for key, name in mapping.items())
    return ('"InstallConfigStore"\n{\n\t"Software"\n\t{\n\t\t"Valve"\n\t\t{\n\t\t\t"Steam"\n\t\t\t{\n'
            '\t\t\t\t"CompatToolMapping"\n\t\t\t\t{\n' + entries + '\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n}\n').encode()


class LaunchFixture(unittest.TestCase):
    after = "game"

    def setUp(self):
        steps = patch.dict(launch.STEPS, STEPS, clear=True)
        steps.start()
        self.addCleanup(steps.stop)
        self.source = CUSTOM["CustomizationTests"]()
        self.addCleanup(self.source.doCleanups)
        self.source.setUp()
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.steam = self.home / ".local/share/Steam"
        (self.steam / "config").mkdir(parents=True)
        (self.steam / "steamapps/compatdata").mkdir(parents=True)
        self.settings = self.home / ".local/share/droiddeck-compat"
        self.settings.mkdir(parents=True)
        (self.settings / "games.json").write_text(json.dumps({"version": 1, "games": {}}))
        self.assets = self.source.root
        (self.assets / "mfc42.dll").write_bytes(DLL_DATA)
        (self.assets / "sdrt5090_x64.exe").write_bytes(INSTALLER_DATA)
        self.games = self.root / "games"
        self.games.mkdir()
        self.exe = self.games / "Game.exe"
        self.exe.write_bytes(GAME["pe"]())
        self.other_exe = self.games / "Other.exe"
        self.other_exe.write_bytes(GAME["pe"]() + b"other")
        self.added = self.root / "added.json"
        self.register()
        self.environment = {"DD_ADDED_GAMES": str(self.added)}
        self.config = bundle(self.source.archive.name, self.source.sha, self.after)
        self.map({})

    def register(self, extra=()):
        entries = [{"appid": int(KEY), "exe": str(self.exe), "name": "Example"},
                   {"appid": 77, "exe": str(self.other_exe), "name": "Unrelated"}] + list(extra)
        self.added.write_text(json.dumps(entries))

    def map(self, mapping):
        (self.steam / "config/config.vdf").write_bytes(config_vdf(mapping))

    def ctx(self, text=""):
        return batch.Context(self.assets, CUSTOM["INSTALLER"]["render_installation"], self.config,
                             input_stream=io.StringIO(text), output_stream=io.StringIO(), environment=self.environment,
                             steam=self.steam, settings=self.settings, home=self.home)

    def script(self, entry, text=""):
        output = io.StringIO()
        code, name = batch.interactive_workflow(self.assets, CUSTOM["INSTALLER"]["render_installation"], self.config,
                                                input_stream=io.StringIO(text), output_stream=output,
                                                environment=self.environment, steam=self.steam, settings=self.settings,
                                                home=self.home, entry=entry)
        report = json.loads(Path(name).read_bytes()) if name else None
        return code, report, output.getvalue()

    # -- the device as DroidDeck and the preparation Proton leave it ----------------------------------

    @property
    def slot(self):
        return self.steam / "compatibilitytools.d" / SLOT

    def place_and_adopt(self):
        _code, report, _ = self.script("prepare", "y\n")
        self.assertEqual(report["placement"]["mode"], "static-preparation-tool-installed", report)
        INSTALL["adopt"](self.slot, TOOL)
        self.map({KEY: TOOL})

    def compatdata(self, key=KEY):
        return self.steam / "steamapps/compatdata" / key

    def place(self, key=KEY):
        return self.home / launch.PLACE_ROOT / key

    def request_id(self, key=KEY):
        return json.loads((self.place(key) / "request.json").read_bytes())["request_id"]

    def prepare_started(self, key=KEY, state="started", proton=VERSION, prefix=True):
        """What the preparation Proton leaves after taking the request and stopping part way."""
        request_id = self.request_id(key)
        compatdata = self.compatdata(key)
        compatdata.mkdir(exist_ok=True)
        (compatdata / launch.MARK).write_bytes(launch.mark_bytes(request_id, "preparing"))
        (self.place(key) / "result.json").write_text(json.dumps(
            {"schema": 1, "kind": launch.RESULT_KIND, "request_id": request_id, "attempt": 1, "state": state,
             "proton": proton, "proton_lib_dir": "/lib/proton", "proton_prefix_version": "11.0-100",
             "stage": "installer", "stages": [], "reason": None}))
        if prefix:
            (compatdata / "pfx/drive_c/windows").mkdir(parents=True, exist_ok=True)
            (compatdata / "pfx/system.reg").write_text("WINE REGISTRY Version 2\n")
            (compatdata / "pfx/.softdenchi-user-sid").write_text("S-1-5-21-1-2-10000-1000\n")
            (compatdata / "config_info").write_text("x\ny\n/lib/proton\n")
            (compatdata / "version").write_text("11.0-100\n")
        return request_id

    def prepared(self, key=KEY):
        request_id = self.prepare_started(key, state="done")
        (self.compatdata(key) / launch.MARK).write_bytes(launch.mark_bytes(request_id, "done"))
        for spec in STEPS.values():
            (self.place(key) / spec["filename"]).unlink()
        return request_id

    def view(self, key=KEY):
        ctx = self.ctx()
        _, _, games = selection.registration_catalog(self.environment)
        found = view_of.observe(ctx, key, games[key]["title"], view_of.read_settings(self.steam, self.settings),
                                view_of.bundle_slot(self.config))
        found["inside"] = write.inside_of(ctx, found, games)
        return found

    def row(self, key=KEY):
        ctx = self.ctx()
        _, _, games = selection.registration_catalog(self.environment)
        return status.row(ctx, self.view(key), games[key], VERSION)

    def tree(self, path):
        return {str(item.relative_to(path)): item.read_bytes() if item.is_file() and not item.is_symlink() else None
                for item in sorted(path.rglob("*"))} if path.exists() else None


class PlacementTests(LaunchFixture):
    def shipped_appconfig(self):
        self.source.make_archive(extra={"files": None, "files/share": None, "files/share/fex-emu": None,
                                        "files/share/fex-emu/AppConfig": None,
                                        "files/share/fex-emu/AppConfig/example.json": b"{}"})
        self.config = bundle(self.source.archive.name, self.source.sha, self.after)

    def test_nonprivate_parent_prevents_placement_and_status_explains_why(self):
        self.shipped_appconfig()
        self.slot.parent.mkdir()
        self.slot.parent.chmod(0o755)
        _, report, output = self.script("status")
        self.assertEqual(report["bundle_slot"]["slot"], "absent")
        self.assertIn("compatibilitytools.d", output)
        self.assertIn("0700", output)
        _, report, output = self.script("prepare", "y\n")
        self.assertEqual(report["status"], "stopped", output)
        self.assertNotIn("placed_slot_differs", report)
        self.assertFalse(self.slot.exists())
        self.assertFalse(self.place().exists())

    def test_parent_change_after_adoption_does_not_block_requests_or_allow_replacement(self):
        self.shipped_appconfig()
        self.place_and_adopt()
        self.slot.parent.chmod(0o755)
        before = self.tree(self.slot)
        with self.assertRaisesRegex(Invalid, "private 0700") as caught:
            batch.plan_placement(self.ctx(), replacing=True)
        self.assertFalse(hasattr(caught.exception, "installed_tree_diagnostic"))
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual(report["status"], "cancelled", output)
        self.assertFalse(self.place().exists())
        _, report, output = self.script("prepare", "y\n")
        self.assertEqual(report["status"], "done", output)
        self.assertEqual(report["placed_slot_differs"]["check"], "fex-parent")
        self.assertNotIn("placement", report)
        self.assertIn("0700", output)
        self.assertNotIn("recovery.sh の2", output)
        self.assertTrue((self.place() / "request.json").is_file())
        self.assertFalse(self.compatdata().exists())
        _, report, output = self.script("status")
        self.assertEqual(report["bundle_slot"]["slot"], "unverified")
        self.assertIn("0700", output)
        self.assertNotIn("置き直せます", output)
        self.environment["DDNATV_ROOT"] = "/"
        _, _, output = self.script("recovery", "2\nn\n")
        self.assertIn("0700", output)
        self.assertIn("確かめられないため、消しません", output)
        self.assertIn("整理できるものはありません", output)
        self.assertEqual(self.tree(self.slot), before)
        self.assertEqual(self.slot.parent.stat().st_mode & 0o777, 0o755)
        self.slot.parent.chmod(0o700)
        self.assertEqual(self.script("status")[1]["bundle_slot"]["slot"], "verified")

    def test_prepare_places_without_the_wrapper_and_then_only_reuses(self):
        code, report, output = self.script("prepare", "y\n")
        self.assertEqual(code, 2)
        self.assertIn("ラッパーは書きません", output)
        self.assertFalse((self.slot / "droiddeck-proton-wrap").exists())
        self.assertEqual((self.slot / "toolmanifest.vdf").read_bytes(), CUSTOM["MANIFEST"])
        self.assertEqual(report["placement"]["installation"]["app_id"], None)
        self.assertFalse(view_of.usable(self.steam, SLOT))
        INSTALL["adopt"](self.slot, TOOL)
        self.assertTrue(view_of.usable(self.steam, SLOT))
        code, report, output = self.script("prepare", "")
        self.assertEqual(report["status"], "nothing-to-do", output)
        self.assertIn("置いてあり、配布物と一致", output)

    def test_status_shows_placed_then_usable(self):
        self.script("prepare", "y\n")
        _, report, output = self.script("status")
        (row,) = report["slots"]
        self.assertEqual((row["directory"], row["usable"], row["placed"]), (SLOT, False, True))
        self.assertIn("取り込み待ち", output)
        INSTALL["adopt"](self.slot, TOOL)
        self.map({KEY: TOOL})
        _, report, _ = self.script("status")
        self.assertEqual((report["slots"][0]["usable"], report["slots"][0]["pointing"]), (True, [KEY]))
        self.assertEqual(report["bundle_slot"]["slot"], "verified")

    def test_nothing_of_droiddeck_is_written(self):
        before = {name: (self.settings / name).read_bytes() for name in ("games.json",)}
        config = (self.steam / "config/config.vdf").read_bytes()
        self.script("prepare", "y\n")
        self.assertEqual(before, {name: (self.settings / name).read_bytes() for name in ("games.json",)})
        self.assertEqual(config, (self.steam / "config/config.vdf").read_bytes())
        self.assertFalse((self.settings / "state.json").exists())


class RequestTests(LaunchFixture):
    def setUp(self):
        super().setUp()
        self.place_and_adopt()

    def test_a_new_game_is_requested_with_the_three_agreements(self):
        _code, report, output = self.script("prepare", "y\ny\n")
        self.assertEqual(report["status"], "done", output)
        request = json.loads((self.place() / "request.json").read_bytes())
        launch.check_request(request, str(self.compatdata()), view_of.same_place)
        self.assertEqual((request["steps"], request["after"]), (["mfc42-prefix", "softdenchi-runtime"], "game"))
        self.assertEqual(self.place().stat().st_mode & 0o777, 0o700)
        for spec in STEPS.values():
            self.assertEqual(view_of.asset_state(launch.open_folder(str(self.place())), spec), "ok")
        self.assertFalse(self.compatdata().exists())
        with PrivateStore(self.home / ".local/state/droiddeck-prefix-preparation/tool-store") as store:
            record, _ = store.read_record("launch-requests", KEY + ".json")
        self.assertEqual((record["request_id"], record["profile_id"]), (request["request_id"], "softdenchi-mfc42"))
        self.assertIn("使用許諾", output)
        self.assertNotIn("Unrelated", output)  # Not assigned to a preparation Proton: not listed.
        self.assertEqual(self.row()["state"], "will-prepare")

    def test_after_comes_from_the_bundle_without_a_question(self):
        self.config["launch_preparation"]["after"] = "exit"
        _, _, output = self.script("prepare", "y\n")
        self.assertEqual(json.loads((self.place() / "request.json").read_bytes())["after"], "exit")
        self.assertNotIn("続けてゲームを起動しますか", output)

    def test_a_placed_folder_that_differs_is_shown_and_requests_go_on(self):
        (self.slot / "proton").write_bytes(b"#!/bin/sh\n# changed\n")
        _, report, output = self.script("prepare", "y\ny\n")
        self.assertEqual(report["status"], "done", output)
        self.assertIn("配布物と違います", output)
        self.assertIn("recovery.sh の2", output)
        self.assertIn("recovery.sh の2で置き直せます", self.script("status")[2])
        self.assertEqual(report["placed_slot_differs"]["relative_path"], "proton")
        self.assertTrue((self.place() / "request.json").exists())
        self.assertEqual((self.slot / "proton").read_bytes(), b"#!/bin/sh\n# changed\n")

    def test_registrations_not_assigned_are_counted_with_what_to_do(self):
        _, report, output = self.script("prepare", "n\nn\n")
        self.assertEqual(report["skipped"]["not-assigned"], 1)
        self.assertIn("頼まないもの（1本）: 準備用Protonに割り当てられていない登録です", output)

    def test_a_closed_run_does_not_promise_a_continuation(self):
        text = batch.outcome_text({"status": "closed", "reason": "failed"})
        self.assertIn("status.sh", text)
        self.assertNotIn("続きを行います", text)
        self.assertIn("続きを行います", batch.outcome_text({"status": "running", "reason": "x"}))

    def test_cancel_writes_nothing(self):
        _, report, _ = self.script("prepare", "n\nn\n")
        self.assertEqual(report["status"], "cancelled")
        self.assertFalse(self.place().exists())

    def test_assets_that_do_not_match_the_table_stop_the_list(self):
        (self.assets / "mfc42.dll").write_bytes(b"other")
        _, report, _output = self.script("prepare", "y\ny\n")
        self.assertEqual(report["skipped"]["assets"], [KEY])
        self.assertFalse(self.place().exists())

    def test_a_game_with_a_prefix_and_no_mark_is_never_requested(self):
        (self.compatdata() / "pfx").mkdir(parents=True)
        (self.compatdata() / "pfx/system.reg").write_text("x")
        before = self.tree(self.compatdata())
        _, report, _ = self.script("prepare", "y\ny\n")
        self.assertEqual(report["skipped"]["prefix-exists"], [KEY])
        self.assertEqual(before, self.tree(self.compatdata()))
        self.assertFalse(self.place().exists())
        self.assertEqual(self.row()["state"], "untouched")

    def test_windows_components_put_before_proton_still_take_the_request(self):
        (self.compatdata() / "pfx/drive_c/windows/system32").mkdir(parents=True)
        (self.compatdata() / "pfx/drive_c/windows/system32/comp.dll").write_bytes(b"x")
        _, report, _ = self.script("prepare", "y\ny\n")
        self.assertEqual(report["status"], "done")

    def test_a_relaunch_and_a_rerequest(self):
        self.script("prepare", "y\ny\n")
        self.prepare_started()
        row = self.row()
        self.assertEqual((row["state"], row["exits"]), ("relaunch", ["launch", "redo"]))
        # Another version made the partial prefix: prepare.sh removes it and asks again.
        self.prepare_started(proton="11-12.8-softdenchi-r3")
        self.assertEqual(self.row()["state"], "rerequest")
        old = self.request_id()
        _, report, output = self.script("prepare", "y\ny\n")
        self.assertEqual(report["status"], "done", output)
        self.assertIn("作りかけのprefixを消してから頼みます", output)
        self.assertNotEqual(self.request_id(), old)
        self.assertFalse(self.compatdata().exists())
        self.assertFalse((self.place() / "result.json").exists())
        retired = list((self.home / ".local/state/droiddeck-prefix-preparation/tool-store/retired").rglob("result.json"))
        self.assertEqual(len(retired), 1)
        self.assertEqual(self.row()["state"], "will-prepare")

    def test_a_request_after_removing_a_signed_folder_names_the_unsigned_one(self):
        self.register([{"appid": int(LARGE), "exe": str(self.games / "Large.exe"), "name": "Large"}])
        (self.games / "Large.exe").write_bytes(GAME["pe"]())
        self.map({KEY: TOOL, LARGE: TOOL})
        self.script("prepare", "y\ny\n")
        signed = self.compatdata("-1")
        (self.compatdata(LARGE)).rename(signed) if self.compatdata(LARGE).exists() else signed.mkdir()
        request = json.loads((self.place(LARGE) / "request.json").read_bytes())
        request["compatdata"] = str(signed)
        (self.place(LARGE) / "request.json").write_text(json.dumps(request))
        (signed / launch.MARK).write_bytes(launch.mark_bytes(request["request_id"], "preparing"))
        (self.place(LARGE) / "result.json").write_text(json.dumps(
            {"schema": 1, "kind": launch.RESULT_KIND, "request_id": request["request_id"], "attempt": 1,
             "state": "failed", "proton": "other"}))
        _, report, output = self.script("prepare", "y\ny\n")
        self.assertEqual(report["status"], "done", output)
        self.assertFalse(signed.exists())
        self.assertEqual(json.loads((self.place(LARGE) / "request.json").read_bytes())["compatdata"], str(self.compatdata(LARGE)))

    def test_a_partial_prefix_another_runtime_used_is_not_removed(self):
        self.script("prepare", "y\ny\n")
        self.prepare_started(proton="11-12.8-softdenchi-r3")
        (self.compatdata() / "config_info").write_text("x\ny\n/other/proton\n")
        before = self.tree(self.compatdata())
        _, report, _ = self.script("prepare", "y\ny\n")
        self.assertEqual(report["skipped"]["used-by-other"], [KEY])
        self.assertEqual(before, self.tree(self.compatdata()))
        row = self.row()
        self.assertEqual((row["state"], row["exits"]), ("to-redo", ["other-proton", "redo"]))
        self.assertTrue(view_of.redo_target(self.view())["strong"])

    def test_a_game_inside_its_prefix_keeps_the_prefix(self):
        self.script("prepare", "y\ny\n")
        self.prepare_started(proton="other")
        inside = self.compatdata() / "pfx/drive_c/Game.exe"
        inside.write_bytes(GAME["pe"]())
        self.register([{"appid": 91, "exe": str(inside), "name": "Inside"}])
        self.assertEqual(self.row()["state"], "inside")
        self.assertIn("game-outside", self.row()["exits"])
        _, report, _ = self.script("prepare", "y\ny\n")
        self.assertEqual(report["skipped"]["game-inside"], [KEY])
        self.assertTrue(inside.exists())

    def test_a_launch_id_stop_hides_the_launch_exit(self):
        self.script("prepare", "y\ny\n")
        (self.place() / "stopped.json").write_text(json.dumps({"code": "launch-id", "reason": "x"}))
        row = self.row()
        self.assertEqual((row["state"], row["exits"]), ("will-prepare", ["withdraw"]))
        self.assertEqual(row["launch"], status.LAUNCH_TEXT["launch-id"])
        self.assertIn("recovery.sh の3（依頼の取り下げ）", self.script("status")[2])

    def test_a_game_running_stops_before_the_journal(self):
        with patch.object(write, "_stopped_view", return_value=False):
            _, report, _ = self.script("prepare", "y\ny\n")
        self.assertEqual(report["requests"][0]["reason"], "game-or-wine-running")
        self.assertFalse(self.place().exists())

    def test_a_change_after_the_confirmation_writes_nothing(self):
        original = write._again

        def changed(ctx, key, title, bundle_name, games):
            (self.compatdata() / "pfx").mkdir(parents=True, exist_ok=True)
            (self.compatdata() / "pfx/system.reg").write_text("x")
            return original(ctx, key, title, bundle_name, games)
        with patch.object(write, "_again", changed):
            _, report, _ = self.script("prepare", "y\ny\n")
        self.assertEqual(report["requests"][0]["reason"], "changed-since-confirmation")
        self.assertFalse(self.place().exists())  # The place this run made is gone again.


class PreparedTests(LaunchFixture):
    def setUp(self):
        super().setUp()
        self.place_and_adopt()
        self.script("prepare", "y\ny\n")
        self.request = self.prepared()

    def test_a_prepared_game_is_never_touched_by_prepare(self):
        before = self.tree(self.compatdata())
        _, report, _ = self.script("prepare", "y\ny\n")
        self.assertIn(KEY, report["skipped"]["prepared"])
        self.assertEqual(before, self.tree(self.compatdata()))

    def test_status_reads_its_dependencies(self):
        row = self.row()
        self.assertEqual(row["state"], "not-verified")
        self.assertEqual(row["exits"], ["nothing", "redo"])
        self.assertEqual(self.view()["mark_state"], "done")
        _, _, output = self.script("status")
        self.assertIn("依存（", output)
        self.assertIn("recovery.sh の1（やり直し", output)

    def test_recovery_lists_four_actions_and_rejects_the_old_fifth_number(self):
        with patch("preparation_recovery.earlier", return_value={}) as resume:
            code, report, output = self.script("recovery", "5\ny\n")
            resume.assert_not_called()
        self.assertEqual((code, report), (0, None))
        self.assertIn("取り消しました。", output)
        options = [line.split("（")[0] for line in output.splitlines() if line[:1].isdigit() and ". " in line]
        self.assertEqual(options, ["1. ゲームの準備をやり直す", "2. 準備用Protonを整理する",
                                   "3. 依頼を取り下げる", "4. SIDの値を控える"])

    def test_withdraw_keeps_the_prefix_and_the_mark(self):
        before = self.tree(self.compatdata())
        _, report, _ = self.script("recovery", "3\ny\n")
        self.assertEqual(report["status"], "done", report)
        self.assertEqual(report["mode"], "request-withdraw-result")
        self.assertFalse(self.place().exists())
        self.assertEqual(before, self.tree(self.compatdata()))
        self.assertEqual(self.row()["state"], "not-verified")

    def test_a_withdrawal_takes_what_an_interrupted_write_left(self):
        (self.place() / "result.json.tmp-0a1b2c3d").write_text("{")
        (self.place() / "mfc42.dll.tmp-0a1b2c3d").write_bytes(b"x")
        _, report, _ = self.script("recovery", "3\ny\n")
        self.assertEqual(report["status"], "done", report)
        self.assertFalse(self.place().exists())

    def test_a_withdrawal_that_leaves_something_unknown_says_so(self):
        (self.place() / "unknown").write_text("x")
        _, report, output = self.script("recovery", "3\ny\n")
        self.assertEqual((report["status"], report["withdraw"]["reason"]), ("closed", "place-left"))
        self.assertIn("unknown", output)
        self.assertNotIn("取り下げました。", output)
        self.assertTrue(self.place().exists())

    def test_the_place_of_a_registration_that_is_gone_can_be_withdrawn(self):
        self.added.write_text(json.dumps([{"appid": 77, "exe": str(self.other_exe), "name": "Unrelated"}]))
        _, report, output = self.script("recovery", "3\ny\n")
        self.assertIn("（登録なし） [ID 42]", output)
        self.assertEqual(report["status"], "done", output)
        self.assertFalse(self.place().exists())
        self.assertTrue(self.compatdata().exists())

    def test_a_stopped_withdrawal_of_a_game_inside_its_prefix_goes_on(self):
        inside = self.compatdata() / "pfx/drive_c/Game2.exe"
        inside.write_bytes(GAME["pe"]())
        self.register([{"appid": 91, "exe": str(inside), "name": "Inside"}])
        with patch.object(write, "_remove_assets", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            batch.interactive_workflow(self.assets, CUSTOM["INSTALLER"]["render_installation"], self.config,
                                       input_stream=io.StringIO("3\ny\n"), output_stream=io.StringIO(),
                                       environment=self.environment, steam=self.steam, settings=self.settings,
                                       home=self.home, entry="recovery")
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual(report["earlier"]["continued"][0]["outcome"], "done", output)
        self.assertFalse(self.place().exists())
        self.assertTrue(inside.exists())

    def test_redo_names_the_game_and_what_is_lost_and_requests_again(self):
        _, report, output = self.script("recovery", "1\nn\n")
        self.assertIsNone(report)  # Cancelled: nothing to save.
        self.assertTrue(self.compatdata().exists())
        self.assertIn("対象は1本だけです: Example [ID 42]（認証がやり直しになります）", output)
        self.assertIn("『Example』[ID 42] のprefixを消します。ソフト電池の認証も、prefixの中のファイルも戻せません。消して、続けて準備を頼みますか？", output)
        _, report, output = self.script("recovery", "1\n" + KEY + "\n")  # What 2.0.4 asked for is no yes.
        self.assertIsNone(report)
        self.assertTrue(self.compatdata().exists())
        _, report, output = self.script("recovery", "1\ny\n")
        self.assertEqual(report["status"], "done", output)
        self.assertEqual(report["mode"], "game-redo-result")
        self.assertTrue(report["strong"])
        self.assertIn("最初の起動: 準備が終わったら、続けてゲームを起動します。", output)
        self.assertFalse(self.compatdata().exists())
        self.assertNotEqual(self.request_id(), self.request)
        self.assertEqual(self.row()["state"], "will-prepare")
        hidden = [name for name in os.listdir(self.steam / "steamapps/compatdata") if name.startswith(redo.REMOVING)]
        self.assertEqual(hidden, [])


class ChoiceTests(LaunchFixture):
    """Two prepared games: the number chooses, the last question names the one chosen (2.0.5)."""

    def setUp(self):
        super().setUp()
        self.place_and_adopt()
        self.map({KEY: TOOL, "77": TOOL})
        self.script("prepare", "y\n")
        self.prepared()
        self.prepared("77")

    def test_the_question_names_the_chosen_game(self):
        for answer, title in (("1", "Example"), ("2", "Unrelated")):
            _, report, output = self.script("recovery", "1\n" + answer + "\nn\n")
            self.assertIsNone(report)
            self.assertIn("番号でゲームを選んでください。", output)
            self.assertIn("『" + title + "』[ID ", output)
            self.assertNotIn("対象は1本だけです", output)
        self.assertTrue(self.compatdata().exists() and self.compatdata("77").exists())

    def test_only_the_chosen_game_is_redone(self):
        before = self.tree(self.compatdata())
        _, report, output = self.script("recovery", "1\n2\ny\n")
        self.assertEqual((report["status"], report["redo"]["app_id"]), ("done", "77"), output)
        self.assertFalse(self.compatdata("77").exists())
        self.assertEqual(before, self.tree(self.compatdata()))

    def test_anything_but_a_listed_number_cancels(self):
        for operation in ("1", "3"):
            for answer in ("", "0", "3", "y", "q"):
                with self.subTest(operation=operation, answer=answer):
                    _, report, output = self.script("recovery", operation + "\n" + answer + "\ny\n")
                    self.assertIsNone(report)
                    self.assertIn("取り消しました。", output)
        self.assertTrue(self.place().exists() and self.place("77").exists())

    def test_the_withdrawal_names_the_chosen_game(self):
        _, report, output = self.script("recovery", "3\n2\ny\n")
        self.assertIn("『Unrelated』[ID 77] の依頼を取り下げますか？", output)
        self.assertEqual(report["status"], "done", output)
        self.assertTrue(self.place().exists())
        self.assertFalse(self.place("77").exists())


class SingleChoiceTests(LaunchFixture):
    def setUp(self):
        super().setUp()
        self.place_and_adopt()
        self.script("prepare", "y\n")

    def test_a_prefix_without_an_authentication_is_not_said_to_lose_one(self):
        self.prepare_started()
        _, _, output = self.script("recovery", "1\nn\n")
        self.assertIn("『Example』[ID 42] のprefixを消します。prefixの中のファイルは戻せません。消して、続けて準備を頼みますか？", output)
        self.assertNotIn("認証", output.split("対象は1本だけです")[1].replace(batch.CONSENT_TEXT, ""))

    def test_without_a_prefix_only_the_place_is_asked_about(self):
        _, _, output = self.script("recovery", "1\nn\n")
        self.assertIn("『Example』[ID 42] の依頼の置き場所とツールの記録を片付けて、続けて準備を頼みますか？", output)
        self.assertNotIn("戻せません", output)
        self.map({})  # Nothing to request with: only the removal is asked about.
        _, _, output = self.script("recovery", "1\nn\n")
        self.assertIn("『Example』[ID 42] の依頼の置き場所とツールの記録を片付けますか？", output)

    def test_a_removal_that_cannot_request_again_does_not_say_so(self):
        self.prepared()
        self.map({})
        _, _, output = self.script("recovery", "1\nn\n")
        self.assertIn("ソフト電池の認証も、prefixの中のファイルも戻せません。消しますか？", output)


class RetiredTests(LaunchFixture):
    """2.0.3: what a run that is over moved to retired/ is removed the next time a script opens."""

    def setUp(self):
        super().setUp()
        self.place_and_adopt()
        self.script("prepare", "y\n")
        self.prepared()
        _, self.report, output = self.script("recovery", "1\ny\n")
        self.assertEqual(self.report["status"], "done", output)
        self.retired = self.home / ".local/state/droiddeck-prefix-preparation/tool-store/retired"

    def test_a_finished_redo_leaves_nothing_aside_after_the_next_opening(self):
        self.assertTrue((self.retired / self.report["redo"]["redo_id"]).is_dir())
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual(report["earlier"]["retired_removed"], [self.report["redo"]["redo_id"]], output)
        self.assertFalse((self.retired / self.report["redo"]["redo_id"]).exists())

    def test_a_run_going_on_and_an_unknown_folder_are_kept(self):
        (self.retired / ("redo-" + "9" * 32)).mkdir()
        with patch.object(redo, "_unfinished", return_value=True):
            _, report, _ = self.script("prepare", "n\n")
        self.assertNotIn("retired_removed", (report or {}).get("earlier", {}))
        self.assertTrue((self.retired / self.report["redo"]["redo_id"]).is_dir())
        self.assertTrue((self.retired / ("redo-" + "9" * 32)).is_dir())

    def test_a_link_in_its_place_is_not_followed(self):
        name = self.report["redo"]["redo_id"]
        outside = self.home / "outside"
        outside.mkdir()
        (outside / "keep").write_text("x")
        redo._remove_tree(self.retired / name)
        (self.retired / name).symlink_to(outside)
        self.script("prepare", "n\n")
        self.assertTrue((outside / "keep").exists())
        self.assertTrue((self.retired / name).is_symlink())


class LeftoverTests(LaunchFixture):
    """A prefix a redo hid but could not remove, in a store an earlier version wrote last (2.0.5)."""

    def setUp(self):
        super().setUp()
        self.place_and_adopt()
        self.script("prepare", "y\n")
        self.prepared()
        remove = redo._remove_tree
        with patch.object(redo, "_remove_tree", side_effect=lambda path: False if "compatdata" in str(path) else remove(path)):
            _, report, output = self.script("recovery", "1\ny\n")
        self.assertEqual((report["status"], report["redo"]["prefix"]), ("done", "removal-incomplete"), output)
        self.redo_output = output
        (self.hidden,) = [path for path in (self.steam / "steamapps/compatdata").iterdir()
                          if path.name.startswith(redo.REMOVING)]
        self.marker = self.home / ".local/state/droiddeck-prefix-preparation/tool-store/store.json"

    def written_by(self, version):
        marker = json.loads(self.marker.read_text())
        marker["writer"] = version
        self.marker.write_text(json.dumps(marker, sort_keys=True, ensure_ascii=True, indent=2) + "\n")

    def writer(self):
        return json.loads(self.marker.read_text())["writer"]

    def test_the_redo_says_the_prefix_is_not_gone_yet(self):
        self.assertIn("続けて準備を頼みました。", self.redo_output)
        self.assertIn("前のprefixは消しきれていません。", self.redo_output)
        self.assertNotIn("消しました。", self.redo_output)

    def test_a_withdrawal_says_which_version_it_shuts_out(self):
        _, _, output = self.script("recovery", "3\nn\n")  # Removes the leftover: this version wrote last.
        self.assertNotIn("の版は書き込めなくなり", output)
        self.written_by("2.0.4")
        _, report, output = self.script("recovery", "3\nn\n")
        self.assertIsNone(report)
        self.assertLess(output.index("このあと2.0.4の版は書き込めなくなり"), output.index("の依頼を取り下げますか？"))
        self.assertEqual(self.writer(), "2.0.4")

    def test_this_versions_store_needs_no_question(self):
        _, report, output = self.script("prepare", "")
        self.assertEqual(report["earlier"]["leftovers_removed"], [self.hidden.name], output)
        self.assertNotIn("消しますか", output)
        self.assertFalse(self.hidden.exists())

    def test_after_an_update_it_is_removed_once_confirmed(self):
        self.written_by("2.0.3")
        _, report, output = self.script("prepare", "y\n")
        self.assertLess(output.index("このあと2.0.3の版は書き込めなくなり"), output.index("（1件）。消しますか？"))
        self.assertEqual(report["earlier"]["leftovers_removed"], [self.hidden.name], output)
        self.assertNotIn("leftovers_remaining", report["earlier"])
        self.assertFalse(self.hidden.exists())
        self.assertEqual(self.writer(), batch.VERSION)

    def test_declined_it_stays_and_the_older_version_is_not_shut_out(self):
        self.written_by("2.0.3")
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual(report["earlier"]["leftovers_remaining"], [self.hidden.name], output)
        self.assertTrue(self.hidden.exists())
        self.assertEqual(self.writer(), "2.0.3")

    def test_only_the_confirmed_version_is_shut_out(self):
        self.written_by("2.0.3")
        self.assertEqual(redo.remove_leftovers(self.ctx(), accepted="2.0.2"), ([], [self.hidden.name]))
        self.assertEqual(self.writer(), "2.0.3")

    def test_it_is_not_offered_while_an_earlier_run_waits(self):
        # A busy run is judged the next time (Fable review of 2.0.5).
        self.written_by("2.0.4")
        waiting = [{"app_id": "77", "outcome": "waiting", "reason": "busy"}]
        with patch.object(write, "continue_runs", return_value=waiting):
            _, report, output = self.script("prepare", "y\n")
        self.assertEqual(report["earlier"]["leftovers_remaining"], [self.hidden.name], output)
        self.assertNotIn("（1件）。消しますか？", output)
        self.assertTrue(self.hidden.exists())
        self.assertEqual(self.writer(), "2.0.4")

    def test_a_record_without_the_pin_of_the_renamed_folder_removes_nothing(self):
        # Codex review, medium 2: a damaged record (or another kind) without targets.prefix never removes a folder.
        (name,) = [path.name for path in (self.marker.parent / "redos").glob("redo-*.json")
                   if json.loads(path.read_bytes())["operation"] == "redo"]
        record = json.loads((self.marker.parent / "redos" / name).read_bytes())
        record["targets"]["prefix"] = None
        with PrivateStore(self.marker.parent) as store, store.locked(view_of.lock_key(self.steam, KEY)):
            store.write_record("redos", name, record, store.record_hash(("redos",), name))
        _, report, output = self.script("prepare", "")
        self.assertEqual(report["earlier"]["leftovers_remaining"], [self.hidden.name], output)
        self.assertTrue(self.hidden.exists())

    def test_its_answer_is_not_taken_for_the_operations_own_question(self):
        self.written_by("2.0.3")
        self.prepared()
        _, report, output = self.script("recovery", "1\ny\nn\n")
        self.assertEqual(report["earlier"]["leftovers_removed"], [self.hidden.name], output)
        self.assertEqual(report["status"], "cancelled")
        self.assertTrue(self.compatdata().exists())


class OldRecordsTests(LaunchFixture):
    """A game 1.x prepared under proot: a prefix with the SID value, the tool's old records, no mark, no place.
    Since 2.0.3 the old records are not read: the game is an unmarked prefix like any other."""

    def setUp(self):
        super().setUp()
        self.place_and_adopt()
        pfx = self.compatdata() / "pfx"
        (pfx / "drive_c/windows/syswow64").mkdir(parents=True)
        (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n")
        (pfx / ".softdenchi-user-sid").write_text("S-1-5-21-1-2-10000-1000\n")
        store_root = self.home / ".local/state/droiddeck-prefix-preparation/tool-store"
        store_root.parent.mkdir(parents=True, exist_ok=True)
        with PrivateStore(store_root, create=True) as store, store.locked(view_of.lock_key(self.steam, KEY)):
            store.write_record("game-prefixes", "gprefix-" + "1" * 32 + ".json",
                               {"app_id": KEY, "trial_id": "gprefix-" + "1" * 32, "profile": {"profile_id": "softdenchi-mfc42"}})
            store.write_record("bindings", "binding-" + "2" * 32 + ".json", {"app_id": KEY})
        self.before = self.tree(self.compatdata())

    def test_nothing_reads_or_writes_its_prefix(self):
        _, report, _ = self.script("prepare", "y\ny\n")
        self.assertEqual(report["skipped"]["prefix-exists"], [KEY])
        self.script("status")
        self.assertEqual(self.before, self.tree(self.compatdata()))
        self.assertFalse(self.place().exists())

    def test_a_prefix_the_sid_step_would_stop_says_so_in_its_state(self):
        (self.compatdata() / "pfx/.softdenchi-user-sid").unlink()
        _, report, output = self.script("status")
        self.assertIn("状態: ツールの準備を通っていないprefix（SIDの段で止まる見込み）", output)
        self.assertTrue(report["games"][0]["sid_stop_expected"])

    def test_its_old_records_are_not_read(self):
        row = self.row()
        self.assertEqual(row["state"], "untouched")
        found = self.view()
        self.assertEqual(sorted(found["store"]), ["launch", "unfinished"])
        self.assertFalse(view_of.redo_target(found)["strong"])

    def test_with_softdenchi_in_its_prefix_it_is_not_redone(self):
        (self.compatdata() / "pfx/drive_c/Program Files (x86)/SoftDenchi").mkdir(parents=True)
        found = self.view()
        self.assertEqual(view_of.redo_target(found)["reason"], "softdenchi-in-unprepared-prefix")

    def test_a_redo_stopped_before_the_prefix_moved_leaves_no_place(self):
        with patch.object(write, "_stopped_view", side_effect=[True, False]):
            _, report, _ = self.script("recovery", "1\ny\n")
        self.assertEqual(report["redo"]["reason"], "game-or-wine-running")
        self.assertTrue(report["redo"]["place_removed"])
        self.assertFalse(self.place().exists())
        self.assertEqual(self.before, self.tree(self.compatdata()))

    def test_a_redo_whose_assignment_changed_after_the_confirmation_removes_nothing(self):
        original = write._again

        def changed(*args):
            self.map({KEY: "proton_experimental"})
            return original(*args)
        with patch.object(write, "_again", changed):
            _, report, _ = self.script("recovery", "1\ny\n")
        self.assertEqual((report["redo"]["reason"], report["redo"]["changed"]), ("changed-since-confirmation", ["assignment"]))
        self.assertEqual(self.before, self.tree(self.compatdata()))
        self.assertFalse(self.place().exists())

    def test_a_redo_stopped_right_after_the_rename_goes_on(self):
        with patch.object(redo, "_fsync_directory", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            batch.interactive_workflow(self.assets, CUSTOM["INSTALLER"]["render_installation"], self.config,
                                       input_stream=io.StringIO("1\ny\n"), output_stream=io.StringIO(),
                                       environment=self.environment, steam=self.steam, settings=self.settings,
                                       home=self.home, entry="recovery")
        self.assertFalse(self.compatdata().exists())
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual(report["earlier"]["continued"][0]["outcome"], "done", output)
        self.assertTrue((self.place() / "request.json").exists())
        self.assertEqual(self.row()["state"], "will-prepare")

    def stopped_redo_then_softdenchi(self, writer=None):
        """A redo stopped before anything moved, then SoftDenchi in the prefix; ``writer`` stands for the
        version that wrote the store last."""
        with patch.object(write, "_carry", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            batch.interactive_workflow(self.assets, CUSTOM["INSTALLER"]["render_installation"], self.config,
                                       input_stream=io.StringIO("1\ny\n"), output_stream=io.StringIO(),
                                       environment=self.environment, steam=self.steam, settings=self.settings,
                                       home=self.home, entry="recovery")
        (self.compatdata() / "pfx/drive_c/Program Files (x86)/SoftDenchi").mkdir(parents=True)
        store = self.home / ".local/state/droiddeck-prefix-preparation/tool-store"
        if writer is not None:
            marker = json.loads((store / "store.json").read_text())
            marker["writer"] = writer
            (store / "store.json").write_text(json.dumps(marker, sort_keys=True, ensure_ascii=True, indent=2) + "\n")
        return store

    def test_such_a_redo_is_closed_whichever_version_wrote_the_store_last(self):
        # Until 2.0.5 it waited for 2.0.2 while 2.0.2 (or 1.0.x) wrote the store last; 2.0.2 is not used any more.
        for writer in ("2.0.2", None):
            with self.subTest(writer=writer):
                self.stopped_redo_then_softdenchi(writer)
                _, report, output = self.script("prepare", "n\n")
                self.assertEqual((report["earlier"]["continued"][0]["outcome"],
                                  report["earlier"]["continued"][0]["reason"]),
                                 ("closed", "changed-since-confirmation"), output)
                self.assertNotIn("2.0.2", output)
                self.assertFalse(self.place().exists())
                self.assertTrue(self.compatdata().exists())
                shutil.rmtree(self.compatdata() / "pfx/drive_c/Program Files (x86)/SoftDenchi")

    def test_a_redo_leaves_the_old_records(self):
        _, report, _ = self.script("recovery", "1\ny\n")
        self.assertEqual(report["status"], "done", report)
        self.assertFalse(self.compatdata().exists())
        store_root = self.home / ".local/state/droiddeck-prefix-preparation/tool-store"
        self.assertFalse((store_root / "retired" / report["redo"]["redo_id"] / "game-prefixes").exists())
        self.assertTrue(list((store_root / "game-prefixes").glob("*.json")))
        self.assertTrue((self.place() / "request.json").exists())


    # -- what 1.x left that 2.0.5 no longer reads (its compatibility went in 2.0.5) -----------------------

    def store_root(self):
        return self.home / ".local/state/droiddeck-prefix-preparation/tool-store"

    def write_journal(self, name, record):
        with PrivateStore(self.store_root()) as store, store.locked(view_of.lock_key(self.steam, KEY)):
            found = store.record_hash(("redos",), name)
            store.write_record("redos", name, record, found)

    def test_an_unfinished_1_x_redo_record_does_not_make_its_game_wait(self):
        self.write_journal("redo-" + "3" * 32 + ".json",
                           {"schema_version": 1, "redo_id": "redo-" + "3" * 32, "app_id": KEY, "status": "running",
                            "records": "kept", "targets": {"prefix": None, "records": [], "work": None}})
        found = self.view()
        self.assertFalse(found["store"]["unfinished"])
        self.assertTrue(view_of.redo_target(found)["eligible"])

    def test_the_hidden_prefix_of_a_1_x_redo_record_is_left(self):
        hidden = self.steam / "steamapps/compatdata" / (redo.REMOVING + "4" * 32)
        (hidden / "pfx").mkdir(parents=True)
        self.write_journal("redo-" + "4" * 32 + ".json",
                           {"schema_version": 1, "redo_id": "redo-" + "4" * 32, "app_id": KEY, "status": "done",
                            "records": "retired", "prefix": "moved", "targets": {"prefix": None, "records": []}})
        retired = self.store_root() / "retired" / ("redo-" + "4" * 32)
        retired.mkdir(mode=0o700, parents=True)
        self.assertEqual(redo.pending_leftovers(self.ctx()), [])
        _, report, output = self.script("prepare", "n\n")
        self.assertNotIn("leftovers_removed", (report or {}).get("earlier", {}), output)
        self.assertTrue((hidden / "pfx").is_dir())
        self.assertTrue(retired.is_dir())  # Its retired folder stays too (Fable review, L4).

    def work_folder(self):
        work = self.home / ".local/share/droiddeck-preparation-work" / KEY
        work.mkdir(parents=True)
        (work / "installer.log").write_text("1.x\n")
        return work

    def test_a_redo_leaves_the_1_x_work_folder_as_it_is(self):
        work = self.work_folder()
        before = self.tree(work.parent)
        _, report, output = self.script("recovery", "1\ny\n")
        self.assertEqual(report["status"], "done", output)
        self.assertFalse(self.compatdata().exists())
        self.assertEqual(before, self.tree(work.parent))

    def interrupted_redo(self):
        """A redo stopped right after the prefix was renamed out of view; returns its journal's name."""
        with patch.object(redo, "_fsync_directory", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            batch.interactive_workflow(self.assets, CUSTOM["INSTALLER"]["render_installation"], self.config,
                                       input_stream=io.StringIO("1\ny\n"), output_stream=io.StringIO(),
                                       environment=self.environment, steam=self.steam, settings=self.settings,
                                       home=self.home, entry="recovery")
        (name,) = [path.name for path in (self.store_root() / "redos").glob("redo-*.json")]
        return name

    def edit_journal(self, name, change):
        record = json.loads((self.store_root() / "redos" / name).read_bytes())
        change(record)
        self.write_journal(name, record)

    def test_a_running_journal_that_pinned_the_work_folder_goes_on_without_it(self):
        # 2.0.4 pinned 1.x's work folder in a redo's targets (``work``); 2.0.5 leaves it where it is.
        work = self.work_folder()
        before = self.tree(work.parent)
        name = self.interrupted_redo()
        self.edit_journal(name, lambda record: record["targets"].update(work=common.folder_pin(work)))
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual(report["earlier"]["continued"][0]["outcome"], "done", output)
        self.assertEqual(before, self.tree(work.parent))
        self.assertTrue((self.place() / "request.json").exists())

    def name_a_1_x_record(self, name):
        """What a journal of 2.0.0 to 2.0.2 names: 1.x's record of the game among its targets."""
        (record_name,) = [path.name for path in (self.store_root() / "game-prefixes").glob("*.json")]
        digest = hashlib.sha256((self.store_root() / "game-prefixes" / record_name).read_bytes()).hexdigest()
        self.edit_journal(name, lambda record: record["targets"]["records"].append(
            {"directory": "game-prefixes", "name": record_name, "sha256": digest}))
        return self.store_root() / "game-prefixes" / record_name

    def test_a_running_journal_that_names_a_1_x_record_goes_on_and_leaves_it(self):
        # 2.0.2 and earlier also moved 1.x's records; such a run goes on without them (Fable review, M1).
        record = self.name_a_1_x_record(self.interrupted_redo())
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual(report["earlier"]["continued"][0]["outcome"], "done", output)
        self.assertTrue(record.exists())
        self.assertTrue((self.place() / "request.json").exists())

    def test_a_running_journal_that_names_an_unknown_record_directory_waits(self):
        # Only 1.x's directories are left out (Codex review, medium 1): a damaged name stops the run, nothing moves.
        name = self.interrupted_redo()
        self.edit_journal(name, lambda record: record["targets"]["records"].append(
            {"directory": "launch-request", "name": KEY + ".json", "sha256": "0" * 64}))
        (hidden,) = [path for path in (self.steam / "steamapps/compatdata").iterdir()
                     if path.name.startswith(redo.REMOVING)]
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual(report["earlier"]["continued"][0]["outcome"], "waiting", output)
        self.assertTrue(hidden.is_dir())
        self.assertFalse((self.place() / "request.json").exists())

    def test_a_journal_2_0_2_wrote_that_stopped_before_anything_moved_is_closed(self):
        # The state the needs-2.0.2 wait was for (Fable review, M1): closed, and its place goes; the prefix stays.
        store = self.stopped_redo_then_softdenchi("2.0.2")
        (name,) = [path.name for path in (store / "redos").glob("redo-*.json")]
        self.name_a_1_x_record(name)
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual((report["earlier"]["continued"][0]["outcome"], report["earlier"]["continued"][0]["reason"]),
                         ("closed", "changed-since-confirmation"), output)
        self.assertFalse(self.place().exists())
        self.assertTrue(self.compatdata().exists())
        self.assertNotIn("journal-unfinished", json.dumps(self.row()))

    def test_a_redo_record_that_is_not_an_object_is_skipped(self):
        # Fable review, L1: a damaged record does not stop the scripts.
        for value in ([], None, 7, "x"):
            with self.subTest(value=value):
                self.write_journal("redo-" + "5" * 32 + ".json", value)
                _, report, output = self.script("status")
                self.assertNotIn("検査停止", output)
                self.assertEqual([game["app_id"] for game in report["games"]], [KEY], output)

@unittest.skipUnless(os.uname().sysname == "Linux", "renameat2 is Linux only")
class KeepSidTests(LaunchFixture):
    """recovery.sh 4 and status.sh's way out of a stop at the SID step (2.0.5)."""

    MADE_WITH = "0123456789abcdef"
    SID = "S-1-5-21-19088743-2309737967-0-1000\n"

    def setUp(self):
        super().setUp()
        self.place_and_adopt()
        self.script("prepare", "y\n")
        self.prepared()
        self.pfx = self.compatdata() / "pfx"
        self.value, self.marker = self.pfx / user_sid.SID_FILE, self.pfx / user_sid.MARKER
        self.value.unlink()
        self.marker.write_text(self.MADE_WITH + "\n")
        self.machine_id = self.root / "machine-id"
        self.machine_id.write_text("f" * 32 + "\n")  # The runtime was replaced after the preparation.
        self.as_marked = patch.object(user_sid, "runs_as_marked", return_value=True)
        for patched in (patch.object(user_sid, "MACHINE_ID", self.machine_id), self.as_marked):
            patched.start()
            self.addCleanup(patched.stop)

    @unittest.skipIf(os.getuid() == 0, "the hook's view differs from the kernel's only for an ordinary user")
    def test_with_the_owners_the_hook_shows(self):
        # As on the device: DDNATV_ROOT, getuid() and stat owners 0, fstat the real owner; nothing else replaced.
        self.as_marked.stop()
        self.environment["DDNATV_ROOT"] = "/nonexistent"
        real, lstat, stat = os.getuid(), os.lstat, os.stat

        def shown(function):
            def call(path, *args, **keywords):
                found = function(path, *args, **keywords)
                return found if isinstance(path, int) else common._adjusted(found, (real, os.getresgid()[0]), (0, 0))
            return call
        with patch.object(os, "getuid", return_value=0), patch.object(os, "getgid", return_value=0), \
                patch.object(os, "lstat", shown(lstat)), patch.object(os, "stat", shown(stat)), \
                patch.object(os, "fstat", os.fstat), patch.object(common, "_KERNEL_STAT", shown(stat)), \
                patch.object(common, "_OWNER_VIEW", []):
            _, report, output = self.script("recovery", "4\ny\n")
            self.assertEqual(report["status"], "done", output)
            self.assertFalse(self.script("status")[1]["games"][0]["sid_stop_expected"])
        self.assertEqual(self.value.read_text(), self.SID)
        self.assertEqual(self.value.stat().st_uid, real)

    def without_file(self, path):
        return {name: data for name, data in self.tree(self.compatdata()).items() if name != "pfx/" + path.name}

    def test_a_replaced_runtime_is_shown_then_kept_and_the_prefix_stays(self):
        _, report, output = self.script("status")
        (game,) = report["games"]
        self.assertTrue(game["sid_stop_expected"])
        self.assertIn("keep-sid", game["exits"])
        self.assertLess(game["exits"].index("keep-sid"), game["exits"].index("redo"))  # redo: the fixture's dependencies
        self.assertIn("recovery.sh の4", output)
        before = self.tree(self.compatdata())
        with patch("preparation_recovery.earlier", return_value={}) as resume:
            _, report, output = self.script("recovery", "4\ny\n")
            resume.assert_not_called()
        self.assertEqual(report["mode"], "keep-sid-result")
        self.assertEqual((report["status"], report["games"]), ("done", [{"app_id": KEY, "status": "written"}]), output)
        self.assertEqual(self.value.read_text(), self.SID)
        self.assertEqual(before, self.without_file(self.value))
        self.assertNotIn("S-1-5-21", output + json.dumps(report))
        _, report, _ = self.script("status")
        (game,) = report["games"]
        self.assertFalse(game["sid_stop_expected"])
        self.assertNotIn("keep-sid", game["exits"])
        self.assertEqual(game["sid_keep"], {"eligible": False, "reason": "kept"})
        code, report, output = self.script("recovery", "4\n")
        self.assertEqual((code, report), (0, None))
        self.assertIn("値がすでにあるゲーム: 1本", output)

    def test_verified_dependencies_leave_only_the_value_as_the_way_out(self):
        with patch.object(status, "read_dependencies", return_value={"state": "verified", "items": [], "basis": "default",
                                                                     "profile_id": "x"}):
            self.assertEqual(self.row()["exits"], ["keep-sid"])
            self.marker.write_text("broken")
            self.assertEqual(self.row()["exits"], ["redo"])

    def test_before_the_runtime_changes_it_is_offered_by_recovery_only(self):
        self.machine_id.write_text(self.MADE_WITH + "0" * 16 + "\n")
        _, report, output = self.script("status")
        self.assertFalse(report["games"][0]["sid_stop_expected"])
        self.assertNotIn("keep-sid", report["games"][0]["exits"])
        _, report, output = self.script("recovery", "4\ny\n")
        self.assertEqual(report["status"], "done", output)
        self.assertEqual(self.value.read_text(), self.SID)

    def test_the_preparation_protons_own_step_stops_before_and_passes_after(self):
        step = runpy.run_path(str(SID_STEP))
        native = {"DDNATV_ROOT": "/r"}
        with self.assertRaises(step["Stop"]):
            step["before_session"](str(self.pfx), native, "waitforexitandrun", str(self.machine_id))
        self.script("recovery", "4\ny\n")
        self.assertIsNone(step["before_session"](str(self.pfx), native, "waitforexitandrun", str(self.machine_id)))

    def test_the_marker_is_the_one_the_preparation_proton_puts(self):
        step = runpy.run_path(str(SID_STEP))
        fresh = self.root / "fresh"
        self.machine_id.write_text(self.MADE_WITH + "0" * 16 + "\n")
        self.assertEqual(step["before_session"](str(fresh), {"DDNATV_ROOT": "/r"}, "run", str(self.machine_id)), "marked")
        self.assertEqual(user_sid.keep_from_marker(fresh), "written")
        self.assertEqual((fresh / user_sid.SID_FILE).read_text(), self.SID)

    def test_cancelled_running_and_the_wrong_user_write_nothing(self):
        before = self.tree(self.compatdata())
        self.assertEqual(self.script("recovery", "4\nn\n")[:2], (0, None))
        with patch.object(write, "_stopped_view", return_value=False):
            _, report, output = self.script("recovery", "4\ny\n")
        self.assertEqual((report["status"], report["games"][0]["reason"]), ("partial", "game-or-wine-running"))
        self.assertIn("終わっていないゲームが1本", output)
        with patch.object(user_sid, "runs_as_marked", return_value=False):
            _, report, output = self.script("recovery", "4\ny\n")
        self.assertEqual((report["status"], report["reason"]), ("stopped", "not-native-root"))
        self.assertIn("やり直しは要りません", output)
        self.assertEqual(before, self.tree(self.compatdata()))

    def test_a_game_that_changed_after_the_confirmation_is_left(self):
        import preparation_recovery as recovery
        original = recovery._keep_one

        def changed(*args):
            self.marker.unlink()
            return original(*args)
        with patch.object(recovery, "_keep_one", changed):
            _, report, _ = self.script("recovery", "4\ny\n")
        self.assertEqual(report["games"][0]["reason"], "changed-since-confirmation")
        self.assertFalse(self.value.exists())

    def test_a_value_another_terminal_wrote_meanwhile_counts_as_kept(self):
        import preparation_recovery as recovery
        original = recovery._keep_one

        def written(*args):
            user_sid.keep_from_marker(self.pfx)
            return original(*args)
        with patch.object(recovery, "_keep_one", written):
            _, report, output = self.script("recovery", "4\ny\n")
        self.assertEqual((report["status"], report["games"][0]["status"]), ("done", "present"), output)

    def test_one_failure_does_not_keep_the_others(self):
        shutil.copytree(self.compatdata(), self.compatdata("77"))
        self.map({KEY: TOOL, "77": TOOL})
        original = user_sid.keep_from_marker

        def failing(pfx):
            if Path(pfx).parent.name == KEY:
                raise OSError(28, "no space")
            return original(pfx)
        with patch.object(user_sid, "keep_from_marker", failing):
            _, report, output = self.script("recovery", "4\ny\n")
        self.assertEqual([(item["app_id"], item["status"]) for item in report["games"]], [(KEY, "stopped"), ("77", "written")])
        self.assertEqual(report["status"], "partial", output)
        self.assertIn("控えられたか確かめられません", output)
        self.assertTrue((self.compatdata("77") / "pfx" / user_sid.SID_FILE).exists())

    def test_which_prefixes_it_speaks_of(self):
        def target():
            return view_of.sid_target(self.view())
        self.assertEqual(target(), {"eligible": True, "reason": None})
        self.value.write_text("hello")
        self.assertEqual(target()["reason"], "value-unusable")
        self.value.unlink()
        self.marker.unlink()
        self.assertEqual(target()["reason"], "no-marker")
        self.marker.write_text(self.MADE_WITH + "\n")
        mark = self.compatdata() / launch.MARK
        done = mark.read_bytes()
        mark.write_bytes(b"?")
        self.assertIsNone(target())
        mark.write_bytes(done)
        unfinished = self.view()
        unfinished["store"]["unfinished"] = True
        self.assertEqual(view_of.sid_target(unfinished)["reason"], "journal-unfinished")
        # No registry: the preparation Proton makes the marker anew, so there is nothing to keep.
        registry = self.pfx / "system.reg"
        registry.rename(self.pfx / "aside")
        self.assertIsNone(target())
        (self.pfx / "aside").rename(registry)
        self.prepare_started()
        self.value.unlink()
        self.assertIsNone(target())
        # Prepared, the mark not rewritten yet (the result of the same request says done).
        self.prepare_started(state="done")
        self.value.unlink()
        self.assertTrue(target()["eligible"])
        # Without a mark the marker may be left from a launch that stopped early (Codex review of 2.0.5, high).
        mark.unlink()
        shutil.rmtree(self.place())
        self.assertIsNone(target())
        self.assertEqual((self.row()["state"], self.row()["exits"]), ("untouched", ["other-proton", "redo"]))

    def test_a_value_that_is_not_valid_is_a_stop_whatever_the_marker_says(self):
        self.machine_id.write_text(self.MADE_WITH + "0" * 16 + "\n")
        self.value.write_text("")
        _, report, _ = self.script("status")
        self.assertTrue(report["games"][0]["sid_stop_expected"])
        self.assertIn("redo", report["games"][0]["exits"])
        self.assertNotIn("keep-sid", report["games"][0]["exits"])

    def test_status_says_where_it_cannot_be_written(self):
        self.assertNotIn("この画面では書けません", self.script("status")[2])
        with patch.object(user_sid, "runs_as_marked", return_value=False):
            self.assertIn("この画面では書けません", self.script("status")[2])

    def test_the_row_of_a_previous_version_names_it_too(self):
        name = "SoftDenchi-Prep-Proton-11-12.8-softdenchi-r3"
        other = self.steam / "compatibilitytools.d/SoftDenchi-Prep-Proton 11-12.8-softdenchi-r3"
        INSTALL["extract_fixture"](self.source.archive, other)
        INSTALL["adopt"](other, name)
        self.map({KEY: name})
        self.assertEqual((self.row()["state"], self.row()["exits"]), ("previous", ["choose", "keep-sid"]))
        self.marker.unlink()
        self.assertEqual(self.row()["exits"], ["choose", "redo"])


class JournalTests(LaunchFixture):
    def setUp(self):
        super().setUp()
        self.place_and_adopt()

    def test_an_interrupted_request_goes_on_when_the_tool_opens(self):
        with patch.object(write, "_copy_assets", side_effect=OSError(28, "no space")):
            _, report, _ = self.script("prepare", "y\ny\n")
        self.assertEqual(report["requests"][0]["status"], "closed")
        # Closed by its own failure: the next prepare.sh asks again.
        self.assertFalse((self.place() / "request.json").exists())
        self.assertEqual(self.row()["state"], "rerequest")
        _, report, _ = self.script("prepare", "y\ny\n")
        self.assertEqual(report["status"], "done")

    def test_an_asset_that_changes_while_it_is_copied_leaves_no_copy_and_no_request(self):
        # The check before the confirmation passed; the file beside the scripts then changes between two reads of
        # the copy (Codex review of 2.0.4, low).
        source = self.assets / "mfc42.dll"
        opening, copying = common.regular_open, write._copy_assets

        class Changing:
            """The opened source; ``change`` runs once, before or after its first read."""

            def __init__(self, stream, change, after):
                self.stream, self.change, self.after = stream, change, after

            def read(self, *args):
                change, self.change = self.change, None
                if change and not self.after:
                    change()
                data = self.stream.read(*args)
                if change and self.after:
                    change()
                return data

            def __getattr__(self, name):
                return getattr(self.stream, name)

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.stream.close()

        def changing(change, after):
            def opened(path, limit):
                stream = opening(path, limit)
                return Changing(stream, change, after) if Path(path) == source else stream

            def copy(*args):
                with patch.object(common, "regular_open", opened):
                    return copying(*args)
            return patch.object(write, "_copy_assets", copy)

        def grow():
            with open(source, "ab") as out:
                out.write(b"grown")

        def rewrite():
            with open(source, "r+b") as out:
                out.seek(-1, os.SEEK_END)
                out.write(b"?")
        for name, change, after in (("grown", grow, True), ("same size", rewrite, False)):
            with self.subTest(name):
                source.write_bytes(DLL_DATA)
                with changing(change, after):
                    _, report, output = self.script("prepare", "y\n")
                self.assertNotEqual(source.read_bytes(), DLL_DATA)
                self.assertEqual((report["requests"][0]["status"], report["requests"][0]["reason"]), ("closed", "failed"), output)
                left = os.listdir(self.place())
                self.assertEqual([item for item in left if item.startswith(("request.json", "mfc42.dll"))], [])
                self.assertNotIn("sdrt5090_x64.exe.tmp", "".join(left))
                self.assertFalse(self.compatdata().exists())
        source.write_bytes(DLL_DATA)
        _, report, _ = self.script("prepare", "y\n")
        self.assertEqual(report["status"], "done")

    def test_a_running_journal_is_continued(self):
        original = write._copy_assets

        def stop(*args):
            raise KeyboardInterrupt
        with patch.object(write, "_copy_assets", side_effect=stop), self.assertRaises(KeyboardInterrupt):
            ctx = self.ctx("y\ny\n")
            batch.interactive_batch(self.assets, CUSTOM["INSTALLER"]["render_installation"], self.config,
                                    input_stream=ctx.stream, output_stream=ctx.output, environment=self.environment,
                                    steam=self.steam, settings=self.settings, home=self.home)
        self.assertEqual(self.row()["state"], "unknown")
        self.assertEqual(self.row()["reason"], "journal-unfinished")
        self.assertIsNotNone(original)
        _, report, output = self.script("status")
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual(report["earlier"]["continued"][0]["outcome"], "done", output)
        self.assertTrue((self.place() / "request.json").exists())

    def interrupt(self, target, text="y\ny\n"):
        with patch.object(*target, side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            ctx = self.ctx(text)
            batch.interactive_batch(self.assets, CUSTOM["INSTALLER"]["render_installation"], self.config,
                                    input_stream=ctx.stream, output_stream=ctx.output, environment=self.environment,
                                    steam=self.steam, settings=self.settings, home=self.home)

    def test_a_run_stopped_before_it_retired_the_old_request_goes_on(self):
        self.script("prepare", "y\ny\n")
        self.prepare_started(proton="other")
        self.interrupt((write, "_retire_names"))
        _, report, output = self.script("prepare", "n\n")
        self.assertEqual(report["earlier"]["continued"][0]["outcome"], "done", output)
        self.assertFalse(self.compatdata().exists())
        self.assertEqual(self.row()["state"], "will-prepare")

    def test_a_game_registered_inside_the_prefix_meanwhile_keeps_it(self):
        self.script("prepare", "y\ny\n")
        self.prepare_started(proton="other")
        self.interrupt((redo, "_carry_out"))
        inside = self.compatdata() / "pfx/drive_c/Game2.exe"
        inside.write_bytes(GAME["pe"]())
        self.register([{"appid": 91, "exe": str(inside), "name": "Inside"}])
        _, report, output = self.script("prepare", "n\n")
        entry = report["earlier"]["continued"][0]
        # Nothing had moved: the run is closed and the prefix stays (design 7.2; Fable review 4, M2).
        self.assertEqual((entry["outcome"], entry["reason"]), ("closed", "changed-since-confirmation"), output)
        self.assertTrue(inside.exists())
        self.assertNotEqual(self.row()["reason"], "journal-unfinished")

    def test_a_game_registered_in_a_renamed_prefix_makes_the_run_wait(self):
        self.script("prepare", "y\ny\n")
        self.prepare_started(proton="other")
        self.interrupt((redo, "_fsync_directory"))
        (hidden,) = [path for path in (self.steam / "steamapps/compatdata").iterdir() if path.name.startswith(redo.REMOVING)]
        inside = hidden / "pfx/drive_c/Game2.exe"
        inside.write_bytes(GAME["pe"]())
        self.register([{"appid": 91, "exe": str(inside), "name": "Inside"}])
        _, report, output = self.script("prepare", "n\n")
        entry = report["earlier"]["continued"][0]
        self.assertEqual((entry["outcome"], entry["reason"]), ("waiting", "registered-game-inside"), output)
        self.assertTrue(inside.exists())

    def test_a_place_left_right_after_it_was_made_is_tidied(self):
        (self.compatdata() / "pfx").mkdir(parents=True)
        (self.compatdata() / "pfx/system.reg").write_text("x")
        self.place().mkdir(parents=True, mode=0o700)
        (self.place() / "lock").touch()
        (self.place() / "stopped.json").write_text("{}")
        self.assertEqual(self.row()["state"], "before-request")
        self.assertEqual(write.sweep_places(self.ctx()), [KEY])
        self.assertFalse(self.place().exists())

    def test_a_place_of_a_takeable_prefix_is_kept(self):
        self.place().mkdir(parents=True, mode=0o700)
        (self.place() / "lock").touch()
        self.assertEqual(write.sweep_places(self.ctx()), [])
        self.assertTrue(self.place().exists())
        self.assertEqual(self.row()["state"], "rerequest")


class FolderShapeTests(LaunchFixture):
    def setUp(self):
        super().setUp()
        self.place_and_adopt()

    def test_two_folders_of_one_id_are_never_read(self):
        self.register([{"appid": int(LARGE), "exe": str(self.games / "Large.exe"), "name": "Large"}])
        (self.games / "Large.exe").write_bytes(GAME["pe"]())
        self.map({KEY: TOOL, LARGE: TOOL})
        self.compatdata(LARGE).mkdir()
        self.compatdata("-1").mkdir()
        row = self.row(LARGE)
        self.assertEqual((row["state"], row["reason"], row["exits"]), ("unknown", "two-folders", ["tidy-one"]))
        self.assertEqual(view_of.redo_target(self.view(LARGE))["reason"], "several-prefixes")

    def test_a_linked_compatdata_is_only_withdrawn(self):
        target = self.root / "elsewhere"
        target.mkdir()
        self.compatdata().symlink_to(target)
        self.assertEqual(self.row()["state"], "link")
        self.place().mkdir(parents=True, mode=0o700)
        (self.place() / "request.json").write_text("{}")
        row = self.row()
        self.assertEqual((row["state"], row["exits"]), ("link", ["withdraw"]))
        _, report, output = self.script("recovery", "3\ny\n")
        self.assertEqual(report["status"], "done", (report, output))
        self.assertTrue(self.compatdata().is_symlink())
        self.assertEqual(list(target.iterdir()), [])


class AssignmentRowTests(LaunchFixture):
    def setUp(self):
        super().setUp()
        self.script("prepare", "y\n")

    def test_the_rows_of_the_assignment(self):
        self.map({KEY: TOOL})
        row = self.row()
        # Placed but not adopted: DroidDeck starts it without its wrapper (Fable review 1, L4).
        self.assertEqual((row["state"], row["launch"], row["exits"]),
                         ("assigned-unusable", status.LAUNCH_TEXT["not-adopted"], ["steam-once"]))
        (self.slot / "proton").chmod(0o644)
        self.assertEqual(self.row()["exits"], ["replace", "choose"])
        (self.slot / "proton").chmod(0o755)
        INSTALL["adopt"](self.slot, TOOL)
        self.map({KEY: "SoftDenchi-Prep-Proton-11-12.8-softdenchi-r3"})
        self.assertEqual(self.row()["state"], "assigned-unusable")
        self.map({KEY: "proton_experimental"})
        self.assertEqual(self.row()["state"], "not-prep")
        (self.settings / "games.json").write_text(json.dumps({"version": 1, "games": {KEY: {"valve": False, "dir": SLOT}}}))
        self.assertEqual(self.row()["state"], "pending")
        self.assertEqual(self.row()["exits"], ["choose-pending"])

    def test_a_replaced_slot_chosen_on_the_screen_and_in_config_is_not_waiting_for_the_assignment(self):
        (self.settings / "games.json").write_text(json.dumps({"version": 1, "games": {KEY: {"valve": False, "dir": SLOT}}}))
        self.map({KEY: TOOL})  # Placed again, not adopted yet: config.vdf already names it.
        row = self.row()
        self.assertEqual((row["state"], row["launch"], row["exits"]),
                         ("assigned-unusable", status.LAUNCH_TEXT["not-adopted"], ["steam-once"]))

    def test_a_previous_version(self):
        other = self.steam / "compatibilitytools.d/SoftDenchi-Prep-Proton 11-12.8-softdenchi-r3"
        INSTALL["extract_fixture"](self.source.archive, other)
        INSTALL["adopt"](other, "SoftDenchi-Prep-Proton-11-12.8-softdenchi-r3")
        self.map({KEY: "SoftDenchi-Prep-Proton-11-12.8-softdenchi-r3"})
        row = self.row()
        self.assertEqual((row["state"], row["launch"], row["exits"]),
                         ("previous", status.LAUNCH_TEXT["previous-same"], ["choose"]))
        (self.compatdata() / "pfx").mkdir(parents=True)
        (self.compatdata() / "pfx/system.reg").write_text("x")
        (self.compatdata() / "pfx/.softdenchi-user-sid").write_text("S-1-5-21-1-2-10000-1000\n")
        row = self.row()
        self.assertEqual(row["launch"], status.LAUNCH_TEXT["previous-same"] + "（依存は検証済みではありません）")


class BundleTests(unittest.TestCase):
    def setUp(self):
        steps = patch.dict(launch.STEPS, STEPS, clear=True)
        steps.start()
        self.addCleanup(steps.stop)
        self.config = bundle("DroidDeck-Proton-" + VERSION + "-aarch64.tar.gz", "d" * 128)

    def test_a_2_0_0_bundle_is_accepted_and_others_are_refused(self):
        selection.validate_selection_config(copy.deepcopy(self.config))
        changes = [("schema_version", 1), ("launch_preparation", {"recipe": "other", "after": "ask"}),
                   ("launch_preparation", {"recipe": launch.RECIPE, "after": "later"}),
                   ("launch_preparation", {"recipe": launch.RECIPE, "after": "ask"}), ("supersedes", [])]
        for key, value in changes:
            with self.subTest(key=key, value=value), self.assertRaises((Invalid, KeyError, TypeError)):
                selection.validate_selection_config({**copy.deepcopy(self.config), key: value})
        changed = copy.deepcopy(self.config)
        changed["game_preparation"]["recipes"][1]["asset"] = asset_spec(INSTALLER_DATA, "mfc42.dll", "mfc42-x86")
        with self.assertRaisesRegex(Invalid, "differs from the preparation Proton's table"):
            selection.validate_selection_config(changed)

    def test_every_embedded_module_exists_and_scripts_compile(self):
        for entry in selection.SCRIPT_ENTRIES:
            with self.subTest(entry=entry):
                script = selection.selection_script(self.config, entry)
                self.assertTrue(script.startswith("#!/bin/bash\n"))
        embedded = set(selection.EMBEDDED)
        present = {path.stem for path in HERE.glob("preparation_*.py")} - {"preparation_vc_record"}  # the Proton's only
        self.assertEqual(embedded, present)

    def test_the_profile_of_a_game_with_its_folder_file(self):
        exe_hash = hashlib.sha256(GAME["pe"]()).hexdigest()
        config = bundle("DroidDeck-Proton-" + VERSION + "-aarch64.tar.gz", "d" * 128, folder_exe=exe_hash)
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:
            exe = Path(folder) / "Game.exe"
            exe.write_bytes(GAME["pe"]())
            plan = write.plan_request(config, {"exe": str(exe)})
            self.assertEqual((plan["profile_id"], plan["note"]), ("softdenchi-mfc42", "matched-profile-without-game-folder-file"))
            (Path(folder) / "MFC42.DLL").write_bytes(DLL_DATA)
            plan = write.plan_request(config, {"exe": str(exe)})
            self.assertEqual((plan["profile_id"], plan["steps"]), ("game-one", ["softdenchi-runtime"]))


if __name__ == "__main__":
    unittest.main()
