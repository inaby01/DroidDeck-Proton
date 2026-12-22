#!/usr/bin/env python3
"""recovery.sh 2 (2.0.5): delete unused preparation Protons, replace the bundle slot, remove leftovers;
without proot and without DroidDeck's wrapper."""

import os
import runpy
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
LAUNCH = runpy.run_path(str(HERE / "test_preparation_launch_tool.py"))
INSTALL = LAUNCH["INSTALL"]
import preparation_launch_view as view_of
import preparation_slot_removal as removal
from preparation_store import PrivateStore

OLD = "SoftDenchi-Prep-Proton 11-12.8-softdenchi-r3"
OLD_TOOL = "SoftDenchi-Prep-Proton-11-12.8-softdenchi-r3"


@unittest.skipUnless(sys.platform == "linux", "native writer tests require Linux")
class CleanupTests(LAUNCH["LaunchFixture"]):
    def setUp(self):
        super().setUp()
        self.environment["DDNATV_ROOT"] = "/"  # Without proot, as DroidDeck 0.8.0 and later always run.
        self.place_and_adopt()
        self.old = self.add_old(OLD, OLD_TOOL, "e")

    def add_old(self, name, tool, digit):
        """Another preparation Proton this tool placed earlier and DroidDeck adopted."""
        folder = self.steam / "compatibilitytools.d" / name
        INSTALL["extract_fixture"](self.source.archive, folder)
        INSTALL["adopt"](folder, tool)
        store_root = self.home / ".local/state/droiddeck-prefix-preparation/tool-store"
        with PrivateStore(store_root) as store, store.locked("0" * 64):
            store.write_record("installations", "installation-" + digit * 32 + ".json",
                               {"schema_version": 1, "tool_version": "1.4.3", "installation_id": "installation-" + digit * 32,
                                "app_id": KEY, "input_digest": "f" * 64, "status": "installed-tree-verified",
                                "phase": "post-verified", "staging_name": ".prefix-preparation-staging-" + digit * 32,
                                "directory": name, "published": True, "preparation_complete": False,
                                "created_ns": time.time_ns()})
        return folder

    def tidy(self, answers):
        return self.script("recovery", "2\n" + answers)

    def test_an_unused_old_slot_is_deleted_after_one_confirmation(self):
        _, report, output = self.tidy("n\n")
        self.assertIsNone(report)
        self.assertIn("消せないProton: " + SLOT + ": このバンドルのProtonは配布物と一致しています", output)
        self.assertTrue(self.old.is_dir())
        _, report, output = self.tidy("y\n")
        self.assertEqual((report["status"], report["operation"], report["removable"]), ("done", "delete", [OLD]), output)
        self.assertFalse(os.path.lexists(self.old))
        self.assertEqual([path for path in self.old.parent.iterdir() if path.name.startswith(removal.REMOVING)], [])
        self.assertTrue(self.slot.is_dir())

    def test_one_of_two_unused_slots_is_chosen_by_its_number_and_named(self):
        other = self.add_old(OLD.replace("r3", "r2"), OLD_TOOL.replace("r3", "r2"), "d")
        _, report, output = self.tidy("3\ny\n")
        self.assertIsNone(report)
        self.assertIn("消すProtonの番号（qで取消）", output)
        _, report, output = self.tidy("2\ny\n")
        self.assertIn(OLD + " を消しますか？", output)
        self.assertEqual(report["status"], "done", output)
        self.assertFalse(os.path.lexists(self.old))
        self.assertTrue(other.is_dir())

    def test_a_slot_a_game_points_to_or_a_prefix_links_into_is_kept(self):
        self.map({KEY: TOOL, "77": OLD_TOOL})
        _, _, output = self.tidy("")
        self.assertIn("消せないProton: " + OLD + ": DroidDeckの設定がこのProtonを指しています", output)
        self.map({KEY: TOOL})
        syswow64 = self.compatdata("77") / "pfx/drive_c/windows/syswow64"
        syswow64.mkdir(parents=True)
        (self.old / "files/lib/wine/i386-windows").mkdir(parents=True, exist_ok=True)
        (self.old / "files/lib/wine/i386-windows/kernel32.dll").write_bytes(b"x")
        (syswow64 / "kernel32.dll").symlink_to(self.old / "files/lib/wine/i386-windows/kernel32.dll")
        _, _, output = self.tidy("")
        self.assertIn("消せないProton: " + OLD + ": このProtonへリンクしているprefixがあります", output)
        self.assertTrue(self.old.is_dir())

    def test_the_bundle_slot_that_differs_is_replaced_and_must_be_adopted_again(self):
        (self.slot / "proton").write_bytes(b"#!/bin/sh\n# changed\n")
        _, report, output = self.tidy("")
        self.assertIn("2. 中身が合わないこのバンドルのProtonを置き直す", output)
        _, report, output = self.tidy("2\ny\n")
        self.assertIsNotNone(report, output)
        self.assertEqual((report["status"], report["operation"]), ("done", "replace"), output)
        self.assertIn("本体が取り込み直すまで、本体のラッパーを通らずに起動します", output)
        self.assertEqual((self.slot / "proton").read_bytes(), b"#!/bin/sh\nexit 0\n")
        self.assertFalse((self.slot / "droiddeck-proton-wrap").exists())
        self.assertFalse(view_of.usable(self.steam, SLOT))
        aside = [path for path in self.slot.parent.iterdir() if path.name.startswith(removal.ASIDE)]
        self.assertEqual(len(aside), 1)
        INSTALL["adopt"](self.slot, TOOL)
        self.assertTrue(view_of.usable(self.steam, SLOT))
        _, report, output = self.tidy("")
        self.assertIn("2. 残ったフォルダーを消す", output)
        _, report, output = self.tidy("2\ny\n")
        self.assertEqual(report["status"], "done", output)
        self.assertEqual([path for path in self.slot.parent.iterdir() if path.name.startswith(removal.ASIDE)], [])

    def test_a_single_operation_still_asks_before_it_changes_anything(self):
        self.map({KEY: TOOL, "77": OLD_TOOL})  # The old one is in use: nothing to delete.
        changed = b"#!/bin/sh\n# changed\n"
        (self.slot / "proton").write_bytes(changed)
        _, report, output = self.tidy("n\n")
        self.assertIsNone(report)
        self.assertIn("できる操作は1つだけです: 中身が合わないこのバンドルのProtonを置き直す", output)
        self.assertEqual((self.slot / "proton").read_bytes(), changed)
        self.tidy("y\n")
        self.assertEqual((self.slot / "proton").read_bytes(), b"#!/bin/sh\nexit 0\n")
        INSTALL["adopt"](self.slot, TOOL)
        (aside,) = [path for path in self.slot.parent.iterdir() if path.name.startswith(removal.ASIDE)]
        _, report, output = self.tidy("n\n")
        self.assertIn("できる操作は1つだけです: 残ったフォルダーを消す", output)
        self.assertTrue(aside.exists())
        self.tidy("y\n")
        self.assertFalse(aside.exists())

    def test_a_stopped_deletion_waits_while_its_hidden_folder_is_used(self):
        import preparation_slot_cleanup as cleanup
        with patch.object(cleanup, "_remove_hidden", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.tidy("y\n")
        hidden = [path for path in self.old.parent.iterdir() if path.name.startswith(removal.REMOVING)]
        self.assertEqual(len(hidden), 1)
        with patch("preparation_processes.observe_slot_users", return_value={"clear": False, "users": 1, "unknown": 0}):
            _, _, output = self.tidy("q\n")
        self.assertIn("このフォルダーを使っているプロセスがあります", output)
        self.assertTrue(hidden[0].exists())
        self.tidy("q\n")
        self.assertFalse(hidden[0].exists())

    def test_nothing_runs_while_a_game_runs(self):
        (self.slot / "proton").write_bytes(b"#!/bin/sh\n# changed\n")
        with patch("preparation_processes.observe_slot_users", return_value={"clear": False}):
            _, _report, output = self.tidy("")
        self.assertIn("このProtonを使っているプロセスがあります", output)


KEY, SLOT, TOOL = LAUNCH["KEY"], LAUNCH["SLOT"], LAUNCH["TOOL"]


if __name__ == "__main__":
    unittest.main()
