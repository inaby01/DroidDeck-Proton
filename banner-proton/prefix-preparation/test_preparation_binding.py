#!/usr/bin/env python3
"""Reading a tool folder's registration and DroidDeck's settings, and DroidDeck's settings lock (2.0.0 writes
none of DroidDeck's settings)."""

import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

FIXTURES = runpy.run_path(str(Path(__file__).with_name("test_prepare_game.py")))
import preparation_binding as binding
import preparation_launch_view as view_of
from preparation_common import Invalid


class RegistrationTests(unittest.TestCase):
    write_json = FIXTURES["SettingsFixture"].write_json

    def setUp(self):
        FIXTURES["SettingsFixture"].setUp(self)
        self.directory = "Example Proton"
        self.tool = self.steam / "compatibilitytools.d" / self.directory
        self.tool.mkdir(parents=True)
        (self.tool / "compatibilitytool.vdf").write_text('"compatibilitytools" { "compat_tools" { "Example-Proton" { "install_path" "." "from_oslist" "windows" "to_oslist" "linux" } } }')
        (self.tool / "toolmanifest.vdf").write_text('"manifest" { "commandline" "/droiddeck-proton-wrap %verb%" }')
        for name in ("proton", "droiddeck-proton-wrap"):
            file = self.tool / name
            file.write_text("#!/bin/sh\nexit 0\n")
            file.chmod(0o755)

    def test_an_adopted_folder_is_usable(self):
        self.assertEqual(binding.registered_tool(self.steam, self.directory)[0], "Example-Proton")
        self.assertTrue(view_of.usable(self.steam, self.directory))

    def test_a_folder_droiddeck_has_not_adopted_is_not_usable(self):
        manifest = self.tool / "toolmanifest.vdf"
        original = manifest.read_bytes()
        manifest.write_text('"manifest" {"commandline" "/proton %verb%"}')
        with self.assertRaises(Invalid):
            binding.registered_tool(self.steam, self.directory)
        self.assertFalse(view_of.usable(self.steam, self.directory))
        manifest.write_bytes(original)
        (self.tool / "droiddeck-proton-wrap").unlink()
        self.assertFalse(view_of.usable(self.steam, self.directory))

    def test_a_folder_registering_another_name_is_not_usable_for_its_folder(self):
        (self.tool / "compatibilitytool.vdf").write_text('"compatibilitytools" { "compat_tools" { "Other" { "install_path" "." "from_oslist" "windows" "to_oslist" "linux" } } }')
        self.assertFalse(view_of.usable(self.steam, self.directory))
        (self.tool / "compatibilitytool.vdf").write_text('"compatibilitytools" { "compat_tools" { "Example-Proton" { "install_path" "." "from_oslist" "linux" "to_oslist" "linux" } } }')
        self.assertFalse(view_of.usable(self.steam, self.directory))

    def test_the_settings_are_read_without_writing(self):
        self.write_json(self.settings / "games.json", {"version": 1, "games": {"42": {"valve": False, "dir": "X"}}})
        before = {path: path.read_bytes() for path in (self.settings / "games.json", self.config)}
        found = view_of.read_settings(self.steam, self.settings)
        self.assertEqual(found["games"]["42"]["dir"], "X")
        self.assertIsInstance(found["mapping"], dict)
        self.assertEqual(before, {path: path.read_bytes() for path in before})
        (self.settings / "games.json").write_text("not json")
        self.config.write_text("not vdf {")
        self.assertEqual(view_of.read_settings(self.steam, self.settings), {"mapping": None, "games": None})

    def test_droiddeck_lock_conflicts_across_processes_and_is_released(self):
        code = '''import sys
sys.path.insert(0,sys.argv[1])
from pathlib import Path
from preparation_binding import droiddeck_lock
from preparation_common import Invalid
try:
    with droiddeck_lock(Path(sys.argv[2])):
        print("acquired")
except Invalid:
    print("blocked")
'''
        command = [sys.executable, "-I", "-B", "-c", code, str(Path(__file__).resolve().parent), str(self.settings)]
        with binding.droiddeck_lock(self.settings):
            result = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.strip(), "blocked")
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.strip(), "acquired")

    def test_old_binding_records_are_still_read(self):
        record = {"schema_version": 1, "tool_version": "1.4.3", "binding_id": "binding-" + "a" * 32, "app_id": "42",
                  "input_digest": "b" * 64, "status": "binding-verified", "completed_files": ["config"],
                  "preparation_complete": False}
        binding.validate_binding_record(record, any_version=True)
        with self.assertRaises(Invalid):
            binding.validate_binding_record(record)
        self.assertEqual(json.loads(json.dumps(record)), record)


if __name__ == "__main__":
    unittest.main()
