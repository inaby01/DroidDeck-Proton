#!/usr/bin/env python3
"""diagnose.sh (2.0.0): read-only measurement of DroidDeck's runtime and its differences from the bundle."""

import copy
import io
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

FIXTURES = runpy.run_path(str(Path(__file__).with_name("test_preparation_runtime.py")))
LIBRARIES = FIXTURES["LIBRARIES"]
import preparation_runtime as runtime
from preparation_diagnose import compare, interactive_diagnose

TEMPLATE_SOURCE = "usr/local/bin/steam-compatibility"


class DiagnoseTests(unittest.TestCase):
    def setUp(self):
        FIXTURES["RuntimeTests"].setUp(self)
        (self.root / TEMPLATE_SOURCE).write_text(FIXTURES["helper_source"]())
        self.environment = {"DISPLAY": ":7", "WAYLAND_DISPLAY": "wayland-0", "XDG_RUNTIME_DIR": str(self.root / "private-run"),
                            "PULSE_SERVER": "unix:" + str(self.root / "private-pulse"), "PROOT_FP_KEY": "DUMMY_PROTOCOL_SECRET"}
        self.reference = runtime.inspect_runtime(self.root, self.environment)
        self.reference.update(view="current-root", auditor_architecture="aarch64")
        self.reference["process_observation_basis"]["umask"] = "0077"
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        (self.work / "share").mkdir(mode=0o700)
        (self.work / "home").mkdir(mode=0o700)

    def run_diagnose(self, environment=None, answer=""):
        output = io.StringIO()
        status, saved = interactive_diagnose(self.work / "share", None, {"runtime_reference": self.reference},
                                             input_stream=io.StringIO(answer), output_stream=output,
                                             environment=environment or self.environment,
                                             home=self.work / "home", runtime_root=self.root)
        report = json.loads(Path(saved).read_text()) if saved else None
        return status, output.getvalue(), report

    def test_no_difference_reports_passed_check(self):
        status, text, report = self.run_diagnose()
        self.assertEqual(status, 2)
        self.assertIn("違いはありません", text)
        self.assertEqual((report["mode"], report["status"], report["different"]), ("droiddeck-diagnosis", "reported", 0))
        self.assertNotIn("tool_check", report)
        self.assertFalse(report["writes_other_than_result"])
        self.assertNotIn("DUMMY_PROTOCOL_SECRET", json.dumps(report))
        self.assertNotIn(str(self.root), json.dumps(report))

    def test_a_changed_script_is_named_as_a_difference(self):
        name = "usr/local/bin/droiddeck-proton-run"
        (self.root / name).write_bytes(b"#!/bin/sh\n# updated by DroidDeck\n")
        status, text, report = self.run_diagnose()
        self.assertEqual(status, 2)
        self.assertIn("  script: " + name, text)
        different = [item for item in report["items"] if not item["same"]]
        self.assertEqual([(item["group"], item["name"]) for item in different], [("script", name)])
        self.assertNotIn("category", different[0])

    def test_a_missing_hook_library_is_only_a_difference(self):
        (self.root / LIBRARIES[0]).unlink()
        _, text, _report = self.run_diagnose()
        self.assertIn("  library: " + LIBRARIES[0], text)
        self.assertNotIn("必須", text)

    def test_environment_presence_difference(self):
        environment = dict(self.environment)
        del environment["PULSE_SERVER"]
        _, text, _report = self.run_diagnose(environment)
        self.assertIn("  environment: PULSE_SERVER", text)

    def test_measurement_failure_is_saved(self):
        with patch.object(runtime, "inspect_runtime", side_effect=OSError("gone")):
            status, text, report = self.run_diagnose()
        self.assertEqual(status, 2)
        self.assertEqual((report["status"], report["error_class"]), ("stopped", "OSError"))
        self.assertIn("測れませんでした", text)

    def test_a_malformed_reference_is_reported_not_raised(self):
        for reference in (None, {"runtime_sources": [], "libraries": "x", "process_observation_basis": 3}):
            with self.subTest(reference=reference):
                self.reference = reference
                status, _text, report = self.run_diagnose()
                self.assertEqual(status, 2)
                self.assertEqual(report["status"], "stopped" if reference is None else "reported")

    def test_a_bundle_cannot_put_values_or_paths_into_the_report(self):
        self.reference["environment_presence"]["DISPLAY"] = ":7 secret-display"
        self.reference["label"] = {"status": "measured", "sha256": "a" * 64, "path": "/opt/leak/label"}
        self.reference["runtime_sources"]["../../opt/leak/x"] = {"status": "matched", "sha256": "b" * 64}
        self.reference["os_release"] = {"ID": "ubuntu", "VERSION_ID": "26.04", "NAME": "/private/path"}
        _, _, report = self.run_diagnose()
        raw = json.dumps(report)
        for text in ("secret-display", "opt/leak", "/private/path"):
            self.assertNotIn(text, raw)

    def test_a_steam_folder_that_cannot_be_checked_still_saves_the_rest(self):
        elsewhere = self.work / "elsewhere"
        (elsewhere / "Steam/steamapps/compatdata").mkdir(parents=True)
        (self.work / "home/.local").mkdir()
        (self.work / "home/.local/share").symlink_to(elsewhere)
        status, text, report = self.run_diagnose()
        self.assertEqual(status, 2, text)
        self.assertEqual(report["unchecked_folders"], {"steam": "Invalid", "settings": "Invalid"})
        self.assertEqual(report["status"], "reported")
        self.assertNotIn("update_check", report)

    def test_a_linked_steam_folder_is_protected_where_it_really_is(self):
        elsewhere = self.work / "elsewhere"
        inside = elsewhere / "Steam/tool"
        inside.mkdir(parents=True, mode=0o700)
        (self.work / "home/.local").mkdir()
        (self.work / "home/.local/share").symlink_to(elsewhere)
        for directory in (inside, self.work / "share"):
            with self.subTest(directory=directory.name):
                directory.chmod(0o777 if directory == self.work / "share" else 0o700)  # The shared folder refuses.
                output = io.StringIO()
                status, saved = interactive_diagnose(directory, None, {"runtime_reference": self.reference},
                                                     input_stream=io.StringIO(), output_stream=output, environment=self.environment,
                                                     home=self.work / "home", runtime_root=self.root)
                self.assertEqual(status, 2, output.getvalue())
                # Not into Steam's real folder; the private folder below home stays usable.
                self.assertFalse(Path(saved).is_relative_to(elsewhere / "Steam"))
                self.assertEqual(list(inside.iterdir()), [])
                private = self.work / "home/.local/state/droiddeck-prefix-preparation/reports"
                self.assertTrue(any(private.iterdir()), saved)
                for item in private.iterdir():
                    item.unlink()
                (self.work / "share").chmod(0o700)

    def test_an_unusable_home_is_reported_without_measuring(self):
        (self.work / "linked-home").symlink_to(self.work / "home")
        output = io.StringIO()
        status, saved = interactive_diagnose(self.work / "share", None, {"runtime_reference": self.reference},
                                             input_stream=io.StringIO(), output_stream=output, environment=self.environment,
                                             home=self.work / "linked-home", runtime_root=self.root)
        self.assertEqual((status, saved), (1, None))
        self.assertIn("ホームのフォルダーを確かめられないため", output.getvalue())
        self.assertEqual(list((self.work / "share").iterdir()), [])

    def test_renamed_libraries_show_both_names(self):
        (self.root / TEMPLATE_SOURCE).write_text(FIXTURES["helper_source"]("0.7.11"))
        for old, new in zip(LIBRARIES, FIXTURES["library_paths"]("0.7.11")):
            raw = (self.root / old).read_bytes()
            (self.root / old).unlink()
            (self.root / new).write_bytes(raw + (b"new" if old != new else b""))
        _, text, report = self.run_diagnose()
        self.assertIn("  library: usr/local/lib/libddsession.so（束: usr/local/lib/libblsession.so）", text)
        self.assertIn("  library: usr/local/lib/libddaudit.so（束: usr/local/lib/libblaudit.so）", text)
        libraries = [item for item in report["items"] if item["group"] == "library"]
        self.assertEqual([(item["role"], item["reference_name"], item["same"]) for item in libraries],
                         [("input", LIBRARIES[0], True), ("session", LIBRARIES[1], False), ("audit", LIBRARIES[2], False)])
        self.reference["libraries"]["usr/local/lib/libddsession.so"] = self.reference["libraries"][LIBRARIES[1]]
        _, text, report = self.run_diagnose()
        self.assertIn("  library: reference", text)
        # With the bundle's libraries undecided, the measured ones are listed but not called different.
        self.assertNotIn("  library: usr/", text)
        libraries = [item for item in report["items"] if item["group"] == "library" and "role" in item]
        self.assertEqual([item["same"] for item in libraries], [None, None, None])
        self.assertEqual(report["different"], 2)  # The helper script and the bundle's reference.

    def test_compare_live_adds_architecture_and_umask(self):
        fresh = copy.deepcopy(self.reference)
        fresh["auditor_architecture"] = "x86_64"
        names = {item["name"]: item["same"] for item in compare(self.reference, fresh)}
        self.assertFalse(names["architecture"])
        self.assertTrue(names["umask"])
        self.assertNotIn("architecture", {item["name"] for item in compare(self.reference, fresh, live=False)})


if __name__ == "__main__":
    unittest.main()
