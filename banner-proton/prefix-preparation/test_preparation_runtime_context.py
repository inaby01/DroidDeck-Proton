#!/usr/bin/env python3
"""DroidDeck's runtime against the bundle's reference: differences only (2.0.0 requires nothing measured)."""

import copy
import runpy
import unittest
from pathlib import Path

FIXTURES = runpy.run_path(str(Path(__file__).with_name("test_preparation_runtime.py")))
LIBRARIES = FIXTURES["LIBRARIES"]
import preparation_runtime as runtime
import preparation_selection as selection
from preparation_common import Invalid
from preparation_runtime_context import differences

HELPER = "usr/local/bin/steam-compatibility"


class DifferenceTests(unittest.TestCase):
    def setUp(self):
        FIXTURES["RuntimeTests"].setUp(self)
        self.environment = {"DISPLAY": ":7", "WAYLAND_DISPLAY": "wayland-0", "XDG_RUNTIME_DIR": str(self.root / "private-run"),
                            "PULSE_SERVER": "unix:" + str(self.root / "private-pulse"), "PROOT_FP_KEY": "DUMMY_PROTOCOL_SECRET"}
        self.reference = runtime.inspect_runtime(self.root, self.environment)

    def drift(self, environment=None, reference=None):
        return differences(self.reference if reference is None else reference,
                           runtime.inspect_runtime(self.root, self.environment if environment is None else environment))

    def test_unchanged_runtime_has_no_differences(self):
        self.assertEqual(self.drift(), ())

    def test_a_reference_of_1_0_with_matched_statuses_has_no_differences(self):
        reference = copy.deepcopy(self.reference)
        for value in reference["runtime_sources"].values():
            value["status"] = "matched"
        self.assertEqual(self.drift(reference=reference), ())

    def test_each_difference_is_reported(self):
        cases = [(("script", name), lambda name=name: (self.root / name).write_bytes((self.root / name).read_bytes() + b"# updated\n"))
                 for name in runtime.SOURCES]
        cases += [(("library", name), lambda name=name: (self.root / name).write_bytes((self.root / name).read_bytes() + b"updated"))
                  for name in LIBRARIES]
        cases += [(("os", "os_release"), lambda: (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="27.04"\n')),
                  (("label", "etc/steam-compatibility-label"),
                   lambda: (self.root / "etc/steam-compatibility-label").write_bytes(b"updated"))]
        originals = {path: (path.read_bytes(), path.stat().st_mode) for path in self.root.rglob("*") if path.is_file()}
        for expected, change in cases:
            with self.subTest(expected=expected):
                change()
                self.assertEqual([(item["item"], item["name"]) for item in self.drift()], [expected])
                for path, (raw, mode) in originals.items():
                    path.write_bytes(raw)
                    path.chmod(mode)

    def test_a_missing_script_or_library_is_a_difference_not_a_stop(self):
        (self.root / "usr/local/bin/droiddeck-game-env").unlink()
        (self.root / LIBRARIES[0]).unlink()
        found = {(item["item"], item["name"]) for item in self.drift()}
        self.assertIn(("script", "usr/local/bin/droiddeck-game-env"), found)

    def test_environment_presence_differences_are_reported(self):
        for name in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "PULSE_SERVER", "PROOT_FP_KEY"):
            with self.subTest(name=name):
                drift = self.drift({key: value for key, value in self.environment.items() if key != name})
                self.assertEqual([(item["item"], item["name"], item["measured"]) for item in drift],
                                 [("environment", name, False)])


class LibraryRoleTests(unittest.TestCase):
    """The hook libraries are compared by role, not by name (design: app update 3)."""

    setUp = DifferenceTests.setUp
    drift = DifferenceTests.drift

    def switch_to_0711(self, contents=b"-0.7.11"):
        (self.root / HELPER).write_text(FIXTURES["helper_source"]("0.7.11"))
        for old, new in zip(LIBRARIES, FIXTURES["library_paths"]("0.7.11")):
            raw = (self.root / old).read_bytes()
            if old != new:
                (self.root / old).unlink()
            (self.root / new).write_bytes(raw + (contents if old != new else b""))
        return FIXTURES["library_paths"]("0.7.11")

    def test_renamed_libraries_are_named_with_the_bundles(self):
        new = self.switch_to_0711()
        found = {(item["item"], item["name"]): item for item in self.drift()}
        self.assertEqual(set(found), {("script", HELPER), ("library", new[1]), ("library", new[2])})
        for index, role in ((1, "session"), (2, "audit")):
            item = found["library", new[index]]
            self.assertEqual((item["role"], item["reference_name"]), (role, LIBRARIES[index]))
            self.assertEqual(selection.drift_text(item), "library: " + new[index] + "（束: " + LIBRARIES[index] + "）")

    def test_renamed_libraries_with_the_same_contents_are_no_difference(self):
        self.switch_to_0711(contents=b"")
        self.assertEqual([(item["item"], item["name"]) for item in self.drift()], [("script", HELPER)])

    def test_a_reference_name_without_a_role_is_not_in_the_bundle(self):
        reference = copy.deepcopy(self.reference)
        reference["libraries"]["usr/local/lib/libxxsession.so"] = reference["libraries"].pop(LIBRARIES[1])
        (item,) = self.drift(reference=reference)
        self.assertEqual((item["item"], item["name"], item["role"], item["reference_name"], item["reference"]),
                         ("library", LIBRARIES[1], "session", None, {"sha256": None}))

    def test_two_names_for_one_role_in_the_bundle_are_refused(self):
        reference = copy.deepcopy(self.reference)
        reference["libraries"]["usr/local/lib/libddsession.so"] = copy.deepcopy(reference["libraries"][LIBRARIES[1]])
        with self.assertRaisesRegex(Invalid, "two libraries for one role"):
            self.drift(reference=reference)


if __name__ == "__main__":
    unittest.main()
