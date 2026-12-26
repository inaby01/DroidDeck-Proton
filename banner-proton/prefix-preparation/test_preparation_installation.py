#!/usr/bin/env python3
"""The placement plan (design 7.1) and the check of a placed folder before and after DroidDeck adopts it."""

import os
import runpy
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
CUSTOM = runpy.run_path(str(HERE / "test_preparation_customization.py"))
GAME = runpy.run_path(str(HERE / "test_prepare_game.py"))
import preparation_payload as payload
from preparation_common import Invalid
from preparation_installation import plan_installation, verify_slot

WRAPPER = b"#!/bin/bash\nexec \"$here/proton\" \"$@\"\n"
ADOPTED_MANIFEST = b'"manifest"\n{\n\t"version" "2"\n\t"commandline" "/droiddeck-proton-wrap %verb%"\n}\n'


def extract_fixture(archive, directory):
    """Extract the archive (data filter, umask 0022) under ``directory``'s name."""
    import tarfile
    directory.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".fixture-extract-", dir=directory.parent))
    previous = os.umask(0o022)
    try:
        with tarfile.open(archive, "r:gz") as package:
            package.extractall(staging, filter="data")
    finally:
        os.umask(previous)
    (root,) = list(staging.iterdir())
    root.rename(directory)
    staging.rmdir()
    return directory


def adopt(directory, catalog_name):
    """What DroidDeck's steam-compatibility adopt_extras does to a folder (0.8.0085)."""
    shutil.copy2(directory / "toolmanifest.vdf", directory / "toolmanifest.vdf.droiddeck-orig")
    (directory / "droiddeck-proton-wrap").write_bytes(WRAPPER)
    (directory / "droiddeck-proton-wrap").chmod(0o755)
    (directory / "toolmanifest.vdf").write_bytes(ADOPTED_MANIFEST)
    (directory / "compatibilitytool.vdf").write_text(
        '"compatibilitytools"\n{\n\t"compat_tools"\n\t{\n\t\t"' + catalog_name + '"\n\t\t{\n\t\t\t"install_path" "."\n'
        '\t\t\t"display_name" "' + directory.name + ' (label)"\n\t\t\t"from_oslist" "windows"\n\t\t\t"to_oslist" "linux"\n'
        '\t\t}\n\t}\n}\n')


class InstallationTests(unittest.TestCase):
    def setUp(self):
        self.source = CUSTOM["CustomizationTests"]()
        self.addCleanup(self.source.doCleanups)
        self.source.setUp()
        self.game = GAME["SettingsFixture"]()
        self.addCleanup(self.game.doCleanups)
        self.game.setUp()
        temporary = tempfile.TemporaryDirectory(dir="/private/tmp" if Path("/private/tmp").exists() else "/tmp")
        self.addCleanup(temporary.cleanup)
        self.context = SimpleNamespace(root=Path(temporary.name).resolve(), environment={})
        self.options = {"archive": self.source.archive, "sha512": self.source.sha, "archive_root": CUSTOM["ROOT"],
                        "mode": "cleanup", "steam": self.game.steam,
                        "renderer": CUSTOM["INSTALLER"]["render_installation"]}

    def plan(self, **changes):
        return plan_installation(**(self.options | changes))

    def test_appconfig_checked_before_placement_or_replacement(self):
        import preparation_status as status
        path = payload.FEX_RUNTIME_DIRECTORY
        extra = {"files": None, "files/share": None, payload.FEX_FOLDER: None, path: None}
        self.source.make_archive(extra=extra)
        for replacing in (False, True):
            with self.assertRaises(Invalid) as caught:
                self.plan(sha512=self.source.sha, replacing=replacing)
            self.assertEqual(caught.exception.preparation_check, "payload-archive")
            self.assertFalse(hasattr(caught.exception, "installed_tree_diagnostic"))
        ctx = SimpleNamespace(config={}, directory=self.source.root)
        with patch.object(status.view_of, "bundle_slot", return_value="slot"), \
                patch("preparation_selection.read_payload_inventory", return_value=self.source.inventory):
            report = status.bundle_slot_check(ctx)
            self.assertEqual(report["payload"], "unverified")
            self.assertEqual(report["error"]["reason"], "unsupported FEX AppConfig payload")
        self.source.make_archive(extra={**extra, path + "/one.json": b"{}"})
        parent = self.game.steam / "compatibilitytools.d"
        parent.mkdir(exist_ok=True)
        parent.chmod(0o755)
        with self.assertRaisesRegex(Invalid, "private 0700"):
            self.plan(sha512=self.source.sha)
        parent.chmod(0o700)
        self.assertEqual(self.plan(sha512=self.source.sha).summary()["runtime_contract"], "fex-appconfig-shipped-json-v1")

    def snapshot(self):
        result = {}
        for root in (self.source.root, self.game.root):
            for path in root.rglob("*"):
                info = path.lstat()
                result[str(path)] = (info.st_mode, info.st_size, info.st_mtime_ns,
                                     path.read_bytes() if path.is_file() else None)
        return result

    def install_fixture(self):
        plan = self.plan()
        directory = extract_fixture(self.source.archive, Path(plan.summary()["destination"]))
        for name, raw in plan.customization.files.items():
            (directory / name).write_bytes(raw)
            (directory / name).chmod(plan.customization.overlays[name]["mode"])
        return directory

    def test_new_plan_is_read_only_and_reads_nothing_of_droiddeck(self):
        before = self.snapshot()
        with patch("subprocess.Popen", side_effect=AssertionError("no launch")), \
             patch("runpy.run_path", side_effect=AssertionError("no runtime import")), \
             patch("tarfile.TarFile.extractall", side_effect=AssertionError("no extraction")):
            report = self.plan().summary()
        self.assertEqual(before, self.snapshot())
        self.assertEqual(report["action"], "install-new")
        self.assertEqual(report["customization"]["expected_files"], sorted(CUSTOM["customization"].FILES))
        self.assertEqual((report["writes"], len(report["planned_writes"]), report["wrapper_written"]), ([], 2, False))
        self.assertTrue(report["destination"].endswith("/compatibilitytools.d/SoftDenchi-Prep-Proton " + CUSTOM["VERSION"]))

    def test_capacity_is_installation_only_and_accounts_for_metadata_and_reserve(self):
        capacity = self.plan().summary()["capacity"]
        self.assertGreater(capacity["estimated_additional_bytes"], capacity["reserve_bytes"])
        with patch("preparation_installation.os.statvfs",
                   return_value=SimpleNamespace(f_frsize=4096, f_bsize=4096, f_bavail=1)):
            self.assertFalse(self.plan().summary()["capacity"]["estimate_fits"])

    def test_a_placed_folder_is_reused_before_and_after_droiddeck_adopts_it(self):
        directory = self.install_fixture()
        report = self.plan().summary()
        self.assertEqual(report["action"], "reuse-verified-tree")
        self.assertFalse(report["tool_runtime_writes"]["adopted"]["adopted"])
        adopt(directory, "SoftDenchi-Prep-Proton-" + CUSTOM["VERSION"])
        report = self.plan().summary()
        adopted = report["tool_runtime_writes"]["adopted"]
        self.assertEqual((adopted["adopted"], adopted["wrapper"], adopted["original"]), (True, True, True))
        self.assertEqual(sorted(adopted["rewritten"]), ["compatibilitytool.vdf", "toolmanifest.vdf"])

    def test_rewrites_without_adoption_are_differences(self):
        directory = self.install_fixture()
        (directory / "toolmanifest.vdf").write_bytes(ADOPTED_MANIFEST)
        with self.assertRaisesRegex(Invalid, "existing installation differs") as caught:
            self.plan()
        self.assertEqual(caught.exception.installed_tree_diagnostic["relative_path"], "toolmanifest.vdf")

    def test_rewrites_that_register_another_tool_are_a_difference(self):
        directory = self.install_fixture()
        adopt(directory, "Other-Tool")
        with self.assertRaisesRegex(Invalid, "existing installation differs") as caught:
            self.plan()
        self.assertEqual(caught.exception.installed_tree_diagnostic["check"], "adopted-registration")

    def test_droiddecks_copy_of_the_manifest_must_be_the_archives(self):
        directory = self.install_fixture()
        adopt(directory, "SoftDenchi-Prep-Proton-" + CUSTOM["VERSION"])
        (directory / "toolmanifest.vdf.droiddeck-orig").write_bytes(ADOPTED_MANIFEST)
        with self.assertRaisesRegex(Invalid, "existing installation differs") as caught:
            self.plan()
        self.assertEqual(caught.exception.installed_tree_diagnostic["check"], "adopted-file")

    def test_the_wrapper_must_be_an_own_executable_single_link_file(self):
        directory = self.install_fixture()
        adopt(directory, "SoftDenchi-Prep-Proton-" + CUSTOM["VERSION"])
        (directory / "droiddeck-proton-wrap").chmod(0o666)
        with self.assertRaises(Invalid):
            self.plan()
        (directory / "droiddeck-proton-wrap").chmod(0o644)
        with self.assertRaises(Invalid):
            self.plan()
        (directory / "droiddeck-proton-wrap").chmod(0o755)
        os.link(directory / "droiddeck-proton-wrap", self.context.root / "second-link")
        with self.assertRaises(Invalid):
            self.plan()

    def test_other_extra_files_and_changed_payload_files_prevent_reuse(self):
        directory = self.install_fixture()
        adopt(directory, "SoftDenchi-Prep-Proton-" + CUSTOM["VERSION"])
        (directory / "droiddeck-proton-wrap.droiddeck").write_bytes(WRAPPER)
        with self.assertRaises(Invalid):
            self.plan()
        (directory / "droiddeck-proton-wrap.droiddeck").unlink()
        self.plan()
        (directory / "proton").write_bytes(b"changed")
        with self.assertRaises(Invalid):
            self.plan()

    def test_collected_differences_list_every_object(self):
        directory = self.install_fixture()
        (directory / "toolmanifest.vdf").write_bytes(ADOPTED_MANIFEST)
        (directory / "proton").write_bytes(b"changed")
        with self.assertRaises(Invalid) as caught:
            verify_slot(directory, self.plan_inventory(), self.plan_overlays(), collect=True)
        detail = caught.exception.tree_diagnostic
        self.assertEqual(detail["differing_objects"], 2)

    def plan_inventory(self):
        return payload.inspect_archive(self.source.archive, self.source.sha, CUSTOM["ROOT"],
                                       capture=("version", "toolmanifest.vdf", "user_settings.py", "proton"))

    def plan_overlays(self):
        return CUSTOM["customization"].plan_customizations(self.plan_inventory(), self.source.archive.name, "cleanup",
                                                           CUSTOM["INSTALLER"]["render_installation"]).overlays

    def test_symlink_destination_is_rejected_without_writes(self):
        destination = Path(self.plan().summary()["destination"])
        destination.parent.mkdir(parents=True)
        destination.symlink_to(self.source.root)
        before = self.snapshot()
        with self.assertRaises(Invalid):
            self.plan()
        self.assertEqual(before, self.snapshot())

    def test_changed_checksum_or_unknown_mode_is_rejected(self):
        for change in ({"sha512": "0" * 128}, {"mode": "other"}):
            with self.subTest(change=change), self.assertRaises(Invalid):
                self.plan(**change)


if __name__ == "__main__":
    unittest.main()
