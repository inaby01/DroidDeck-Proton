#!/usr/bin/env python3
"""The three files 2.0.0 adds to a placed preparation Proton, from synthetic archives (design 7.1)."""

import hashlib
import io
import json
import os
import runpy
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

runpy.run_path(str(Path(__file__).with_name("prepare_game.py")))
import preparation_customization as customization
from preparation_common import Invalid
from preparation_payload import inspect_archive, verify_tree
from preparation_vdf import Document

PARENT = Path(__file__).resolve().parent.parent
INSTALLER = runpy.run_path(str(next(p for p in (PARENT/"install-softdenchi.py",PARENT/"banner-proton/install-softdenchi.py") if p.exists())))
VERSION = "11-12.8-softdenchi-r9"
ARCHIVE_NAME = "DroidDeck-Proton-"+VERSION+"-aarch64.tar.gz"
ROOT = "DroidDeck-Proton "+VERSION
MANIFEST = b'"manifest"\n{\n  "version" "2"\n  "commandline" "/proton %verb%"\n}\n'


class CustomizationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/private/tmp" if Path("/private/tmp").exists() else "/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.archive = self.root / ARCHIVE_NAME
        self.make_archive()

    def make_archive(self, settings=b'user_settings={"PROTON_LOG":"1"}\n', manifest=MANIFEST, extra=None):
        contents = {"version":("123 DroidDeck-Proton-"+VERSION+"\n").encode(),
                    "proton":b"#!/bin/sh\nexit 0\n", "compatibilitytool.vdf":b'"original" {}\n',
                    "toolmanifest.vdf":manifest}
        if settings is not None:
            contents["user_settings.py"] = settings
        contents.update(extra or {})
        with tarfile.open(self.archive,"w:gz") as package:
            root = tarfile.TarInfo(ROOT)
            root.type,root.mode = tarfile.DIRTYPE,0o755
            package.addfile(root)
            for name,raw in contents.items():
                info = tarfile.TarInfo(ROOT+"/"+name)
                if raw is None:
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    package.addfile(info)
                    continue
                info.size,info.mode = len(raw),0o755 if name=="proton" else 0o644
                package.addfile(info,io.BytesIO(raw))
        self.sha = hashlib.sha512(self.archive.read_bytes()).hexdigest()
        self.inventory = inspect_archive(self.archive,self.sha,ROOT,capture=("version","toolmanifest.vdf","user_settings.py"))

    def plan(self):
        return customization.plan_customizations(self.inventory,self.archive.name,"cleanup",INSTALLER["render_installation"])

    def test_the_tool_adds_three_files_and_never_the_wrapper_or_manifest(self):
        plan = self.plan()
        self.assertEqual(sorted(plan.files), sorted(customization.FILES))
        self.assertEqual(plan.directory, "SoftDenchi-Prep-Proton " + VERSION)
        tools = Document(plan.files["compatibilitytool.vdf"]).node(("compatibilitytools","compat_tools")).value
        self.assertEqual(list(tools), ["SoftDenchi-Prep-Proton-" + VERSION])
        entry = tools["SoftDenchi-Prep-Proton-" + VERSION].value
        self.assertEqual({key: entry[key].value for key in entry},
                         {"install_path": ".", "display_name": plan.directory, "from_oslist": "windows", "to_oslist": "linux"})
        receipt = json.loads(plan.files["softdenchi-install.json"])
        self.assertEqual((receipt["installed_dir"], receipt["tool_slot"], receipt["sha512"]), (plan.directory, "preparation", self.sha))
        self.assertIn(b"PROTON_SOFTDENCHI_CLEANUP", plan.files["user_settings.py"])
        self.assertEqual({name: entry["mode"] for name, entry in plan.overlays.items()},
                         {"compatibilitytool.vdf": 0o644, "softdenchi-install.json": 0o644, "user_settings.py": 0o644})

    def test_plan_is_read_only_and_independent_of_the_umask(self):
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        with patch("subprocess.run", side_effect=AssertionError("no process")):
            first = self.plan()
            previous = os.umask(0o077)
            try:
                second = self.plan()
            finally:
                os.umask(previous)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir()})
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(first.summary()["writes"], [])

    def test_expected_outputs_match_an_extracted_fixture_tree(self):
        plan = self.plan()
        previous = os.umask(0o022)
        try:
            with tarfile.open(self.archive,"r:gz") as package:
                package.extractall(self.root/"tools",filter="data")
        finally:
            os.umask(previous)
        directory = self.root/"tools"/ROOT
        for name,raw in plan.files.items():
            (directory/name).write_bytes(raw)
            (directory/name).chmod(plan.overlays[name]["mode"])
        self.assertTrue(verify_tree(directory,self.inventory,plan.overlays)["tree_matches"])
        self.assertEqual((directory/"toolmanifest.vdf").read_bytes(), MANIFEST)
        (directory/"proton").write_text("changed")
        with self.assertRaises(Invalid):
            verify_tree(directory,self.inventory,plan.overlays)

    def test_absent_source_settings_uses_installer_default(self):
        self.make_archive(settings=None)
        plan = self.plan()
        self.assertTrue(plan.files["user_settings.py"].startswith(b"user_settings = {}\n"))

    def test_unexpected_original_launcher_is_refused(self):
        self.make_archive(manifest=b'"manifest" {"commandline" "/droiddeck-proton-wrap %verb%"}\n')
        with self.assertRaisesRegex(Invalid, "unsupported original launcher"):
            self.plan()

    def test_changed_capture_is_refused(self):
        self.inventory.captured["version"] = b"changed"
        with self.assertRaisesRegex(Invalid, "captured source metadata"):
            self.plan()

    def test_renderer_result_is_checked(self):
        with self.assertRaisesRegex(Invalid, "invalid installer render result"):
            customization.plan_customizations(self.inventory, self.archive.name, "cleanup",
                                              lambda *args: {"compatibilitytool.vdf": b""})

    def test_renderer_rejects_wrong_archive_version_checksum_and_mode(self):
        render = INSTALLER["render_installation"]
        version = ("1 DroidDeck-Proton-" + VERSION + "\n").encode()
        for args in (("DroidDeck-Proton-x-aarch64.tar.gz", "a" * 128, "cleanup", version),
                     (ARCHIVE_NAME, "short", "cleanup", version), (ARCHIVE_NAME, "a" * 128, "other", version),
                     (ARCHIVE_NAME, "a" * 128, "cleanup", b"1 DroidDeck-Proton-other\n")):
            with self.subTest(args=args[:3]), self.assertRaises(ValueError):
                render(*args)


if __name__ == "__main__":
    unittest.main()
