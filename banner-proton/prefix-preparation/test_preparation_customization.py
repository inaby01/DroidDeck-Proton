#!/usr/bin/env python3
"""Expected installation/adoption metadata using synthetic archives and sources."""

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


RUNTIME = runpy.run_path(str(Path(__file__).with_name("test_preparation_runtime.py")))
helper_source = RUNTIME["helper_source"]
PARTS = RUNTIME["FORMS"]["0.7.1"][0]


class CustomizationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/private/tmp" if Path("/private/tmp").exists() else "/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.archive = self.root / ARCHIVE_NAME
        self.helper = self.root / "runtime-helper.py"
        self.helper.write_text(helper_source())
        self.make_archive()

    def make_archive(self, settings=b'user_settings={"PROTON_LOG":"1"}\n', command="/proton %verb%"):
        contents = {"version":("123 DroidDeck-Proton-"+VERSION+"\n").encode(),
                    "proton":b"#!/bin/sh\nexit 0\n", "compatibilitytool.vdf":b'"original" {}\n',
                    "toolmanifest.vdf":('"manifest" {"commandline" "'+command+'"}\n').encode()}
        if settings is not None:
            contents["user_settings.py"] = settings
        with tarfile.open(self.archive,"w:gz") as package:
            root = tarfile.TarInfo(ROOT)
            root.type,root.mode = tarfile.DIRTYPE,0o755
            package.addfile(root)
            for name,raw in contents.items():
                info = tarfile.TarInfo(ROOT+"/"+name)
                info.size,info.mode = len(raw),0o755 if name=="proton" else 0o644
                package.addfile(info,io.BytesIO(raw))
        self.sha = hashlib.sha512(self.archive.read_bytes()).hexdigest()
        self.archive.with_name(self.archive.name.removesuffix(".tar.gz")+".sha512sum").write_text(self.sha+"  "+self.archive.name+"\n")
        self.inventory = inspect_archive(self.archive,self.sha,ROOT,capture=("version","toolmanifest.vdf","user_settings.py"))

    def plan(self, **options):
        return customization.plan_customizations(self.inventory,self.archive.name,"cleanup",self.helper,
                                                 INSTALLER["render_installation"],**options)

    def test_registration_files_the_tool_could_not_use_are_refused_before_any_write(self):
        source = helper_source()
        changes = {"tool wrapper not registered": ("%verb%%", "%verb%% --extra"),
                   "unsupported tool platforms": ('"from_oslist" "windows"', '"from_oslist" "linux"'),
                   "custom tool must use its own directory": ('"install_path" "."', '"install_path" "x"'),
                   "tool registers another name": ('{"%s" {', '{"x-%s" {')}
        for reason, (old, new) in changes.items():
            with self.subTest(reason=reason):
                self.assertEqual(source.count(old), 1, old)
                self.helper.write_text(source.replace(old, new))
                with self.assertRaisesRegex(Invalid, reason):
                    self.plan()
                with self.assertRaisesRegex(Invalid, reason):
                    customization.render_templates(self.helper.read_bytes(), "tool", "tool")

    def test_render_is_read_only_and_never_executes_helper_or_process(self):
        before = {p.name:p.read_bytes() for p in self.root.iterdir()}
        with patch("subprocess.run",side_effect=AssertionError("no process")), patch("runpy.run_path",side_effect=AssertionError("no helper import")):
            plan = self.plan()
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.iterdir()})
        self.assertEqual(plan.summary()["writes"],[])
        self.assertFalse(plan.summary()["preparation_complete"])
        self.assertNotIn("user_settings=",repr(plan))
        self.assertNotIn("user_settings=",json.dumps(plan.summary()))

    def test_expected_outputs_match_an_extracted_fixture_tree(self):
        plan = self.plan()
        previous = os.umask(0o022)
        try:
            with tarfile.open(self.archive,"r:gz") as package:
                package.extractall(self.root/"tools",filter="data")
        finally:
            os.umask(previous)
        directory = self.root/"tools"/ROOT
        rendered = INSTALLER["render_installation"](self.archive.name,self.sha,"cleanup",(directory/"version").read_bytes(),
                                                    (directory/"user_settings.py").read_bytes() if (directory/"user_settings.py").exists() else None)
        for name in ("user_settings.py","softdenchi-install.json"):
            self.assertEqual(rendered[name],plan.files[name])
        # Simulate adoption using exactly the precomputed outputs, not measured expectations.
        for name,raw in plan.files.items():
            (directory/name).write_bytes(raw)
            (directory/name).chmod(plan.overlays[name]["mode"])
        self.assertTrue(verify_tree(directory,self.inventory,plan.overlays)["tree_matches"])
        (directory/"proton").write_text("changed")
        with self.assertRaises(Invalid):
            verify_tree(directory,self.inventory,plan.overlays)

    def test_wrapper_template_insertion_order_and_manifest_are_fixed(self):
        plan = self.plan()
        wrapper = plan.files["droiddeck-proton-wrap"].decode()
        positions = [wrapper.index(name) for name in PARTS]
        self.assertEqual(positions,sorted(positions))
        self.assertIn("entry=proton",wrapper)
        command = Document(plan.files["toolmanifest.vdf"]).node(("manifest","commandline")).value
        self.assertEqual(command,"/droiddeck-proton-wrap %verb%")
        self.assertEqual(plan.files["toolmanifest.vdf.droiddeck-orig"],self.inventory.captured["toolmanifest.vdf"])

    def test_label_is_sanitized_like_runtime_and_bound_in_digest(self):
        base = self.plan()
        labelled = self.plan(label=b' My "label" \\ test \n')
        entry = Document(labelled.files["compatibilitytool.vdf"]).node(("compatibilitytools","compat_tools","SoftDenchi-Proton-"+VERSION,"display_name")).value
        self.assertEqual(entry,"SoftDenchi-Proton "+VERSION+" (My 'label'  test)")
        self.assertNotEqual(base.digest,labelled.digest)
        self.assertNotEqual(self.plan(label=b"").digest,base.digest)

    def test_label_control_or_oversize_is_refused(self):
        for label in (b"a\nb",b"x"*4097):
            with self.subTest(label_length=len(label)), self.assertRaises(Invalid):
                self.plan(label=label)

    def test_a_changed_runtime_source_of_the_same_shape_is_measured_into_the_digest(self):
        before = self.plan()
        self.helper.write_text(self.helper.read_text()+"# changed\n")
        after = self.plan()
        self.assertEqual(after.helper_sha256, hashlib.sha256(self.helper.read_bytes()).hexdigest())
        self.assertNotEqual(before.digest, after.digest)
        self.assertEqual(before.files, after.files)

    def test_unusable_runtime_source_shapes_are_refused(self):
        source = self.helper.read_text()
        slot = 'here=$(dirname "$0")'
        def replaced(name, value):
            return "\n".join(name+" = "+repr(value) if line.startswith(name+" = ") else line for line in source.split("\n"))
        wrapper = '#!/bin/bash\n' + slot + '\nentry=%s\n'
        composition = "def extra_wrapper_sh(entry_point):\n"
        chain = "'here=$(dirname \"$0\")\\n' + BL_DRIVER_QUERY_SKIP"
        self.assertEqual((source.count(composition), source.count(chain)), (1, 1))
        cases = {
            "missing template": "\n".join(line for line in source.split("\n") if not line.startswith("EXTRA_WRAPPER_SH =")),
            "missing inserted part": "\n".join(line for line in source.split("\n")
                                               if not line.startswith("BL_DRIVER_QUERY_SKIP =")),
            "duplicate": source + "\nBL_STORE_SETUP = 'again'\n",
            "duplicate template": source + "\nEXTRA_COMPAT_TOOL_VDF = 'again'\n",
            "changed later": source + "\nBL_STORE_SETUP += 'again'\n",
            "declared global": source + "\ndef f():\n    global BL_STORE_SETUP\n",
            "assigned in a tuple": source + "\nBL_STORE_SETUP, other = ('x', 'y')\n",
            "assigned by annotation": "\n".join("BL_STORE_SETUP: str = 'x'" if line.startswith("BL_STORE_SETUP = ") else line
                                                for line in source.split("\n")),
            "assigned in a block": "\n".join("if True:\n    " + line if line.startswith("BL_STORE_SETUP = ") else line
                                             for line in source.split("\n")),
            "a star import": source + "\nfrom os import *\n",
            "not a string": replaced("BL_STORE_SETUP", 7),
            "not literal": source.replace("EXTRA_WRAPPER = 'droiddeck-proton-wrap'",
                                          "EXTRA_WRAPPER = str('droiddeck-proton-wrap')"),
            "other wrapper": replaced("EXTRA_WRAPPER", "other-wrap"),
            "no insertion point": replaced("EXTRA_WRAPPER_SH", '#!/bin/bash\nentry=%s\n'),
            "two insertion points": replaced("EXTRA_WRAPPER_SH", wrapper + slot + "\n"),
            "wrapper placeholders": replaced("EXTRA_WRAPPER_SH", wrapper + "%s\n"),
            "catalog placeholders": replaced("EXTRA_COMPAT_TOOL_VDF", '"%s"'),
            "manifest placeholders": source.replace(" % EXTRA_WRAPPER", " % OTHER"),
            "syntax": source + "\nthis is not python (\n",
            # The composition (design: app update 2.1).
            "no composition": source.replace(composition, "def other_wrapper_sh(entry_point):\n"),
            "two compositions": source + "\n" + source[source.index(composition):source.index("raise RuntimeError")],
            "composition also assigned": source + "\nextra_wrapper_sh = None\n",
            "decorated": source.replace(composition, "@staticmethod\n" + composition),
            "two arguments": source.replace(composition, "def extra_wrapper_sh(entry_point, other):\n"),
            "default argument": source.replace(composition, "def extra_wrapper_sh(entry_point='x'):\n"),
            "keyword argument": source.replace(composition, "def extra_wrapper_sh(*, entry_point):\n"),
            "two statements": source.replace(composition, composition + "    pass\n"),
            "not replace": source.replace(").replace(\n", ").rsplit(\n"),
            "other base": source.replace("(EXTRA_WRAPPER_SH % entry_point)", "(EXTRA_COMPAT_TOOL_VDF % entry_point)"),
            "other argument": source.replace("(EXTRA_WRAPPER_SH % entry_point)", "(EXTRA_WRAPPER_SH % 'proton')"),
            "other argument name": source.replace("(EXTRA_WRAPPER_SH % entry_point)", "(EXTRA_WRAPPER_SH % other)"),
            "positional-only argument": source.replace(composition, "def extra_wrapper_sh(entry_point, /):\n"),
            "and a positional-only argument": source.replace(composition, "def extra_wrapper_sh(first, /, entry_point):\n"),
            "and a keyword-only argument": source.replace(composition, "def extra_wrapper_sh(entry_point, *, other=1):\n"),
            "and more arguments": source.replace(composition, "def extra_wrapper_sh(entry_point, *rest):\n"),
            "and keyword arguments": source.replace(composition, "def extra_wrapper_sh(entry_point, **rest):\n"),
            "other slot": source.replace("        'here=$(dirname \"$0\")',\n", "        'verb=$1',\n"),
            "two replacements": source.replace("BL_STORE_SETUP, 1)", "BL_STORE_SETUP, 2)"),
            "no part": source[:source.index(chain)] + "'here=$(dirname \"$0\")\\n', 1)\n\n\n" + source[source.index("raise RuntimeError"):],
            "a part twice": source.replace("+ BL_STORE_SETUP, 1)", "+ BL_STORE_SETUP + BL_STORE_SETUP, 1)"),
            "a part not a name": source.replace("+ BL_STORE_SETUP, 1)", "+ BL_STORE_SETUP + 'x', 1)"),
            "a template as a part": source.replace("+ BL_STORE_SETUP, 1)", "+ BL_STORE_SETUP + EXTRA_WRAPPER, 1)"),
            "another head": source.replace(chain, "'here=$(dirname \"$0\")\\nx' + BL_DRIVER_QUERY_SKIP"),
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                self.assertNotEqual(text, source)
                self.helper.write_text(text)
                with self.assertRaises(Invalid):
                    self.plan()
        # A part the composition does not insert is not used, as DroidDeck does not use it either.
        for extra in ("\nBL_NEW_THING_SETUP = 'x'\n", "\nBL_NEW_SKIP = 'x'\n"):
            self.helper.write_text(source + extra)
            self.plan()

    def test_the_0_7_1_0_7_11_and_0_8_0_shapes_insert_their_parts_in_order(self):
        for form in RUNTIME["FORMS"]:
            with self.subTest(form=form):
                self.helper.write_text(helper_source(form))
                wrapper = self.plan().files["droiddeck-proton-wrap"].decode()
                parts = RUNTIME["FORMS"][form][0]
                positions = [wrapper.index("\n" + name + "\n") for name in parts]
                self.assertEqual(positions, sorted(positions))
                self.assertEqual(wrapper.index('here=$(dirname "$0")\n\n' + parts[0]), wrapper.index("here="))
                self.assertIn("entry=proton", wrapper)
                self.assertEqual("fex=proton" in wrapper, form == "0.8.0")
                self.assertNotIn("%s", wrapper)

    def test_the_entry_fills_the_wrapper_only_as_itself_or_a_tuple_of_itself(self):
        # 0.8.0: (EXTRA_WRAPPER_SH % (entry_point, entry_point)) (1.4.2).
        source = helper_source("0.8.0")
        pair = "(EXTRA_WRAPPER_SH % (entry_point, entry_point))"
        self.assertEqual(source.count(pair), 1)
        self.helper.write_text(source)
        self.plan()
        cases = {"one for two places": source.replace(pair, "(EXTRA_WRAPPER_SH % entry_point)"),
                 "three for two places": source.replace(pair, "(EXTRA_WRAPPER_SH % (entry_point, entry_point, entry_point))"),
                 "a tuple of one for two places": source.replace(pair, "(EXTRA_WRAPPER_SH % (entry_point,))"),
                 "an empty tuple": source.replace(pair, "(EXTRA_WRAPPER_SH % ())"),
                 "another name": source.replace(pair, "(EXTRA_WRAPPER_SH % (entry_point, other))"),
                 "a literal": source.replace(pair, "(EXTRA_WRAPPER_SH % (entry_point, 'proton'))"),
                 "a nested tuple": source.replace(pair, "(EXTRA_WRAPPER_SH % ((entry_point,), entry_point))"),
                 "a list": source.replace(pair, "(EXTRA_WRAPPER_SH % [entry_point, entry_point])"),
                 "a starred entry": source.replace(pair, "(EXTRA_WRAPPER_SH % (*entry_point, entry_point))")}
        for name, text in cases.items():
            with self.subTest(name=name):
                self.assertNotEqual(text, source)
                self.helper.write_text(text)
                with self.assertRaisesRegex(Invalid, "runtime template cannot be filled" if name in
                                            ("one for two places", "three for two places", "a tuple of one for two places")
                                            else "unsupported wrapper composition"):
                    self.plan()
        # Also where the template has no placeholder, which an empty tuple would fill (Codex review of 1.4.2, low 5).
        literal = source.replace("fex=%s\\nentry=%s\\n", "fex=proton\\nentry=proton\\n")
        self.assertNotEqual(literal, source)
        self.helper.write_text(literal.replace(pair, "(EXTRA_WRAPPER_SH % ())"))
        with self.assertRaisesRegex(Invalid, "unsupported wrapper composition"):
            self.plan()
        # The 0.7.11 shape stays one place, also as a tuple of one.
        single = helper_source("0.7.11")
        self.helper.write_text(single.replace("(EXTRA_WRAPPER_SH % entry_point)", "(EXTRA_WRAPPER_SH % (entry_point,))"))
        self.assertEqual(self.plan().files["droiddeck-proton-wrap"], self.plan_for(single).files["droiddeck-proton-wrap"])

    def plan_for(self, source):
        self.helper.write_text(source)
        return self.plan()

    def test_missing_capture_cannot_be_replaced_with_installed_file(self):
        self.inventory.captured.pop("version")
        with self.assertRaises(Invalid):
            self.plan()

    def test_changed_captured_settings_is_refused(self):
        self.inventory.captured["user_settings.py"] = b"user_settings={}\n"
        with self.assertRaises(Invalid):
            self.plan()

    def test_absent_source_settings_uses_installer_default(self):
        self.make_archive(settings=None)
        self.assertTrue(self.plan().files["user_settings.py"].startswith(b"user_settings = {}\n"))

    def test_unexpected_original_launcher_is_refused(self):
        self.make_archive(command="/other %verb%")
        with self.assertRaises(Invalid):
            self.plan()

    def test_supported_umasks_affect_only_created_metadata_modes(self):
        public = self.plan()
        private = self.plan(umask=0o077)
        self.assertEqual(private.overlays["toolmanifest.vdf"]["mode"],0o600)
        self.assertEqual(public.overlays["toolmanifest.vdf"]["mode"],0o644)
        self.assertEqual(private.overlays["user_settings.py"]["mode"],0o644)
        self.assertEqual(private.overlays["droiddeck-proton-wrap"]["mode"],0o755)
        with self.assertRaises(Invalid):
            self.plan(umask=0)

    def test_renderer_rejects_wrong_archive_version_checksum_and_mode(self):
        version = self.inventory.captured["version"]
        for args in (("wrong.tar.gz",self.sha,"cleanup",version),
                     (self.archive.name,"x"*128,"cleanup",version),
                     (self.archive.name,self.sha,"unknown",version),
                     (self.archive.name,self.sha,"cleanup",b"123 Wrong\n")):
            with self.assertRaises(ValueError):
                INSTALLER["render_installation"](*args)

    def test_preparation_slot_is_fixed_distinct_and_preserves_source_version(self):
        legacy = self.plan()
        prepared = self.plan(tool_slot="preparation")
        self.assertEqual(prepared.directory, "SoftDenchi-Prep-Proton " + VERSION)
        self.assertNotEqual(legacy.directory, prepared.directory)
        self.assertNotEqual(legacy.digest, prepared.digest)
        receipt = json.loads(prepared.files["softdenchi-install.json"])
        self.assertEqual(receipt["source_build"], "DroidDeck-Proton-" + VERSION)
        self.assertEqual(receipt["sha512"], self.sha)
        self.assertEqual(receipt["tool_slot"], "preparation")
        tool = Document(prepared.files["compatibilitytool.vdf"]).node(("compatibilitytools", "compat_tools")).value
        self.assertEqual(list(tool), ["SoftDenchi-Prep-Proton-" + VERSION])
        self.assertEqual(prepared.files["droiddeck-proton-wrap"], legacy.files["droiddeck-proton-wrap"])

    def test_arbitrary_tool_slot_names_are_refused(self):
        with self.assertRaises(Invalid):
            self.plan(tool_slot="../other-tool")

    def test_renderer_preserves_legacy_newline_and_custom_settings_behavior(self):
        files = INSTALLER["render_installation"](self.archive.name,self.sha,"cleanup",self.inventory.captured["version"],
                                                  b'user_settings={"CUSTOM":"preserve"}\r\n')
        self.assertNotIn(b"\r",files["user_settings.py"])
        self.assertIn(b'"CUSTOM":"preserve"',files["user_settings.py"])
        self.assertIn(b"'PROTON_SOFTDENCHI_CLEANUP': '1'",files["user_settings.py"])
        self.assertNotIn(b"PROTON_LOG",files["user_settings.py"])
        self.assertNotIn(b"PROTON_SOFTDENCHI_OBSERVE",files["user_settings.py"])

    def test_renderer_refuses_unused_modes_and_generation_names(self):
        version = self.inventory.captured["version"]
        for mode in ("off","observe"):
            with self.assertRaises(ValueError):
                INSTALLER["render_installation"](self.archive.name,self.sha,mode,version)
        for name in ("DroidDeck-Proton-11-12.8-softdenchi3-r1-aarch64.tar.gz",
                     "DroidDeck-Proton-11-12.8-softdenchi-beta1-aarch64.tar.gz",
                     "DroidDeck-Proton-11-12.8-softdenchi-r0-aarch64.tar.gz"):
            with self.assertRaises(ValueError):
                INSTALLER["render_installation"](name,self.sha,"cleanup",version)


if __name__ == "__main__":
    unittest.main()
