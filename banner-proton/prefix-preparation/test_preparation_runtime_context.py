#!/usr/bin/env python3
"""Minimum hook environments from generated, nonexecuted runtime fixtures."""

import copy
import json
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

FIXTURES = runpy.run_path(str(Path(__file__).with_name("test_preparation_runtime.py")))
LIBRARIES = FIXTURES["LIBRARIES"]
import preparation_runtime as runtime
from preparation_common import NATIVE_HOOK, NATIVE_LSE_EMULATOR, Invalid
from preparation_runtime_context import TEMPLATE_SOURCE, plan_runtime_environment


class RuntimeContextTests(unittest.TestCase):
    def setUp(self):
        FIXTURES["RuntimeTests"].setUp(self)
        self.environment = {"DISPLAY":":7","WAYLAND_DISPLAY":"wayland-0","XDG_RUNTIME_DIR":str(self.root/"private-run"),
                            "PULSE_SERVER":"unix:"+str(self.root/"private-pulse"),"PROOT_FP_KEY":"DUMMY_PROTOCOL_SECRET"}
        self.reference = runtime.inspect_runtime(self.root,self.environment)
        self.reference.update(view="current-root",auditor_architecture="aarch64")
        self.reference["process_observation_basis"]["umask"] = "0077"

    def plan(self, environment=None, reference=None):
        return plan_runtime_environment(self.root,self.reference if reference is None else reference,
                                        self.environment if environment is None else environment)

    def test_known_hook_order_and_private_values_without_execution(self):
        with patch("subprocess.Popen",side_effect=AssertionError("no execution")):
            plan = self.plan()
        self.assertEqual(plan.environment["LD_PRELOAD"],str(self.root/LIBRARIES[1])+":"+str(self.root/LIBRARIES[0]))
        self.assertEqual(plan.environment["LD_AUDIT"],str(self.root/LIBRARIES[2]))
        self.assertEqual(plan.environment["PROTON_USE_PIPEWIRE"],"0")
        self.assertEqual(plan.umask,"0077")
        for rendered in (repr(plan),json.dumps(plan.summary())):
            self.assertNotIn("DUMMY_PROTOCOL_SECRET",rendered)
            self.assertNotIn(str(self.root),rendered)
        self.assertFalse(plan.summary()["runtime_execution_verified"])
        self.assertFalse(plan.summary()["device_namespace_verified"])

    def test_runtime_library_or_source_change_stops_the_planned_run(self):
        plan = self.plan()
        for name in (LIBRARIES[0], TEMPLATE_SOURCE, "etc/os-release"):
            with self.subTest(name=name):
                path = self.root/name
                raw = path.read_bytes()
                # Still usable (an ELF header stays one), only different from what this plan measured.
                path.write_bytes(raw+b"\n#changed" if name != "etc/os-release" else b'ID=ubuntu\nVERSION_ID="27.04"\n')
                with self.assertRaises(Invalid):
                    plan.verify(self.environment)
                path.write_bytes(raw)
                plan.verify(self.environment)

    def test_unchanged_runtime_has_no_differences(self):
        self.assertEqual(self.plan().drift,())

    def test_a_reference_of_1_0_with_matched_statuses_has_no_differences(self):
        reference = copy.deepcopy(self.reference)
        for value in reference["runtime_sources"].values():
            value["status"] = "matched"
        self.assertEqual(self.plan(reference=reference).drift,())

    def test_each_difference_is_reported_and_does_not_stop(self):
        def script(name):
            return lambda: (self.root/name).write_bytes(b"#!/bin/sh\n# updated\n")

        def library(index):
            path = self.root/LIBRARIES[index]
            return lambda: path.write_bytes(path.read_bytes()+b"updated")
        def appended(name):
            # The helper keeps the shape the templates and library names are read from.
            return lambda: (self.root/name).write_bytes((self.root/name).read_bytes()+b"# updated\n")
        cases = [(("script", name), script(name) if name != TEMPLATE_SOURCE else appended(name)) for name in runtime.SOURCES]
        cases += [(("library", name), library(index)) for index, name in enumerate(LIBRARIES)]
        cases += [
            (("script", TEMPLATE_SOURCE), lambda: (self.root/TEMPLATE_SOURCE).chmod(0o644)),
            (("script", "usr/local/bin/droiddeck-game-env"), lambda: (self.root/"usr/local/bin/droiddeck-game-env").unlink()),
            (("script", "usr/local/bin/droiddeck-proton-run"),
             lambda: ((self.root/"usr/local/bin/droiddeck-proton-run").unlink(),
                      (self.root/"usr/local/bin/droiddeck-proton-run").symlink_to(self.root/TEMPLATE_SOURCE))),
            (("os", "os_release"), lambda: (self.root/"etc/os-release").write_text('ID=ubuntu\nVERSION_ID="27.04"\n')),
            (("label", "etc/steam-compatibility-label"),
             lambda: (self.root/"etc/steam-compatibility-label").write_bytes(b"updated")),
        ]
        originals = {path: (path.read_bytes(), path.stat().st_mode) for path in self.root.rglob("*") if path.is_file()}
        for expected, change in cases:
            with self.subTest(expected=expected):
                change()
                found = self.plan()
                self.assertEqual([(item["item"], item["name"]) for item in found.drift], [expected])
                self.assertEqual(found.summary()["runtime_drift"], list(found.drift))
                found.verify(self.environment)
                for path in list(self.root.rglob("*")):
                    if path.is_symlink() or path.is_file() and path not in originals:
                        path.unlink()
                for path, (raw, mode) in originals.items():
                    if path.exists():
                        path.unlink()
                    path.write_bytes(raw)
                    path.chmod(mode)

    def test_environment_presence_differences_are_reported(self):
        for name in ("DISPLAY","WAYLAND_DISPLAY","XDG_RUNTIME_DIR","PULSE_SERVER","PROOT_FP_KEY"):
            with self.subTest(name=name):
                plan = self.plan({key:value for key,value in self.environment.items() if key!=name})
                self.assertEqual([(item["item"],item["name"],item["measured"]) for item in plan.drift],
                                 [("environment",name,False)])

    def test_required_items_stop(self):
        for name, content in ((TEMPLATE_SOURCE, None), (LIBRARIES[0], None), (LIBRARIES[1], b"not-ELF"),
                              (LIBRARIES[2], None)):
            with self.subTest(name=name):
                path = self.root/name
                raw = path.read_bytes()
                path.unlink() if content is None else path.write_bytes(content)
                with self.assertRaises(Invalid):
                    self.plan()
                path.write_bytes(raw)

    def test_unknown_inherited_loader_values_are_refused(self):
        for values in ({"LD_PRELOAD":"/unknown/private.so"},{"LD_AUDIT":"/unknown/private.so"}):
            with self.assertRaises(Invalid):
                self.plan({**self.environment,**values})

    def test_absent_protocol_key_does_not_select_audit_hook(self):
        environment = {k:v for k,v in self.environment.items() if k!="PROOT_FP_KEY"}
        reference = copy.deepcopy(self.reference)
        reference["environment_presence"]["PROOT_FP_KEY"] = False
        self.assertNotIn("LD_AUDIT",self.plan(environment,reference).environment)

    def test_label_is_private_and_checked_live(self):
        path = self.root/"etc/steam-compatibility-label"
        path.write_bytes(b"DUMMY_PRIVATE_LABEL")
        reference = copy.deepcopy(self.reference)
        reference["label"] = runtime.inspect_runtime(self.root,self.environment)["label"]
        plan = self.plan(reference=reference)
        self.assertEqual(plan.label,b"DUMMY_PRIVATE_LABEL")
        self.assertNotIn("DUMMY_PRIVATE_LABEL",repr(plan)+json.dumps(plan.summary()))
        path.write_bytes(b"changed")
        with self.assertRaises(Invalid):
            plan.verify(self.environment)

    def test_umask_must_have_one_supported_consistent_value(self):
        reference = copy.deepcopy(self.reference)
        reference["process_observation_basis"]["shell_umask"] = "0022"
        with self.assertRaises(Invalid):
            self.plan(reference=reference)
        reference["process_observation_basis"] = {"umask":"0000"}
        with self.assertRaises(Invalid):
            self.plan(reference=reference)

    def test_protocol_secret_changes_are_rechecked_without_public_fingerprint(self):
        plan = self.plan()
        changed = {**self.environment,"PROOT_FP_KEY":"ANOTHER_PROTOCOL_SECRET"}
        other = self.plan(changed)
        self.assertEqual(other.identity_digest,plan.identity_digest)
        with self.assertRaises(Invalid):
            plan.verify(changed)
        self.assertNotIn("ANOTHER_PROTOCOL_SECRET",json.dumps(other.summary()))

    def test_mutated_plan_environment_cannot_supply_unknown_loader(self):
        plan = self.plan()
        plan.environment["LD_PRELOAD"] = "/unknown/private.so"
        with self.assertRaises(Invalid):
            plan.verify(self.environment)

    def test_only_supported_arm64_live_audit_reference_is_accepted(self):
        for values in ({"view":"root-snapshot"},{"auditor_architecture":"x86_64"}):
            with self.assertRaises(Invalid):
                self.plan(reference={**self.reference,**values})

    def test_private_gui_auth_path_forwarding_and_pipewire_selection(self):
        plan = self.plan({**self.environment,"XAUTHORITY":"/private/gui-cookie","PROTON_USE_PIPEWIRE":"1"})
        self.assertEqual(plan.environment["XAUTHORITY"],"/private/gui-cookie")
        self.assertEqual(plan.environment["PROTON_USE_PIPEWIRE"],"1")
        self.assertNotIn("/private/gui-cookie",repr(plan)+json.dumps(plan.summary()))
        with self.assertRaises(Invalid):
            self.plan({**self.environment,"PROTON_USE_PIPEWIRE":"unknown"})


class LibraryRoleTests(unittest.TestCase):
    """H2: the hook libraries are compared by role, not by name (design: app update 3)."""

    setUp = RuntimeContextTests.setUp
    plan = RuntimeContextTests.plan

    def switch_to_0711(self, contents=b"-0.7.11"):
        """DroidDeck 0.7.11 in place of 0.7.1: the new helper and the renamed session and audit libraries."""
        (self.root/TEMPLATE_SOURCE).write_text(FIXTURES["helper_source"]("0.7.11"))
        for old, new in zip(LIBRARIES, FIXTURES["library_paths"]("0.7.11")):
            raw = (self.root/old).read_bytes()
            if old != new:
                (self.root/old).unlink()  # 0.7.11 removes the old names (LegacyNames.migrateRootfs).
            (self.root/new).write_bytes(raw + (contents if old != new else b""))
        return FIXTURES["library_paths"]("0.7.11")

    def test_a_0_7_1_reference_measures_0_7_11_as_differences_without_stopping(self):
        new = self.switch_to_0711()
        plan = self.plan()
        found = {(item["item"], item["name"]): item for item in plan.drift}
        self.assertEqual(set(found), {("script", TEMPLATE_SOURCE), ("library", new[1]), ("library", new[2])})
        for index, role in ((1, "session"), (2, "audit")):
            item = found["library", new[index]]
            self.assertEqual((item["role"], item["reference_name"]), (role, LIBRARIES[index]))
            self.assertEqual(item["reference"], {"sha256": self.reference["libraries"][LIBRARIES[index]]["sha256"]})
            self.assertNotEqual(item["measured"], item["reference"])
        self.assertEqual(plan.environment["LD_PRELOAD"], str(self.root/new[1])+":"+str(self.root/new[0]))
        self.assertEqual(plan.environment["LD_AUDIT"], str(self.root/new[2]))
        plan.verify(self.environment)
        # The templates for a write come from the new helper too.
        from preparation_runtime_context import require_templates
        require_templates(plan)

    def test_the_confirmation_names_the_measured_and_the_bundle_library(self):
        import io

        import preparation_selection as selection
        new = self.switch_to_0711()
        output = io.StringIO()
        selection.print_drift(self.plan().drift, output)
        lines = output.getvalue().splitlines()
        self.assertIn("  違い: library: " + new[1] + "（束: " + LIBRARIES[1] + "）", lines)
        self.assertIn("  違い: library: " + new[2] + "（束: " + LIBRARIES[2] + "）", lines)
        self.assertIn("  違い: script: " + TEMPLATE_SOURCE, lines)
        reference = copy.deepcopy(self.reference)
        reference["libraries"].pop(LIBRARIES[0])
        reference["libraries"]["usr/local/lib/libother.so"] = {"sha256": "0" * 64}
        output = io.StringIO()
        selection.print_drift(self.plan(reference=reference).drift, output)
        self.assertIn("  違い: library: " + new[0] + "（束: なし）", output.getvalue().splitlines())

    def test_renamed_libraries_with_the_same_contents_are_no_difference(self):
        self.switch_to_0711(contents=b"")
        self.assertEqual([(item["item"], item["name"]) for item in self.plan().drift], [("script", TEMPLATE_SOURCE)])

    def test_the_new_names_may_be_inherited(self):
        new = self.switch_to_0711()
        environment = dict(self.environment, LD_PRELOAD=str(self.root/new[1])+":"+str(self.root/new[0]),
                           LD_AUDIT=str(self.root/new[2]))
        self.assertEqual(self.plan(environment).environment["LD_AUDIT"], str(self.root/new[2]))
        for name, value in (("LD_PRELOAD", str(self.root/LIBRARIES[1])), ("LD_AUDIT", str(self.root/LIBRARIES[2]))):
            with self.subTest(name=name), self.assertRaises(Invalid):
                self.plan(dict(self.environment, **{name: value}))

    def test_a_reference_name_without_a_role_is_not_in_the_bundle(self):
        reference = copy.deepcopy(self.reference)
        reference["libraries"]["usr/local/lib/libxxsession.so"] = reference["libraries"].pop(LIBRARIES[1])
        (item,) = self.plan(reference=reference).drift
        self.assertEqual((item["item"], item["name"], item["role"], item["reference_name"], item["reference"]),
                         ("library", LIBRARIES[1], "session", None, {"sha256": None}))

    def test_two_names_for_one_role_in_the_bundle_stop(self):
        reference = copy.deepcopy(self.reference)
        reference["libraries"]["usr/local/lib/libddsession.so"] = copy.deepcopy(reference["libraries"][LIBRARIES[1]])
        with self.assertRaisesRegex(Invalid, "two libraries for one role"):
            self.plan(reference=reference)

    def test_unreadable_library_names_stop(self):
        source = (self.root/TEMPLATE_SOURCE).read_text()
        (self.root/TEMPLATE_SOURCE).write_text(source.replace("audit=/usr/local/lib/", "audit_lib=/usr/local/lib/"))
        with self.assertRaisesRegex(Invalid, "library names unreadable"):
            self.plan()


class WithoutProotPreloadTests(unittest.TestCase):
    """The inherited LD_PRELOAD without proot (design: app update 8; 1.4.2). The hook names the libraries
    it adds every child with DDNATV_ROOT as the kernel names it (/data/user/0 is a link to /data/data),
    and the session's own list stays in DDNATV_ROOT's spelling: 0.7.11 left three items on the device,
    0.8.0's merge may leave them twice, and 0.8.0 may add its LSE emulator."""

    plan = RuntimeContextTests.plan

    def setUp(self):
        RuntimeContextTests.setUp(self)
        host = self.root.parent / (self.root.name + "-host")
        (host / "data/app/files/linuxfs").mkdir(parents=True)  # As on a device, the root is there.
        self.addCleanup(__import__("shutil").rmtree, host)
        (host / "user0").symlink_to(host / "data")
        self.written = str(host / "user0" / "app/files/linuxfs")
        self.kernel = str(host / "data" / "app/files/linuxfs")
        self.native = dict(self.environment, DDNATV_ROOT=self.written)
        self.session, self.input = str(self.root / LIBRARIES[1]), str(self.root / LIBRARIES[0])

    def preload(self, *items):
        return dict(self.native, LD_PRELOAD=":".join(items))

    def test_the_kernel_spelling_and_the_written_one_are_both_the_runtime(self):
        k, w, lse = self.kernel, self.written, NATIVE_LSE_EMULATOR
        cases = {"0.7.11 on the device": (k + self.session, k + self.input, w + NATIVE_HOOK),
                 "0.8.0 keeping the session's list": (k + self.session, k + self.input, w + self.session, w + self.input,
                                                       w + NATIVE_HOOK),
                 "0.8.0 with the LSE emulator": (k + lse, k + self.session, k + self.input, w + lse, w + self.session,
                                                  w + self.input, w + NATIVE_HOOK),
                 "0.8.0 merged once": (k + lse, k + self.session, k + self.input, w + NATIVE_HOOK),
                 "only the written spelling": (w + self.session, w + self.input, w + NATIVE_HOOK),
                 "input not loaded": (k + self.session, w + NATIVE_HOOK)}
        for name, items in cases.items():
            with self.subTest(name=name):
                plan = self.plan(self.preload(*items))
                self.assertEqual(plan.environment["LD_PRELOAD"], self.session + ":" + self.input)

    def test_diagnose_s_write_check_reads_0_8_0_with_either_spelling_of_the_root(self):
        # The whole runtime check diagnose.sh and status.sh use, on a 0.8.0 helper (1.4.2).
        from preparation_runtime_context import write_check
        (self.root / TEMPLATE_SOURCE).write_text(FIXTURES["helper_source"]("0.8.0"))
        for old, new in zip(LIBRARIES, FIXTURES["library_paths"]("0.8.0")):
            if old != new:
                (self.root / old).rename(self.root / new)
        session, inputs = (str(self.root / name) for name in FIXTURES["library_paths"]("0.8.0")[1::-1])
        k, w, lse = self.kernel, self.written, NATIVE_LSE_EMULATOR
        items = (k + lse, k + session, k + inputs, w + lse, w + session, w + inputs, w + NATIVE_HOOK)
        for root in (self.written, self.kernel):
            with self.subTest(root=root):
                environment = dict(self.environment, DDNATV_ROOT=root, LD_PRELOAD=":".join(items))
                plan, error = write_check(self.root, self.reference, environment)
                self.assertIsNone(error)
                self.assertEqual(plan.environment["LD_PRELOAD"], session + ":" + inputs)
                self.assertIn(("script", TEMPLATE_SOURCE), [(item["item"], item["name"]) for item in plan.drift])
        # Under proot the same values stop, as in 1.4.1.
        plan, error = write_check(self.root, self.reference, dict(self.environment, LD_PRELOAD=":".join(items)))
        self.assertEqual((plan, str(error)), (None, "unknown inherited preload"))

    def test_anything_else_is_still_unknown(self):
        k, w = self.kernel, self.written
        cases = {"another library": (k + self.session, k + "/usr/local/lib/libother.so", w + NATIVE_HOOK),
                 "the emulator elsewhere": (k + "/usr/local/lib/liblse_emu.so", k + self.session, w + NATIVE_HOOK),
                 "outside the runtime": (k + self.session, "/elsewhere" + self.input, w + NATIVE_HOOK),
                 "a sibling of the runtime": (k + "x" + self.session, w + NATIVE_HOOK),
                 "the link's folder itself": (str(Path(w).parent) + self.session, w + NATIVE_HOOK)}
        for name, items in cases.items():
            with self.subTest(name=name), self.assertRaisesRegex(Invalid, "unknown inherited preload"):
                self.plan(self.preload(*items))

    def test_under_proot_neither_spelling_nor_the_emulator_is_taken(self):
        for items in ((self.kernel + self.session,), (NATIVE_LSE_EMULATOR, self.session), (NATIVE_HOOK, self.session)):
            with self.subTest(items=items), self.assertRaisesRegex(Invalid, "unknown inherited preload"):
                self.plan(dict(self.environment, LD_PRELOAD=":".join(items)))


if __name__ == "__main__":
    unittest.main()
