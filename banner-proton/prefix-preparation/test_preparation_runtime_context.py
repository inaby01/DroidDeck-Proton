#!/usr/bin/env python3
"""Minimum hook environments from generated, nonexecuted runtime fixtures."""

import copy
import json
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

FIXTURES = runpy.run_path(str(Path(__file__).with_name("test_preparation_runtime.py")))
import preparation_runtime as runtime
from preparation_common import Invalid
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
        self.assertEqual(plan.environment["LD_PRELOAD"],str(self.root/runtime.LIBRARIES[1])+":"+str(self.root/runtime.LIBRARIES[0]))
        self.assertEqual(plan.environment["LD_AUDIT"],str(self.root/runtime.LIBRARIES[2]))
        self.assertEqual(plan.environment["PROTON_USE_PIPEWIRE"],"0")
        self.assertEqual(plan.umask,"0077")
        for rendered in (repr(plan),json.dumps(plan.summary())):
            self.assertNotIn("DUMMY_PROTOCOL_SECRET",rendered)
            self.assertNotIn(str(self.root),rendered)
        self.assertFalse(plan.summary()["runtime_execution_verified"])
        self.assertFalse(plan.summary()["device_namespace_verified"])

    def test_runtime_library_or_source_change_stops_the_planned_run(self):
        plan = self.plan()
        for name in (runtime.LIBRARIES[0], TEMPLATE_SOURCE, "etc/os-release"):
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
            path = self.root/runtime.LIBRARIES[index]
            return lambda: path.write_bytes(path.read_bytes()+b"updated")
        cases = [(("script", name), script(name)) for name in runtime.SOURCES]
        cases += [(("library", name), library(index)) for index, name in enumerate(runtime.LIBRARIES)]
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
        for name, content in ((TEMPLATE_SOURCE, None), (runtime.LIBRARIES[0], None), (runtime.LIBRARIES[1], b"not-ELF"),
                              (runtime.LIBRARIES[2], None)):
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


if __name__ == "__main__":
    unittest.main()
