#!/usr/bin/env python3
"""diagnose.sh: read-only comparison of DroidDeck's runtime with the bundle reference."""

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
CUSTOM = runpy.run_path(str(Path(__file__).with_name("test_preparation_customization.py")))
import preparation_runtime as runtime
from preparation_diagnose import compare, interactive_diagnose
from preparation_runtime_context import TEMPLATE_SOURCE


class DiagnoseTests(unittest.TestCase):
    def setUp(self):
        FIXTURES["RuntimeTests"].setUp(self)
        (self.root / TEMPLATE_SOURCE).write_text(CUSTOM["helper_source"]())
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
        self.assertEqual(report["tool_check"], {"result": "passed"})
        self.assertFalse(report["writes_other_than_result"])
        self.assertNotIn("DUMMY_PROTOCOL_SECRET", json.dumps(report))
        self.assertNotIn(str(self.root), json.dumps(report))

    def test_a_backup_before_running_without_proot_needs_its_own_letter(self):
        import preparation_native_backup as backup
        # Enter alone, the "1" and "y" of other confirmations, and 1.4.0's word make no backup.
        for answer in ("\n", "1\n", "y\n", "B\n", "backup\n"):
            with self.subTest(answer=answer):
                status, text, report = self.run_diagnose(answer=answer)
                self.assertEqual(status, 2)
                self.assertIn("控えを作る場合は b と入力してください", text)
                self.assertNotIn("native_backup", report)
                self.assertFalse((self.work / "share" / backup.BACKUP_ROOT).exists())
        (self.root / ".version").write_text("1.0")  # As DroidDeck's runtime has (a missing one is incomplete).
        with patch("preparation_common.root_user", return_value=False):
            _, text, report = self.run_diagnose(answer="b\n")
            _, _, again = self.run_diagnose(answer="b\n")
        found = report["native_backup"]
        self.assertEqual(found["status"], "saved", text)
        self.assertTrue(report["writes_other_than_result"])
        self.assertIn("控えを作りました: " + backup.BACKUP_ROOT + "/" + found["name"], text)
        self.assertIn("ハッシュ（manifest.json の SHA-256）: " + found["manifest_sha256"], text)
        # No added-games list here: the descriptors are not backed up, and the backup says it is incomplete.
        self.assertEqual(found["summary"]["incomplete"], ["descriptors-unreadable-registrations"])
        self.assertIn("ProgramData の記述子: 登録の一覧を読めないため、控えていません", text)
        self.assertIn("不完全な控えです。読めなかったもの: descriptors-unreadable-registrations", text)
        self.assertEqual(backup.listed(self.work / "share"), sorted([found["name"], again["native_backup"]["name"]]))
        self.assertEqual(backup.load(self.work / "share", self.work / "home", found["name"])[1], found["manifest_sha256"])
        self.assertNotIn(str(self.root), json.dumps(report))
        self.assertEqual(found["summary"]["native_state"], dict.fromkeys(backup.NATIVE_STATE, "absent"))
        # DroidDeck already prepared the runtime for the option: backed up as it is, with its markers
        # (design: app update 10, review of 2026-12-06).
        (self.root / backup.NATIVE_CONF).parent.mkdir(parents=True, exist_ok=True)
        (self.root / backup.NATIVE_CONF).write_text("\n")
        (self.root / backup.NATIVE_LINKS).parent.mkdir(parents=True, exist_ok=True)
        (self.root / backup.NATIVE_LINKS).write_text("1.0/2")
        with patch("preparation_common.root_user", return_value=False):
            _, text, report = self.run_diagnose(answer="b\n")
        self.assertEqual(report["native_backup"]["status"], "saved", text)
        self.assertEqual(report["native_backup"]["summary"]["native_state"],
                         {"native_symlinks": "read", "runpath_signature": "absent", "native_conf": "read"})
        self.assertIn("本体の「proot なし」の準備の印: native-symlinks あり、native-runpath-signature なし、"
                      "zz-droiddeck-native.conf あり", text)
        manifest, _ = backup.load(self.work / "share", self.work / "home", report["native_backup"]["name"])
        self.assertEqual(manifest["native_state"]["native_symlinks"]["text"], "1.0/2")
        _, text, report = self.run_diagnose(environment={**self.environment, "DDNATV_ROOT": "/data/x"}, answer="b\n")
        self.assertEqual(report["native_backup"], {"status": "refused", "reason": "without-proot"})
        self.assertFalse(report["writes_other_than_result"])
        self.assertIn("控えは作りません", text)
        self.assertEqual(len(backup.listed(self.work / "share")), 3)

    def test_a_changed_script_is_named_as_a_difference_and_the_tool_check_passes(self):
        name = "usr/local/bin/droiddeck-proton-run"
        (self.root / name).write_bytes(b"#!/bin/sh\n# updated by DroidDeck\n")
        status, text, report = self.run_diagnose()
        self.assertEqual(status, 2)
        self.assertIn("[違い] script: " + name, text)
        self.assertIn("ツールの確認: 通過", text)
        different = [item for item in report["items"] if not item["same"]]
        self.assertEqual([(item["group"], item["name"], item["category"]) for item in different],
                         [("script", name, "difference")])
        self.assertEqual(report["tool_check"]["result"], "passed")

    def test_a_missing_hook_library_or_template_is_required(self):
        (self.root / LIBRARIES[0]).unlink()
        _, text, report = self.run_diagnose()
        self.assertIn("[必須] library: " + LIBRARIES[0], text)
        self.assertEqual(report["tool_check"]["result"], "stopped")

    def test_an_unusable_template_stops_the_tool_check(self):
        (self.root / TEMPLATE_SOURCE).write_bytes(b"#!/usr/bin/python3\n# no templates any more\n")
        _, text, report = self.run_diagnose()
        # Without the wrapper template the hook libraries cannot be named either (design: app update 2.2).
        reason = "runtime template not assigned exactly once"
        self.assertEqual(report["tool_check"], {"result": "stopped", "error_class": "Invalid",
                                                "reason": "runtime hook library names unreadable (" + reason + ")"})
        self.assertIn("[必須] script: " + TEMPLATE_SOURCE, text)
        self.assertIn("[必須] library: names", text)
        (item,) = [item for item in report["items"] if item["name"] == "names"]
        self.assertEqual((item["measured"], item["reason"], item["category"]), ("unreadable", reason, "required"))

    def test_a_label_that_cannot_name_a_tool_is_required(self):
        name = "etc/steam-compatibility-label"
        (self.root / name).parent.mkdir(parents=True, exist_ok=True)
        (self.root / name).write_bytes(b"updated label\n")
        _, text, report = self.run_diagnose()
        self.assertIn("[違い] label: " + name, text)
        self.assertEqual(report["tool_check"]["result"], "passed")
        (self.root / name).write_bytes(b"a\x01b")
        _, text, report = self.run_diagnose()
        self.assertIn("[必須] label: " + name, text)
        self.assertEqual(report["tool_check"]["reason"], "unsupported runtime label control character")

    def test_environment_presence_difference(self):
        environment = dict(self.environment)
        del environment["PULSE_SERVER"]
        _, text, report = self.run_diagnose(environment)
        self.assertIn("[違い] environment: PULSE_SERVER", text)
        self.assertEqual(report["tool_check"]["result"], "passed")

    def test_measurement_failure_is_saved(self):
        with patch.object(runtime, "inspect_runtime", side_effect=OSError("gone")):
            status, text, report = self.run_diagnose()
        self.assertEqual(status, 2)
        self.assertEqual((report["status"], report["error_class"]), ("stopped", "OSError"))
        self.assertIn("測れませんでした", text)

    def test_a_stop_outside_the_compared_items_shows_its_reason(self):
        environment = dict(self.environment, LD_PRELOAD="/elsewhere/libother.so")
        _, text, report = self.run_diagnose(environment)
        self.assertEqual(report["different"], 0)
        self.assertNotIn("LD_PRELOAD", {item["name"] for item in report["items"]})
        self.assertEqual(report["tool_check"]["result"], "stopped")
        self.assertIn("前提と違う項目: 0件（ツールの確認: 止まります）", text)
        self.assertIn("ツールの確認が止まる理由: unknown inherited preload", text)
        self.assertNotIn("/elsewhere", json.dumps(report))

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
        self.assertIn("Steamのフォルダーの経路を確かめられませんでした", text)
        self.assertIn("DroidDeckの設定のフォルダーの経路を確かめられませんでした", text)
        self.assertEqual(report["tool_check"], {"result": "passed"})
        self.assertIn("update_check", report)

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

    def test_the_check_before_an_update_is_saved_and_shown(self):
        (self.root / ".version").write_bytes(b"2026.11.20")
        status, text, report = self.run_diagnose()
        self.assertEqual(status, 2)
        found = report["update_check"]
        self.assertEqual(found["runtime_version"], {"status": "read", "version": "2026.11.20"})
        # No added-games list and no session folder named in this environment: not decided.
        self.assertEqual(found["stop_reasons"], ["queued-component-swap-unknown", "registrations-unreadable"])
        self.assertIn("ランタイムの版: 2026.11.20", text)
        self.assertIn("本体を更新しないでください。理由:\n    queued-component-swap-unknown\n    registrations-unreadable\n", text)
        self.assertEqual(found["machine_id"], "fallback")  # No etc/machine-id in this runtime.
        self.assertIn("（machine-idを読めないため、本体と同じ既定の値）", text)
        self.assertNotIn(str(self.root), json.dumps(report))

    def test_a_failing_check_before_an_update_still_saves_the_comparison(self):
        with patch("preparation_update_check.inspect_update_readiness", side_effect=OSError("gone")):
            status, text, report = self.run_diagnose()
        self.assertEqual(status, 2)
        self.assertEqual(report["update_check"], {"status": "stopped", "error_class": "OSError"})
        self.assertEqual(report["status"], "reported")
        self.assertIn("確認できませんでした（OSError）", text)

    def test_renamed_libraries_show_both_names(self):
        (self.root / TEMPLATE_SOURCE).write_text(FIXTURES["helper_source"]("0.7.11"))
        for old, new in zip(LIBRARIES, FIXTURES["library_paths"]("0.7.11")):
            raw = (self.root / old).read_bytes()
            (self.root / old).unlink()
            (self.root / new).write_bytes(raw + (b"new" if old != new else b""))
        _, text, report = self.run_diagnose()
        self.assertEqual(report["tool_check"], {"result": "passed"})
        self.assertIn("[違い] library: usr/local/lib/libddsession.so（束: usr/local/lib/libblsession.so）", text)
        self.assertIn("[違い] library: usr/local/lib/libddaudit.so（束: usr/local/lib/libblaudit.so）", text)
        libraries = [item for item in report["items"] if item["group"] == "library"]
        self.assertEqual([(item["role"], item["reference_name"], item["same"]) for item in libraries],
                         [("input", LIBRARIES[0], True), ("session", LIBRARIES[1], False), ("audit", LIBRARIES[2], False)])
        self.reference["libraries"]["usr/local/lib/libddsession.so"] = self.reference["libraries"][LIBRARIES[1]]
        _, text, report = self.run_diagnose()
        self.assertIn("[必須] library: reference", text)
        self.assertEqual(report["tool_check"]["result"], "stopped")
        # With the bundle's libraries undecided, the measured ones are listed but not called different.
        self.assertNotIn("[違い] library:", text)
        libraries = [item for item in report["items"] if item["group"] == "library" and "role" in item]
        self.assertEqual([item["same"] for item in libraries], [None, None, None])
        self.assertEqual(report["different"], 2)  # The helper script and the bundle's reference.

    def test_each_registered_prefix_gets_a_line(self):
        steam = self.work / "home/.local/share/Steam"
        prefix = steam / "steamapps/compatdata/7"
        (prefix / "pfx/drive_c/ProgramData").mkdir(parents=True)
        (prefix / "pfx/drive_c/windows/system32").mkdir(parents=True)
        (prefix / "pfx/drive_c/windows/system32/x.dll.foreign-arch").write_bytes(b"MZ")
        added = self.work / "added.json"
        added.write_text(json.dumps([{"appid": 7, "name": "Seven", "exe": str(self.work / "game/seven.exe")},
                                     {"appid": 8, "name": "Eight", "exe": str(self.work / "game/eight.exe")},
                                     {"appid": 9, "name": "Nine", "exe": str(self.work / "game/nine.exe")}]))
        (steam / "steamapps/compatdata/0009").mkdir()
        (self.root / "etc/machine-id").write_text("0123456789abcdef0123456789abcdef\n")
        import preparation_update_check
        real = preparation_update_check._is_folder
        with patch.object(preparation_update_check, "_is_folder",
                          side_effect=lambda path: None if path.name == "0009" else real(path)):
            _, text, report = self.run_diagnose(dict(self.environment, BL_ADDED_GAMES=str(added)))
        self.assertIn("  ID 7: ProgramDataの記述子のうち本体が消すもの 0件・判定できないもの 0件。脇へ移したDLL: system32 1件\n", text)
        self.assertIn("  ID 8: prefixなし\n", text)
        self.assertIn("  ID 9（0009）: prefixのフォルダーか調べられない\n", text)
        self.assertEqual(report["update_check"]["machine_id"], "read")
        self.assertNotIn("Seven", json.dumps(report))

    def test_compare_live_adds_architecture_and_umask(self):
        fresh = copy.deepcopy(self.reference)
        fresh["auditor_architecture"] = "x86_64"
        names = {item["name"]: item["same"] for item in compare(self.reference, fresh)}
        self.assertFalse(names["architecture"])
        self.assertTrue(names["umask"])
        self.assertNotIn("architecture", {item["name"] for item in compare(self.reference, fresh, live=False)})


if __name__ == "__main__":
    unittest.main()
