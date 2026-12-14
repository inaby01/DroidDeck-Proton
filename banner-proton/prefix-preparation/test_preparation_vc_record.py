#!/usr/bin/env python3
"""The inherited VC++ runtime record: reading, deciding, releasing and resuming (synthetic registries only)."""

import hashlib
import os
import runpy
import tempfile
import unittest
from pathlib import Path

runpy.run_path(str(Path(__file__).with_name("prepare_game.py")))
# The trusted entry point has already inserted the distribution path under -I.
import preparation_vc_record as vc
from preparation_common import Invalid

HEADER = "WINE REGISTRY Version 2\n"
VERSION = "v14.51.36247.00"


def esc(path):
    return path.replace("\\", "\\\\")


def runtimes(ident, version=VERSION, extra=()):
    lines = [f"[{esc(vc.KEYS[ident])}] 1795176401", "#time=1dc5a4b2c3d4e5f",
             '"Bld"=dword:00008d8f', '"Installed"=dword:00000001', '"Major"=dword:0000000e',
             '"Minor"=dword:00000033', '"Rbld"=dword:00000000', f'"Version"="{version}"', *extra]
    return "\n".join(lines) + "\n"


def block(idents=tuple(vc.KEYS), version=VERSION):
    return "\n".join(runtimes(ident, version) for ident in idents)


def scan(text):
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / "system.reg"
        path.write_text(HEADER + text)
        return vc.scan_file(path)


def template(**changes):
    keys = {ident: {"Bld": ("dword", 0x8d8f), "Installed": ("dword", 1), "Major": ("dword", 14), "Minor": ("dword", 51),
                    "Rbld": ("dword", 0), "Version": ("sz", VERSION)} for ident in vc.KEYS}
    return {"keys": keys, "version": VERSION, "tail_sha256": "a" * 64, "archive": {}, **changes}


WINE_ORIGINAL = {"Bld": ("dword", 34433), "Installed": ("dword", 1), "Major": ("dword", 14), "Minor": ("dword", 42),
                 "Rbld": ("dword", 0), "Version": ("sz", "14.42.34433.0")}
# The four keys the pinned Proton template carries from Wine itself (design 12).
ORIGINAL_KEYS = ("native-arm64", "native-x64", "wow-x64", "wow-x86")


def wine_original(ident):
    lines = [f"[{esc(vc.KEYS[ident])}] 1795176401", "#time=1dc5a4b2c3d4e5f", '"Bld"=dword:00008681',
             '"Installed"=dword:00000001', '"Major"=dword:0000000e', '"Minor"=dword:0000002a', '"Rbld"=dword:00000000',
             '"Version"="14.42.34433.0"']
    return "\n".join(lines) + "\n"


def original_of(idents=ORIGINAL_KEYS):
    """read_template_original()'s form for keys holding Wine's own values and nothing else."""
    return {ident: {"values": dict(WINE_ORIGINAL), "kept": vc.kept_hash({"others": [], "subkeys": []})}
            for ident in idents}


def initial(text):
    return {"state": "captured", "keys": vc.fingerprint(scan(text)), "template_tail_sha256": "a" * 64}


NO_MFC = {"syswow64": "absent", "system32": "absent"}
TEMPLATE_MISSING = Invalid("template contract missing")  # Default of TemplateOriginalTests.decide.


class ScanTests(unittest.TestCase):
    def test_reads_the_six_keys_and_keeps_other_values_as_hashes(self):
        found = scan(block() + '[Software\\\\Other] 1\n"Password"="DUMMY_SECRET_VALUE"\n')
        self.assertEqual(set(vc.fingerprint(found)), set(vc.KEYS))
        self.assertEqual(found["keys"]["native-x86"]["values"]["Version"], ("sz", VERSION))
        self.assertNotIn("DUMMY_SECRET_VALUE", repr(found))
        self.assertTrue(found["runtimes_present"]["native"] and found["runtimes_present"]["wow"])

    def test_links_duplicates_and_sub_keys(self):
        text = (runtimes("native-x86", extra=('"Version"="v1"',)) + "[" + esc(vc.KEYS["native-x64"]) + "] 1\n#link\n" +
                "[" + esc(vc.KEYS["wow-x86"]) + "\\\\Child] 1\n\"A\"=dword:00000001\n" +
                "[Software\\\\Microsoft\\\\VisualStudio\\\\14.0] 1\n#link\n")
        found = scan(text)
        self.assertTrue(found["keys"]["native-x86"]["duplicate"])
        self.assertTrue(found["keys"]["native-x64"]["link"])
        self.assertEqual(found["keys"]["wow-x86"]["subkeys"], ["child"])
        self.assertTrue(found["keys"]["wow-x86"]["exists"])  # Implied by the child header (Wine omits empty parents).
        self.assertEqual(found["ancestor_links"], ["software\\microsoft\\visualstudio\\14.0"])

    def test_a_key_named_like_a_prefix_is_not_a_sub_key(self):
        found = scan("[" + esc(vc.KEYS["native-x86"]) + "foo] 1\n\"A\"=dword:00000001\n")
        self.assertEqual(found["keys"]["native-x86"]["subkeys"], [])
        self.assertFalse(found["keys"]["native-x86"]["exists"])

    def test_vc14_registrations_are_found_by_display_name_only(self):
        root = "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\"
        found = scan(f'[{root}{{A}}] 1\n"DisplayName"="Microsoft Visual C++ 2019 X86 Minimum Runtime - 14.24.28127"\n'
                     f'[{root}{{B}}] 1\n"DisplayName"="Microsoft Visual C++ 2013 Redistributable (x86) - 12.0.40664"\n'
                     f'[{root}{{C}}\\\\Sub] 1\n"DisplayName"="Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.51"\n')
        self.assertEqual(found["uninstall"], {"vc14": 1, "unreadable": 0})
        found = scan(f'[{root}{{A}}] 1\n"DisplayName"=dword:00000001\n')
        self.assertEqual(found["uninstall"]["unreadable"], 1)


class TemplateTests(unittest.TestCase):
    def write(self, archive, tail):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        path = Path(root.name) / "system.reg"
        data = (HEADER + archive).encode()
        path.write_bytes(data + tail.encode())
        return path, len(data), hashlib.sha256(tail.encode()).hexdigest()

    def test_the_verified_tail_is_interpreted(self):
        path, size, digest = self.write("[Software\\\\Wine] 1\n", "\n" + block())
        found = vc.read_template(path, size, digest)
        self.assertEqual(found["version"], VERSION)
        self.assertEqual(set(found["keys"]), set(vc.KEYS))
        self.assertEqual(found["archive"], {})

    def test_a_changed_tail_or_mixed_versions_are_refused(self):
        path, size, digest = self.write("", "\n" + block())
        with self.assertRaises(Invalid):
            vc.read_template(path, size, "b" * 64)
        path, size, digest = self.write("", "\n" + runtimes("native-x86") + runtimes("wow-x86", "v14.50.1.00"))
        with self.assertRaisesRegex(Invalid, "versions differ"):
            vc.read_template(path, size, digest)
        path, size, digest = self.write("", "\n[" + esc(vc.KEYS["native-x86"]) + '] 1\n"Installed"=dword:00000001\n')
        with self.assertRaisesRegex(Invalid, "version missing"):
            vc.read_template(path, size, digest)

    def test_the_original_values_before_droiddeck_are_read_for_writing_back(self):
        archive = "\n".join(wine_original(ident) for ident in ORIGINAL_KEYS)
        path, size, digest = self.write(archive, "\n" + block())
        found = vc.read_template(path, size, digest)
        self.assertEqual(set(found["archive"]), set(ORIGINAL_KEYS))
        self.assertEqual(found["archive"]["wow-x86"], WINE_ORIGINAL)
        path, size, digest = self.write(wine_original("wow-x86").replace('"Rbld"=dword:00000000', '"Rbld"=hex:00'),
                                        "\n" + block())
        with self.assertRaisesRegex(Invalid, "original value type"):
            vc.read_template(path, size, digest)


class TemplateOriginalTests(unittest.TestCase):
    """Design 14: the prefix holds only the template's own values (no DroidDeck tail yet)."""

    ORIGINAL = original_of()

    def text(self):
        return "\n".join(wine_original(ident) for ident in ORIGINAL_KEYS)

    def decide(self, text, *, original=None, init="same", tmpl=TEMPLATE_MISSING, tail=None):
        found = scan(text)
        start = initial(text) if init == "same" else init
        return vc.evaluate(found, NO_MFC, tmpl, start, tail, original=self.ORIGINAL if original is None else original)

    def write(self, archive, tail=""):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        path = Path(root.name) / "system.reg"
        data = (HEADER + archive).encode()
        path.write_bytes(data + tail.encode())
        return path, len(data), hashlib.sha256(data).hexdigest()

    def test_the_original_part_is_read_with_or_without_a_tail(self):
        for tail in ("", "\n" + block()):
            with self.subTest(tail=bool(tail)):
                path, size, digest = self.write(self.text(), tail)
                self.assertEqual(vc.read_template_original(path, size, digest), self.ORIGINAL)
        path, size, digest = self.write(self.text())
        with self.assertRaisesRegex(Invalid, "original changed"):
            vc.read_template_original(path, size, "b" * 64)
        with self.assertRaisesRegex(Invalid, "shorter"):
            vc.read_template_original(path, size + 1, digest)
        # Other values and sub-keys of the archive are read and compared as kept data (Fable re-review).
        key = f"[{esc(vc.KEYS['native-x64'])}] 1795176401\n"
        kept = self.text().replace(key, key + '"Other"=hex:01,02\n@="d"\n', 1) + \
            "[" + esc(vc.KEYS["native-x64"]) + "\\\\Child] 1\n\"A\"=dword:00000001\n"
        path, size, digest = self.write(kept, "\n" + block())
        found = vc.read_template_original(path, size, digest)
        self.assertEqual(self.decide(kept, original=found), {"state": "template-original", "values": 24})
        self.assertEqual(self.decide(self.text(), original=found)["reason"], "template-mismatch")
        # A link on an ancestor in the archive is refused for both readers (Fable re-review N2).
        linked = self.text() + "[Software\\\\Wow6432Node\\\\Microsoft\\\\VisualStudio] 1\n#link\n"
        path, size, digest = self.write(linked, "\n" + block())
        with self.assertRaisesRegex(Invalid, "template original key shape"):
            vc.read_template_original(path, size, digest)
        tail_digest = hashlib.sha256(("\n" + block()).encode()).hexdigest()
        with self.assertRaisesRegex(Invalid, "template original key shape"):
            vc.read_template(path, size, tail_digest)
        path, size, digest = self.write(self.text())
        for size_value, digest_value in ((None, digest), (size, None), (0, digest), (size, "x")):
            with self.subTest(size=size_value, digest=digest_value), self.assertRaisesRegex(Invalid, "contract missing"):
                vc.read_template_original(path, size_value, digest_value)

    def test_only_the_original_values_are_kept_without_a_fingerprint_too(self):
        for init in ("same", None, {"state": "unreadable", "error_class": "OSError"}, initial(block())):
            with self.subTest(init=init if init in ("same", None) else init["state"]):
                decision = self.decide(self.text(), init=init)
                self.assertEqual(decision, {"state": "template-original", "values": 24})
                vc.validate_record(decision)
        # A template with DroidDeck's tail but a prefix made before it (no tail in the prefix) is the same.
        self.assertEqual(self.decide(self.text(), tmpl=template(), tail="a" * 64)["state"], "template-original")

    def test_anything_else_takes_the_earlier_path(self):
        changed = self.text().replace('"Minor"=dword:0000002a', '"Minor"=dword:00000033', 1)
        empty_extra = self.text() + "[" + esc(vc.KEYS["native-x86"]) + "] 1\n"
        extra_value = self.text().replace('"Rbld"=dword:00000000', '"Rbld"=dword:00000000\n"Other"=dword:00000001', 1)
        missing = "\n".join(wine_original(ident) for ident in ORIGINAL_KEYS[1:])
        # DroidDeck appended its block straight to the prefix after initialization (droiddeck-seed-redists).
        seeded = self.text() + "\n" + block()
        cases = {name: self.decide(text) for name, text in
                 (("changed", changed), ("empty-extra", empty_extra), ("missing", missing), ("seeded", seeded))}
        self.assertEqual({name: decision["state"] for name, decision in cases.items()},
                         {"changed": "failed", "empty-extra": "failed", "missing": "failed", "seeded": "failed"})
        self.assertEqual(cases["changed"]["reason"], "template-mismatch")
        # Other values and sub-keys are compared too: when unsure, stop (Fable code review L2).
        sub_key = self.text() + "[" + esc(vc.KEYS["wow-x86"]) + "\\\\Child] 1\n"
        self.assertEqual({name: self.decide(text)["reason"] for name, text in (("other", extra_value), ("sub-key", sub_key))},
                         {"other": "template-mismatch", "sub-key": "template-mismatch"})
        with_other = original_of()
        with_other["native-arm64"]["kept"] = vc.kept_hash(scan(extra_value)["keys"]["native-arm64"])  # Shipped with it.
        self.assertEqual(self.decide(extra_value, original=with_other)["state"], "template-original")
        # Without the original (it could not be confirmed) the earlier result stays.
        self.assertEqual(vc.evaluate(scan(self.text()), NO_MFC, Invalid("x"), initial(self.text()), None)["reason"],
                         "template-mismatch")
        # DroidDeck's values in the prefix are still released, even when the original is known.
        tmpl = template(archive={ident: dict(WINE_ORIGINAL) for ident in ORIGINAL_KEYS})
        self.assertEqual(self.decide(block(), tmpl=tmpl, tail="a" * 64)["state"], "release")
        # A present MFC140 or a VC++ registration is decided first, as before.
        found = scan(self.text())
        self.assertEqual(vc.evaluate(found, {"syswow64": "native", "system32": "absent"}, Invalid("x"), None, None,
                                     original=self.ORIGINAL)["state"], "kept-vc-present")

    def test_a_read_error_of_the_original_can_be_retried(self):
        # Fable code review L1: a read error may pass, a mismatch does not.
        found = self.decide(self.text(), original=PermissionError(13, "denied"))
        self.assertEqual((found["reason"], found["retryable"]), ("template-unreadable:PermissionError", True))
        vc.validate_record(found)
        # DroidDeck appending to the slot template while it is read is a change during the read (Codex code review M).
        changing = Invalid("input changed during read (size,mtime_ns)")
        for name, decision in (("original", self.decide(self.text(), original=changing)),
                               ("template", self.decide(block(), original=None, tmpl=changing))):
            with self.subTest(name):
                self.assertEqual((decision["reason"], decision["retryable"]), ("template-unreadable:ChangedDuringRead", True))
        # A stable mismatch keeps the final stop.
        self.assertEqual(self.decide(self.text(), original=Invalid("template original changed"))["reason"],
                         "template-mismatch")
        # With a broken shape the original does not matter: the earlier final stop stays.
        linked = self.text() + "[Software\\\\Wow6432Node\\\\Microsoft\\\\VisualStudio] 1\n#link\n"
        self.assertEqual(self.decide(linked, original=OSError(5, "io"))["reason"], "template-mismatch")
        # Also with a readable template with DroidDeck's tail: the original decides a prefix made before the
        # tail, so its read error stops (retryable) instead of the release (Fable re-review N1, kept on purpose).
        self.assertEqual(self.decide(block(), original=OSError(5, "io"), tmpl=template(), tail="a" * 64)["reason"],
                         "template-unreadable:OSError")

    def test_links_duplicates_and_odd_lines_are_never_the_original(self):
        key = f"[{esc(vc.KEYS['wow-x64'])}] 1795176401\n"
        cases = {
            "link": self.text().replace(key, key + "#link\n", 1),
            "ancestor": self.text() + "[Software\\\\Wow6432Node\\\\Microsoft\\\\VisualStudio] 1\n#link\n",
            "twice": self.text().replace('"Rbld"=dword:00000000', '"Rbld"=dword:00000000\n"rbld"=dword:00000000', 1),
            "repeated-key": self.text() + "\n" + key,
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self.decide(text)["state"], "failed")
        odd = self.text().replace('"Rbld"=dword:00000000', '"Rbld"=dword:0', 1)  # Not as Wine writes it.
        self.assertEqual(self.decide(odd)["reason"], "registry-shape")

    def test_a_rerun_after_the_original_evaluates_again_and_a_release_is_never_judged_so(self):
        decision = self.decide(self.text())
        history = [{"install_id": "depinstall-" + "1" * 32, "inherited_vc_record": decision}]
        # Nothing was written: the next run is neither a resume nor a finished release, and decides again.
        self.assertEqual((vc.unfinished(history), vc.completed(history), vc.touched(history), vc.final_stop(history)),
                         (None, None, False, None))
        self.assertEqual(self.decide(self.text()), decision)
        keys = {"native-x86": {"values": {"Bld": "a" * 64}, "delete_key": True, "kept": "b" * 64, "restore": {}}}
        for state in ("releasing", "released", "absent-after-release"):
            with self.subTest(state):
                self.assertTrue(vc.touched(history + [{"inherited_vc_record": {"state": state, "values": 1, "keys": keys}}]))
        self.assertTrue(vc.touched([{"inherited_vc_record": {"state": "failed", "reason": "values-remain",
                                                             "retryable": True, "keys": keys}}]))
        self.assertFalse(vc.touched([{}, {"inherited_vc_record": {"state": "not-evaluated"}}]))

    def test_the_record_shape(self):
        vc.validate_record({"state": "template-original", "values": 24})
        for extra in ({"keys": {}}, {"version": "x"}, {"reason": "template-mismatch"}, {"exit_code": 0}):
            with self.subTest(extra=extra), self.assertRaises(Invalid):
                vc.validate_record({"state": "template-original", "values": 24, **extra})
        for count in ({}, {"values": None}, {"values": 0}, {"values": 37}, {"values": True}):  # Codex code review L.
            with self.subTest(count=count), self.assertRaises(Invalid):
                vc.validate_record({"state": "template-original", **count})


class DecisionTests(unittest.TestCase):
    def decide(self, text, *, mfc=NO_MFC, tmpl=None, init="same", tail="a" * 64):
        found = scan(text)
        start = initial(text) if init == "same" else init
        return vc.evaluate(found, mfc, template() if tmpl is None else tmpl, start, tail)

    def test_inherited_values_are_released_with_empty_keys(self):
        decision = self.decide(block())
        self.assertEqual((decision["state"], decision["values"], decision["version"]), ("release", 36, VERSION))
        self.assertTrue(all(item["delete_key"] for item in decision["keys"].values()))

    def test_a_key_with_other_data_keeps_the_key(self):
        text = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n"Other"="x"\n', 1)
        decision = self.decide(text)
        self.assertFalse(decision["keys"]["native-x86"]["delete_key"])
        self.assertTrue(decision["keys"]["wow-x64"]["delete_key"])

    def test_every_guard(self):
        root = "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\"
        cases = {
            "absent": self.decide("")["state"],
            "kept": self.decide(block(), mfc={"syswow64": "native", "system32": "absent"})["state"],
            "registered": self.decide(block() + f'[{root}{{A}}] 1\n"DisplayName"="Microsoft Visual C++ 2015-2019 '
                                      'Redistributable (x86) - 14.24.28127"\n')["reason"],
            "template": self.decide(block(), tmpl=Invalid("x"))["reason"],
            "legacy": self.decide(block(), init=None)["reason"],
            "unreadable": self.decide(block(), init={"state": "unreadable", "error_class": "OSError"})["reason"],
            "changed": self.decide(block(), tail="b" * 64)["reason"],
            "shape": self.decide(block() + "[" + esc(vc.KEYS["native-x86"]) + "] 2\n")["reason"],
            "values": self.decide(block(version="v14.40.1.00"))["reason"],
            "since-init": self.decide(block(), init=initial(block(("native-x86",))))["reason"],
        }
        self.assertEqual(cases, {"absent": "absent", "kept": "kept-vc-present", "registered": "vc-registered-without-mfc140",
                                 "template": "template-mismatch",
                                 "legacy": "no-initial-fingerprint", "unreadable": "initial-fingerprint-unreadable",
                                 "changed": "template-changed", "shape": "registry-shape", "values": "values-differ",
                                 "since-init": "values-differ"})
        self.assertFalse(self.decide(block(), init=None)["retryable"])


class ReleaseTests(unittest.TestCase):
    def test_command_stops_a_key_at_its_first_failure_and_joins_keys(self):
        plan = {"native-x86": {"values": {"Version": "h", "Installed": "h"}, "delete_key": True, "kept": "k"},
                "wow-x64": {"values": {"Bld": "h"}, "delete_key": False, "kept": "k"}}
        key = "HKLM\\" + vc.KEYS["native-x86"]
        wow = "HKLM\\" + vc.KEYS["wow-x64"]
        self.assertEqual(vc.command(plan), (
            "cmd.exe", "/d", "/c", vc.REG, "delete", key, "/v", "Installed", "/reg:64", "/f", "&&",
            vc.REG, "delete", key, "/v", "Version", "/reg:64", "/f", "&&", vc.REG, "delete", key, "/reg:64", "/f", "&",
            vc.REG, "delete", wow, "/v", "Bld", "/reg:64", "/f"))

    def test_verify_requires_deleted_keys_gone_and_kept_data_unchanged(self):
        text = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n"Other"="x"\n', 1)
        plan = vc.evaluate(scan(text), NO_MFC, template(), initial(text), "a" * 64)["keys"]
        runtimes_only = "[Software\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes] 1\n" \
                        "[Software\\\\Wow6432Node\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes] 1\n"
        kept = "[" + esc(vc.KEYS["native-x86"]) + '] 1\n"Other"="x"\n'
        self.assertIsNone(vc.verify(plan, scan(runtimes_only + kept)))
        self.assertEqual(vc.verify(plan, scan(runtimes_only + kept + runtimes("wow-x64"))), "values-remain")
        self.assertEqual(vc.verify(plan, scan(runtimes_only + kept + "[" + esc(vc.KEYS["wow-x64"]) + "] 1\n")), "keys-remain")
        self.assertEqual(vc.verify(plan, scan(runtimes_only)), "removed-too-much")
        self.assertEqual(vc.verify(plan, scan(kept)), "removed-too-much")

    def test_resume_continues_only_from_a_subset_of_the_original(self):
        text = block()
        original = vc.evaluate(scan(text), NO_MFC, template(), initial(text), "a" * 64)["keys"]
        partly = text.replace('"Installed"=dword:00000001\n', "", 1)
        decision = vc.resume(scan(partly), NO_MFC, original)
        self.assertEqual(decision["state"], "release")
        self.assertNotIn("Installed", decision["keys"]["native-x86"]["values"])
        runtimes_only = ("[Software\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes] 1\n"
                         "[Software\\\\Wow6432Node\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes] 1\n")
        self.assertEqual(vc.resume(scan(runtimes_only), NO_MFC, original)["state"], "absent-after-release")
        # An empty key left behind is not finished (design 4 resume).
        empty = runtimes_only + "[" + esc(vc.KEYS["native-x86"]) + "] 1\n"
        self.assertEqual(vc.resume(scan(empty), NO_MFC, original)["keys"], {"native-x86": {
            "values": {}, "delete_key": True, "kept": original["native-x86"]["kept"], "restore": {}}})
        self.assertEqual(vc.resume(scan(block(version="v14.24.28127.00")), NO_MFC, original)["reason"],
                         "investigation-required")
        self.assertEqual(vc.resume(scan(text), {"syswow64": "native", "system32": "absent"}, original)["state"],
                         "kept-vc-present")


class GuardDetailTests(unittest.TestCase):
    """Each guard on its own (Fable code review M2: a removed check must fail a test)."""

    def evaluate(self, text, init=None, tail="a" * 64):
        found = scan(text)
        return vc.evaluate(found, NO_MFC, template(), initial(block()) if init is None else init, tail)

    def test_link_and_value_duplicates_and_unreadable_names_stop(self):
        linked = block().replace(f"[{esc(vc.KEYS['wow-x64'])}] 1795176401\n", f"[{esc(vc.KEYS['wow-x64'])}] 1795176401\n#link\n")
        self.assertEqual(self.evaluate(linked)["reason"], "registry-shape")
        ancestor = block() + "[Software\\\\Wow6432Node\\\\Microsoft\\\\VisualStudio] 1\n#link\n"
        self.assertEqual(self.evaluate(ancestor)["reason"], "registry-shape")
        twice = block().replace('"Bld"=dword:00008d8f\n', '"Bld"=dword:00008d8f\n"bld"=dword:00008d8f\n', 1)
        self.assertEqual(self.evaluate(twice)["reason"], "registry-shape")
        root = "Software\\\\Wow6432Node\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\"
        self.assertEqual(self.evaluate(block() + f'[{root}{{A}}] 1\n"DisplayName"=hex:00\n')["reason"], "uninstall-unreadable")
        self.assertEqual(self.evaluate(block() + f'[{root}{{A}}] 1\n"DisplayName"="Microsoft Visual C++ 2015-2019 '
                                       'Redistributable (x86) - 14.24.28127"\n')["reason"], "vc-registered-without-mfc140")

    def test_the_initial_template_hash_must_match(self):
        start = {**initial(block()), "template_tail_sha256": "b" * 64}
        self.assertEqual(self.evaluate(block(), init=start)["reason"], "template-changed")

    def test_mfc140_as_a_link_or_directory_counts_as_present(self):
        with tempfile.TemporaryDirectory() as root:
            wow = Path(root) / "pfx/drive_c/windows/syswow64"
            wow.mkdir(parents=True)
            (wow / "mfc140.dll").symlink_to("/nonexistent")
            self.assertEqual(vc.mfc140(Path(root))["syswow64"], "other")

    def test_a_template_read_error_can_be_retried_but_a_mismatch_cannot(self):
        found = vc.evaluate(scan(block()), NO_MFC, PermissionError(13, "denied"), initial(block()), "a" * 64)
        self.assertEqual((found["reason"], found["retryable"]), ("template-unreadable:PermissionError", True))
        found = vc.evaluate(scan(block()), NO_MFC, Invalid("template tail changed"), initial(block()), "a" * 64)
        self.assertEqual((found["reason"], found["retryable"]), ("template-mismatch", False))

    def test_same_state_notices_any_change_of_what_was_decided_on(self):
        before = scan(block())
        self.assertTrue(vc.same_state(before, scan(block())))
        self.assertFalse(vc.same_state(before, scan(block(version="v14.24.28127.00"))))
        self.assertFalse(vc.same_state(before, scan(block() + "[" + esc(vc.KEYS["native-x86"]) + "\\\\Child] 1\n")))

    def test_mfc140_duplicates_and_directories_count_as_present_without_leaking(self):
        with tempfile.TemporaryDirectory() as root:
            wow = Path(root) / "pfx/drive_c/windows/syswow64"
            (wow / "mfc140.dll").mkdir(parents=True)
            before = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None
            self.assertEqual(vc.mfc140(Path(root))["syswow64"], "other")
            if before is not None:
                self.assertEqual(len(os.listdir("/proc/self/fd")), before)
            (wow / "MFC140.DLL").write_bytes(b"MZ")
            self.assertEqual(vc.mfc140(Path(root))["syswow64"], "other")

    def test_resume_refuses_when_more_than_planned_is_gone_or_changed(self):
        text = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n"Other"="x"\n', 1)
        original = vc.evaluate(scan(text), NO_MFC, template(), initial(text), "a" * 64)["keys"]
        parents = ("[Software\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes] 1\n"
                   "[Software\\\\Wow6432Node\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes] 1\n")
        kept = "[" + esc(vc.KEYS["native-x86"]) + '] 1\n"Other"="x"\n'
        self.assertEqual(vc.resume(scan(parents + kept), NO_MFC, original)["state"], "absent-after-release")
        self.assertEqual(vc.resume(scan(parents), NO_MFC, original)["reason"], "investigation-required")  # Kept key gone.
        self.assertEqual(vc.resume(scan(kept), NO_MFC, original)["reason"], "investigation-required")  # Parents gone.
        changed = "[" + esc(vc.KEYS["native-x86"]) + '] 1\n"Other"="y"\n'
        self.assertEqual(vc.resume(scan(parents + changed), NO_MFC, original)["reason"], "investigation-required")
        linked = parents + kept.replace("] 1\n", "] 1\n#link\n", 1)
        self.assertEqual(vc.resume(scan(linked), NO_MFC, original)["reason"], "investigation-required")


class FinalReviewTests(unittest.TestCase):
    """Codex final review: link marks with a note, sub-key links, resume checks, QWORD values."""

    def test_a_link_mark_with_anything_after_it_and_a_sub_key_link_stop(self):
        noted = block() + "[Software\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC] 1\n#link to elsewhere\n"
        found = scan(noted)
        self.assertEqual(found["ancestor_links"], ["software\\microsoft\\visualstudio\\14.0\\vc"])
        self.assertEqual(vc.evaluate(found, NO_MFC, template(), initial(block()), "a" * 64)["reason"], "registry-shape")
        child = block() + "[" + esc(vc.KEYS["wow-x86"]) + "\\\\Child] 1\n#link\n"
        found = scan(child)
        self.assertTrue(found["keys"]["wow-x86"]["link"])
        self.assertEqual(vc.evaluate(found, NO_MFC, template(), initial(block()), "a" * 64)["reason"], "registry-shape")

    def test_only_hex_data_continues_a_line_like_wine(self):
        ancestor = block() + "[Software\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC] 1\n;note\\\n#link\n"
        self.assertEqual(scan(ancestor)["ancestor_links"], ["software\\microsoft\\visualstudio\\14.0\\vc"])
        target = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n"Other"=dword:0000000a\\\n#link\n', 1)
        self.assertTrue(scan(target)["keys"]["native-x86"]["link"])
        wrapped = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n"Q"=hex(b):01,00,00,00,\\\n  00,00,00,00\n', 1)
        flat = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n"Q"=hex(b):01,00,00,00,00,00,00,00\n', 1)
        self.assertEqual(vc.kept_hash(scan(wrapped)["keys"]["native-x86"]), vc.kept_hash(scan(flat)["keys"]["native-x86"]))

    def test_other_values_compare_the_same_after_wine_rewrites_their_case(self):
        upper = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n"Q"=hex(b):0A,00,00,00,00,00,00,00\n', 1)
        lower = upper.replace("0A,00", "0a,00")
        self.assertEqual(vc.kept_hash(scan(upper)["keys"]["native-x86"]), vc.kept_hash(scan(lower)["keys"]["native-x86"]))
        dword = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n"D"=dword:0000000A\n', 1)
        self.assertEqual(vc.kept_hash(scan(dword)["keys"]["native-x86"]),
                         vc.kept_hash(scan(dword.replace("0000000A", "0000000a"))["keys"]["native-x86"]))

    def test_a_link_line_after_any_value_line_is_never_missed(self):
        bad_hex = '"Other"=hex:01,1ff,02,\\\n#link\n'  # Wine stops reading the value and then reads #link.
        text = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n' + bad_hex, 1)
        found = scan(text)
        self.assertTrue(found["keys"]["native-x86"]["link"])
        self.assertEqual(vc.evaluate(found, NO_MFC, template(), initial(block()), "a" * 64)["reason"], "registry-shape")

    def test_binary_values_are_compared_by_their_bytes_and_written_forms_by_value(self):
        def kept(extra):
            return vc.kept_hash(scan(block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n' + extra, 1))
                                ["keys"]["native-x86"])
        self.assertNotEqual(kept('"B"=hex:01,02\n'), kept('"B"=hex:01,03\n'))
        self.assertEqual(kept('"D"=dword:0A\n'), kept('"D"=dword:0000000a\n'))
        self.assertEqual(kept('"Q"=hex(b):a,0,0,0,0,0,0,0\n'), kept('"Q"=hex(b):0a,00,00,00,00,00,00,00\n'))

    def test_a_joined_line_keeps_the_length_limit(self):
        half = "00," * 200_000
        with self.assertRaises(Invalid):
            scan(f"[{esc(vc.KEYS['native-x86'])}] 1\n" + '"B"=hex:' + half + "\\\n" + half + "00\n")

    def test_a_qword_beside_the_inherited_values_is_kept(self):
        qword = '"Other"=hex(b):01,00,00,00,00,00,00,00\n'
        self.assertEqual(vc.evaluate(scan(f"[{esc(vc.KEYS['native-x86'])}] 1\n" + qword), NO_MFC, Invalid("x"), None,
                                     None)["state"], "absent")
        text = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n' + qword, 1)
        decision = vc.evaluate(scan(text), NO_MFC, template(), initial(text), "a" * 64)
        self.assertEqual((decision["state"], decision["keys"]["native-x86"]["delete_key"]), ("release", False))

    def test_resume_checks_vc_registrations_too(self):
        original = vc.evaluate(scan(block()), NO_MFC, template(), initial(block()), "a" * 64)["keys"]
        root = "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\"
        added = block() + f'[{root}{{A}}] 1\n"DisplayName"="Microsoft Visual C++ 2015-2019 Redistributable (x86) - 14.24"\n'
        self.assertEqual(vc.resume(scan(added), NO_MFC, original)["reason"], "vc-registered-without-mfc140")

    def test_verify_looks_at_the_whole_original_plan(self):
        text = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n"Other"="x"\n', 1)
        original = vc.evaluate(scan(text), NO_MFC, template(), initial(text), "a" * 64)["keys"]
        parents = ("[Software\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes] 1\n"
                   "[Software\\\\Wow6432Node\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes] 1\n")
        self.assertEqual(vc.verify(original, scan(parents)), "removed-too-much")  # The kept key handled earlier is gone.

    def test_a_read_error_before_any_decision_does_not_hide_an_unfinished_release(self):
        keys = {"native-x86": {"values": {"Version": "a" * 64}, "delete_key": True, "kept": "b" * 64}}
        releasing = {"install_id": "depinstall-" + "1" * 32, "inherited_vc_record": {"state": "releasing", "keys": keys}}
        unreadable = {"install_id": "depinstall-" + "2" * 32,
                      "inherited_vc_record": vc.failed("registry-unreadable:OSError")}
        self.assertIs(vc.unfinished([releasing, unreadable]), releasing)


class RestoreTests(unittest.TestCase):
    """Design 12: write back the values the template had before DroidDeck appended."""

    def plan(self):
        tmpl = template(archive={ident: dict(WINE_ORIGINAL) for ident in ORIGINAL_KEYS})
        return vc.evaluate(scan(block()), NO_MFC, tmpl, initial(block()), "a" * 64)["keys"]

    def test_original_keys_are_written_back_and_droiddecks_own_keys_deleted(self):
        plan = self.plan()
        self.assertEqual(plan["wow-x86"]["restore"]["Version"], ["sz", "14.42.34433.0"])
        self.assertFalse(plan["wow-x86"]["delete_key"])
        self.assertEqual((plan["native-x86"]["restore"], plan["native-x86"]["delete_key"]), ({}, True))
        args = vc.command(plan)
        key = "HKLM\\" + vc.KEYS["wow-x86"]
        self.assertIn([vc.REG, "add", key, "/v", "Bld", "/t", "REG_DWORD", "/d", "34433", "/reg:64", "/f"],
                      [list(args[i:i + 11]) for i in range(len(args))])
        self.assertIn([vc.REG, "add", key, "/v", "Version", "/t", "REG_SZ", "/d", "14.42.34433.0", "/reg:64", "/f"],
                      [list(args[i:i + 11]) for i in range(len(args))])
        vc.validate_record({"state": "releasing", "values": 36, "keys": plan})

    def restored(self):
        return "\n".join(wine_original(ident) for ident in ORIGINAL_KEYS) + \
            "[Software\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes] 1\n" \
            "[Software\\\\Wow6432Node\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes] 1\n"

    def test_verify_wants_exactly_the_original_values_back(self):
        plan = self.plan()
        self.assertIsNone(vc.verify(plan, scan(self.restored())))
        self.assertEqual(vc.verify(plan, scan(self.restored().replace("14.42.34433.0", "v14.51.36247.00", 1))),
                         "values-remain")
        self.assertEqual(vc.verify(plan, scan(self.restored() + runtimes("native-x86"))), "values-remain")
        missing = self.restored().replace('"Minor"=dword:0000002a\n', "", 1)
        self.assertEqual(vc.verify(plan, scan(missing)), "values-remain")

    def test_resume_tells_written_back_from_still_droiddecks(self):
        plan = self.plan()
        half = self.restored().replace(wine_original("wow-x86"), runtimes("wow-x86"))
        decision = vc.resume(scan(half), NO_MFC, plan)
        self.assertEqual((decision["state"], sorted(decision["keys"])), ("release", ["wow-x86"]))
        self.assertEqual(decision["keys"]["wow-x86"]["restore"]["Version"], ["sz", "14.42.34433.0"])
        self.assertEqual(vc.resume(scan(self.restored()), NO_MFC, plan)["state"], "absent-after-release")
        other = self.restored().replace("14.42.34433.0", "14.40.1.0", 1)
        self.assertEqual(vc.resume(scan(other), NO_MFC, plan)["reason"], "investigation-required")


class FifthReviewTests(unittest.TestCase):
    """Codex final recheck of the restore change."""

    def test_escaped_or_non_ascii_key_names_are_not_in_wines_form(self):
        octal = block() + "[Software\\\\Microsoft\\\\VisualStudio\\\\14\\0560\\\\VC] 1\n#link\n"
        self.assertFalse(scan(octal)["canonical"])
        self.assertEqual(vc.evaluate(scan(octal), NO_MFC, template(), initial(block()), "a" * 64)["reason"], "registry-shape")
        folded = block().replace("VisualStudio\\\\14.0\\\\VC\\\\Runtimes\\\\x64", "Visual\\x17ftudio\\\\14.0\\\\VC\\\\Runtimes\\\\x64", 1)
        self.assertFalse(scan(folded)["canonical"])
        self.assertTrue(scan(block())["canonical"])

    def test_strings_compare_by_the_bytes_wine_keeps(self):
        def kept(extra):
            return vc.kept_hash(scan(block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n' + extra, 1))
                                ["keys"]["native-x86"])
        self.assertEqual(kept('"S"="A"\n'), kept('"S"=hex(1):41,00,00,00\n'))
        self.assertNotEqual(kept('"S"="A"\n'), kept('"S"=hex(1):41,00\n'))
        self.assertNotEqual(kept('"S"="A"\n'), kept('"S"=hex(1):41,00,00,00,00,00\n'))

    def test_a_character_outside_the_basic_plane_is_read(self):
        text = block().replace('"Rbld"=dword:00000000\n', '"Rbld"=dword:00000000\n"S"="\\xd83d\\xde00"\n', 1)
        entry = scan(text)["keys"]["native-x86"]
        self.assertEqual(len(entry["others"]), 1)

    def test_a_target_string_written_as_hex_never_equals_the_template(self):
        hexed = block().replace('"Version"="' + VERSION + '"',
                                '"Version"=hex(1):' + ",".join(f"{b:02x}" for b in VERSION.encode("utf-16-le")), 1)
        found = scan(hexed)
        self.assertEqual(found["keys"]["native-x86"]["values"]["Version"][0], "raw")
        self.assertEqual(vc.evaluate(found, NO_MFC, template(), initial(hexed), "a" * 64)["reason"], "values-differ")

    def test_an_escape_the_parser_does_not_read_in_a_target_value_is_not_unreadable(self):
        text = block().replace('"Version"="' + VERSION + '"', '"Version"="v14\\a"', 1)
        found = scan(text)
        self.assertEqual(found["keys"]["native-x86"]["values"]["Version"][0], "raw")
        self.assertEqual(vc.evaluate(found, NO_MFC, template(), initial(text), "a" * 64)["reason"], "values-differ")

    def test_an_empty_key_of_the_template_is_kept(self):
        tmpl = template(archive={"native-x86": {}})
        plan = vc.evaluate(scan(block()), NO_MFC, tmpl, initial(block()), "a" * 64)["keys"]
        self.assertEqual((plan["native-x86"]["restore"], plan["native-x86"]["delete_key"]), ({}, False))
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "system.reg"
            archive = (HEADER + "[" + esc(vc.KEYS["native-x86"]) + "] 1\n").encode()
            tail = ("\n" + block()).encode()
            path.write_bytes(archive + tail)
            found = vc.read_template(path, len(archive), hashlib.sha256(tail).hexdigest())
            self.assertEqual(found["archive"], {"native-x86": {}})

    def test_records_refuse_restore_with_key_deletion_and_unknown_reasons(self):
        bad = {"native-x86": {"values": {"Bld": "a" * 64}, "delete_key": True, "kept": "b" * 64,
                              "restore": {"Bld": ["dword", 1]}}}
        for record in ({"state": "releasing", "keys": bad},
                       {"state": "failed", "reason": "keys-in-archive", "retryable": False}):
            with self.assertRaises(Invalid):
                vc.validate_record(record)

    def test_a_finished_release_is_recognised_as_done(self):
        keys = {"native-x86": {"values": {"Version": "a" * 64}, "delete_key": True, "kept": "b" * 64, "restore": {}}}
        done = {"install_id": "depinstall-" + "1" * 32, "inherited_vc_record": {"state": "released", "keys": keys,
                                                                                 "wineserver_gone_before_read": True}}
        winver_only = {"install_id": "depinstall-" + "2" * 32, "inherited_vc_record": {"state": "not-evaluated"}}
        self.assertIs(vc.completed([done, winver_only]), done)
        self.assertIsNone(vc.completed([done, {"inherited_vc_record": vc.failed("wait-timeout")}]))


class RecordTests(unittest.TestCase):
    def test_unfinished_is_the_newest_evaluated_release_only(self):
        keys = {"native-x86": {"values": {"Version": "a" * 64}, "delete_key": True, "kept": "b" * 64}}
        releasing = {"install_id": "depinstall-" + "1" * 32, "inherited_vc_record": {"state": "releasing", "keys": keys}}
        winver_only = {"install_id": "depinstall-" + "2" * 32, "inherited_vc_record": {"state": "not-evaluated"}}
        done = {"install_id": "depinstall-" + "3" * 32, "inherited_vc_record": {"state": "released", "keys": keys}}
        self.assertIs(vc.unfinished([releasing, winver_only]), releasing)
        self.assertIsNone(vc.unfinished([releasing, done, winver_only]))
        stopped = {"inherited_vc_record": vc.failed("no-initial-fingerprint")}
        retry = {"inherited_vc_record": vc.failed("wait-timeout")}
        self.assertEqual(vc.final_stop([retry, stopped, winver_only]), "no-initial-fingerprint")
        self.assertIsNone(vc.final_stop([stopped, retry]))

    def test_record_shapes(self):
        vc.validate_record({"state": "not-evaluated"})
        vc.validate_record({**vc.failed("registry-unreadable:OSError"), "values": 6})
        vc.validate_record({"state": "released", "values": 36, "version": VERSION, "exit_code": 0, "resumed_from": None,
                            "keys": {"wow-arm64": {"values": {"Bld": "a" * 64}, "delete_key": True, "kept": "b" * 64, "restore": {}}},
                            "wineserver_observed": True, "wineserver_gone_before_read": True})
        for bad in ({"state": "released", "reason": "x"}, {"state": "failed"}, {"state": "absent", "secret": 1},
                    {"state": "released", "keys": {"elsewhere": {}}}, {"state": "releasing"}, {"state": "released"},
                    {"state": "failed", "reason": "wait-timeout"}, {"state": "failed", "reason": "wait-timeout", "retryable": False},
                    {"state": "absent", "retryable": True}, {"state": "not-evaluated", "values": 0},
                    {"state": "absent", "wineserver_observed": 1}, {"state": "absent", "exit_code": True},
                    {"state": "absent", "wineserver_observed": True}, {"state": "kept-vc-present", "exit_code": 0},
                    {"state": "releasing", "keys": {"native-x86": {"values": {"Bld": "a" * 64}, "delete_key": True,
                                                                  "kept": "b" * 64, "restore": {}}}, "exit_code": 0},
                    {"state": "releasing", "keys": {"native-x86": {"values": {"Bld": "a" * 64}, "delete_key": False,
                                                                  "kept": "b" * 64, "restore": {"Bld": ["sz", "a b"]}}}}):
            with self.assertRaises(Invalid):
                vc.validate_record(bad)
        with self.assertRaises(Invalid):
            vc.failed("not-a-known-reason")
        vc.validate_initial({"state": "none", "template_tail_sha256": None})
        with self.assertRaises(Invalid):
            vc.validate_initial({"state": "captured", "keys": {}, "template_tail_sha256": None})

    def test_capture_never_raises(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(vc.capture_initial(Path(root) / "missing", None)["state"], "unreadable")
            (Path(root) / "pfx").mkdir()
            (Path(root) / "pfx/system.reg").write_text(HEADER + block(("native-x86",)))
            found = vc.capture_initial(Path(root), "c" * 64)
            self.assertEqual((found["state"], set(found["keys"]), found["template_tail_sha256"]),
                             ("captured", {"native-x86"}, "c" * 64))

    def test_mfc140_kinds(self):
        with tempfile.TemporaryDirectory() as root:
            windows = Path(root) / "pfx/drive_c/windows"
            (windows / "syswow64").mkdir(parents=True)
            self.assertEqual(vc.mfc140(Path(root)), {"syswow64": "absent", "system32": "absent"})
            (windows / "syswow64/MFC140.dll").write_bytes(b"MZ" + b"\0" * 0x3e + b"Wine builtin DLL" + b"\0" * 48)
            self.assertEqual(vc.mfc140(Path(root))["syswow64"], "wine-builtin")
            (windows / "syswow64/MFC140.dll").write_bytes(b"MZ" + b"\0" * 0x7e)
            self.assertEqual(vc.mfc140(Path(root))["syswow64"], "native")


class FreshCopyTests(unittest.TestCase):
    """evaluate_fresh: a prefix the preparation Proton copied from its template in this launch."""

    def template_file(self, archive, tail):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        path = Path(root.name) / "system.reg"
        head = (HEADER + archive).encode()
        path.write_bytes(head + tail.encode())
        size, sha = len(head), hashlib.sha256(head).hexdigest()
        original = vc.read_template_original(path, size, sha)
        found = vc.read_template(path, size, hashlib.sha256(tail.encode()).hexdigest()) if tail else None
        return found, original

    ARCHIVE = "".join(wine_original(ident) for ident in ORIGINAL_KEYS)
    TAIL = "\n" + block()

    def test_the_template_block_then_droiddecks_is_released(self):
        found, original = self.template_file(self.ARCHIVE, self.TAIL)
        decision = vc.evaluate_fresh(scan(self.ARCHIVE + self.TAIL), NO_MFC, found, original)
        self.assertEqual(decision["state"], "release", decision)
        plan = decision["keys"]
        self.assertEqual(set(plan), set(vc.KEYS))
        for ident in ORIGINAL_KEYS:
            self.assertEqual({name: tuple(value) for name, value in plan[ident]["restore"].items()}, WINE_ORIGINAL)
            self.assertFalse(plan[ident]["delete_key"])
        for ident in set(vc.KEYS) - set(ORIGINAL_KEYS):
            self.assertEqual((plan[ident]["restore"], plan[ident]["delete_key"]), ({}, True))
        # Wine writes each key once after reg.exe: the template's own values, the two added keys gone.
        self.assertIsNone(vc.verify(plan, scan(self.ARCHIVE)))
        self.assertEqual(vc.verify(plan, scan(self.ARCHIVE + self.TAIL)), "values-remain")
        self.assertIn("cmd.exe", vc.command(plan))

    def test_nothing_appended_keeps_the_template_values(self):
        found, original = self.template_file(self.ARCHIVE, "")
        self.assertIsNone(found)
        self.assertEqual(vc.evaluate_fresh(scan(self.ARCHIVE), NO_MFC, None, original)["state"], "template-original")

    def test_an_appended_part_without_these_keys_keeps_the_template_values(self):
        tail = "\n[Software\\\\Valve\\\\Steam] 1795176401\n\"Redist\"=dword:00000001\n"
        with self.assertRaises(Invalid):
            self.template_file(self.ARCHIVE, tail)
        _, original = self.template_file(self.ARCHIVE, "")
        decision = vc.evaluate_fresh(scan(self.ARCHIVE + tail), NO_MFC, Invalid("template versions differ"), original)
        self.assertEqual(decision["state"], "template-original")
        decision = vc.evaluate_fresh(scan(self.ARCHIVE + self.TAIL), NO_MFC, Invalid("template versions differ"), original)
        self.assertEqual((decision["state"], decision["reason"]), ("failed", "template-mismatch"))

    def test_absent_and_mfc140(self):
        found, original = self.template_file(self.ARCHIVE, self.TAIL)
        self.assertEqual(vc.evaluate_fresh(scan("[Software\\\\Wine] 1\n"), NO_MFC, found, original)["state"], "absent")
        mfc = {"syswow64": "present", "system32": "absent"}
        self.assertEqual(vc.evaluate_fresh(scan(self.ARCHIVE + self.TAIL), mfc, found, original)["state"],
                         "kept-vc-present")

    def test_anything_but_the_copy_stops(self):
        found, original = self.template_file(self.ARCHIVE, self.TAIL)
        cases = {
            "values-differ": self.ARCHIVE + "\n" + block(version="v14.51.0.00"),
            "registry-shape": self.ARCHIVE + self.TAIL + runtimes("wow-x86"),
        }
        for reason, text in cases.items():
            with self.subTest(reason=reason):
                self.assertEqual(vc.evaluate_fresh(scan(text), NO_MFC, found, original),
                                 {"state": "failed", "reason": reason, "retryable": False, "values": 36})
        decision = vc.evaluate_fresh(scan(self.ARCHIVE + self.TAIL), NO_MFC, Invalid("template tail changed"), original)
        self.assertEqual((decision["state"], decision["reason"]), ("failed", "template-mismatch"))
        decision = vc.evaluate_fresh(scan(self.ARCHIVE + self.TAIL), NO_MFC, found, OSError("gone"))
        self.assertEqual(decision["reason"], "template-unreadable:OSError")
        uninstall = ("[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\x] 1\n"
                     '"DisplayName"="Microsoft Visual C++ 2015-2022 Redistributable (x86)"\n')
        self.assertEqual(vc.evaluate_fresh(scan(self.ARCHIVE + self.TAIL + uninstall), NO_MFC, found, original)["reason"],
                         "vc-registered-without-mfc140")


if __name__ == "__main__":
    unittest.main()
