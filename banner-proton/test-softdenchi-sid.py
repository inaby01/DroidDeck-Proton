#!/usr/bin/env python3
"""Tests for softdenchi_sid.py and where proton calls it; no Wine required.

Pass a distribution folder to test the shipped files instead of the checkout."""

import ast
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).resolve().parent.parent
DIST = Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else SOURCE
sys.dont_write_bytecode = True
sys.path.insert(0, str(DIST))
import softdenchi_sid
from softdenchi_sid import (
    MARKER,
    SID_FILE,
    Stop,
    before_prefix_write,
    before_session,
    parse_sid,
)

MACHINE = "0123456789abcdef"
WITHOUT = {"DDNATV_ROOT": "/data/runtime"}
UNDER = {}
SID = "S-1-5-21-19088743-2309737967-10000-1000"


def tree(root):
    """Every path, type and content under root, to show nothing changed."""
    result = {}
    for directory, folders, files in os.walk(root):
        for name in folders + files:
            path = Path(directory) / name
            if path.is_symlink():
                result[str(path)] = ("link", os.readlink(path))
            elif path.is_dir():
                result[str(path)] = ("dir",)
            elif path.is_fifo():
                result[str(path)] = ("fifo",)
            else:
                result[str(path)] = ("file", path.read_bytes())
    return result


class ParseTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(parse_sid(SID.encode()), SID)
        self.assertEqual(parse_sid((SID + "\n").encode()), SID)
        self.assertEqual(parse_sid(b"S-1-5-21-0-4294967295-0-1000"), "S-1-5-21-0-4294967295-0-1000")

    def test_invalid(self):
        for text in (b"", b"hello", b"S-1-5-21-1-2-1000", b"S-1-5-21-1-2-3-500", b"S-1-5-21-1-4294967296-3-1000",
                     b"S-1-5-21-01-2-3-1000", b"S-1-5-21-+1-2-3-1000", b"S-1-5-21-1-2-3-1000\r\n",
                     b"S-1-5-21-1-2-3-1000\n\n", b"S-1-5-21-1-2-3-1000\0", b" S-1-5-21-1-2-3-1000",
                     b"S-1-5-21-1-2-3-1000 ", b"S-1-5-21-\xd9\xa1-2-3-1000", b"S-1-5-21-12345678901-2-3-1000"):
            with self.subTest(text=text):
                self.assertIsNone(parse_sid(text))


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pfx = self.root / "compatdata" / "pfx"
        self.machine_id = self.root / "machine-id"
        self.machine_id.write_text(MACHINE + "fedcba9876543210\n")

    def existing(self):
        self.pfx.mkdir(parents=True)
        (self.pfx / "system.reg").write_text("WINE REGISTRY Version 2\n")

    def before(self, env, verb="run"):
        return before_session(str(self.pfx) + "/", env, verb, str(self.machine_id))

    def after(self, env, verb="run"):
        return before_prefix_write(str(self.pfx) + "/", env, verb)

    def stops(self, env, verb="run"):
        before = tree(self.root)
        with self.assertRaises(Stop) as raised:
            self.before(env, verb)
        self.assertEqual(tree(self.root), before, "a stopped launch changed something")
        return str(raised.exception)


class BeforeSessionTests(Fixture):
    def stop_with_entry(self, name, make):
        path = self.pfx / name
        make(path)
        try:
            return self.stops(WITHOUT)
        finally:
            if path.is_dir() and not path.is_symlink():
                path.rmdir()
            else:
                path.unlink(missing_ok=True)

    def test_under_proot_nothing_is_checked_or_changed(self):
        before = tree(self.root)
        self.assertIsNone(self.before(UNDER))
        self.existing()
        snapshot = tree(self.root)
        self.assertIsNone(self.before(UNDER))
        self.assertEqual(tree(self.root), snapshot)
        self.assertNotEqual(before, snapshot)

    def test_existing_prefix_without_value_or_marker_stops(self):
        self.existing()
        reason = self.stops(WITHOUT)
        self.assertIn("SID would change", reason)
        self.assertIn("status.sh", reason)
        self.assertIn("Do not reset or redo", reason)
        self.assertNotIn("recovery.sh", reason)

    def test_build_environment_profile_list_only_still_stops(self):
        self.existing()
        (self.pfx / "system.reg").write_text(
            "WINE REGISTRY Version 2\n[Software\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\ProfileList"
            "\\\\S-1-5-21-0-0-0-1000]\n")
        self.stops(WITHOUT)

    def test_every_wine_verb_stops_the_same(self):
        self.existing()
        for verb in sorted(softdenchi_sid.WINE_VERBS):
            with self.subTest(verb=verb):
                self.stops(WITHOUT, verb)

    def test_verbs_that_do_not_start_wine_are_left_alone(self):
        self.existing()
        for verb in ("destroyprefix", "", "unknown"):
            with self.subTest(verb=verb):
                self.assertIsNone(self.before(WITHOUT, verb))

    def test_valid_value_runs(self):
        self.existing()
        (self.pfx / SID_FILE).write_text(SID + "\n")
        self.assertIsNone(self.before(WITHOUT))

    def test_invalid_value_stops(self):
        self.existing()
        for make in (lambda p: p.write_text("hello"), lambda p: p.mkdir(), lambda p: os.mkfifo(p),
                     lambda p: p.symlink_to(self.machine_id), lambda p: p.write_text(SID + "0" * 60)):
            with self.subTest(make=make):
                reason = self.stop_with_entry(SID_FILE, make)
                self.assertIn("Keep this prefix", reason)
                self.assertIn("status.sh", reason)
                self.assertIn("Do not reset or redo", reason)
                self.assertNotIn("recovery.sh", reason)

    def test_hard_linked_value_stops(self):
        self.existing()
        (self.pfx / SID_FILE).write_text(SID)
        os.link(self.pfx / SID_FILE, self.root / "other")
        self.stops(WITHOUT)

    def test_new_prefix_gets_the_marker(self):
        self.assertEqual(self.before(WITHOUT), "marked")
        self.assertEqual((self.pfx / MARKER).read_text(), MACHINE + "\n")
        self.assertEqual(sorted(os.listdir(self.pfx)), [MARKER])
        # Wine then creates system.reg; the next launch without proot runs.
        (self.pfx / "system.reg").write_text("WINE REGISTRY Version 2\n")
        self.assertIsNone(self.before(WITHOUT))

    def test_marker_stays_when_creation_stops_midway(self):
        self.before(WITHOUT)
        self.assertEqual(self.before(WITHOUT), "marked")
        self.assertTrue((self.pfx / MARKER).is_file())

    def test_marker_for_another_machine_id_stops(self):
        self.before(WITHOUT)
        (self.pfx / "system.reg").write_text("x")
        self.machine_id.write_text("fedcba9876543210" + "0" * 16)
        reason = self.stops(WITHOUT)
        self.assertIn("does not match /etc/machine-id", reason)
        self.assertIn("recovery.sh option 4", reason)

    def test_unreadable_or_odd_marker_stops(self):
        self.existing()
        for make in (lambda p: p.write_text("not hex\n"), lambda p: p.write_text(MACHINE), lambda p: p.mkdir(),
                     lambda p: p.symlink_to(self.machine_id)):
            with self.subTest(make=make):
                reason = self.stop_with_entry(MARKER, make)
                self.assertIn("status.sh", reason)
                self.assertNotIn("recovery.sh", reason)

    def test_unreadable_machine_id_stops(self):
        self.before(WITHOUT)
        (self.pfx / "system.reg").write_text("x")
        for content in (None, "0123", "0123456789abcdeg" + "0" * 16):
            with self.subTest(content=content):
                if content is None:
                    self.machine_id.unlink()
                else:
                    self.machine_id.write_text(content)
                reason = self.stops(WITHOUT)
                self.assertIn("machine-id is unavailable or invalid", reason)
                self.assertIn("recovery.sh option 4", reason)

    def test_new_prefix_with_unreadable_machine_id_stops_unless_value(self):
        self.machine_id.write_text("short")
        self.stops(WITHOUT)
        self.pfx.mkdir(parents=True)
        (self.pfx / SID_FILE).write_text(SID)
        self.assertIsNone(self.before(WITHOUT))
        self.assertFalse((self.pfx / MARKER).exists())

    def test_marker_that_cannot_be_put_stops(self):
        self.pfx.mkdir(parents=True)
        (self.pfx / MARKER).mkdir()
        self.assertIn("cannot put", self.stops(WITHOUT))
        (self.pfx / MARKER).rmdir()
        (self.pfx / MARKER).symlink_to(self.machine_id)
        self.stops(WITHOUT)
        self.assertEqual(self.machine_id.read_text(), MACHINE + "fedcba9876543210\n")

    @unittest.skipIf(os.geteuid() == 0, "root writes into a read-only folder")
    def test_read_only_prefix_stops(self):
        self.pfx.mkdir(parents=True)
        self.pfx.chmod(0o500)
        self.addCleanup(self.pfx.chmod, 0o700)
        self.stops(WITHOUT)


class BeforePrefixWriteTests(Fixture):
    def marked(self):
        self.before(WITHOUT)
        (self.pfx / "system.reg").write_text("x")

    def test_launch_under_proot_removes_the_marker_then_without_proot_stops(self):
        self.marked()
        self.assertEqual(self.after(UNDER), "removed")
        self.assertFalse((self.pfx / MARKER).exists())
        self.stops(WITHOUT)

    def test_without_proot_the_marker_stays(self):
        self.marked()
        self.assertIsNone(self.after(WITHOUT))
        self.assertTrue((self.pfx / MARKER).exists())

    def test_verbs_that_do_not_start_wine_keep_the_marker(self):
        self.marked()
        for verb in ("destroyprefix", ""):
            self.assertIsNone(self.after(UNDER, verb))
        self.assertTrue((self.pfx / MARKER).exists())

    def test_no_marker_or_no_prefix(self):
        self.assertIsNone(self.after(UNDER))
        self.existing()
        self.assertIsNone(self.after(UNDER))

    def test_marker_that_cannot_be_removed_stops_unless_value(self):
        self.existing()
        (self.pfx / MARKER).mkdir()
        with self.assertRaises(Stop):
            self.after(UNDER)
        self.assertTrue((self.pfx / MARKER).is_dir())
        (self.pfx / SID_FILE).write_text(SID)
        self.assertIsNone(self.after(UNDER))

    def test_link_at_the_marker_name_is_not_followed(self):
        self.existing()
        (self.pfx / MARKER).symlink_to(self.machine_id)
        with self.assertRaises(Stop):
            self.after(UNDER)
        self.assertTrue(self.machine_id.exists())


class ProtonCallTests(unittest.TestCase):
    """proton checks before init_session and removes the marker right before the first write."""

    def setUp(self):
        self.tree = ast.parse((DIST / "proton").read_text())

    def calls(self, nodes):
        found = []
        for node in nodes:
            for item in ast.walk(node):
                if isinstance(item, ast.Call):
                    found.append((item.lineno, item.col_offset, ast.unparse(item)))
        # In source order: ast.walk is breadth first.
        return [text for _, _, text in sorted(found)]

    def test_stop_logs_one_separator_and_keeps_the_reason(self):
        step = next(n for n in self.tree.body if isinstance(n, ast.FunctionDef) and n.name == "softdenchi_sid_step")
        log, prep = mock.Mock(), mock.Mock()
        scope = {"sys": sys, "softdenchi_sid": softdenchi_sid, "g_compatdata": mock.Mock(),
                 "g_session": mock.Mock(), "log": log}
        exec(compile(ast.Module(body=[step], type_ignores=[]), "proton", "exec"), scope)  # noqa: S102
        for reason in ("stop", "stop."):
            with mock.patch.object(softdenchi_sid, "before_session", side_effect=Stop(reason)), \
                    self.assertRaises(SystemExit) as caught:
                scope["softdenchi_sid_step"]("before-session", prep)
            self.assertEqual(caught.exception.code, 1)
            log.assert_called_once_with("SoftDenchi user SID: stop; not starting Wine")
            prep.fail.assert_called_once_with("SoftDenchi user SID: " + reason)
            log.reset_mock()
            prep.reset_mock()

    def test_main_order(self):
        main = next(node for node in self.tree.body if isinstance(node, ast.If) and "__main__" in ast.unparse(node.test))
        calls = self.calls(main.body)
        check = calls.index("softdenchi_sid_step('before-session', softdenchi_prep_launch)")
        self.assertLess(check, calls.index("g_session.init_session(sys.argv[1] != 'runinprefix')"))
        write = calls.index("softdenchi_sid_step('before-prefix-write')")
        self.assertGreater(write, calls.index("g_session.init_session(sys.argv[1] != 'runinprefix')"))
        self.assertLess(write, calls.index("protonfixes.setup(g_session.env, 'PATH', ld_path_var, prepend_to_env_str)"))

    def test_setup_prefix_is_preceded_by_the_removal(self):
        session = next(node for node in self.tree.body if isinstance(node, ast.ClassDef) and node.name == "Session")
        method = next(node for node in session.body if isinstance(node, ast.FunctionDef) and node.name == "init_session")
        calls = self.calls([method])
        self.assertEqual(calls.count("g_compatdata.setup_prefix()"), 1)
        self.assertLess(calls.index("softdenchi_sid_step('before-prefix-write')"), calls.index("g_compatdata.setup_prefix()"))


if __name__ == "__main__":
    unittest.main()
