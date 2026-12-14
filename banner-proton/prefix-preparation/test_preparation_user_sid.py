#!/usr/bin/env python3
"""The user SID a prefix keeps (design: app update 7): computing it, writing it once, reading it."""

import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

runpy.run_path(str(Path(__file__).with_name("prepare_game.py")))
import preparation_user_sid as user_sid
from preparation_common import Invalid

MACHINE = "0123456789abcdef"
# What the wineserver built with patches/softdenchi-user-sid.patch returned for this machine-id and
# uid 10000 (wine whoami /user, implementation 2 notes).
WINESERVER_SID = "S-1-5-21-19088743-2309737967-10000-1000"
OTHER = "S-1-5-21-111-4294967295-0-1000"


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.pfx = self.root / "compatdata/42/pfx"
        self.pfx.mkdir(parents=True)
        self.machine_id = self.root / "machine-id"
        self.machine_id.write_text(MACHINE + "fedcba9876543210\n")
        self.uid = patch.object(os, "getuid", return_value=10000) if os.getuid() == 0 else None

    def as_user(self):
        """Run as uid 10000 whatever uid the test has: files this test made show as that user's (the
        container drops CAP_CHOWN, so root cannot give them away)."""
        from contextlib import ExitStack

        from preparation_common import _KERNEL_FSTAT, _adjusted
        real = (os.geteuid(), os.getegid())
        stack = ExitStack()
        stack.enter_context(patch.object(os, "getuid", return_value=10000))
        stack.enter_context(patch.object(os, "geteuid", return_value=10000))
        if real[0] != 10000:
            stack.enter_context(patch.object(os, "fstat", lambda fd: _adjusted(_KERNEL_FSTAT(fd), real, (10000, 10000))))
        return stack

    def identity(self):
        info = self.pfx.stat()
        return {"device": info.st_dev, "inode": info.st_ino}

    def listing(self):
        return sorted(os.listdir(self.pfx))


class ComputeTests(Fixture):
    def test_the_wineserver_value(self):
        self.assertEqual(user_sid.sid_from(MACHINE, 10000), WINESERVER_SID)
        self.assertEqual(user_sid.sid_from("FFFFFFFF00000000", 0), "S-1-5-21-4294967295-0-0-1000")
        for machine, uid in (("0123", 1), (MACHINE, -1), (MACHINE, 2**32), ("0123456789abcdeg", 1), (MACHINE, "1")):
            with self.subTest(machine=machine, uid=uid), self.assertRaises(Invalid):
                user_sid.sid_from(machine, uid)

    def test_machine_id_prefix(self):
        self.assertEqual(user_sid.machine_prefix(self.machine_id), MACHINE)
        for content in (b"", b"0123", b"0123456789abcdeg0000", b"\xff" * 20, b" 123456789abcdef0"):
            with self.subTest(content=content):
                self.machine_id.write_bytes(content)
                self.assertIsNone(user_sid.machine_prefix(self.machine_id))
        self.assertIsNone(user_sid.machine_prefix(self.root / "missing"))
        self.machine_id.write_text("0123456789ABCDEF")
        self.assertEqual(user_sid.machine_prefix(self.machine_id), "0123456789ABCDEF")

    def test_current_sid_only_under_proot_as_an_ordinary_user(self):
        with patch.object(os, "getuid", return_value=10000):
            self.assertEqual(user_sid.current_sid({}, self.machine_id), (WINESERVER_SID, None))
            self.assertEqual(user_sid.current_sid({"DDNATV_ROOT": "/r"}, self.machine_id), (None, "without-proot"))
            self.assertEqual(user_sid.current_sid({}, self.root / "missing"), (None, "machine-id-unreadable"))
        with patch.object(os, "getuid", return_value=0):
            self.assertEqual(user_sid.current_sid({}, self.machine_id), (None, "root-user"))


class ViewTests(Fixture):
    def view(self, environment=None):
        with self.as_user():
            return user_sid.prefix_view(self.pfx, environment or {}, self.machine_id)

    def put(self, name, text):
        (self.pfx / name).write_text(text)

    def test_value_and_marker(self):
        self.assertEqual(self.view(), {"value": "absent", "comparison": None, "marker": "absent", "current": "computed"})
        self.put(user_sid.SID_FILE, WINESERVER_SID + "\n")
        self.put(user_sid.MARKER, MACHINE + "\n")
        self.assertEqual(self.view(), {"value": "valid", "comparison": "same", "marker": "current", "current": "computed"})
        self.assertEqual(self.view({"DDNATV_ROOT": "/r"})["comparison"], "uncomputable")
        self.put(user_sid.SID_FILE, OTHER + "\n")
        self.put(user_sid.MARKER, "fedcba9876543210\n")
        self.assertEqual(self.view()["comparison"], "different")
        self.assertEqual(self.view()["marker"], "other")
        self.put(user_sid.SID_FILE, "hello")
        self.assertEqual(self.view()["value"], "invalid")

    def test_no_prefix(self):
        self.pfx.rmdir()
        self.assertEqual(self.view()["value"], "no-prefix")
        self.pfx.symlink_to(self.root)
        self.assertEqual(self.view()["value"], "unreadable")

    def test_nothing_is_written(self):
        before = self.listing()
        self.view()
        self.assertEqual(self.listing(), before)


if __name__ == "__main__":
    unittest.main()
