#!/usr/bin/env python3
"""The user SID a prefix keeps (design: app update 7): computing it, writing it from the marker, reading it."""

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
        self.assertEqual(self.view(), {"value": "absent", "comparison": None, "marker": "absent", "from_marker": False,
                                       "current": "computed"})
        self.put(user_sid.SID_FILE, WINESERVER_SID + "\n")
        self.put(user_sid.MARKER, MACHINE + "\n")
        self.assertEqual(self.view(), {"value": "valid", "comparison": "same", "marker": "current", "from_marker": True,
                                       "current": "computed"})
        self.assertEqual(self.view({"DDNATV_ROOT": "/r"})["comparison"], "uncomputable")
        self.put(user_sid.SID_FILE, OTHER + "\n")
        self.put(user_sid.MARKER, "fedcba9876543210\n")
        self.assertEqual(self.view()["comparison"], "different")
        self.assertEqual(self.view()["marker"], "other")
        self.assertTrue(self.view()["from_marker"])  # Made for another machine-id: still says which.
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


@unittest.skipUnless(os.uname().sysname == "Linux", "renameat2 is Linux only")
class KeepTests(Fixture):
    """Writing the value from the marker (2.0.5)."""

    SID = "S-1-5-21-19088743-2309737967-0-1000"  # MACHINE and uid 0, whatever uid runs the test.

    def mark(self, data=b"0123456789abcdef\n"):
        (self.pfx / user_sid.MARKER).write_bytes(data)

    def keep(self):
        return user_sid.keep_from_marker(self.pfx)

    def test_the_value_of_the_marker_is_written_once(self):
        self.mark()
        marker = (self.pfx / user_sid.MARKER).read_bytes()
        self.assertEqual(self.keep(), "written")
        path = self.pfx / user_sid.SID_FILE
        self.assertEqual(path.read_text(), self.SID + "\n")
        info = path.lstat()
        self.assertEqual((info.st_mode & 0o777, info.st_nlink, info.st_uid), (0o600, 1, os.getuid()))
        self.assertEqual((self.pfx / user_sid.MARKER).read_bytes(), marker)
        self.assertEqual(self.listing(), [user_sid.MARKER, user_sid.SID_FILE])
        self.assertEqual(self.keep(), "present")
        self.assertEqual(path.lstat().st_ino, info.st_ino)

    def test_the_current_machine_id_is_not_used(self):
        self.mark(b"FEDCBA9876543210\n")
        with patch.object(user_sid, "MACHINE_ID", self.root / "missing"):
            self.assertEqual(self.keep(), "written")
        self.assertEqual((self.pfx / user_sid.SID_FILE).read_text(), "S-1-5-21-4275878552-1985229328-0-1000\n")

    def test_the_prefix_step_accepts_what_was_written(self):
        # The same rule the wineserver patch has, as the preparation Proton reads the file before Wine starts.
        self.mark()
        self.keep()
        self.assertEqual(user_sid.parse_sid((self.pfx / user_sid.SID_FILE).read_bytes()), self.SID)

    def test_a_marker_in_any_other_form_writes_nothing(self):
        for data in (b"", MACHINE.encode(), (MACHINE + "\n\n").encode(), b"0123456789abcdeg\n", b"\xff" * 16 + b"\n",
                     (MACHINE + "0\n").encode()):
            with self.subTest(data=data):
                self.mark(data)
                with self.assertRaisesRegex(Invalid, "no readable marker"):
                    self.keep()
                self.assertEqual(self.listing(), [user_sid.MARKER])
        (self.pfx / user_sid.MARKER).unlink()
        with self.assertRaisesRegex(Invalid, "no readable marker"):
            self.keep()
        (self.root / "elsewhere").write_text(MACHINE + "\n")
        (self.pfx / user_sid.MARKER).symlink_to(self.root / "elsewhere")
        with self.assertRaisesRegex(Invalid, "no readable marker"):
            self.keep()

    def test_what_is_at_the_name_is_never_replaced(self):
        self.mark()
        path = self.pfx / user_sid.SID_FILE
        path.write_text(OTHER + "\n")
        with self.assertRaisesRegex(Invalid, "different user SID"):
            self.keep()
        self.assertEqual(path.read_text(), OTHER + "\n")
        path.write_text("hello")
        with self.assertRaisesRegex(Invalid, "something other"):
            self.keep()
        self.assertEqual(path.read_text(), "hello")

    def test_a_file_that_appears_meanwhile_stays_and_no_temporary_is_left(self):
        self.mark()
        path = self.pfx / user_sid.SID_FILE
        real = user_sid.read_value

        def appearing(directory_fd):
            found = real(directory_fd)
            if not path.exists():
                path.write_text(OTHER + "\n")
            return found
        with patch.object(user_sid, "read_value", appearing), self.assertRaises(FileExistsError):
            self.keep()
        self.assertEqual(path.read_text(), OTHER + "\n")
        self.assertEqual(self.listing(), [user_sid.MARKER, user_sid.SID_FILE])

    def test_a_failure_after_the_value_was_placed_leaves_it_for_the_next_run(self):
        self.mark()
        with patch.object(user_sid.os, "fsync", side_effect=[None, OSError(5, "I/O error")]), self.assertRaises(OSError):
            self.keep()
        self.assertEqual((self.pfx / user_sid.SID_FILE).read_text(), self.SID + "\n")
        self.assertEqual(self.listing(), [user_sid.MARKER, user_sid.SID_FILE])
        self.assertEqual(self.keep(), "present")

    def test_a_temporary_file_of_another_run_stays(self):
        self.mark()
        left = self.pfx / (user_sid.TEMPORARY + "0" * 16)
        left.write_text("left")
        with patch.object(user_sid.secrets, "token_hex", return_value="0" * 16), self.assertRaises(FileExistsError):
            self.keep()
        self.assertEqual(left.read_text(), "left")
        self.assertFalse((self.pfx / user_sid.SID_FILE).exists())

    def test_a_link_for_the_prefix_is_not_followed(self):
        self.mark()
        link = self.root / "link"
        link.symlink_to(self.pfx)
        with self.assertRaises((OSError, Invalid)):
            user_sid.keep_from_marker(link)
        self.assertEqual(self.listing(), [user_sid.MARKER])

    def test_only_without_proot_as_root(self):
        for uid, environment, expected in ((0, {"DDNATV_ROOT": "/r"}, True), (10000, {"DDNATV_ROOT": "/r"}, False),
                                           (0, {}, False), (10000, {}, False)):
            with self.subTest(uid=uid, environment=environment), patch.object(os, "getuid", return_value=uid):
                self.assertEqual(user_sid.runs_as_marked(environment), expected)


if __name__ == "__main__":
    unittest.main()
