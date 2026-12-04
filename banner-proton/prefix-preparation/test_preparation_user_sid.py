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
            with patch.object(user_sid, "MACHINE_ID", self.machine_id):
                self.assertEqual(user_sid.required_sid({}), WINESERVER_SID)
        with patch.object(os, "getuid", return_value=0):
            self.assertEqual(user_sid.current_sid({}, self.machine_id), (None, "root-user"))
            with self.assertRaises(Invalid):
                user_sid.required_sid({}, self.machine_id)


class WriteTests(Fixture):
    def write(self, sid=WINESERVER_SID, identity=None):
        if self.uid is None:
            return user_sid.write_value(self.pfx, sid, identity)
        with patch.object(os, "getuid", return_value=os.geteuid()):
            return user_sid.write_value(self.pfx, sid, identity)

    def test_written_once_then_present(self):
        self.assertEqual(self.write(identity=self.identity()), "written")
        path = self.pfx / user_sid.SID_FILE
        self.assertEqual(path.read_bytes(), (WINESERVER_SID + "\n").encode())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.listing(), [user_sid.SID_FILE])
        self.assertEqual(self.write(), "present")
        self.assertEqual(self.listing(), [user_sid.SID_FILE])

    def test_a_different_value_or_an_odd_name_stops_and_changes_nothing(self):
        target = self.root / "target"
        target.write_text(WINESERVER_SID)
        makers = {"different": lambda p: p.write_text(OTHER + "\n"), "text": lambda p: p.write_text("hello"),
                  "link": lambda p: p.symlink_to(target), "dir": lambda p: p.mkdir(), "fifo": lambda p: os.mkfifo(p),
                  "hardlink": lambda p: os.link(target, p)}
        for name, make in makers.items():
            with self.subTest(name=name):
                path = self.pfx / user_sid.SID_FILE
                make(path)
                before = self.listing()
                with self.assertRaises(Invalid):
                    self.write()
                self.assertEqual(self.listing(), before)
                self.assertEqual(target.read_text(), WINESERVER_SID)
                if path.is_dir() and not path.is_symlink():
                    path.rmdir()
                else:
                    path.unlink()

    def test_a_leftover_temporary_file_neither_helps_nor_hinders(self):
        leftover = self.pfx / (user_sid.TEMPORARY + "0123456789abcdef")
        leftover.write_text(OTHER + "\n")
        self.assertEqual(self.write(), "written")
        self.assertEqual(leftover.read_text(), OTHER + "\n")
        self.assertEqual((self.pfx / user_sid.SID_FILE).read_text(), WINESERVER_SID + "\n")

    def test_another_folder_at_the_path_stops(self):
        identity = self.identity()
        self.pfx.rename(self.root / "old")
        self.pfx.mkdir()
        with self.assertRaises(Invalid):
            self.write(identity=identity)
        self.assertEqual(self.listing(), [])
        self.pfx.rmdir()
        self.pfx.symlink_to(self.root / "old")
        with self.assertRaises(Invalid):
            self.write()
        self.assertEqual(os.listdir(self.root / "old"), [])

    def test_a_value_written_meanwhile(self):
        def race(value):
            def rename(*arguments):
                (self.pfx / user_sid.SID_FILE).write_text(value + "\n")
                return __import__("preparation_publication")._rename_function()(*arguments)
            return rename
        self.assertEqual(user_sid.write_value(self.pfx, WINESERVER_SID, rename=race(WINESERVER_SID)), "present")
        self.assertEqual(self.listing(), [user_sid.SID_FILE])
        (self.pfx / user_sid.SID_FILE).unlink()
        with self.assertRaises(Invalid):
            user_sid.write_value(self.pfx, WINESERVER_SID, rename=race(OTHER))
        self.assertEqual(self.listing(), [user_sid.SID_FILE])
        self.assertEqual((self.pfx / user_sid.SID_FILE).read_text(), OTHER + "\n")

    def test_a_failed_publication_leaves_nothing(self):
        def refused(*arguments):
            raise OSError(18, "cross-device")
        with self.assertRaises(OSError):
            user_sid.write_value(self.pfx, WINESERVER_SID, rename=refused)
        self.assertEqual(self.listing(), [])

    def test_invalid_values_are_never_written(self):
        for value in ("S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1000\n", "S-1-5-21-01-2-3-1000", "S-1-5-21-1-2-4294967296-1000"):
            with self.subTest(value=value), self.assertRaises(Invalid):
                user_sid.write_value(self.pfx, value)
        self.assertEqual(self.listing(), [])

    def test_a_file_of_another_user_is_not_valid(self):
        (self.pfx / user_sid.SID_FILE).write_text(WINESERVER_SID + "\n")
        descriptor = os.open(self.pfx, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        with patch.object(os, "getuid", return_value=os.geteuid() + 1):
            self.assertEqual(user_sid.read_value(descriptor), ("invalid", None))
        with patch.object(os, "getuid", return_value=os.geteuid()):
            self.assertEqual(user_sid.read_value(descriptor), ("valid", WINESERVER_SID))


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


class BlockerTests(Fixture):
    """Operations that use a prepared prefix but never write the value (design: app update 7)."""

    def setUp(self):
        super().setUp()
        self.slot = self.root / "slot"
        self.slot.mkdir()

    def support(self, reads=True):
        support = self.slot / user_sid.SUPPORT
        if reads:
            support.write_text("1\n")
        elif support.exists():
            support.unlink()

    put = ViewTests.put

    def check(self, function, record, environment=None):
        with self.as_user():
            return function(record, self.pfx, self.slot, environment or {})

    def test_a_record_with_a_sid_needs_the_same_value(self):
        with self.as_user():
            self.assertIsNone(user_sid.kept_blocker({}, self.pfx))
            self.assertEqual(user_sid.kept_blocker({"user_sid": WINESERVER_SID}, self.pfx), "user-sid-missing")
            self.put(user_sid.SID_FILE, OTHER + "\n")
            self.assertEqual(user_sid.kept_blocker({"user_sid": WINESERVER_SID}, self.pfx), "user-sid-missing")
            self.put(user_sid.SID_FILE, WINESERVER_SID + "\n")
            self.assertIsNone(user_sid.kept_blocker({"user_sid": WINESERVER_SID}, self.pfx))
            self.assertIsNone(user_sid.kept_blocker({"user_sid": WINESERVER_SID, "wineprefix_identity": self.identity()},
                                                    self.pfx))
            moved = {"device": self.identity()["device"], "inode": self.identity()["inode"] + 1}
            self.assertEqual(user_sid.kept_blocker({"user_sid": WINESERVER_SID, "wineprefix_identity": moved}, self.pfx),
                             "user-sid-missing")

    def test_assignment(self):
        without = {"DDNATV_ROOT": "/r"}
        self.assertEqual(self.check(user_sid.assignment_blockers, {}), [])
        self.assertEqual(self.check(user_sid.assignment_blockers, {}, without), ["proton-ignores-user-sid"])
        self.support()
        self.assertEqual(self.check(user_sid.assignment_blockers, {}, without), [])
        self.assertEqual(self.check(user_sid.assignment_blockers, {"user_sid": WINESERVER_SID}, without),
                         ["user-sid-missing"])
        self.support(False)
        self.assertEqual(self.check(user_sid.assignment_blockers, {"user_sid": WINESERVER_SID}),
                         ["user-sid-missing"])
        (self.slot / user_sid.SUPPORT).write_text("2\n")  # Not read as "reads": refused like a Proton that does not.
        self.assertEqual(self.check(user_sid.assignment_blockers, {}, without), ["proton-ignores-user-sid"])
        (self.slot / user_sid.SUPPORT).unlink()
        self.slot.rmdir()  # A slot that is gone cannot be read either.
        self.assertEqual(self.check(user_sid.assignment_blockers, {}, without), ["proton-ignores-user-sid"])

    def test_launch_without_proot_needs_a_value_the_proton_reads(self):
        without = {"DDNATV_ROOT": "/r"}
        self.assertEqual(self.check(user_sid.launch_blockers, {}), [])
        self.assertEqual(self.check(user_sid.launch_blockers, {}, without),
                         ["user-sid-missing", "proton-ignores-user-sid"])
        self.support()
        self.assertEqual(self.check(user_sid.launch_blockers, {}, without), ["user-sid-missing"])
        self.put(user_sid.SID_FILE, OTHER + "\n")  # A record of 1.3.0 with a value added by recovery.sh 11.
        self.assertEqual(self.check(user_sid.launch_blockers, {}, without), [])
        self.assertEqual(self.check(user_sid.launch_blockers, {"user_sid": WINESERVER_SID}, without),
                         ["user-sid-missing"])
        self.put(user_sid.SID_FILE, "hello")
        self.assertEqual(self.check(user_sid.launch_blockers, {}, without), ["user-sid-missing"])
        self.assertEqual(self.check(user_sid.launch_blockers, {}), [])

    def test_a_sid_change_is_shown_under_proot_only(self):
        def changes(environment=None):
            with self.as_user():
                return user_sid.sid_changes(self.pfx, self.slot, environment or {}, self.machine_id)
        self.assertIs(changes(), False)
        self.put(user_sid.SID_FILE, WINESERVER_SID + "\n")
        self.assertIs(changes(), False)
        self.put(user_sid.SID_FILE, OTHER + "\n")
        self.assertIs(changes(), True)
        self.assertIs(changes({"DDNATV_ROOT": "/r"}), False)
        self.support()
        self.assertIs(changes(), False)
        (self.slot / user_sid.SUPPORT).write_text("0\n")  # Unreadable support: the SID may change.
        self.assertIs(changes(), True)

    def test_notes(self):
        import io
        output = io.StringIO()
        user_sid.print_notes(["prefix-version-differs"], output)
        self.assertEqual(output.getvalue(), "")
        user_sid.print_notes(["user-sid-missing", "proton-ignores-user-sid"], output, True)
        self.assertEqual(output.getvalue().splitlines(), [
            user_sid.BLOCKER_TEXT["user-sid-missing"], user_sid.BLOCKER_TEXT["proton-ignores-user-sid"],
            user_sid.ADD_TEXT, user_sid.SID_CHANGE_TEXT])


class SupportTests(Fixture):
    def test_support_file(self):
        slot = self.root / "slot"
        slot.mkdir()
        self.assertIs(user_sid.proton_reads_value(slot), False)
        (slot / user_sid.SUPPORT).write_text("1\n")
        self.assertIs(user_sid.proton_reads_value(slot), True)
        (slot / user_sid.SUPPORT).write_text("0\n")
        self.assertIsNone(user_sid.proton_reads_value(slot))
        (slot / user_sid.SUPPORT).unlink()
        (slot / user_sid.SUPPORT).symlink_to(self.machine_id)
        self.assertIsNone(user_sid.proton_reads_value(slot))
        self.assertIsNone(user_sid.proton_reads_value(self.root / "missing"))


class ProfileListTests(Fixture):
    def registry(self, *sids):
        body = "WINE REGISTRY Version 2\n"
        for sid in sids:
            body += "\n[Software\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\ProfileList\\\\" + sid + "] 1700000000\n"
        (self.pfx / "system.reg").write_text(body)

    def test_entries_of_this_uid(self):
        self.assertEqual(user_sid.profile_list(self.pfx, 10000), {"status": "absent", "sids": []})
        self.registry("S-1-5-21-0-0-0-1000", WINESERVER_SID, "S-1-5-21-5-6-10000-1000", "S-1-5-21-5-6-100001-1000")
        self.assertEqual(user_sid.profile_list(self.pfx, 10000),
                         {"status": "read", "sids": ["S-1-5-21-19088743-2309737967-10000-1000", "S-1-5-21-5-6-10000-1000"]})
        self.registry("S-1-5-21-0-0-0-1000")
        self.assertEqual(user_sid.profile_list(self.pfx, 10000), {"status": "read", "sids": []})
        (self.pfx / "system.reg").unlink()
        (self.pfx / "system.reg").mkdir()
        self.assertEqual(user_sid.profile_list(self.pfx, 10000), {"status": "unreadable", "sids": []})


class RecordTests(unittest.TestCase):
    def record(self, **change):
        import preparation_game_prefix as game
        digest = "0" * 64
        record = {"schema_version": 1, "tool_version": "1.3.0", "scope": game.SCOPE, "trial_id": game.ID_PREFIX + "0" * 32,
                  "app_id": "42", "input_digest": digest, "status": "preparing", "phase": "before-writes",
                  "exit_code": None, "prefix_version_sha256": None, "runtime_execution_verified": False,
                  "device_namespace_verified": False, "preparation_complete": False,
                  "profile": {"profile_id": "game", "revision": 1, "profile_digest": digest, "exe_sha256": digest,
                              "exe_size": 1, "selection": "profile-hash-matched", "exe_path_sha256": digest,
                              "title_sha256": digest}}
        record.update(change)
        return record, game

    def validate(self, **change):
        import preparation_trial as trial
        record, game = self.record(**change)
        return trial.validate_trial_record(record, game.SCOPE, game.ID_PREFIX)

    def test_version_1_without_and_version_2_with_the_sid(self):
        self.validate()
        self.validate(schema_version=2, user_sid=WINESERVER_SID)
        for change in ({"schema_version": 2}, {"user_sid": WINESERVER_SID}, {"schema_version": 2, "user_sid": "S-1-5-21-1-2-3-500"},
                       {"schema_version": 2, "user_sid": WINESERVER_SID + "\n"}, {"schema_version": 2, "user_sid": 5},
                       {"schema_version": 3, "user_sid": WINESERVER_SID}):
            with self.subTest(change=change), self.assertRaises(Invalid):
                self.validate(**change)

    def test_a_session_given_the_sid_writes_version_2(self):
        import preparation_game_prefix as game
        import preparation_trial as trial

        class Session(trial.TrialSession):
            scope, records, id_prefix = game.SCOPE, game.RECORDS, game.ID_PREFIX
        session = Session.__new__(Session)
        plan = type("Plan", (), {"placement": type("P", (), {"installation": type("I", (), {
            "target": type("T", (), {"registration_id": "42"})()})()})(), "digest": "0" * 64})()
        Session.__init__(session, plan, None, None, None, None, user_sid=WINESERVER_SID)
        self.assertEqual((session.record["schema_version"], session.record["user_sid"]), (2, WINESERVER_SID))
        Session.__init__(session, plan, None, None, None, None)
        self.assertEqual(session.record["schema_version"], 1)
        self.assertNotIn("user_sid", session.record)


if __name__ == "__main__":
    unittest.main()
