#!/usr/bin/env python3
"""The read-only check before DroidDeck is updated (design: app update 4, step 2), on synthetic trees."""

import contextlib
import errno
import io
import json
import os
import runpy
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

runpy.run_path(str(Path(__file__).with_name("prepare_game.py")))
import preparation_update_check as check

UID = os.getuid()
MACHINE = "0123456789abcdef0123456789abcdef"


def sid(*subs, authority=5, revision=1):
    return bytes((revision, len(subs))) + authority.to_bytes(6, "big") + struct.pack(f"<{len(subs)}I", *subs)


def descriptor(owner):
    """A Wine security descriptor with ``owner`` at offset 22, as droiddeck-game-env reads it."""
    return bytes(6) + struct.pack("<I", len(owner)) + bytes(12) + owner


def bypasses_permissions():
    """Whether this process reads a file without read permission (root with CAP_DAC_OVERRIDE)."""
    with tempfile.NamedTemporaryFile() as probe:
        os.chmod(probe.name, 0)
        try:
            with open(probe.name, "rb"):
                return True
        except PermissionError:
            return False


BYPASS = bypasses_permissions()


def xattrs_supported(path):
    try:
        os.setxattr(path, "user.probe", b"x")
        os.removexattr(path, "user.probe")
        return True
    except (OSError, AttributeError):
        return False


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/private/tmp" if Path("/private/tmp").exists() else "/tmp")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.runtime = self.base / "runtime"
        (self.runtime / "etc").mkdir(parents=True)
        (self.runtime / "etc/machine-id").write_text(MACHINE + "\n")
        (self.runtime / ".version").write_bytes(b"2026.11.20")
        self.files = self.base / "files"
        (self.files / "session").mkdir(parents=True)
        (self.files / "components").mkdir()
        self.environment = {"BL_LAUNCH_DIR": str(self.files / "session")}
        self.steam = self.base / "Steam"
        (self.steam / "steamapps/compatdata").mkdir(parents=True)
        machine = int(MACHINE[:16], 16)
        self.user = (21, machine >> 32, machine & 0xffffffff, UID, 1000)

    def prefix(self, name="4294967295"):
        prefix = self.steam / "steamapps/compatdata" / name
        (prefix / check.SHARED_DATA).mkdir(parents=True)
        return prefix

    def snapshot(self):
        found = {}
        for path in sorted(self.base.rglob("*")):
            info = os.lstat(path)
            try:
                attributes = {name: os.getxattr(path, name, follow_symlinks=False)
                              for name in os.listxattr(path, follow_symlinks=False)}
            except (OSError, AttributeError):
                attributes = None
            # The change time also moves when a permission is changed and put back.
            found[str(path)] = (info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns, attributes)
        return found


class SmallPartsTests(Fixture):
    def test_runtime_version(self):
        self.assertEqual(check.runtime_version(self.runtime), {"status": "read", "version": "2026.11.20"})
        for raw, status in ((b"x y", "unsupported-format"), (b"", "unsupported-format"), (b"1" * 300, "unsupported-format"),
                            (b"\xff", "unsupported-format"),
                            # DroidDeck trims only up to U+0020, so a no-break space stays in its value.
                            ("\u00a0ubuntu-r1-rc6".encode(), "unsupported-format"), (b" ubuntu-r1-rc6\n\t", "read"),
                            # ... and from U+0000 on.
                            (b"\x00v1\x00", "read"), (b"\x00", "unsupported-format"), (b"v1\x7f", "unsupported-format")):
            with self.subTest(raw=raw[:8]):
                (self.runtime / ".version").write_bytes(raw)
                self.assertEqual(check.runtime_version(self.runtime)["status"], status)
        (self.runtime / ".version").unlink()
        self.assertEqual(check.runtime_version(self.runtime), {"status": "missing"})
        (self.runtime / ".version").symlink_to(self.runtime / "etc/machine-id")
        self.assertEqual(check.runtime_version(self.runtime), {"status": "not-a-file"})

    def test_interrupted_installs(self):
        (self.runtime / ".droiddeck-pkg-done").write_text("1.0")  # The installed marker, not a journal.
        self.assertEqual(check.interrupted_installs(self.runtime)["status"], "none")
        (self.runtime / ".droiddeck-pkg-emu.installing").write_text("{}")
        found = check.interrupted_installs(self.runtime)
        self.assertEqual((found["status"], found["count"], found["names"]), ("present", 1, [".droiddeck-pkg-emu.installing"]))
        with patch("os.scandir", side_effect=PermissionError(errno.EACCES, "denied")):
            self.assertEqual(check.interrupted_installs(self.runtime), {"status": "unknown", "errno": errno.EACCES})

    def test_queued_components(self):
        state = self.files / "components/state.json"
        self.assertEqual(check.queued_components(self.environment)["status"], "none")
        state.write_text(json.dumps({"queued": {"proton": {}, "other": {"vkd3d": {"kind": "original"}}, "third": {}}}))
        found = check.queued_components(self.environment)
        self.assertEqual((found["queued_protons"], found["queued_empty_protons"]), (1, 2))
        cases = (({"active": {}}, "none"), ({"queued": {}}, "none"),
                 ({"queued": {"proton": {"dxvk": {"kind": "package", "file": "x.wcp"}}}}, "present"),
                 ({"queued": {"proton": {}}}, "none"),  # Left by a cancelled swap.
                 ({"queued": {"proton": {}, "other": {"vkd3d": {"kind": "original"}}}}, "present"),
                 ({"queued": {"proton": []}}, "unknown"), ({"queued": []}, "unknown"), ([], "unknown"))
        for value, status in cases:
            with self.subTest(value=value):
                state.write_text(json.dumps(value))
                self.assertEqual(check.queued_components(self.environment)["status"], status)
        state.write_text("{broken")
        self.assertEqual(check.queued_components(self.environment)["status"], "unknown")
        # An unfinished save is work the app does on open, whatever state.json says.
        (self.files / "components/state.pending.json").write_text("{}")
        self.assertEqual(check.queued_components(self.environment)["status"], "present")

    def test_what_cannot_be_read_in_components_is_not_decided(self):
        real = os.stat

        def stat(path, *args, **kwargs):
            if path == "state.pending.json":
                raise PermissionError(errno.EACCES, "denied")
            return real(path, *args, **kwargs)
        with patch.object(check.os, "stat", side_effect=stat):
            found = check.queued_components(self.environment)
        self.assertEqual((found["status"], found["pending_save"]), ("unknown", "unknown"))
        real_open = os.open
        with patch.object(check.os, "open", side_effect=lambda path, *args, **kwargs:
                          (_ for _ in ()).throw(PermissionError(errno.EACCES, "x")) if str(path).endswith("/components")
                          else real_open(path, *args, **kwargs)):
            self.assertEqual(check.queued_components(self.environment),
                             {"status": "unknown", "reason": "components-unreadable", "errno": errno.EACCES})

    def test_the_files_folder_comes_from_the_session_folder(self):
        session = str(self.files / "session")
        for environment, status in (({}, "unknown"), ({"DD_LAUNCH_DIR": session}, "none"),
                                    ({"DD_LAUNCH_DIR": session, "BL_LAUNCH_DIR": session}, "none"),
                                    ({"DD_LAUNCH_DIR": session, "BL_LAUNCH_DIR": str(self.base)}, "unknown"),
                                    ({"BL_LAUNCH_DIR": "session"}, "unknown"), ({"BL_LAUNCH_DIR": str(self.base)}, "unknown")):
            with self.subTest(environment=environment):
                self.assertEqual(check.queued_components(environment)["status"], status)
        # The app makes components whenever it touches them: a missing folder is not "none".
        (self.files / "components").rmdir()
        self.assertEqual(check.queued_components(self.environment), {"status": "unknown", "reason": "components-missing"})
        self.assertEqual(check.queued_components({"BL_LAUNCH_DIR": str(self.base / "elsewhere/session")})["status"], "unknown")

    def test_user_sid_like_droiddeck(self):
        self.assertEqual(check.wine_user_sid(self.runtime), self.user)
        self.assertEqual(check.inspect_update_readiness(self.runtime, {}, self.steam, {})["machine_id"], "read")
        (self.runtime / "etc/machine-id").write_text("short")
        self.assertEqual(check.wine_user_sid(self.runtime), (21, 0, 0, 0, 1000))
        (self.runtime / "etc/machine-id").unlink()
        self.assertEqual(check.wine_user_sid(self.runtime), (21, 0, 0, 0, 1000))

    def test_stale_owner_like_droiddeck(self):
        user = self.user
        other = (21, 1, 2, 3, 1000)
        self.assertTrue(check.is_stale_owner(check.sd_owner(descriptor(sid(*other))), user))
        for owner in (sid(*user), sid(32, 544), sid(21, 1, 2, 3, 500), sid(21, 1, 2, 3, 1000, authority=1),
                      sid(21, 1, 2, 3, 1000, revision=2)):
            with self.subTest(owner=owner):
                self.assertFalse(check.is_stale_owner(check.sd_owner(descriptor(owner)), user))
        self.assertIsNone(check.sd_owner(b"short"))
        self.assertIsNone(check.sd_owner(descriptor(sid(*other))[:-1]))

    def test_foreign_dlls(self):
        prefix = self.prefix()
        folder = prefix / "pfx/drive_c/windows/system32"
        folder.mkdir(parents=True)
        for name in ("a.dll.foreign-arch", "b.DLL.foreign-arch.2", "c.txt.foreign-arch", "d.dll.foreign-arch.x", "e.dll"):
            (folder / name).write_bytes(b"MZ")
        found = check.foreign_dlls(prefix)
        self.assertEqual(found["system32"], {"status": "read", "names": ["a.dll.foreign-arch", "b.DLL.foreign-arch.2"],
                                             "count": 2})
        self.assertEqual(found["syswow64"], {"status": "missing"})


class SharedDataTests(Fixture):
    def setUp(self):
        super().setUp()
        if not xattrs_supported(self.base):
            self.skipTest("user extended attributes unsupported here")
        self.root = self.prefix() / check.SHARED_DATA

    def mark(self, path, owner):
        os.setxattr(path, check.WINE_SD, descriptor(owner))

    def test_kinds_owners_and_what_the_app_would_remove(self):
        self.mark(self.root, sid(*self.user))
        (self.root / "current.txt").write_text("x")
        self.mark(self.root / "current.txt", sid(*self.user))
        (self.root / "stale").mkdir()
        self.mark(self.root / "stale", sid(21, 1, 2, 3, 1000))
        (self.root / "stale/inner.txt").write_text("x")
        self.mark(self.root / "stale/inner.txt", sid(21, 1, 2, 3, 1000))
        (self.root / "admins.txt").write_text("x")
        self.mark(self.root / "admins.txt", sid(32, 544))
        (self.root / "short.txt").write_text("x")
        os.setxattr(self.root / "short.txt", check.WINE_SD, b"short")
        (self.root / "plain.txt").write_text("x")
        (self.root / "link").symlink_to(self.root / "plain.txt")
        os.mkfifo(self.root / "fifo")
        before = self.snapshot()
        found = check.shared_data(self.root.parent.parent.parent, self.user)
        self.assertEqual(before, self.snapshot())
        counts = found["counts"]
        self.assertEqual((counts["owner-current"], counts["removed-by-app"], counts["owner-other"], counts["descriptor-unparsed"],
                          counts["no-descriptor"], counts["not-examined-by-app"], counts["unreadable"]), (2, 2, 1, 1, 1, 2, 0))
        self.assertEqual((found["status"], found["removed_by_app"], found["undecided"]), ("examined", 2, 0))
        self.assertEqual(found["owners"], {check._sid_text((1, 5, self.user)): 2, "S-1-5-21-1-2-3-1000": 2, "S-1-5-32-544": 1})

    def test_a_folder_the_app_does_not_enter_is_counted_not_walked(self):
        folder = self.root / "closed"
        folder.mkdir()
        (folder / "inside.txt").write_text("x")
        self.mark(folder / "inside.txt", sid(21, 1, 2, 3, 1000))
        folder.chmod(0o600)  # Read but no execute: the app does not enter a folder it does not clear.
        self.addCleanup(folder.chmod, 0o700)
        found = check.shared_data(self.root.parent.parent.parent, self.user)
        self.assertEqual((found["counts"]["folder-not-entered-by-app"], found["removed_by_app"]), (1, 0))

    @unittest.skipIf(BYPASS, "this process reads every file")
    def test_what_cannot_be_read_is_not_decided_and_permissions_are_kept(self):
        (self.root / "locked.txt").write_text("x")
        self.mark(self.root / "locked.txt", sid(21, 1, 2, 3, 1000))
        (self.root / "locked.txt").chmod(0o200)
        self.addCleanup((self.root / "locked.txt").chmod, 0o600)
        (self.root / "listless").mkdir()
        (self.root / "listless").chmod(0o300)
        self.addCleanup((self.root / "listless").chmod, 0o700)
        before = self.snapshot()
        found = check.shared_data(self.root.parent.parent.parent, self.user)
        self.assertEqual(before, self.snapshot())
        self.assertEqual((found["counts"]["unreadable"], found["undecided"], found["removed_by_app"]), (2, 2, 0))

    def test_a_folder_listing_that_fails_is_not_decided(self):
        (self.root / "inner").mkdir()
        real = os.scandir

        def scandir(path):
            if str(path).endswith("/inner"):
                raise PermissionError(errno.EACCES, "denied")
            return real(path)
        with patch.object(check.os, "scandir", side_effect=scandir):
            found = check.shared_data(self.root.parent.parent.parent, self.user)
        self.assertEqual((found["counts"]["folder-unreadable"], found["undecided"]), (1, 1))

    def test_a_folder_the_app_clears_is_entered_even_without_execute(self):
        folder = self.root / "stale-closed"
        folder.mkdir()
        (folder / "inside.txt").write_text("x")
        self.mark(folder / "inside.txt", sid(21, 1, 2, 3, 1000))
        self.mark(folder, sid(21, 1, 2, 3, 1000))
        folder.chmod(0o600)  # The app adds execute to a folder whose descriptor it removes, and looks inside.
        self.addCleanup(folder.chmod, 0o700)
        found = check.shared_data(self.root.parent.parent.parent, self.user)
        self.assertEqual(found["counts"]["folder-not-entered-by-app"], 0)
        # Without execute this check cannot read the file inside, unless it bypasses permissions.
        self.assertEqual((found["removed_by_app"], found["undecided"]), (2, 0) if BYPASS else (1, 1))

    def test_a_folder_the_app_does_not_clear_needs_read_and_execute_to_be_entered(self):
        folder = self.root / "write-and-enter"
        folder.mkdir()
        (folder / "inside.txt").write_text("x")
        self.mark(folder / "inside.txt", sid(21, 1, 2, 3, 1000))
        self.mark(folder, sid(*self.user))
        folder.chmod(0o300)  # The app puts this mode back after reading the descriptor and does not enter.
        self.addCleanup(folder.chmod, 0o700)
        found = check.shared_data(self.root.parent.parent.parent, self.user)
        self.assertEqual(found["removed_by_app"], 0)
        if BYPASS:
            self.assertEqual((found["counts"]["folder-not-entered-by-app"], found["undecided"]), (1, 0))
        else:  # Its descriptor cannot be read here without the read permission the app adds for a moment.
            self.assertEqual((found["counts"]["unreadable"], found["undecided"]), (1, 1))

    def test_the_entering_rule_alone(self):
        # The descriptor of a write-and-enter folder is given as the app reads it after adding read.
        folder = self.root / "write-and-enter"
        folder.mkdir()
        (folder / "inside.txt").write_text("x")
        folder.chmod(0o300)
        self.addCleanup(folder.chmod, 0o700)
        real = os.getxattr
        current = descriptor(sid(*self.user))
        with patch.object(check.os, "getxattr", side_effect=lambda path, *args, **kwargs:
                          current if str(path) == str(folder) else real(path, *args, **kwargs)):
            found = check.shared_data(self.root.parent.parent.parent, self.user)
        self.assertEqual((found["counts"]["folder-not-entered-by-app"], found["counts"]["folder-unreadable"],
                          found["undecided"]), (1, 0, 0))

    def test_a_link_to_a_folder_is_not_followed(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "inside.txt").write_text("x")
        self.mark(outside / "inside.txt", sid(21, 1, 2, 3, 1000))
        (self.root / "linked").symlink_to(outside)
        found = check.shared_data(self.root.parent.parent.parent, self.user)
        self.assertEqual((found["counts"]["not-examined-by-app"], found["removed_by_app"]), (1, 0))

    def test_programdata_that_is_missing_or_a_link_is_said(self):
        prefix = self.root.parent.parent.parent
        self.root.rename(self.root.with_name("elsewhere"))
        self.assertEqual(check.shared_data(prefix, self.user), {"status": "missing"})
        self.root.symlink_to(self.root.with_name("elsewhere"))
        self.assertEqual(check.shared_data(prefix, self.user), {"status": "link"})
        self.root.unlink()
        self.root.write_text("x")
        self.assertEqual(check.shared_data(prefix, self.user), {"status": "not-a-directory"})
        self.root.unlink()
        real = os.lstat
        with patch.object(check.os, "lstat", side_effect=lambda path: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x"))
                          if str(path) == str(self.root) else real(path)):
            self.assertEqual(check.shared_data(prefix, self.user), {"status": "unreadable", "errno": errno.EACCES})

    def test_too_many_entries_is_not_decided(self):
        for index in range(5):
            (self.root / str(index)).write_text("x")
        with patch.object(check, "MAX_ENTRIES", 3):
            found = check.shared_data(self.root.parent.parent.parent, self.user)
        self.assertEqual(found["status"], "too-many-entries")
        report = {"runtime_version": {"status": "read"}, "interrupted_installs": {"status": "none"},
                  "queued_components": {"status": "none"}, "prefixes": [{"app_id": "1", "shared_data": found}]}
        self.assertEqual(check.stop_reasons(report), ["descriptor-undecided:1"])


class WholeCheckTests(Fixture):
    def test_nothing_is_written_or_changed_even_for_a_moment(self):
        import builtins
        prefix = self.prefix("7")
        if xattrs_supported(self.base):
            os.setxattr(prefix / check.SHARED_DATA, check.WINE_SD, descriptor(sid(21, 1, 2, 3, 1000)))
        (prefix / check.SHARED_DATA / "locked").mkdir(mode=0o300)
        (self.runtime / ".droiddeck-pkg-x.installing").write_text("{}")
        (self.files / "components/state.json").write_text(json.dumps({"queued": {"p": {"c": {}}}}))
        before = self.snapshot()
        attempts = []

        def refuse(*args, **kwargs):
            attempts.append(args)  # Kept even when the code under test swallows the error.
            raise AssertionError("a change was attempted")
        real_open, real_builtin_open, real_io_open = os.open, builtins.open, io.open
        writing = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

        def os_open(path, flags, *args, **kwargs):
            if flags & writing:
                refuse()
            return real_open(path, flags, *args, **kwargs)

        def opener(real):
            def open_(file, mode="r", *args, **kwargs):
                if set(mode) & set("wax+"):
                    refuse()
                return real(file, mode, *args, **kwargs)
            return open_
        names = ("chmod", "lchmod", "fchmod", "chown", "lchown", "fchown", "setxattr", "removexattr", "rename", "replace",
                 "unlink", "remove", "rmdir", "mkdir", "makedirs", "symlink", "link", "utime", "truncate", "ftruncate",
                 "mkfifo", "mknod", "write", "pwrite", "writev", "posix_fallocate", "copy_file_range", "sendfile")
        with contextlib.ExitStack() as stack:
            for name in names:
                if hasattr(os, name):
                    stack.enter_context(patch.object(os, name, side_effect=refuse))
            stack.enter_context(patch.object(os, "open", side_effect=os_open))
            stack.enter_context(patch.object(builtins, "open", side_effect=opener(real_builtin_open)))
            stack.enter_context(patch.object(io, "open", side_effect=opener(real_io_open)))
            report = check.inspect_update_readiness(self.runtime, self.environment, self.steam, {"7": {}})
        self.assertEqual(attempts, [])
        self.assertEqual(before, self.snapshot())
        self.assertIn("interrupted-install-present", report["stop_reasons"])
        self.assertIn("queued-component-swap-present", report["stop_reasons"])

    def test_registered_games_of_either_id_form_and_the_stop_reasons(self):
        if not xattrs_supported(self.base):
            self.skipTest("user extended attributes unsupported here")
        games = {"4294967295": {}, "7": {}, "8": {}}
        os.setxattr(self.prefix("-1") / check.SHARED_DATA, check.WINE_SD, descriptor(sid(21, 1, 2, 3, 1000)))
        self.prefix("7")
        before = self.snapshot()
        report = check.inspect_update_readiness(self.runtime, self.environment, self.steam, games)
        self.assertEqual(before, self.snapshot())
        self.assertEqual([(entry["app_id"], entry["form"], entry.get("status")) for entry in report["prefixes"]],
                         [("7", "7", None), ("8", None, "no-prefix"), ("4294967295", "-1", None)])
        self.assertEqual(report["stop_reasons"], ["descriptor-removed-by-app:4294967295"])
        self.assertEqual(report["user_sid"], check._sid_text((1, 5, self.user)))
        self.assertNotIn(str(self.base), json.dumps(report))

    def test_the_descriptors_that_stop_and_those_that_do_not(self):
        def reasons(data):
            report = {"runtime_version": {"status": "read"}, "interrupted_installs": {"status": "none"},
                      "queued_components": {"status": "none"},
                      "prefixes": [{"app_id": "7", "shared_data": data}, {"app_id": "8", "status": "no-prefix"}]}
            return check.stop_reasons(report)
        examined = {"status": "examined", "removed_by_app": 0, "undecided": 0}
        self.assertEqual(reasons(examined), [])
        self.assertEqual(reasons(dict(examined, undecided=1)), ["descriptor-undecided:7"])
        self.assertEqual(reasons(dict(examined, removed_by_app=2, undecided=1)),
                         ["descriptor-removed-by-app:7", "descriptor-undecided:7"])
        for status in ("missing", "link", "not-a-directory"):
            self.assertEqual(reasons({"status": status}), [])
        for status in ("unreadable", "too-many-entries"):
            self.assertEqual(reasons({"status": status}), ["descriptor-undecided:7"])

    @unittest.skipIf(BYPASS, "this process looks into every folder")
    def test_a_compatdata_that_cannot_be_listed_stops(self):
        compatdata = self.steam / "steamapps/compatdata"
        compatdata.chmod(0o300)
        self.addCleanup(compatdata.chmod, 0o700)
        report = check.inspect_update_readiness(self.runtime, self.environment, self.steam, {"7": {}, "4294967295": {}})
        self.assertEqual([(entry["app_id"], entry["form"], entry.get("status")) for entry in report["prefixes"]],
                         [("7", None, "unknown"), ("4294967295", None, "unknown")])
        self.assertEqual(report["stop_reasons"], ["prefix-unknown:7", "prefix-unknown:4294967295"])

    def test_a_compatdata_that_cannot_be_listed_stops_even_for_root(self):
        with patch.object(check.os, "listdir", side_effect=PermissionError(errno.EACCES, "denied")):
            report = check.inspect_update_readiness(self.runtime, self.environment, self.steam, {"7": {}})
        self.assertEqual([(entry["form"], entry.get("status")) for entry in report["prefixes"]], [(None, "unknown")])
        self.assertEqual(report["stop_reasons"], ["prefix-unknown:7"])

    def test_no_compatdata_means_no_prefix(self):
        (self.steam / "steamapps/compatdata").rmdir()
        report = check.inspect_update_readiness(self.runtime, self.environment, self.steam, {"7": {}})
        self.assertEqual([(entry["form"], entry.get("status")) for entry in report["prefixes"]], [(None, "no-prefix")])
        self.assertEqual(report["stop_reasons"], [])

    def test_only_folders_are_prefixes_like_droiddeck(self):
        # prefix_folder keeps a name only when os.path.isdir is true: a file or a broken link is not a prefix.
        compatdata = self.steam / "steamapps/compatdata"
        (compatdata / "7").write_text("")
        (compatdata / "0007").symlink_to(self.base / "nowhere")
        (compatdata / "00007").symlink_to(compatdata / "7" / "x")  # Through a file: NotADirectoryError.
        report = check.inspect_update_readiness(self.runtime, self.environment, self.steam, {"7": {}})
        self.assertEqual([(entry["form"], entry.get("status")) for entry in report["prefixes"]], [(None, "no-prefix")])
        self.assertEqual(report["stop_reasons"], [])
        # A link to a folder is a folder to it.
        (self.base / "elsewhere" / check.SHARED_DATA).mkdir(parents=True)
        (compatdata / "07").symlink_to(self.base / "elsewhere")
        report = check.inspect_update_readiness(self.runtime, self.environment, self.steam, {"7": {}})
        self.assertEqual([(entry["form"], entry["shared_data"]["status"]) for entry in report["prefixes"]],
                         [("07", "examined")])
        # A name that cannot be looked at may be a folder: not decided.
        real = os.stat

        def stat(path, *args, **kwargs):
            if str(path).endswith("/0007"):
                raise PermissionError(errno.EACCES, "denied")
            return real(path, *args, **kwargs)
        with patch.object(check.os, "stat", side_effect=stat):
            report = check.inspect_update_readiness(self.runtime, self.environment, self.steam, {"7": {}})
        self.assertEqual([(entry["form"], entry.get("status")) for entry in report["prefixes"]],
                         [("0007", "unknown"), ("07", None)])
        self.assertEqual(report["stop_reasons"], ["prefix-unknown:7"])
        # Two such names stop once.
        with patch.object(check.os, "stat", side_effect=lambda path, *args, **kwargs:
                          (_ for _ in ()).throw(PermissionError(errno.EACCES, "denied")) if str(path).endswith(("/0007", "/07"))
                          else real(path, *args, **kwargs)):
            report = check.inspect_update_readiness(self.runtime, self.environment, self.steam, {"7": {}})
        self.assertEqual([entry.get("status") for entry in report["prefixes"]], ["unknown", "unknown"])
        self.assertEqual(report["stop_reasons"], ["prefix-unknown:7"])

    def test_every_folder_name_droiddeck_could_pick_is_examined(self):
        # droiddeck-proton-run's prefix_folder: a decimal name equal to the ID modulo 2**32.
        if not xattrs_supported(self.base):
            self.skipTest("user extended attributes unsupported here")
        os.setxattr(self.prefix("0007") / check.SHARED_DATA, check.WINE_SD, descriptor(sid(21, 1, 2, 3, 1000)))
        wrapped = str(7 + 2**32)
        self.prefix(wrapped)
        (self.steam / "steamapps/compatdata/7x").mkdir()
        report = check.inspect_update_readiness(self.runtime, self.environment, self.steam, {"7": {}})
        self.assertEqual([(entry["app_id"], entry["form"]) for entry in report["prefixes"]],
                         [("7", "0007"), ("7", wrapped)])
        self.assertEqual(report["stop_reasons"], ["descriptor-removed-by-app:7"])

    def test_every_part_that_is_not_known_stops(self):
        (self.runtime / ".version").unlink()
        (self.runtime / ".droiddeck-pkg-x.installing").write_text("{}")
        report = check.inspect_update_readiness(self.runtime, {}, self.steam, None)
        self.assertEqual(report["stop_reasons"], ["runtime-version-unknown", "interrupted-install-present",
                                                  "queued-component-swap-unknown", "registrations-unreadable"])
        self.assertIsNone(report["prefixes"])


if __name__ == "__main__":
    unittest.main()
