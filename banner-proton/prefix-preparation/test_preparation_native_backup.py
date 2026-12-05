#!/usr/bin/env python3
"""Backups before "run without proot" and putting things back (design: app update 10, P5)."""

import base64
import errno
import hashlib
import json
import os
import runpy
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

runpy.run_path(str(Path(__file__).with_name("prepare_game.py")))
import preparation_native_backup as backup
from preparation_common import Invalid

SD = b"\x01\x00\x04\x80" + bytes(40)
OTHER_SD = b"\x01\x00\x04\x80" + bytes(39) + b"\x01"


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.prefix = self.root / "compatdata/42"
        self.data = self.prefix / backup.SHARED_DATA
        (self.data / "Vendor/Sub").mkdir(parents=True)
        (self.data / "Vendor/file.bin").write_bytes(b"x")
        (self.data / "plain.txt").write_bytes(b"y")

    def mark(self, relative, value=SD, mode=None):
        path = self.data / relative if relative else self.data
        os.setxattr(path, backup.WINE_SD, value, follow_symlinks=False)
        if mode is not None:
            path.chmod(mode)

    def value(self, relative):
        try:
            return os.getxattr(self.data / relative if relative else self.data, backup.WINE_SD)
        except OSError:
            return None

    def mode(self, relative):
        return (self.data / relative).stat().st_mode & 0o7777


class DescriptorTests(Fixture):
    def test_only_entries_with_the_attribute_are_kept(self):
        self.mark("", mode=0o755)
        self.mark("Vendor/file.bin", OTHER_SD, 0o640)
        found = backup.descriptors(self.prefix)
        self.assertEqual((found["status"], found["unread"]), ("read", 0))
        self.assertEqual(found["items"], [
            {"path": "", "kind": "directory", "value": base64.b64encode(SD).decode(), "mode": 0o755},
            {"path": "Vendor/file.bin", "kind": "file", "value": base64.b64encode(OTHER_SD).decode(), "mode": 0o640}])

    def test_links_are_not_followed_and_odd_roots_are_named(self):
        outside = self.root / "outside"
        outside.mkdir()
        os.setxattr(outside, backup.WINE_SD, SD)
        (self.data / "link").symlink_to(outside)
        self.assertEqual(backup.descriptors(self.prefix)["items"], [])
        self.assertEqual(backup.descriptors(self.root / "none")["status"], "missing")
        self.data.rename(self.root / "moved")
        self.data.symlink_to(self.root / "moved")
        self.assertEqual(backup.descriptors(self.prefix)["status"], "not-a-folder")

    def test_a_folder_on_the_way_that_is_a_link_is_not_backed_up(self):
        for folder in (self.prefix, self.prefix / "pfx", self.prefix / "pfx/drive_c"):
            with self.subTest(folder=folder.name):
                moved = self.root / (folder.name + "-moved")
                folder.rename(moved)
                folder.symlink_to(moved)  # Else another place's values would be kept for 42.
                found = backup.descriptors(self.prefix)
                folder.unlink()
                moved.rename(folder)
                self.assertEqual(found, {"status": "parent-link", "items": [], "unread": 0})
                manifest = {**FolderTests.manifest(self), "descriptors": {"42": found}}
                self.assertEqual(backup.incomplete(manifest), ["descriptors-42"])

    @unittest.skipIf(os.geteuid() == 0, "root enters any folder")
    def test_a_folder_that_cannot_be_entered_is_counted(self):
        (self.data / "Vendor").chmod(0)
        self.addCleanup((self.data / "Vendor").chmod, 0o755)
        self.assertEqual(backup.descriptors(self.prefix)["unread"], 1)


class PutBackTests(Fixture):
    def items(self):
        return backup.descriptors(self.prefix)["items"]

    def test_a_removed_attribute_and_a_widened_mode_are_put_back(self):
        self.mark("Vendor/file.bin", mode=0o600)
        self.mark("Vendor/Sub", mode=0o700)
        items = self.items()
        os.removexattr(self.data / "Vendor/file.bin", backup.WINE_SD)
        (self.data / "Vendor/file.bin").chmod(0o644)  # As DroidDeck's heal_wine_entry may leave it.
        (self.data / "Vendor/Sub").chmod(0o755)  # Same value, mode only.
        self.assertEqual([item["result"] for item in backup.put_back_descriptors(self.prefix, items, apply=False)],
                         ["restored", "restored"])
        self.assertIsNone(self.value("Vendor/file.bin"))  # A check alone changes nothing.
        results = backup.put_back_descriptors(self.prefix, items)
        self.assertEqual([item["result"] for item in results], ["restored", "restored"])
        self.assertEqual((self.value("Vendor/file.bin"), self.mode("Vendor/file.bin")), (SD, 0o600))
        self.assertEqual(self.mode("Vendor/Sub"), 0o700)
        self.assertEqual([item["result"] for item in backup.put_back_descriptors(self.prefix, items)], ["same", "same"])

    def test_another_value_changes_nothing(self):
        self.mark("Vendor/file.bin", mode=0o600)
        items = self.items()
        self.mark("Vendor/file.bin", OTHER_SD, 0o644)
        self.assertEqual(backup.put_back_descriptors(self.prefix, items), [{"path": "Vendor/file.bin", "result": "different"}])
        self.assertEqual((self.value("Vendor/file.bin"), self.mode("Vendor/file.bin")), (OTHER_SD, 0o644))

    def test_nothing_is_created_and_no_link_is_followed(self):
        self.mark("Vendor/file.bin")
        self.mark("Vendor/Sub")
        self.mark("plain.txt")
        items = self.items()
        (self.data / "Vendor/file.bin").unlink()
        (self.data / "plain.txt").unlink()
        target = self.root / "target"
        target.write_bytes(b"z")
        (self.data / "plain.txt").symlink_to(target)
        (self.data / "Vendor/Sub").rmdir()
        (self.data / "Vendor/Sub").write_bytes(b"now a file")
        results = {item["path"]: item["result"] for item in backup.put_back_descriptors(self.prefix, items)}
        self.assertEqual(results, {"Vendor/file.bin": "missing", "Vendor/Sub": "other-kind", "plain.txt": "other-kind"})
        self.assertFalse((self.data / "Vendor/file.bin").exists())
        self.assertIsNone(os.getxattr(target, backup.WINE_SD) if backup.WINE_SD in os.listxattr(target) else None)

    def test_a_folder_of_the_prefix_replaced_by_a_link_stops_everything(self):
        self.mark("plain.txt")
        items = self.items()
        os.removexattr(self.data / "plain.txt", backup.WINE_SD)
        drive = self.prefix / "pfx/drive_c"
        drive.rename(self.root / "drive_c-moved")
        drive.symlink_to(self.root / "drive_c-moved")
        self.assertEqual(backup.put_back_descriptors(self.prefix, items), [{"path": "plain.txt", "result": "parent"}])
        self.assertIsNone(os.getxattr(self.root / "drive_c-moved/ProgramData/plain.txt", backup.WINE_SD)
                          if backup.WINE_SD in os.listxattr(self.root / "drive_c-moved/ProgramData/plain.txt") else None)

    def test_a_parent_replaced_by_a_link_stops_the_item(self):
        self.mark("Vendor/file.bin")
        items = self.items()
        os.removexattr(self.data / "Vendor/file.bin", backup.WINE_SD)
        (self.data / "Vendor").rename(self.root / "Vendor")
        (self.data / "Vendor").symlink_to(self.root / "Vendor")
        self.assertEqual(backup.put_back_descriptors(self.prefix, items), [{"path": "Vendor/file.bin", "result": "parent"}])
        self.assertIsNone(os.getxattr(self.root / "Vendor/file.bin", backup.WINE_SD)
                          if backup.WINE_SD in os.listxattr(self.root / "Vendor/file.bin") else None)

    def test_a_file_without_write_permission_gets_the_attribute_and_its_mode_back(self):
        self.mark("Vendor/file.bin", mode=0o644)
        items = [{**item, "mode": 0o444} for item in self.items()]  # Read-only in the backup too.
        os.removexattr(self.data / "Vendor/file.bin", backup.WINE_SD)
        (self.data / "Vendor/file.bin").chmod(0o444)
        self.assertEqual(backup.put_back_descriptors(self.prefix, items),
                         [{"path": "Vendor/file.bin", "result": "restored"}])
        self.assertEqual((self.value("Vendor/file.bin"), self.mode("Vendor/file.bin")), (SD, 0o444))

    def test_an_error_in_one_item_is_named_and_the_rest_goes_on(self):
        self.mark("Vendor", mode=0o755)
        self.mark("Vendor/file.bin", mode=0o644)
        items = self.items()
        for path in ("Vendor", "Vendor/file.bin"):
            os.removexattr(self.data / path, backup.WINE_SD)
        (self.data / "Vendor").chmod(0o700)
        real = os.fchmod

        def fchmod(fd, mode):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "I/O error")
            return real(fd, mode)
        with patch.object(backup.os, "fchmod", fchmod):
            self.assertEqual(backup.put_back_descriptors(self.prefix, items), [
                {"path": "Vendor", "result": "failed", "error": "EIO"},
                {"path": "Vendor/file.bin", "result": "restored"}])
        self.assertEqual((self.value("Vendor/file.bin"), self.mode("Vendor")), (SD, 0o700))

    def test_a_mode_that_cannot_be_changed_is_left_as_it_is(self):
        self.mark("Vendor/file.bin", mode=0o644)
        items = self.items()
        os.removexattr(self.data / "Vendor/file.bin", backup.WINE_SD)
        (self.data / "Vendor/file.bin").chmod(0o444)
        with patch.object(backup.os, "fchmod", side_effect=PermissionError(1, "not the owner")):
            self.assertEqual(backup.put_back_descriptors(self.prefix, items),
                             [{"path": "Vendor/file.bin", "result": "not-writable"}])
        self.assertEqual((self.value("Vendor/file.bin"), self.mode("Vendor/file.bin")), (None, 0o444))


class FolderTests(Fixture):
    def manifest(self, **change):
        return {"schema_version": backup.SCHEMA, "mode": backup.MODE, "runtime_version": {"status": "read", "version": "1"},
                "links": {"status": "read", "items": []}, "loader_files": [], "zenity": [], "descriptors": {},
                "dosdevices": {}, **change}

    def setUp(self):
        super().setUp()
        self.script = self.root / "script"
        self.script.mkdir(mode=0o700)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.records = self.home.joinpath(*backup.PRIVATE_RECORDS)

    def test_each_backup_is_a_new_folder_and_reads_back(self):
        first, digest = backup.save(self.script, self.home, self.manifest(), {"zenity-0": b"static"})
        second, _ = backup.save(self.script, self.home, self.manifest(), {})
        self.assertNotEqual(first, second)
        self.assertEqual(backup.listed(self.script), sorted([first, second]))
        manifest, again = backup.load(self.script, self.home, first)
        self.assertEqual((manifest["name"], again), (first, digest))
        self.assertEqual((self.records / (first + ".sha256")).read_text(), digest + "\n")
        self.assertEqual(self.records.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.script / backup.BACKUP_ROOT / first / backup.COPIES / "zenity-0").read_bytes(), b"static")
        with self.assertRaises(FileExistsError):
            backup._write_new(os.open(self.script / backup.BACKUP_ROOT / first, os.O_RDONLY), backup.MANIFEST, b"{}")

    def test_shared_storage_is_used_and_checked_against_the_private_record(self):
        # Shared storage: a group-writable folder (owners and modes there are not the user's own).
        self.script.chmod(0o2770)
        self.addCleanup(self.script.chmod, 0o700)
        (self.script / backup.BACKUP_ROOT).mkdir(mode=0o777)
        (self.script / backup.BACKUP_ROOT).chmod(0o777)
        name, digest = backup.save(self.script, self.home, self.manifest(), {})
        self.assertEqual(backup.load(self.script, self.home, name)[1], digest)
        path = self.script / backup.BACKUP_ROOT / name / backup.MANIFEST
        path.chmod(0o600)
        path.write_text(path.read_text().replace('"1"', '"2"'))  # Another writer changes the runtime version.
        with self.assertRaisesRegex(Invalid, "differs from the private record"):
            backup.load(self.script, self.home, name)
        other, _ = backup.save(self.script, self.home, self.manifest(), {})
        (self.records / (other + ".sha256")).unlink()  # A backup this tool did not record here.
        with self.assertRaisesRegex(Invalid, "not recorded"):
            backup.load(self.script, self.home, other)
        self.records.chmod(0o770)
        self.addCleanup(self.records.chmod, 0o700)
        with self.assertRaisesRegex(Invalid, "private backup records unsafe"):
            backup.save(self.script, self.home, self.manifest(), {})

    def test_an_altered_or_foreign_manifest_is_refused(self):
        name, _ = backup.save(self.script, self.home, self.manifest(), {})
        path = self.script / backup.BACKUP_ROOT / name / backup.MANIFEST
        record = self.records / (name + ".sha256")
        for change in ({"schema_version": 2}, {"name": "other"}, {"links": {"items": [{"path": "../x", "target": "/a"}]}},
                       {"links": {"items": [{"path": "a", "target": "relative"}]}},
                       {"descriptors": {"42": {"items": [{"path": "a", "kind": "fifo", "value": "", "mode": 0}]}}}):
            with self.subTest(change=change):
                raw = json.dumps({**self.manifest(name=name), **change}).encode()
                path.chmod(0o600)
                path.write_bytes(raw)
                record.unlink()
                record.write_text(hashlib.sha256(raw).hexdigest() + "\n")  # Recorded: only the shape refuses it.
                with self.assertRaises((Invalid, ValueError)):
                    backup.load(self.script, self.home, name)
        for bad in ("../x", "native-backup-1", "plan-0.json"):
            with self.subTest(name=bad), self.assertRaises(Invalid):
                backup.load(self.script, self.home, bad)

    def test_refused_without_proot_as_root_or_after_a_rewrite(self):
        runtime = self.root / "runtime"
        (runtime / "etc/droiddeck").mkdir(parents=True)
        with patch("preparation_common.root_user", return_value=False):
            self.assertIsNone(backup.refusal(runtime, {}))
            self.assertEqual(backup.refusal(runtime, {"DDNATV_ROOT": "/r"}), "without-proot")
            for marker in backup.MARKERS:
                with self.subTest(marker=marker):
                    path = runtime / marker
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.symlink_to("/nowhere")  # Present even as a dangling link.
                    self.assertEqual(backup.refusal(runtime, {}), "native-rewrite-present")
                    path.unlink()
        with patch("preparation_common.root_user", return_value=True):
            self.assertEqual(backup.refusal(runtime, {}), "root-user")


class ReadTests(Fixture):
    def test_dosdevices_of_every_library(self):
        steam = self.root / "Steam"
        card = self.root / "card"
        for library, name in ((steam, "42"), (card, "7")):
            folder = library / "steamapps/compatdata" / name / "pfx/dosdevices"
            folder.mkdir(parents=True)
            (folder / "c:").symlink_to("../drive_c")
            (folder / "z:").symlink_to("/")
            (folder / "note").write_text("not a link")
        (steam / "steamapps/libraryfolders.vdf").write_text(
            '"libraryfolders"\n{\n "0"\n {\n  "path" "' + str(steam) + '"\n }\n "1"\n {\n  "path" "' + str(card) +
            '"\n }\n}\n')
        found = backup.dosdevices(steam)
        self.assertEqual(sorted(found), sorted(str(library / "steamapps/compatdata" / name / "pfx/dosdevices")
                                               for library, name in ((steam, "42"), (card, "7"))))
        self.assertEqual({item["status"] for item in found.values()}, {"read"})
        self.assertEqual(next(iter(found.values()))["links"], {"c:": "../drive_c", "z:": "/"})
        (steam / "steamapps/libraryfolders.vdf").write_text("broken {")
        self.assertEqual(backup.dosdevices(steam)["libraryfolders.vdf"]["status"], "unreadable")

    def test_zenity_of_each_slot(self):
        steam = self.root / "Steam"
        tools = steam / "compatibilitytools.d"
        import preparation_slot_manifest as manifest
        for index, name in enumerate(("a", "b")):
            path = tools / (manifest.SLOT_PREFIX + name) / backup.ZENITY
            path.parent.mkdir(parents=True)
            if index == 0:
                path.write_bytes(b"static program")
                path.chmod(0o755)
        (tools / "other").mkdir()
        items, copies = backup.zenity_files(steam)
        self.assertEqual([item["status"] for item in items], ["read", "missing"])
        self.assertEqual((items[0]["mode"], copies[items[0]["copy"]]), (0o755, b"static program"))


class LinkTests(unittest.TestCase):
    """A runtime as DroidDeck 0.7.11 leaves it before and after the option (NativeGuest relinking)."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.runtime = Path(temporary.name) / "linuxfs"
        lib = self.runtime / "usr/lib/aarch64-linux-gnu"
        lib.mkdir(parents=True)
        (self.runtime / ".version").write_text("1.0")
        (lib / "ld-linux-aarch64.so.1").write_bytes(b"loader")
        (lib / "ld-linux-aarch64.so.1").chmod(0o755)
        (lib / "libc.so.6").write_bytes(b"libc")
        (lib / "libc.so.6").chmod(0o644)
        (self.runtime / "usr/lib/ld-linux-aarch64.so.1").symlink_to("aarch64-linux-gnu/ld-linux-aarch64.so.1")
        (self.runtime / "usr/lib/libc.so.6").symlink_to("/usr/lib/aarch64-linux-gnu/libc.so.6")
        self.drives = self.runtime / "root/.local/share/Steam/steamapps/compatdata/42/pfx/dosdevices"
        self.drives.mkdir(parents=True)
        (self.drives / "c:").symlink_to("../drive_c")
        (self.drives / "z:").symlink_to("/")
        (self.drives / "d:").symlink_to("/mnt/droiddeck-sd")
        (self.runtime / "etc/alternatives").mkdir(parents=True)
        (self.runtime / "etc/alternatives/editor").symlink_to("/usr/bin/missing-editor")  # Broken: relinked too.
        (self.runtime / "proc").mkdir()
        (self.runtime / "proc/self").symlink_to("/usr")  # A bound folder is never entered.
        self.links = backup.relinked_links(self.runtime)
        self.loaders, self.copies = backup.loader_files(self.runtime)
        self.manifest = {"runtime_version": {"status": "read", "version": "1.0"}, "links": self.links,
                         "loader_files": self.loaders}

    def relink(self):
        """What relinkAbsoluteSymlinks and the seccomp patch do."""
        for item in self.links["items"]:
            path = self.runtime / item["path"]
            relative = os.path.relpath(self.runtime / item["target"].lstrip("/"), path.parent)
            path.unlink()
            path.symlink_to(relative)
        (self.runtime / backup.NATIVE_LINKS).parent.mkdir(parents=True, exist_ok=True)
        (self.runtime / backup.NATIVE_LINKS).write_text("1.0/2")
        loader = self.runtime / "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"
        loader.unlink()
        loader.write_bytes(b"patched")
        loader.chmod(0o755)
        libc = self.runtime / "usr/lib/aarch64-linux-gnu/libc.so.6"
        libc.chmod(0o755)

    def targets(self):
        return {item["path"]: os.readlink(self.runtime / item["path"]) for item in self.links["items"]}

    def test_the_backup_lists_what_the_app_rewrites(self):
        self.assertEqual(self.links["status"], "read")
        self.assertEqual([item["path"] for item in self.links["items"]], [
            "etc/alternatives/editor", "root/.local/share/Steam/steamapps/compatdata/42/pfx/dosdevices/z:",
            "usr/lib/libc.so.6"])

    def test_a_folder_named_like_a_kept_one_is_entered_below_the_top(self):
        for name in ("data", "system", "mnt"):
            (self.runtime / "usr/share" / name).mkdir(parents=True)
            (self.runtime / "usr/share" / name / "link").symlink_to("/etc/alternatives")
        self.assertEqual([item["path"] for item in backup.relinked_links(self.runtime)["items"]][-3:], [
            "usr/share/data/link", "usr/share/mnt/link", "usr/share/system/link"])
        self.assertIn("proc", self.links["skipped"])
        self.assertEqual([(item["path"], item["real_path"], item["mode"]) for item in self.loaders], [
            ("usr/lib/ld-linux-aarch64.so.1", "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", 0o755),
            ("usr/lib/aarch64-linux-gnu/libc.so.6", "usr/lib/aarch64-linux-gnu/libc.so.6", 0o644)])
        self.assertEqual(sorted(self.copies.values()), [b"libc", b"loader"])
        for target, rewritten in (("/", True), ("/usr", True), ("/proc", False), ("/mnt/droiddeck-sd", False),
                                  ("/datafile", True), ("/data/x", False), ("relative", False)):
            with self.subTest(target=target):
                self.assertIs(backup.rewritten_by_app(target), rewritten)

    def test_a_folder_on_another_file_system_is_not_entered(self):
        real = os.lstat
        runtime = str(self.runtime)

        def lstat(path, *arguments, **keywords):
            found = real(path, *arguments, **keywords)
            if str(path) != runtime:
                return found
            cls, (values, extra) = found.__reduce__()
            values = list(values)
            values[2] += 1  # st_dev: every folder below now seems to be on another file system.
            return cls(values, extra)
        with patch.object(backup.os, "lstat", lstat):
            found = backup.relinked_links(self.runtime)
        self.assertEqual(found["items"], [])
        self.assertEqual(found["skipped"], ["etc", "proc", "root", "usr"])

    def test_links_and_modes_are_put_back_and_running_again_changes_nothing(self):
        before = self.targets()
        self.relink()
        preview = backup.put_back_links(self.runtime, self.manifest, apply=False)
        self.assertEqual(preview["marker"], "removed")
        self.assertTrue((self.runtime / backup.NATIVE_LINKS).exists())  # A check alone changes nothing.
        self.assertEqual({item["result"] for item in preview["links"]}, {"restored"})
        done = backup.put_back_links(self.runtime, self.manifest)
        self.assertEqual((done["marker"], done["same_version"]), ("removed", True))
        self.assertFalse((self.runtime / backup.NATIVE_LINKS).exists())
        self.assertEqual(self.targets(), before)
        self.assertEqual([item["result"] for item in done["loader_files"]], ["different", "restored"])
        self.assertEqual((self.runtime / "usr/lib/aarch64-linux-gnu/libc.so.6").stat().st_mode & 0o7777, 0o644)
        self.assertEqual(sorted(os.listdir(self.drives)), ["c:", "d:", "z:"])  # No temporary link is left.
        loader = self.runtime / "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"
        loader.write_bytes(b"loader")  # The content is put back by hand (the file app).
        loader.chmod(0o700)
        again = backup.put_back_links(self.runtime, self.manifest)
        self.assertEqual(again["marker"], "absent")
        self.assertEqual({item["result"] for item in again["links"]}, {"same"})
        self.assertEqual([item["result"] for item in again["loader_files"]], ["restored", "same"])
        self.assertEqual(loader.stat().st_mode & 0o7777, 0o755)

    def test_other_targets_missing_links_and_parents_that_are_links_stay(self):
        self.relink()
        z = self.drives / "z:"
        z.unlink()
        z.symlink_to("../drive_c")  # Another place.
        (self.runtime / "etc/alternatives/editor").unlink()
        (self.runtime / "etc/alternatives/editor").write_text("now a file")
        (self.runtime / "usr/lib").rename(self.runtime / "usr/lib-moved")
        (self.runtime / "usr/lib").symlink_to("lib-moved")
        done = backup.put_back_links(self.runtime, self.manifest)
        self.assertEqual({item["path"]: item["result"] for item in done["links"]}, {
            "etc/alternatives/editor": "not-a-link",
            "root/.local/share/Steam/steamapps/compatdata/42/pfx/dosdevices/z:": "other-target",
            "usr/lib/libc.so.6": "parent"})
        self.assertEqual(os.readlink(z), "../drive_c")
        self.assertEqual({item["result"] for item in done["loader_files"]}, {"parent"})

    def test_another_runtime_version_puts_back_only_the_links_in_root(self):
        self.relink()
        (self.runtime / ".version").write_text("2.0")
        (self.runtime / backup.NATIVE_CONF).parent.mkdir(parents=True)
        (self.runtime / backup.NATIVE_CONF).write_text("\n")
        done = backup.put_back_links(self.runtime, self.manifest)
        self.assertEqual((done["same_version"], done["native_conf"]), (False, True))
        self.assertEqual({item["path"]: item["result"] for item in done["links"]}, {
            "etc/alternatives/editor": "other-version",
            "root/.local/share/Steam/steamapps/compatdata/42/pfx/dosdevices/z:": "restored",
            "usr/lib/libc.so.6": "other-version"})
        self.assertEqual({item["result"] for item in done["loader_files"]}, {"other-version"})

    def test_an_error_in_one_link_is_named_and_the_rest_goes_on(self):
        self.relink()
        real = os.rename

        def rename(source, target, **keywords):
            if target == "z:":
                raise OSError(errno.EACCES, "Permission denied")
            return real(source, target, **keywords)
        with patch.object(backup.os, "rename", rename):
            done = backup.put_back_links(self.runtime, self.manifest)
        self.assertEqual({item["path"]: item["result"] for item in done["links"]}, {
            "etc/alternatives/editor": "restored",
            "root/.local/share/Steam/steamapps/compatdata/42/pfx/dosdevices/z:": "failed",
            "usr/lib/libc.so.6": "restored"})
        self.assertEqual(sorted(os.listdir(self.drives)), ["c:", "d:", "z:"])  # The temporary link is gone.
        compact = backup._compact("links", done)
        self.assertEqual(compact["links"]["counts"], {"restored": 2, "failed": 1})
        self.assertEqual(compact["links"]["items"], [
            {"path": "root/.local/share/Steam/steamapps/compatdata/42/pfx/dosdevices/z:", "result": "failed",
             "error": "EACCES"}])

    def test_an_incomplete_backup_says_so(self):
        manifest = {**FolderTests.manifest(self), "links": {"status": "too-many-entries", "items": []},
                    "descriptors": {"42": {"status": "read", "items": [], "unread": 1}},
                    "descriptors_scope": "registered-games",
                    "zenity": [{"slot": "A", "status": "unreadable"}, {"slot": "B", "status": "missing"}],
                    "dosdevices": {"x/pfx/dosdevices": {"status": "read", "links": {}}}}
        self.assertEqual(backup.incomplete(manifest), ["links-too-many-entries", "descriptors-42", "zenity-A"])
        lines = backup.summary_lines(manifest)
        self.assertIn("不完全な控えです。読めなかったもの: links-too-many-entries、descriptors-42、zenity-A", lines)
        self.assertEqual(backup.incomplete({**manifest, "links": {"status": "read", "items": []},
                                            "descriptors": {}, "zenity": []}), [])
        self.assertEqual(backup.incomplete({**manifest, "runtime_version": {"status": "unreadable"},
                                            "links": {"status": "read", "items": []}, "descriptors": {},
                                            "zenity": []}), ["runtime-version-unreadable"])

    def test_a_marker_that_cannot_be_removed_puts_nothing_back(self):
        self.relink()
        (self.runtime / backup.NATIVE_LINKS).unlink()
        (self.runtime / backup.NATIVE_LINKS).mkdir()
        relinked = self.targets()
        done = backup.put_back_links(self.runtime, self.manifest)
        self.assertEqual((done["marker"], done["links"], done["loader_files"]), ("not-removable", [], []))
        self.assertEqual(self.targets(), relinked)


def scopes(report):
    """The writes of a result other than the result file itself."""
    return [item["scope"] for item in report["writes"] if item["scope"] != "report-only"]


def run_operation(kind, script, text, home, stream=None, **options):
    """recovery.sh 12 or 13 as the menu runs it, with the configuration check left out."""
    import io

    import preparation_selection as selection
    output = io.StringIO()
    operation = backup.interactive_put_back_links if kind == "links" else backup.interactive_put_back_descriptors
    # The tests also run as UID 0, where 12 and 13 are refused: the success paths run as an ordinary user.
    with patch.object(selection, "validate_selection_config"), patch("preparation_common.root_user", return_value=False):
        status, saved = operation(script, None, {}, input_stream=stream or io.StringIO(text), output_stream=output,
                                  environment={}, home=home, **options)
    return status, json.loads(Path(saved).read_text()) if saved else None, output.getvalue()


class DescriptorOperationTests(Fixture):
    """recovery.sh 13."""

    def setUp(self):
        super().setUp()
        self.home = self.root / "home"
        compatdata = self.home / ".local/share/Steam/steamapps/compatdata"
        compatdata.mkdir(parents=True)
        (self.root / "compatdata/42").rename(compatdata / "42")
        self.prefix = compatdata / "42"
        self.data = self.prefix / backup.SHARED_DATA
        self.script = self.root / "script"
        self.script.mkdir(mode=0o700)
        self.mark("", mode=0o755)
        self.mark("Vendor/file.bin", mode=0o640)
        manifest = FolderTests.manifest(self, descriptors={"42": backup.descriptors(self.prefix)})
        self.name, self.digest = backup.save(self.script, self.home, manifest, {})
        os.removexattr(self.data / "Vendor/file.bin", backup.WINE_SD)  # What heal_wine_entry does.
        (self.data / "Vendor/file.bin").chmod(0o660)

    def run13(self, text):
        return run_operation("descriptors", self.script, text, self.home)

    def test_the_chosen_backup_is_put_back_after_a_confirmation(self):
        status, report, output = self.run13("1\nq\n")
        self.assertEqual((status, report), (0, None), output)
        self.assertIn("1. " + self.name, output)
        self.assertIn("ハッシュ: " + self.digest, output)
        self.assertIn("ID 42 の記述子: 戻した 1件、同じ 1件", output)
        self.assertIsNone(self.value("Vendor/file.bin"))
        status, report, output = self.run13("1\n1\n")
        self.assertEqual((status, report["status"], report["backup_sha256"]), (2, "done", self.digest), output)
        self.assertEqual(report["mode"], "native-descriptors-result")
        self.assertEqual((self.value("Vendor/file.bin"), self.mode("Vendor/file.bin")), (SD, 0o640))
        self.assertEqual(report["result"]["42"], {"counts": {"same": 1, "restored": 1}, "items": [], "items_not_listed": 0})
        self.assertEqual(report["preview"]["42"]["counts"], {"same": 1, "restored": 1})
        os.setxattr(self.data / "Vendor/file.bin", backup.WINE_SD, OTHER_SD)
        status, report, output = self.run13("1\n1\n")
        self.assertIn("控えと一致しない項目があります。このゲームは起動しないでください。", output)
        self.assertEqual(report["result"]["42"]["items"], [{"path": "Vendor/file.bin", "result": "different"}])
        self.assertEqual(self.value("Vendor/file.bin"), OTHER_SD)

    def test_a_running_game_or_a_bad_choice_stops_before_writing(self):
        from preparation_processes import ProcessStopCheck
        with patch.object(ProcessStopCheck, "check", return_value={"clear_in_view": False}):
            _, report, output = self.run13("1\n1\n")
        self.assertEqual((report["status"], report["stage"]), ("stopped", "native-descriptors-write"), output)
        self.assertIn("game prefix in use: 42", report["reason"])
        self.assertEqual(scopes(report), ["native-descriptors-partial-preserve-and-inspect"])
        self.assertIsNone(self.value("Vendor/file.bin"))
        _, report, output = self.run13("2\n")
        self.assertEqual((report["status"], report["stage"], scopes(report)), ("stopped", "native-backup-choice", []))
        self.assertIsNone(self.value("Vendor/file.bin"))

    def test_without_proot_or_as_user_id_0_nothing_is_done(self):
        import io
        for environment, root in (({"DDNATV_ROOT": "/"}, False), ({}, True)):
            output = io.StringIO()
            with patch("preparation_common.root_user", return_value=root):
                status, saved = backup.interactive_put_back_descriptors(
                    self.script, None, {}, input_stream=io.StringIO("1\n1\n"), output_stream=output,
                    environment=environment, home=self.home)
            self.assertEqual((status, saved), (1, None))
            self.assertIn("この操作はできません", output.getvalue())
        self.assertIsNone(self.value("Vendor/file.bin"))

    def test_an_answer_that_cannot_be_read_makes_no_backup(self):
        import io

        class Broken:
            def readline(self, size):
                raise OSError(errno.EIO, "input")
        report, output = {}, io.StringIO()
        backup.offer_backup(report, stream=Broken(), output=output, directory=self.script, home=self.home,
                            runtime_root=self.root, environment={}, steam=self.home, games=[])
        self.assertEqual(report["native_backup"], {"status": "input-unreadable", "error_class": "OSError"})
        self.assertIn("入力を読めませんでした", output.getvalue())

    def test_a_prefix_locked_by_droiddeck_stops_before_writing(self):
        import fcntl
        fd = os.open(self.prefix / "pfx", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)  # As heal_shared_data holds it while it changes ProgramData.
        _, report, output = self.run13("1\n1\n")
        self.assertEqual((report["status"], report["stage"]), ("stopped", "native-descriptors-write"), output)
        self.assertIn("game prefix in use: 42", report["reason"])
        self.assertIsNone(self.value("Vendor/file.bin"))
        fcntl.flock(fd, fcntl.LOCK_UN)
        _, report, output = self.run13("1\n1\n")
        self.assertEqual(report["status"], "done", output)
        self.assertEqual(self.value("Vendor/file.bin"), SD)

    def test_a_prefix_that_cannot_be_opened_is_named_and_the_other_games_go_on(self):
        self.mark("Vendor/file.bin", mode=0o640)
        found = backup.descriptors(self.prefix)
        os.removexattr(self.data / "Vendor/file.bin", backup.WINE_SD)
        other = self.prefix.parent / "43"
        (other / "elsewhere").mkdir(parents=True)
        (other / "pfx").symlink_to(other / "elsewhere")  # Not locked, not written: "parent" for each item.
        script = self.root / "script-43"
        script.mkdir(mode=0o700)
        backup.save(script, self.home, FolderTests.manifest(self, descriptors={"42": found, "43": found}), {})
        status, report, output = run_operation("descriptors", script, "1\n1\n", self.home)
        self.assertEqual((status, report["status"]), (2, "done"), output)
        self.assertEqual(report["result"]["42"]["counts"], {"same": 1, "restored": 1})
        self.assertEqual(set(report["result"]["43"]["counts"]), {"parent"})
        self.assertEqual(self.value("Vendor/file.bin"), SD)

    def test_the_prefix_stays_locked_while_its_items_are_written(self):
        import fcntl
        original, tried = backup.put_back_descriptors, []

        def written(prefix, items, apply=True):
            if apply:
                fd = os.open(Path(prefix) / "pfx", os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(fd)
                tried.append(prefix)
            return original(prefix, items, apply)
        with patch.object(backup, "put_back_descriptors", side_effect=written):
            _, report, output = self.run13("1\n1\n")
        self.assertEqual((report["status"], len(tried)), ("done", 1), output)
        fd = os.open(self.prefix / "pfx", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # Let go afterwards.

    def test_a_result_near_the_limit_is_saved_with_the_counts_only(self):
        import preparation_common
        os.setxattr(self.data / "Vendor/file.bin", backup.WINE_SD, OTHER_SD)
        with patch.object(preparation_common, "MAX_REPORT", (64 << 10) + 1):
            _, report, output = self.run13("1\n1\n")
        self.assertIs(report["items_left_out_for_size"], True, output)
        self.assertEqual(report["result"]["42"]["items"], [])
        self.assertEqual(report["result"]["42"]["items_not_listed"], 1)
        self.assertEqual(report["result"]["42"]["counts"], {"same": 1, "different": 1})

    def test_a_result_too_large_keeps_only_the_counts(self):
        items = [{"path": "あ" * 200 + str(number), "result": "different"} for number in range(1000)]
        part = {"counts": {"different": 1000}, "items": items, "items_not_listed": 5}
        report = {"preview": {"42": dict(part)}, "result": {"42": dict(part, items=list(items))}}
        backup._fit(report)
        self.assertEqual(report["result"]["42"], {"counts": {"different": 1000}, "items": [], "items_not_listed": 1005})
        self.assertEqual(report["preview"]["42"]["items"], [])
        self.assertIs(report["items_left_out_for_size"], True)
        small = {"result": {"42": {"counts": {"different": 1}, "items": items[:1], "items_not_listed": 0}}}
        backup._fit(small)
        self.assertEqual((small["result"]["42"]["items"], "items_left_out_for_size" in small), (items[:1], False))

    def test_without_a_backup_nothing_is_asked(self):
        status, report, output = run_operation("descriptors", self.root, "", self.home)
        self.assertEqual((status, report), (0, None))
        self.assertIn("控えがありません", output)


class LinkOperationTests(LinkTests):
    """recovery.sh 12."""

    test_the_backup_lists_what_the_app_rewrites = None
    test_a_folder_on_another_file_system_is_not_entered = None
    test_links_and_modes_are_put_back_and_running_again_changes_nothing = None
    test_other_targets_missing_links_and_parents_that_are_links_stay = None
    test_another_runtime_version_puts_back_only_the_links_in_root = None
    test_a_marker_that_cannot_be_removed_puts_nothing_back = None
    test_an_error_in_one_link_is_named_and_the_rest_goes_on = None
    test_an_incomplete_backup_says_so = None

    def setUp(self):
        super().setUp()
        self.script = self.runtime.parent / "script"
        self.script.mkdir(mode=0o700)
        manifest = {**FolderTests.manifest(self), **self.manifest}
        self.name, self.digest = backup.save(self.script, self.runtime / "root", manifest, self.copies)
        self.before = self.targets()
        self.relink()

    def run12(self, text):
        return run_operation("links", self.script, text, self.runtime / "root", runtime_root=self.runtime)

    def test_links_are_put_back_after_a_confirmation(self):
        status, report, output = self.run12("1\nq\n")
        self.assertEqual((status, report), (0, None), output)
        self.assertIn("本体の印 " + backup.NATIVE_LINKS + ": 消します", output)
        self.assertTrue((self.runtime / backup.NATIVE_LINKS).exists())
        status, report, output = self.run12("1\n1\n")
        self.assertEqual((status, report["status"], report["backup"]), (2, "done", self.name), output)
        self.assertEqual(self.targets(), self.before)
        self.assertFalse((self.runtime / backup.NATIVE_LINKS).exists())
        self.assertIn("本体の印 " + backup.NATIVE_LINKS + ": 消しました", output)
        self.assertIn("違う: usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", output)  # The patched loader.

    def test_a_marker_that_cannot_be_removed_is_reported_without_asking(self):
        (self.runtime / backup.NATIVE_LINKS).unlink()
        (self.runtime / backup.NATIVE_LINKS).mkdir()
        relinked = self.targets()
        status, report, output = self.run12("1\n")
        self.assertEqual((status, report["status"], scopes(report)), (2, "stopped", []), output)
        self.assertIn("消せないため、何も戻しません", output)
        self.assertEqual(self.targets(), relinked)

    def test_a_marker_that_cannot_be_removed_at_the_write_stops(self):
        import io
        runtime = self.runtime

        class Answers(io.StringIO):
            def readline(self, size=-1):
                line = super().readline(size)
                if self.tell() == len(self.getvalue()):  # The confirmation: the app writes the marker again.
                    (runtime / backup.NATIVE_LINKS).unlink()
                    (runtime / backup.NATIVE_LINKS).mkdir()
                return line
        relinked = self.targets()
        status, report, output = run_operation("links", self.script, "", self.runtime / "root",
                                               stream=Answers("1\n1\n"), runtime_root=self.runtime)
        self.assertEqual((status, report["status"], scopes(report)), (2, "stopped", []), output)
        self.assertIn("消せなかったため、何も戻していません", output)
        self.assertEqual(self.targets(), relinked)

    def test_a_game_running_from_another_library_stops_before_writing(self):
        library = self.runtime.parent / "sd"
        (library / "steamapps/compatdata/77").mkdir(parents=True)
        steam = self.runtime / "root/.local/share/Steam"
        (steam / "steamapps/libraryfolders.vdf").write_text(
            '"libraryfolders"\n{\n "1"\n {\n  "path" "' + str(library) + '"\n }\n}\n')
        with patch.object(backup, "_clear", side_effect=lambda folder, proc_root: folder.name != "77"):
            _, report, output = self.run12("1\n1\n")
        self.assertEqual((report["status"], report["stage"]), ("stopped", "native-links-write"), output)
        self.assertIn("game prefix in use: 77", report["reason"])
        (steam / "steamapps/libraryfolders.vdf").write_bytes(b"\xff")  # A list that cannot be read stops.
        _, report, output = self.run12("1\n1\n")
        self.assertEqual((report["status"], report["stage"], report["reason"]),
                         ("stopped", "native-links-check", "library folders unreadable"), output)  # Before asking.
        self.assertTrue((self.runtime / backup.NATIVE_LINKS).exists())

    def test_a_library_added_after_the_confirmation_is_checked_under_the_lock(self):
        import io
        library = self.runtime.parent / "sd"
        (library / "steamapps/compatdata/77").mkdir(parents=True)
        vdf = self.runtime / "root/.local/share/Steam/steamapps/libraryfolders.vdf"

        class Answers(io.StringIO):
            def readline(self, size=-1):
                line = super().readline(size)
                if self.tell() == len(self.getvalue()):  # The confirmation: an SD card is added meanwhile.
                    vdf.write_text('"libraryfolders"\n{\n "1"\n {\n  "path" "' + str(library) + '"\n }\n}\n')
                return line
        with patch.object(backup, "_clear", side_effect=lambda folder, proc_root: folder.name != "77"):
            _, report, output = run_operation("links", self.script, "", self.runtime / "root",
                                              stream=Answers("1\n1\n"), runtime_root=self.runtime)
        self.assertEqual((report["status"], report["stage"]), ("stopped", "native-links-write"), output)
        self.assertIn("game prefix in use: 77", report["reason"])
        self.assertTrue((self.runtime / backup.NATIVE_LINKS).exists())

    def test_a_library_list_that_cannot_be_used_is_unreadable(self):
        steam = self.runtime.parent / "steam"
        (steam / "steamapps").mkdir(parents=True)
        vdf = steam / "steamapps/libraryfolders.vdf"
        vdf.write_text('"libraryfolders"\n{\n "contentstatsid" "-1"\n "0"\n {\n  "path" "/x"\n }\n}\n')
        self.assertEqual(backup.library_folders(steam), ([steam, Path("/x")], True))
        for text in ('"libraryfolders" "x"\n', '"libraryfolders"\n{\n "0"\n {\n  "path" "x"\n }\n}\n',
                     '"libraryfolders"\n{\n "0" "x"\n}\n'):
            vdf.write_text(text)
            self.assertFalse(backup.library_folders(steam)[1], text)

    def test_a_running_game_stops_before_writing(self):
        from preparation_processes import ProcessStopCheck
        with patch.object(ProcessStopCheck, "check", return_value={"clear_in_view": False}):
            _, report, output = self.run12("1\n1\n")
        self.assertEqual((report["status"], report["stage"]), ("stopped", "native-links-write"), output)
        self.assertTrue((self.runtime / backup.NATIVE_LINKS).exists())
        self.assertNotEqual(self.targets(), self.before)


if __name__ == "__main__":
    unittest.main()
