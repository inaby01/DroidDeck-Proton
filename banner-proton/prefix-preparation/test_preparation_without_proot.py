#!/usr/bin/env python3
"""The tool when DroidDeck runs without proot (DDNATV_ROOT; design: app update 8), simulated: the hook
reports getuid() and stat owners as 0 while fstat reports the real owner. Under proot nothing changes."""

import contextlib
import errno
import io
import os
import runpy
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

runpy.run_path(str(Path(__file__).with_name("prepare_game.py")))
import preparation_batch as batch
import preparation_common as common
import preparation_dependency_install as dep
import preparation_installer_log as log
import preparation_processes as processes
import preparation_selection as selection

WITHOUT = {"DDNATV_ROOT": "/data/data/app/files/runtime/root"}


def restore_owner_view(test):
    real = (os.fstat, os.stat)

    def undo():
        os.fstat, os.stat = real
        common._OWNER_VIEW.clear()
    test.addCleanup(undo)


class OwnerViewTests(unittest.TestCase):
    def setUp(self):
        restore_owner_view(self)
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.file = Path(temporary.name) / "file"
        self.file.write_bytes(b"data")

    def hooked(self):
        """getuid() 0 and getresuid() the real ids, as under the hook."""
        uid, gid = os.getuid(), os.getgid()
        real = (uid if uid else 10000, gid if gid else 10000)
        return real, (patch.object(os, "getresuid", return_value=(real[0],) * 3),
                      patch.object(os, "getresgid", return_value=(real[1],) * 3),
                      patch.object(os, "getuid", return_value=0), patch.object(os, "getgid", return_value=0))

    def test_under_proot_nothing_changes(self):
        before = (os.fstat, os.stat)
        self.assertFalse(common.adjust_owner_view({}))
        self.assertEqual((os.fstat, os.stat), before)

    def test_without_proot_but_same_ids_nothing_changes(self):
        before = (os.fstat, os.stat)
        self.assertFalse(common.adjust_owner_view(WITHOUT))
        self.assertEqual((os.fstat, os.stat), before)

    def test_under_proot_other_ids_change_nothing(self):
        # A fake root under proot (sudo, su) has other real ids, but no DDNATV_ROOT: the view stays.
        before = (os.fstat, os.stat)
        _, patches = self.hooked()
        with patches[0], patches[1], patches[2], patches[3]:
            self.assertFalse(common.adjust_owner_view({}))
        self.assertEqual((os.fstat, os.stat), before)

    def test_fstat_reports_the_owner_stat_reports(self):
        real, patches = self.hooked()
        with patches[0], patches[1], patches[2], patches[3]:
            self.assertTrue(common.adjust_owner_view(WITHOUT))
            self.assertTrue(common.adjust_owner_view(WITHOUT))  # once
        descriptor = os.open(self.file, os.O_RDONLY)
        self.addCleanup(os.close, descriptor)
        kernel = common.kernel_fstat(descriptor)
        for adjusted in (os.fstat(descriptor), os.stat(descriptor)):
            if kernel.st_uid == real[0]:
                self.assertEqual(adjusted.st_uid, 0)
            if kernel.st_gid == real[1]:
                self.assertEqual(adjusted.st_gid, 0)
            for name in ("st_mode", "st_ino", "st_dev", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink"):
                self.assertEqual(getattr(adjusted, name), getattr(kernel, name), name)
            self.assertEqual(adjusted.st_mtime, kernel.st_mtime)
        # A path is stat as before (the hook already shows 0 there).
        self.assertEqual(os.stat(self.file).st_uid, common._KERNEL_STAT(self.file).st_uid)

    def test_other_owners_are_left_alone(self):
        result = common._adjusted(os.stat(self.file), (424242, 424243), (0, 0))
        self.assertEqual((result.st_uid, result.st_gid), (os.stat(self.file).st_uid, os.stat(self.file).st_gid))
        shown = common._adjusted(os.stat(self.file), (os.stat(self.file).st_uid, 424243), (7, 8))
        self.assertEqual((shown.st_uid, shown.st_gid), (7, os.stat(self.file).st_gid))


class GuestPathTests(unittest.TestCase):
    def test_strips_the_runtime_root_only_without_proot(self):
        root = WITHOUT["DDNATV_ROOT"]
        self.assertEqual(common.guest_path(root + "/home/user/bundle", WITHOUT), "/home/user/bundle")
        self.assertEqual(common.guest_path(root + "/", WITHOUT), "/")
        self.assertEqual(common.guest_path(root + "/home", {}), root + "/home")
        self.assertEqual(common.guest_path(root + "x/home", WITHOUT), root + "x/home")
        self.assertEqual(common.guest_path("/storage/emulated/0/x", WITHOUT), "/storage/emulated/0/x")
        self.assertEqual(common.guest_path(root + "/a", {"DDNATV_ROOT": root + "/"}), "/a")
        self.assertEqual(common.guest_path("/a", {"DDNATV_ROOT": ""}), "/a")

    def test_strips_the_runtime_root_as_the_kernel_names_it_too(self):
        # The hook names the libraries it adds with DDNATV_ROOT's links resolved (/data/user/0 is a link to
        # /data/data), and nothing maps one to the other by name (1.4.2).
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        host = Path(os.path.realpath(temporary.name))
        (host / "data/app/files/linuxfs").mkdir(parents=True)
        (host / "user0").symlink_to(host / "data")
        written, kernel = str(host / "user0/app/files/linuxfs"), str(host / "data/app/files/linuxfs")
        environment = {"DDNATV_ROOT": written}
        for root in (written, kernel):
            with self.subTest(root=root):
                self.assertEqual(common.guest_path(root + "/usr/lib/x.so", environment), "/usr/lib/x.so")
                self.assertEqual(common.guest_path(root + "/usr/lib/x.so", {"DDNATV_ROOT": root + "/"}), "/usr/lib/x.so")
                self.assertEqual(common.guest_path(root + "/x", {}), root + "/x")
                self.assertEqual(common.guest_path(root + "x/usr", environment), root + "x/usr")
                self.assertEqual(common.guest_path(root, environment), root)
        self.assertEqual(common.guest_path(str(host / "data/app/files/other/x"), environment),
                         str(host / "data/app/files/other/x"))
        # The hook adds DDNATV_ROOT in the kernel's spelling where a program started without it, while the
        # libraries the app named keep the link's spelling: either is the runtime.
        self.assertEqual(common.guest_path(written + "/usr/lib/x.so", {"DDNATV_ROOT": kernel}), "/usr/lib/x.so")
        self.assertEqual(common.guest_path(kernel + "/usr/lib/x.so", {"DDNATV_ROOT": kernel}), "/usr/lib/x.so")
        # Only a leading part that resolves where the root does: not its folder, a sibling or the root itself.
        for value in (str(host / "user0/app/files/x"), str(host / "user0/app/files/linuxfsx/usr"), written,
                      "relative/path"):
            with self.subTest(value=value):
                self.assertEqual(common.guest_path(value, {"DDNATV_ROOT": kernel}), value)
        # Not through a folder that is not there or "..": they would name any place (Codex review of 1.4.2, low 3).
        for value in (written + "/missing/../usr/lib/x.so", written + "/./usr/lib/x.so", written + "//usr/lib/x.so"):
            with self.subTest(value=value):
                self.assertEqual(common.guest_path(value, {"DDNATV_ROOT": kernel}), value)
        # The leading folders must be there: a root not there is not found under another spelling
        # (Fable review of the Codex fixes of 1.4.2, medium 1).
        missing = str(host / "data/app/files/absent")
        self.assertEqual(common.guest_path(str(host / "user0/app/files/absent/usr"), {"DDNATV_ROOT": missing}),
                         str(host / "user0/app/files/absent/usr"))
        # A root that is not there keeps working by its name only.
        self.assertEqual(common.guest_path("/missing/root/usr", {"DDNATV_ROOT": "/missing/root"}), "/usr")
        self.assertEqual(common.guest_path(5, environment), 5)

    def test_another_spelling_is_looked_for_in_up_to_32_leading_folders(self):
        # Codex review of 1.4.2, low 4: 32 folders, not 31.
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        host = Path(os.path.realpath(temporary.name))
        real = host / "root"
        real.mkdir()
        depth = len(host.parts) - 1  # folders of host itself
        for count, expected in ((common.GUEST_PATH_MAX_DEPTH, "/usr"), (common.GUEST_PATH_MAX_DEPTH + 1, None)):
            with self.subTest(count=count):
                chain = host / ("c" + str(count))
                folders = [chain] + [chain / "/".join("d" * (index + 1) for index in range(step))
                                     for step in range(1, count - depth - 1)]
                folders[-1].mkdir(parents=True)
                link = folders[-1] / "link"
                link.symlink_to(real)
                self.assertEqual(len(link.parts) - 1, count)
                value = str(link) + "/usr"
                found = common.guest_path(value, {"DDNATV_ROOT": str(real)})
                self.assertEqual(found, expected or value)

    def test_a_root_under_a_link_to_its_own_folder_strips_the_longest_spelling(self):
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        folder = Path(os.path.realpath(temporary.name)) / "a"
        folder.mkdir()
        (folder / "b").symlink_to(".")
        root = str(folder / "b")
        self.assertEqual(common.guest_path(root + "/usr", {"DDNATV_ROOT": root}), "/usr")
        self.assertEqual(common.guest_path(str(folder) + "/usr", {"DDNATV_ROOT": root}), "/usr")


class Proc(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.proc = self.root / "proc"
        (self.proc / str(os.getpid())).mkdir(parents=True)
        self.target = self.root / "compatdata/42"
        self.loader = self.root / "ld.so"
        self.loader.write_bytes(b"loader")
        self.program = self.root / "wine"
        self.program.write_bytes(b"program")

    def record(self, pid, exe):
        folder = self.proc / str(pid)
        folder.mkdir()
        tail = ["S", "1"] + ["0"] * 17 + ["123"]
        (folder / "stat").write_text(str(pid) + " (x) " + " ".join(tail))
        (folder / "environ").write_bytes(("WINEPREFIX=" + str(self.target / "pfx") + "\0").encode())
        (folder / "cmdline").write_bytes(b"C:\\windows\\system32\\cmd.exe\0")
        (folder / "exe").symlink_to(exe)
        return folder

    def as_hook(self):
        """exe stats as the loader, as under the hook; readlink still names the program."""
        real_stat, loader = os.stat, os.stat(self.loader)

        def stat_(path, *arguments, **keywords):
            if path == "exe":
                return loader
            return real_stat(path, *arguments, **keywords)
        return patch.object(os, "stat", stat_)


class ProcOwnerTests(Proc):
    def distinct_fstat(self):
        """An adjusted view that would never match: every fstat reports another owner."""
        real, counter = os.fstat, iter(range(500000, 10**9))

        def fstat(descriptor):
            result = real(descriptor)
            cls, (values, extra) = result.__reduce__()
            values = list(values)
            values[4] = next(counter)
            return cls(values, extra)
        return patch.object(os, "fstat", fstat)

    def test_scans_compare_the_kernel_owners(self):
        self.record(os.getpid() + 100000, self.program)
        with self.distinct_fstat():
            parents = processes.process_parents(self.proc)
            found = processes.inventory_processes(self.target, self.proc)
            observed = processes.observe_processes(self.target, self.proc)
        self.assertIn(os.getpid() + 100000, parents)
        self.assertEqual([p["pid"] for p in found["processes"]], [os.getpid() + 100000])
        self.assertEqual(observed["active_count"], 1)

    @unittest.skipUnless(sys.platform == "linux", "/proc is Linux only")
    def test_log_writers_compare_the_kernel_owners_without_proot(self):
        path = self.root / "live.log"
        path.write_bytes(b"")
        info = path.stat()
        identity = (info.st_dev, info.st_ino)
        with open(path, "ab") as stream:
            child = subprocess.Popen(["cat"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=stream)
        try:
            # The hook: getuid() and every stat owner are 0.
            real_stat = os.stat

            def stat_(path, *arguments, **keywords):
                result = real_stat(path, *arguments, **keywords)
                cls, (values, extra) = result.__reduce__()
                values = list(values)
                values[4] = 0
                return cls(values, extra)
            uid = 0 if os.getuid() else 4242
            with patch.dict(os.environ, WITHOUT), patch.object(os, "stat", stat_), \
                    patch.object(os, "getuid", return_value=uid), self.distinct_fstat():
                self.assertEqual(log._writers(identity, "/proc")[0], 1)
            with patch.object(os, "getuid", return_value=4242 if os.getuid() != 4242 else 4243):
                self.assertEqual(log._writers(identity, "/proc")[0], 0, "under proot getuid() decides")
        finally:
            child.stdin.close()
            child.wait(timeout=10)


class ExecutableIdentityTests(Proc):
    def folder_fd(self, folder):
        descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        return descriptor

    def test_under_proot_the_stat_of_exe(self):
        self.assertIsNone(common.loader_identities({}))
        descriptor = self.folder_fd(self.record(100001, self.program))
        info = self.program.stat()
        self.assertEqual(common.process_executable_id(descriptor), f"{info.st_dev}:{info.st_ino}")

    def test_without_proot_the_program_readlink_names(self):
        descriptor = self.folder_fd(self.record(100001, self.program))
        loaders = [self.loader.stat()]
        info = self.program.stat()
        with self.as_hook():
            self.assertEqual(common.process_executable_id(descriptor, loaders), f"{info.st_dev}:{info.st_ino}")
            loader = os.stat(self.loader)
            self.assertEqual(common.process_executable_id(descriptor), f"{loader.st_dev}:{loader.st_ino}")

    def test_a_loader_is_not_known(self):
        descriptor = self.folder_fd(self.record(100001, self.loader))
        self.assertIsNone(common.process_executable_id(descriptor, [self.loader.stat()]))
        descriptor = self.folder_fd(self.record(100002, self.root / "missing"))
        self.assertIsNone(common.process_executable_id(descriptor, [self.loader.stat()]))

    def test_no_program_is_known_when_no_loader_could_be_read(self):
        descriptor = self.folder_fd(self.record(100001, self.program))
        self.assertIsNone(common.process_executable_id(descriptor, []))

    def test_loaders_include_ddnatv_exec(self):
        with patch.object(common, "GUEST_LOADERS", (str(self.root / "missing"),)):
            found = common.loader_identities({**WITHOUT, "DDNATV_EXEC": str(self.loader)})
            self.assertEqual(len(found), 1)
            self.assertTrue(os.path.samestat(found[0], self.loader.stat()))
            self.assertEqual(common.loader_identities(WITHOUT), [])

    def test_inventory_uses_the_program_without_proot(self):
        self.record(os.getpid() + 100000, self.program)
        self.record(os.getpid() + 100001, self.loader)
        info = self.program.stat()
        with patch.object(common, "GUEST_LOADERS", (str(self.loader),)), patch.dict(os.environ, WITHOUT), \
                self.as_hook():
            found = processes.inventory_processes(self.target, self.proc)["processes"]
        self.assertEqual([p["executable_id"] for p in found], [f"{info.st_dev}:{info.st_ino}", None])


class PidfdTests(unittest.TestCase):
    def native(self, result=7, number=0):
        calls = []

        def function(*arguments):
            calls.append(arguments)
            return result
        return calls, patch.object(common, "_glibc", return_value=(function, SimpleNamespace(get_errno=lambda: number)))

    def test_enosys_uses_glibc(self):
        calls, native = self.native(9)
        with patch.object(os, "pidfd_open", create=True, side_effect=OSError(errno.ENOSYS, "no")), native:
            self.assertEqual(common.pidfd_open(42), 9)
        self.assertEqual(calls, [(42, 0)])
        calls, native = self.native(0)
        with patch.object(signal, "pidfd_send_signal", create=True, side_effect=OSError(errno.ENOSYS, "no")), native:
            common.pidfd_send_signal(5, signal.SIGTERM)
        self.assertEqual(calls, [(5, signal.SIGTERM, None, 0)])

    def test_python_success_and_other_errors_leave_glibc_alone(self):
        unused = patch.object(common, "_glibc", side_effect=AssertionError("glibc only on ENOSYS"))
        with patch.object(os, "pidfd_open", create=True, return_value=3), \
                patch.object(signal, "pidfd_send_signal", create=True) as sent, unused:
            self.assertEqual(common.pidfd_open(42), 3)
            common.pidfd_send_signal(3, 0)
        sent.assert_called_once_with(3, 0, None, 0)
        with patch.object(os, "pidfd_open", create=True, side_effect=ProcessLookupError(errno.ESRCH, "gone")), \
                unused, self.assertRaises(ProcessLookupError):
            common.pidfd_open(42)
        with patch.object(signal, "pidfd_send_signal", create=True, side_effect=PermissionError(errno.EPERM, "no")), \
                unused, self.assertRaises(PermissionError):
            common.pidfd_send_signal(3, 0)

    def test_glibc_errors_and_a_missing_symbol(self):
        _, native = self.native(-1, errno.ESRCH)
        with patch.object(signal, "pidfd_send_signal", create=True, side_effect=OSError(errno.ENOSYS, "no")), native, \
                self.assertRaises(ProcessLookupError):
            common.pidfd_send_signal(5, signal.SIGTERM)
        error = OSError(errno.ENOSYS, "no")
        with patch.object(os, "pidfd_open", create=True, side_effect=error), \
                patch.object(common, "_glibc", return_value=(None, None)), self.assertRaises(OSError) as raised:
            common.pidfd_open(42)
        self.assertIs(raised.exception, error)

    @unittest.skipUnless(callable(getattr(os, "pidfd_open", None)), "needs pidfd")
    def test_real_glibc_call_when_python_answers_enosys(self):
        function, _ = common._glibc("pidfd_open", lambda c: (c.c_int, c.c_uint))
        if function is None:
            self.skipTest("glibc without pidfd_open")
        with patch.object(os, "pidfd_open", side_effect=OSError(errno.ENOSYS, "no")), \
                patch.object(signal, "pidfd_send_signal", side_effect=OSError(errno.ENOSYS, "no")):
            descriptor = common.pidfd_open(os.getpid())
            try:
                common.pidfd_send_signal(descriptor, 0)
            finally:
                os.close(descriptor)

    def test_signal_proxies_open_through_the_wrapper(self):
        with patch.object(dep, "pidfd_open", side_effect=RuntimeError("wrapper")), self.assertRaises(RuntimeError):
            dep.signal_proxies(Path("/tmp/x"), [(10, 5)], Path("/proc"))


class PreloadTests(unittest.TestCase):
    def setUp(self):
        fixtures = runpy.run_path(str(Path(__file__).with_name("test_preparation_runtime_context.py")))
        self.case = fixtures["RuntimeContextTests"]("test_known_hook_order_and_private_values_without_execution")
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        libraries = fixtures["LIBRARIES"]
        self.session, self.input = str(self.case.root / libraries[1]), str(self.case.root / libraries[0])

    def plan(self, preload, extra=None):
        return self.case.plan(dict(self.case.environment, LD_PRELOAD=preload, **(extra or {})))

    def test_host_paths_and_the_hook_are_accepted_without_proot(self):
        environment = {"DDNATV_ROOT": "/host/runtime"}
        host = ":".join(["/host/runtime" + self.session, "/host/runtime/usr/lib/libddnatv-hook.so", "/host/runtime" + self.input])
        plan = self.plan(host, environment)
        self.assertEqual(plan.environment["LD_PRELOAD"], self.session + ":" + self.input)
        for value in (self.session + ":" + common.NATIVE_HOOK, common.NATIVE_HOOK, "/host/runtime" + self.input):
            with self.subTest(value=value):
                self.assertEqual(self.plan(value, environment).environment["LD_PRELOAD"], self.session + ":" + self.input)

    def test_unknown_items_still_stop(self):
        environment = {"DDNATV_ROOT": "/host/runtime"}
        for value in ("/host/runtime/unknown.so", "/other" + self.session, self.session + "::" + self.input,
                      "/host/runtime" + common.NATIVE_HOOK + "x"):
            with self.subTest(value=value), self.assertRaises(common.Invalid):
                self.plan(value, environment)

    def test_under_proot_the_hook_and_host_paths_stop(self):
        for value in (common.NATIVE_HOOK, self.session + ":" + common.NATIVE_HOOK, "/host/runtime" + self.session):
            with self.subTest(value=value), self.assertRaises(common.Invalid):
                self.plan(value)


class CatalogTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_user_data_link_is_replaced_only_without_proot(self):
        link = selection.USER_DATA + "/app/files/games.json"
        environment = {"DD_ADDED_GAMES": link}
        seen = []

        def safe(value):
            seen.append(value)
            return Path(value)
        with patch.object(selection, "safe_path", safe), patch.object(selection.os, "readlink", return_value="/data/data"):
            selection.catalog_path({**environment, **WITHOUT})
            selection.catalog_path(environment)
        with patch.object(selection, "safe_path", safe), patch.object(selection.os, "readlink", return_value="/elsewhere"):
            selection.catalog_path({**environment, **WITHOUT})
        with patch.object(selection, "safe_path", safe), patch.object(selection.os, "readlink", side_effect=OSError(22, "x")):
            selection.catalog_path({**environment, **WITHOUT})
        with patch.object(selection, "safe_path", safe), patch.object(selection.os, "readlink", return_value="/data/data"):
            selection.catalog_path({"DD_ADDED_GAMES": selection.USER_DATA + "0/x", **WITHOUT})
        self.assertEqual(seen, ["/data/data/app/files/games.json", link, link, link, selection.USER_DATA + "0/x"])

    def test_a_link_still_stops_under_proot(self):
        (self.root / "real").mkdir()
        (self.root / "link").symlink_to(self.root / "real")
        (self.root / "real/games.json").write_text("{}")
        with self.assertRaises(common.Invalid):
            selection.catalog_path({"DD_ADDED_GAMES": str(self.root / "link/games.json"), **WITHOUT})


class EntryTests(unittest.TestCase):
    def setUp(self):
        restore_owner_view(self)
        self.output = io.StringIO()

    def test_the_script_folder_and_owner_view_are_set_first(self):
        seen = []

        def entry(name, directory, renderer, config, **options):
            seen.append(directory)
            return 0, None
        config = {}
        with patch.object(batch, "interactive_entry", entry), patch.object(batch, "adjust_owner_view") as adjust, \
                patch.object(selection, "operational_layout", return_value=True), \
                patch.object(selection, "validate_selection_config"), patch.object(selection, "identity_line", return_value=""), \
                patch.object(selection, "identified", return_value=contextlib.nullcontext()):
            batch.interactive_workflow(WITHOUT["DDNATV_ROOT"] + "/home/u/bundle", None, config, output_stream=self.output,
                                       environment=WITHOUT, entry="status")
            batch.interactive_workflow("/home/u/bundle", None, config, output_stream=self.output, environment={},
                                       entry="status")
        self.assertEqual(adjust.call_args_list[0].args, (WITHOUT,))
        self.assertEqual(seen, ["/home/u/bundle", "/home/u/bundle"])

    def run_entry(self, entry, answer, environment):
        stream = io.StringIO(answer + "\n")
        return batch.interactive_entry(entry, "/x", None, {}, input_stream=stream, output_stream=self.output,
                                       environment=environment)

    def test_prepare_opens_without_proot_too(self):
        # 1.4.3 (user, 2026-12-10): prepare.sh places the Proton and moves games without proot as well;
        # the list leaves out new games and resumes there (test_preparation_batch). As user ID 0 under
        # proot new games are left out by the list itself (design: app update 8).
        for environment, uid in ((WITHOUT, os.getuid()), ({}, os.getuid()), ({}, 0)):
            with self.subTest(environment=environment, uid=uid), patch.object(os, "getuid", return_value=uid), \
                    patch.object(batch, "interactive_batch", return_value=(0, None)) as ran:
                self.assertEqual(self.run_entry("prepare", "", environment), (0, None))
            ran.assert_called_once()
        self.assertNotIn("何も変更していません", self.output.getvalue())

    def test_recovery_refuses_its_writing_operations(self):
        targets = {"1": "preparation_one_pass.interactive_one_pass", "4": "preparation_game_prefix.interactive_game_prefix",
                   "7": "preparation_redo.interactive_redo", "10": "preparation_slot_cleanup.interactive_cleanup",
                   "11": "preparation_user_sid.interactive_add_value",
                   "12": "preparation_native_backup.interactive_put_back_links",
                   "13": "preparation_native_backup.interactive_put_back_descriptors"}
        for answer, target in targets.items():
            with self.subTest(answer=answer), patch(target, side_effect=AssertionError("refused first")):
                self.assertEqual(self.run_entry("recovery", answer, WITHOUT), (1, None))
                with patch.object(os, "getuid", return_value=0):
                    self.assertEqual(self.run_entry("recovery", answer, {}), (1, None))
            if os.getuid() != 0:
                with self.subTest(answer=answer, proot=True), patch(target, return_value=(0, None)) as ran:
                    self.run_entry("recovery", answer, {})
                ran.assert_called_once()

    def test_recovery_holds_what_the_runtime_check_stopped_without_proot(self):
        # 5 went through the runtime check, which stopped it without proot up to 1.4.1 (1.4.2). As user ID
        # 0 under proot it checks the SID value and the Proton itself (design: app update 7).
        target = "preparation_dependency_install.interactive_dependency_install"
        with patch(target, side_effect=AssertionError("held first")):
            self.assertEqual(self.run_entry("recovery", "5", WITHOUT), (1, None))
        self.assertIn("この操作は、この版では proot なしでは行いません。何も変更していません。", self.output.getvalue())
        with patch.object(os, "getuid", return_value=0), patch(target, return_value=(0, None)) as ran:
            self.run_entry("recovery", "5", {})
        ran.assert_called_once()

    def test_recovery_2_moves_without_proot(self):
        # 1.4.3 (user, 2026-12-10): moving one game opens without proot; the move checks the SID value
        # and the Proton itself (design: app update 7).
        for environment, uid in ((WITHOUT, os.getuid()), ({}, 0)):
            with self.subTest(environment=environment, uid=uid), patch.object(os, "getuid", return_value=uid), \
                    patch("preparation_proton_update.interactive_move", return_value=(0, None)) as ran:
                self.run_entry("recovery", "2", environment)
            ran.assert_called_once()

    def test_recovery_3_6_8_and_9_still_open(self):
        # 3 and 9 use no runtime check; 6 and 8 hold their own parts that needed it (test_preparation_
        # dependency_install, test_preparation_repair). All of them ran without proot in 1.4.1 too.
        targets = {"3": "preparation_proton_update.interactive_revert",
                   "6": "preparation_dependency_install.interactive_dependency_reinspect",
                   "8": "preparation_repair.interactive_repair", "9": "preparation_identity.interactive_identity"}
        for answer, target in targets.items():
            with self.subTest(answer=answer), patch(target, return_value=(0, None)) as ran:
                self.run_entry("recovery", answer, WITHOUT)
            ran.assert_called_once()


if __name__ == "__main__":
    unittest.main()
