#!/usr/bin/env python3
"""Synthetic proc records; one harmless Linux child tests native proc observation."""

import errno
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

runpy.run_path(str(Path(__file__).with_name("prepare_game.py")))
import preparation_processes as processes
from preparation_common import Invalid


class ProcessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/private/tmp" if Path("/private/tmp").exists() else "/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.proc = self.root / "proc"
        (self.proc / str(os.getpid())).mkdir(parents=True)
        self.target = self.root / "compatdata/42"
        self.pid = str(os.getpid()+100000)

    def record(self, env=b"", state="S", pid=None):
        pid = self.pid if pid is None else str(pid)
        folder = self.proc / pid
        folder.mkdir()
        tail = [state,"1"]+["0"]*17+["123"]
        (folder / "stat").write_text(pid+" (test ) name) "+" ".join(tail))
        (folder / "environ").write_bytes(env)
        return folder

    def observe(self):
        return processes.observe_processes(self.target,self.proc)

    def test_empty_view_is_reported_with_explicit_scope(self):
        result = self.observe()
        self.assertTrue(result["clear_in_view"])
        self.assertEqual(result["scope"],"same-proc-directory-owner-as-self")
        self.assertFalse(result["device_namespace_verified"])

    def test_matching_wineprefix_or_compatdata_counts_as_active(self):
        for key,path in (("WINEPREFIX",self.target / "pfx"),("STEAM_COMPAT_DATA_PATH",self.target)):
            with self.subTest(key=key):
                folder = self.record((key+"="+str(path)+"/\0").encode())
                self.assertEqual(self.observe()["active_count"],1)
                self.assertFalse(self.observe()["clear_in_view"])
                shutil.rmtree(folder)

    def test_other_prefix_does_not_block_or_disclose_environment(self):
        self.record(b"WINEPREFIX=/other/pfx\0DUMMY_SECRET=never-log-this\0")
        result = self.observe()
        self.assertTrue(result["clear_in_view"])
        self.assertNotIn("never-log-this",json.dumps(result))
        self.assertNotIn("/other",json.dumps(result))

    def test_missing_environment_on_existing_pid_is_unknown(self):
        folder = self.record()
        (folder / "environ").unlink()
        result = self.observe()
        self.assertEqual(result["unknown_count"],1)
        self.assertFalse(result["clear_in_view"])

    def test_unreadable_environment_is_unknown(self):
        self.record()
        original = processes._read
        def denied(fd,name,limit):
            if name=="environ":
                raise PermissionError("fixture")
            return original(fd,name,limit)
        with patch.object(processes,"_read",side_effect=denied):
            self.assertEqual(self.observe()["unknown_count"],1)

    def test_truncated_duplicate_or_oversized_prefix_fields_are_unknown(self):
        for env in (b"WINEPREFIX=/x",b"WINEPREFIX=/x\0WINEPREFIX=/y\0",b"X="+b"x"*(1024*1024)+b"\0"):
            folder = self.record(env)
            self.assertEqual(self.observe()["unknown_count"],1)
            shutil.rmtree(folder)

    def test_zombies_are_not_treated_as_running(self):
        self.record(("WINEPREFIX="+str(self.target / "pfx")+"\0").encode(),state="Z")
        self.assertTrue(self.observe()["clear_in_view"])

    def test_process_identity_change_is_unknown(self):
        self.record()
        original = processes._read
        calls = []
        def replaced(fd,name,limit):
            raw = original(fd,name,limit)
            if name=="stat":
                calls.append(True)
                if len(calls)==2:
                    return raw.replace(b"123",b"124")
            return raw
        with patch.object(processes,"_read",side_effect=replaced):
            self.assertEqual(self.observe()["unknown_count"],1)

    def test_disappeared_pid_is_not_counted_as_unknown(self):
        folder = self.record()
        original = processes._read
        def exited(fd,name,limit):
            if name=="environ":
                shutil.rmtree(folder)
                raise FileNotFoundError("fixture")
            return original(fd,name,limit)
        with patch.object(processes,"_read",side_effect=exited):
            self.assertTrue(self.observe()["clear_in_view"])

    def exits_with_esrch(self, folder, stage, calls=None):
        """A _read that removes ``folder`` and raises ESRCH at the ``calls``-th read of ``stage`` (the kernel's
        error through a held /proc folder once the process was reaped)."""
        original = processes._read
        seen = []

        def exited(fd, name, limit):
            if name == stage:
                seen.append(name)
                if len(seen) == (calls or 1):
                    if folder.exists():
                        shutil.rmtree(folder)
                    raise ProcessLookupError(3, "No such process")
            return original(fd, name, limit)
        return exited

    def test_a_process_that_exits_while_it_is_read_is_gone_not_unknown(self):
        # ESRCH at each read: the first stat, the environment, the second stat.
        for stage, calls in (("stat", 1), ("environ", 1), ("stat", 2)):
            with self.subTest(stage=stage, calls=calls):
                folder = self.record(("WINEPREFIX=" + str(self.target / "pfx") + "\0").encode())
                with patch.object(processes, "_read", side_effect=self.exits_with_esrch(folder, stage, calls)):
                    result = self.observe()
                self.assertTrue(result["clear_in_view"], result)
                self.assertEqual((result["unknown_count"], result["failure_stages"]), (0, {}))

    def test_esrch_on_a_pid_that_is_still_listed_is_unknown(self):
        # The PID is there again (reused, or a kernel that gives ESRCH otherwise): not proof of exit.
        folder = self.record()
        original = processes._read

        def failing(fd, name, limit):
            if name == "environ":
                raise ProcessLookupError(3, "No such process")
            return original(fd, name, limit)
        with patch.object(processes, "_read", side_effect=failing):
            result = self.observe()
        self.assertTrue(folder.exists())
        self.assertEqual((result["unknown_count"], result["failure_stages"]), (1, {"prefix-environment": 1}))
        self.assertFalse(result["clear_in_view"])

    def test_slot_users_count_a_process_that_exits_while_it_is_read_as_gone(self):
        slot = self.root / "slot"
        slot.mkdir()
        folder = self.record()
        with patch.object(processes, "_read", side_effect=self.exits_with_esrch(folder, "stat")):
            self.assertEqual(processes.observe_slot_users(slot, self.proc)["unknown"], 0)
        folder = self.record()
        original = processes._read

        def failing(fd, name, limit):
            if name == "stat":
                raise ProcessLookupError(3, "No such process")
            return original(fd, name, limit)
        with patch.object(processes, "_read", side_effect=failing):
            result = processes.observe_slot_users(slot, self.proc)
        self.assertEqual((result["unknown"], result["clear"]), (1, False))

    @unittest.skipUnless(sys.platform=="linux" and Path("/proc/self/stat").exists() and os.getuid() == 0,
                         "native proc test requires Linux; as another user the folder of a reaped process reads as "
                         "root's and is skipped at the owner check, before any read")
    def test_native_child_reaped_after_its_folder_was_opened_gives_esrch_and_is_gone(self):
        # What the kernel does: reading through the held folder of a reaped process raises ESRCH.
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import sys; sys.stdin.buffer.read(1)"],
                                 stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        original_open, original_read = os.open, processes._read
        reaped, errors = [], []

        def opening(path, flags, mode=0o777, *, dir_fd=None):
            fd = original_open(path, flags, mode, dir_fd=dir_fd)
            if path == str(child.pid) and not reaped:
                child.communicate(b"x", timeout=10)
                reaped.append(child.returncode)
            return fd

        def reading(fd, name, limit):
            try:
                return original_read(fd, name, limit)
            except OSError as error:
                errors.append(error.errno)
                raise
        try:
            with patch.object(processes.os, "open", side_effect=opening), \
                    patch.object(processes, "_read", side_effect=reading):
                result = processes.observe_processes(self.target)
        finally:
            if not reaped:
                child.communicate(b"x", timeout=10)
        self.assertEqual(reaped, [0])
        self.assertIn(errno.ESRCH, errors)
        self.assertNotIn("stat-before", result["failure_stages"], result)

    def stat_text(self, state, threads):
        """A stat line as the kernel writes it: field 20 is the number of threads, field 22 the start time."""
        return self.pid + " (test ) name) " + " ".join([state, "1"] + ["0"] * 15 + [str(threads), "0", "123"])

    def becomes(self, folder, state, threads, at):
        """A _read that rewrites the process's stat after reading ``at`` and raises EACCES for environ."""
        original = processes._read

        def reading(fd, name, limit):
            if name == "environ":
                raise PermissionError(13, "Permission denied")
            raw = original(fd, name, limit)
            if name == at:
                (folder / "stat").write_text(self.stat_text(state, threads))
            return raw
        return reading

    def test_a_process_that_became_a_zombie_while_it_is_read_is_gone_not_unknown(self):
        # Exited but not reaped yet: its environment and links cannot be read, its stat says Z with one thread.
        folder = self.record(("WINEPREFIX=" + str(self.target / "pfx") + "\0").encode())
        with patch.object(processes, "_read", side_effect=self.becomes(folder, "Z", 1, "stat")):
            result = self.observe()
        self.assertEqual((result["clear_in_view"], result["unknown_count"], result["failure_stages"]), (True, 0, {}))
        # observe_slot_users: the first stat says S, then the cwd link is missing (ENOENT) and stat says Z.
        (folder / "stat").write_text(self.stat_text("S", 1))
        slot = self.root / "slot"
        slot.mkdir()
        with patch.object(processes, "_read", side_effect=self.becomes(folder, "Z", 1, "stat")):
            self.assertEqual(processes.observe_slot_users(slot, self.proc)["unknown"], 0)

    def test_a_zombie_leader_whose_other_threads_run_is_not_gone(self):
        # Its own thread ended, others still run (Codex review, high): stat says Z with more than one thread.
        folder = self.record(("WINEPREFIX=" + str(self.target / "pfx") + "\0").encode())
        (folder / "stat").write_text(self.stat_text("Z", 2))
        with patch.object(processes, "_read", side_effect=self.becomes(folder, "Z", 2, "stat")):
            result = self.observe()
        self.assertEqual((result["clear_in_view"], result["unknown_count"]), (False, 1))
        slot = self.root / "slot"
        slot.mkdir()
        found = processes.observe_slot_users(slot, self.proc)
        self.assertEqual((found["clear"], found["unknown"]), (False, 1))
        (folder / "stat").write_text(self.stat_text("S", 2))
        with patch.object(processes, "_read", side_effect=self.becomes(folder, "Z", 2, "stat")):
            self.assertEqual(processes.observe_processes(self.target, self.proc)["unknown_count"], 1)
            self.assertEqual(processes.observe_slot_users(slot, self.proc)["unknown"], 1)

    def test_a_zombie_leader_whose_environment_reads_as_empty_is_unknown(self):
        # Codex review 2, high: on a kernel where its environment opens and reads as empty, it still is not passed
        # over, whether it says Z at the first stat read or only at the second.
        for first in ("Z", "S"):
            with self.subTest(first=first):
                folder = self.record(b"")
                (folder / "stat").write_text(self.stat_text(first, 2))
                def reading(fd, name, limit, original=processes._read, folder=folder):
                    raw = original(fd, name, limit)
                    if name == "environ":
                        (folder / "stat").write_text(self.stat_text("Z", 2))
                    return raw
                with patch.object(processes, "_read", side_effect=reading):
                    result = self.observe()
                self.assertEqual((result["clear_in_view"], result["failure_stages"]), (False, {"zombie-leader": 1}))
                shutil.rmtree(folder)

    @unittest.skipUnless(sys.platform=="linux" and Path("/proc/self/stat").exists(),"native proc test requires Linux")
    def test_native_zombie_leader_with_a_running_thread_is_not_clear(self):
        code = ("import ctypes, threading, time; threading.Thread(target=lambda: time.sleep(30)).start(); "
                "time.sleep(0.1); ctypes.CDLL(None).pthread_exit(None)")
        env = {"PATH": "/usr/bin:/bin", "WINEPREFIX": str(self.target / "pfx")}
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", code], env=env, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        try:
            stat_path = Path(f"/proc/{child.pid}/stat")
            for _ in range(1000):
                tail = stat_path.read_text().rpartition(")")[2].split()
                if tail[0] == "Z":
                    break
                time.sleep(0.01)
            self.assertEqual((tail[0], int(tail[17])), ("Z", 2))
            result = processes.ProcessStopCheck(self.target).check()
            self.assertFalse(result["clear_in_view"])
            # The child itself is what is unknown, not another process (Codex review 2, low).
            self.assertGreaterEqual(result["failure_stages"].get("zombie-leader", 0), 1, result)
        finally:
            child.kill()
            child.wait(timeout=10)

    @unittest.skipUnless(sys.platform=="linux" and Path("/proc/self/stat").exists(),"native proc test requires Linux")
    def test_native_child_that_exits_while_it_is_read_is_not_unknown(self):
        # The kernel's answer for a zombie's environment (ESRCH as root, EACCES as another user), then its stat says Z.
        env = {"PATH": "/usr/bin:/bin", "WINEPREFIX": str(self.target / "pfx")}
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import sys; sys.stdin.buffer.read(1)"],
                                 env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        inode = os.stat(f"/proc/{child.pid}").st_ino
        original = processes._read
        errors = []

        def reading(fd, name, limit):
            if name == "environ" and not errors and os.fstat(fd).st_ino == inode:
                child.stdin.write(b"x")
                child.stdin.close()
                for _ in range(1000):
                    if Path(f"/proc/{child.pid}/stat").read_text().rpartition(")")[2].split()[0] == "Z":
                        break
                    time.sleep(0.01)
                try:
                    return original(fd, name, limit)
                except OSError as error:
                    errors.append(error.errno)
                    raise
            return original(fd, name, limit)
        try:
            with patch.object(processes, "_read", side_effect=reading):
                result = processes.observe_processes(self.target)
        finally:
            child.wait(timeout=10)
        self.assertTrue(errors and errors[0] in (errno.ESRCH, errno.EACCES), errors)
        self.assertEqual(result["active_count"], 0, result)
        self.assertNotIn("prefix-environment", result["failure_stages"], result)

    def test_pid_symlink_is_not_followed(self):
        (self.proc / self.pid).symlink_to(self.root,target_is_directory=True)
        self.assertEqual(self.observe()["unknown_count"],1)

    def test_failure_stages_are_aggregated_without_pid_or_environment(self):
        folder = self.record(b"DUMMY_SECRET=never-log\0")
        (folder / "environ").unlink()
        result = self.observe()
        self.assertEqual(result["failure_stages"], {"prefix-environment": 1})
        self.assertFalse(result["clear_in_view"])
        self.assertNotIn(self.pid, json.dumps(result))
        self.assertNotIn("DUMMY_SECRET", json.dumps(result))
        (folder / "stat").write_text("DUMMY_INVALID_STAT")
        result = self.observe()
        self.assertEqual(result["failure_stages"], {"stat-before": 1})

    def test_two_observations_report_peak_failure_counts(self):
        base = {"scope": "fixture", "clear_in_view": False, "active_count": 0, "unknown_count": 2,
                "inspected_count": 3, "failure_stages": {"stat-before": 2}}
        other = {**base, "failure_stages": {"prefix-environment": 1}, "unknown_count": 1}
        with patch.object(processes, "observe_processes", side_effect=(base, other)):
            result = processes.ProcessStopCheck(self.target, self.proc).check()
        self.assertEqual(result["failure_stages"], {"stat-before": 2, "prefix-environment": 1})
        self.assertEqual(result["observations"], 2)
        self.assertFalse(result["device_namespace_verified"])

    def test_process_entry_limit_blocks_observation(self):
        with patch.object(processes,"MAX_PROCESSES",0), self.assertRaises(Invalid):
            self.observe()

    def test_stop_check_requires_both_observations_to_be_clear(self):
        clear = {"scope":"fixture","clear_in_view":True,"active_count":0,"unknown_count":0,
                 "inspected_count": 1, "failure_stages": {}}
        active = {**clear,"clear_in_view":False,"active_count":1}
        for pair in ((clear,active),(active,clear)):
            with patch.object(processes,"observe_processes",side_effect=pair):
                result = processes.ProcessStopCheck(self.target,self.proc).check()
                self.assertFalse(result["clear_in_view"])
                self.assertFalse(result["device_namespace_verified"])

    @unittest.skipUnless(sys.platform=="linux" and Path("/proc/self/stat").exists(),"native proc test requires Linux")
    def test_native_child_is_seen_then_clears_after_normal_exit(self):
        env = {"PATH":"/usr/bin:/bin","WINEPREFIX":str(self.target / "pfx"),"DUMMY_SECRET":"never-log-native"}
        child = subprocess.Popen([sys.executable,"-I","-B","-c","import sys; sys.stdin.buffer.read(1)"],
                                 env=env,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            result = processes.ProcessStopCheck(self.target).check()
            self.assertGreaterEqual(result["active_count"],1)
            self.assertFalse(result["clear_in_view"])
            self.assertNotIn("never-log-native",json.dumps(result))
        finally:
            child.communicate(b"x",timeout=10)
        self.assertEqual(child.returncode,0)
        self.assertTrue(processes.ProcessStopCheck(self.target).check()["clear_in_view"])


if __name__ == "__main__":
    unittest.main()
