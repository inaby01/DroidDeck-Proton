#!/usr/bin/env python3
"""Host-side behavioral tests; no Wine, games or credentials required."""

import ast
import errno
import io
import json
import os
import signal
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent.parent
DIST = Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else SOURCE
sys.dont_write_bytecode = True
sys.path.insert(0, str(DIST))
import softdenchi_observer
from softdenchi_observer import (
    LAUNCH_KEY,
    SOFTDENCHI_PROXY,
    Observer,
    Process,
    ProxyCleanup,
    Tracker,
    cleanup_enabled,
    executable_identity,
    handoff_active,
    image_path,
    loader_identities,
    mark_launch,
    observer_wanted,
    pidfd_open,
    pidfd_preflight,
    pidfd_send_signal,
    process_detail,
    read_stat,
    snapshot,
)


def process(pid, image, parent=1, started=10, game_id="test-game", native_program="", executable_id=None):
    return Process(pid, started, parent, "S", image_path(image), game_id,
                   native_program=native_program,
                   executable_id=("1:200" if native_program else "") if executable_id is None else executable_id)


def isolate_own_pid(test):
    """snapshot() skips its own PID. In a container the test's real PID can equal
    a fixture PID, so use one above the kernel's PID limit."""
    getpid = patch.object(os, "getpid", return_value=4194305)
    getpid.start()
    test.addCleanup(getpid.stop)


def sample(tracker, processes, now, unreadable=0):
    tracker.update({p.identity: p for p in processes}, unreadable, now)
    return tracker.last_decision


class TrackerTests(unittest.TestCase):
    def setUp(self):
        self.tracker = Tracker("/games/Another Title/launch.exe", "test-game")
        sample(self.tracker, [], 0)
        self.launcher = process(10, r"Z:\games\Another Title\launch.exe")
        self.payload = process(11, r"Z:\games\Another Title\payload.log", parent=10)
        self.proxy = process(20, SOFTDENCHI_PROXY, parent=30)

    def test_game_handoff_service_proxy_and_grace(self):
        service = process(30, r"C:\Program Files (x86)\SoftDenchi\UCManSvc.exe")
        sample(self.tracker, [self.launcher, service, self.proxy], 1)
        result = sample(self.tracker, [self.payload, service, self.proxy], 2)
        self.assertEqual(result["phase"], "game_processes_present")
        self.assertEqual(sample(self.tracker, [service, self.proxy], 3)["phase"], "game_absence_grace")
        self.assertEqual(sample(self.tracker, [service, self.proxy], 4.9)["phase"], "game_absence_grace")
        result = sample(self.tracker, [service, self.proxy], 5)
        self.assertEqual(result["phase"], "helpers_remaining_candidate")
        self.assertEqual(result["proxy_candidates"], [[20, 10]])
        self.assertTrue(result["cleanup_requires_revalidation"])

    def test_bin_payload_in_the_launch_folder_is_the_game_and_its_handoff(self):
        payload = process(11, r"Z:\games\Another Title\launch.bin", parent=10)
        sample(self.tracker, [self.launcher, self.proxy], 1)
        self.assertFalse(self.tracker.seen_handoff)
        result = sample(self.tracker, [self.launcher, payload, self.proxy], 2)
        self.assertEqual(result["unclassified_processes"], [])
        self.assertEqual({p["role"] for p in result["game_processes"]}, {"game_image"})
        self.assertTrue(result["game_handoff_observed"])

    def test_visible_child_with_another_extension_is_not_a_handoff(self):
        # Without the handoff the lineage is seen: a child is the game's, but only these extensions hand off.
        child = process(11, r"Z:\games\Another Title\launch.dat", parent=10)
        sample(self.tracker, [self.launcher, self.proxy], 1)
        result = sample(self.tracker, [self.launcher, child, self.proxy], 2)
        self.assertIn(11, [p["pid"] for p in result["game_processes"]])
        self.assertFalse(result["game_handoff_observed"])
        payload = process(12, r"Z:\games\Another Title\launch.bin", parent=10)
        self.assertTrue(sample(self.tracker, [self.launcher, child, payload, self.proxy], 3)["game_handoff_observed"])

    def test_other_extension_in_the_launch_folder_is_neither_game_nor_handoff(self):
        tracker = Tracker("/games/Another Title/launch.exe", "test-game", launch=LAUNCH)
        sample(tracker, [], 0)
        other = replace(process(11, r"Z:\games\Another Title\launch.dat", parent=ZYGOTE), launch=LAUNCH)
        launcher = replace(self.launcher, parent=ZYGOTE, launch=LAUNCH)
        result = sample(tracker, [launcher, other], 1)
        self.assertEqual([p["pid"] for p in result["unclassified_processes"]], [11])
        self.assertFalse(result["game_handoff_observed"])

    def test_proxy_alone_never_arms_before_game_observation(self):
        result = sample(self.tracker, [self.proxy], 1000)
        self.assertEqual(result["phase"], "awaiting_game_observation")

    def test_game_reappearing_cancels_grace(self):
        sample(self.tracker, [self.launcher, self.proxy], 1)
        sample(self.tracker, [self.proxy], 2)
        sample(self.tracker, [self.payload, self.proxy], 3.5)
        self.assertEqual(sample(self.tracker, [self.proxy], 4)["phase"], "game_absence_grace")
        self.assertEqual(sample(self.tracker, [self.proxy], 5.9)["phase"], "game_absence_grace")
        self.assertEqual(sample(self.tracker, [self.proxy], 6)["phase"], "helpers_remaining_candidate")

    def test_new_proxy_restarts_absence_grace(self):
        sample(self.tracker, [self.launcher, self.proxy], 1)
        sample(self.tracker, [self.proxy], 2)
        new = process(22, SOFTDENCHI_PROXY)
        self.assertEqual(sample(self.tracker, [self.proxy, new], 3.5)["phase"], "game_absence_grace")
        self.assertEqual(sample(self.tracker, [self.proxy, new], 5.4)["phase"], "game_absence_grace")
        self.assertEqual(sample(self.tracker, [self.proxy, new], 5.5)["phase"], "helpers_remaining_candidate")

    def test_descendant_outside_game_directory_survives_launcher(self):
        child = process(12, r"C:\other\engine.exe", parent=10)
        sample(self.tracker, [self.launcher, child, self.proxy], 1)
        self.assertEqual(sample(self.tracker, [child, self.proxy], 20)["phase"], "game_processes_present")

    def test_reused_pid_is_not_old_game_descendant(self):
        child = process(12, r"C:\other\engine.exe", parent=10)
        sample(self.tracker, [self.launcher, child], 1)
        reused = process(12, r"C:\unrelated.exe", started=99)
        result = sample(self.tracker, [reused, self.proxy], 2)
        self.assertEqual(result["phase"], "indeterminate")
        self.assertIn("unclassified_prefix_process", result["blockers"])

    def test_unknown_cross_game_and_incomplete_snapshots_block(self):
        for extra, unreadable, reason in [
            ([process(40, r"C:\unknown.exe")], 0, "unclassified_prefix_process"),
            ([process(40, r"C:\windows\system32\explorer.exe", game_id="other")],
             0, "different_game_id_in_prefix"),
            ([], 1, "incomplete_proc_snapshot"),
        ]:
            with self.subTest(reason=reason):
                sample(self.tracker, [self.launcher, self.proxy], 1)
                result = sample(self.tracker, [self.proxy] + extra, 100, unreadable)
                self.assertEqual(result["phase"], "indeterminate")
                self.assertIn(reason, result["blockers"])

    def test_baseline_proxy_does_not_become_session_owned(self):
        tracker = Tracker("/games/Another Title/launch.exe", "test-game")
        sample(tracker, [self.proxy], 0)
        sample(tracker, [self.launcher, self.proxy], 1)
        result = sample(tracker, [self.proxy], 100)
        self.assertIn("preexisting_proxy", result["blockers"])

    def test_proxy_basename_elsewhere_is_not_allowlisted(self):
        spoof = process(40, r"C:\another\sdproxy.exe")
        self.assertEqual(self.tracker.role(spoof), "unclassified")

    def test_known_system_helpers_do_not_hide_game_exit(self):
        helpers = [process(40, r"C:\windows\system32\lsass.exe"),
                   process(41, r"C:\windows\syswow64\tabtip.exe")]
        sample(self.tracker, [self.launcher, self.proxy] + helpers, 1)
        sample(self.tracker, [self.proxy] + helpers, 2)
        result = sample(self.tracker, [self.proxy] + helpers, 7)
        self.assertEqual(result["phase"], "helpers_remaining_candidate")
        self.assertTrue(result["cleanup_requires_revalidation"])

    def test_system_helper_name_outside_system_directory_blocks(self):
        for image in [r"C:\other\lsass.exe", r"Z:\other\tabtip.exe"]:
            with self.subTest(image=image):
                extra = process(40, image)
                sample(self.tracker, [self.launcher, self.proxy, extra], 1)
                result = sample(self.tracker, [self.proxy, extra], 100)
                self.assertEqual(result["phase"], "indeterminate")
                self.assertEqual(result["unclassified_processes"],
                                 [self.tracker.process_record(extra, "unclassified")])

    def test_decision_is_self_contained_when_process_events_are_truncated(self):
        unknown = process(40, r"C:\unknown.exe")
        sample(self.tracker, [self.launcher, self.proxy, unknown], 1)
        result = sample(self.tracker, [self.proxy, unknown], 100)
        self.assertEqual(result["game_processes"], [])
        self.assertEqual(result["proxy_processes"],
                         [self.tracker.process_record(self.proxy, "softdenchi_proxy")])
        self.assertEqual(result["unclassified_processes"][0]["image"], unknown.image)

    def test_unsupported_launch_does_not_arm(self):
        tracker = Tracker("relative.exe", "test-game")
        self.assertIn("unsupported_target_path", sample(tracker, [self.proxy], 0)["blockers"])

    def test_verified_native_helpers_from_wine_device_are_separate(self):
        device = process(40, r"C:\windows\system32\winedevice.exe")
        launch = process(41, "dbus-launch", parent=40, native_program="/usr/bin/dbus-launch")
        daemon = process(42, "/usr/bin/dbus-daemon", parent=40, native_program="/usr/bin/dbus-daemon")
        others = [device, launch, daemon, self.proxy]
        sample(self.tracker, [self.launcher] + others, 1)
        sample(self.tracker, others, 2)
        result = sample(self.tracker, others, 7)
        self.assertEqual(result["phase"], "helpers_remaining_candidate")
        self.assertEqual(len(result["native_auxiliary_processes"]), 2)
        self.assertEqual(result["proxy_candidates"], [[20, 10]])
        self.assertTrue(result["cleanup_requires_revalidation"])
        self.assertFalse(result["session_exit_verified"])

    def test_native_binary_alone_without_parent_proof_still_blocks(self):
        daemon = process(42, "/usr/bin/dbus-daemon", native_program="/usr/bin/dbus-daemon")
        sample(self.tracker, [self.launcher, daemon, self.proxy], 1)
        result = sample(self.tracker, [daemon, self.proxy], 20)
        self.assertEqual(result["phase"], "indeterminate")
        self.assertEqual(result["native_auxiliary_processes"], [])

    def test_native_name_alone_even_with_wine_parent_still_blocks(self):
        device = process(40, r"C:\windows\system32\winedevice.exe")
        daemon = process(42, "/usr/bin/dbus-daemon", parent=40)
        others = [device, daemon, self.proxy]
        sample(self.tracker, [self.launcher] + others, 1)
        self.assertEqual(sample(self.tracker, others, 20)["phase"], "indeterminate")

    def test_native_game_child_remains_game_after_reparenting(self):
        daemon = process(42, "/usr/bin/dbus-daemon", parent=10, native_program="/usr/bin/dbus-daemon")
        sample(self.tracker, [self.launcher, daemon, self.proxy], 1)
        orphan = process(42, "/usr/bin/dbus-daemon", parent=1, native_program="/usr/bin/dbus-daemon")
        result = sample(self.tracker, [orphan, self.proxy], 20)
        self.assertEqual(result["phase"], "game_processes_present")
        self.assertEqual(result["native_auxiliary_processes"], [])

    def test_native_origin_survives_parent_exit_but_not_pid_reuse(self):
        device = process(40, r"C:\windows\system32\winedevice.exe")
        daemon = process(42, "/usr/bin/dbus-daemon", parent=40, native_program="/usr/bin/dbus-daemon")
        sample(self.tracker, [self.launcher, device, daemon, self.proxy], 1)
        orphan = process(42, "/usr/bin/dbus-daemon", parent=1, native_program="/usr/bin/dbus-daemon")
        result = sample(self.tracker, [orphan, self.proxy], 2)
        self.assertEqual(result["native_auxiliary_processes"][0]["native_origin"]["wine_anchor"], [40, 10])
        reused = process(42, "/usr/bin/dbus-daemon", started=99, native_program="/usr/bin/dbus-daemon")
        result = sample(self.tracker, [reused, self.proxy], 20)
        self.assertEqual(result["phase"], "indeterminate")
        self.assertEqual(result["native_auxiliary_processes"], [])

    def test_transitive_native_origin(self):
        device = process(40, r"C:\windows\system32\winedevice.exe")
        launch = process(42, "dbus-launch", parent=40, native_program="/usr/bin/dbus-launch")
        daemon = process(41, "/usr/bin/dbus-daemon", parent=42, native_program="/usr/bin/dbus-daemon")
        sample(self.tracker, [self.launcher, device, daemon, launch, self.proxy], 1)
        result = self.tracker.last_decision
        self.assertEqual(len(result["native_auxiliary_processes"]), 2)
        self.assertEqual(result["native_auxiliary_processes"][0]["native_origin"]["wine_anchor"], [40, 10])

    def test_lost_native_executable_proof_returns_to_unknown(self):
        device = process(40, r"C:\windows\system32\winedevice.exe")
        daemon = process(42, "/usr/bin/dbus-daemon", parent=40, native_program="/usr/bin/dbus-daemon")
        sample(self.tracker, [self.launcher, device, daemon, self.proxy], 1)
        unverified = process(42, "/usr/bin/dbus-daemon", parent=40)
        result = sample(self.tracker, [device, unverified, self.proxy], 20)
        self.assertEqual(result["phase"], "indeterminate")

    def test_parent_starting_after_child_is_not_origin_proof(self):
        device = process(40, r"C:\windows\system32\winedevice.exe", started=99)
        daemon = process(42, "/usr/bin/dbus-daemon", parent=40, native_program="/usr/bin/dbus-daemon")
        sample(self.tracker, [self.launcher, device, daemon, self.proxy], 1)
        result = sample(self.tracker, [device, daemon, self.proxy], 20)
        self.assertEqual(result["phase"], "indeterminate")

    def test_native_executable_change_does_not_reuse_old_origin(self):
        device = process(40, r"C:\windows\system32\winedevice.exe")
        daemon = process(42, "/usr/bin/dbus-daemon", parent=40, native_program="/usr/bin/dbus-daemon")
        sample(self.tracker, [self.launcher, device, daemon, self.proxy], 1)
        changed = process(42, "/usr/bin/dbus-daemon", parent=1,
                          native_program="/usr/bin/dbus-daemon", executable_id="1:201")
        result = sample(self.tracker, [changed, self.proxy], 20)
        self.assertEqual(result["phase"], "indeterminate")
        self.assertEqual(result["native_auxiliary_processes"], [])


def stat_text(pid, state="S", threads=1, started=123):
    # stat field 20 is num_threads, field 22 is starttime; comm has ')' and spaces.
    fields = [state, "1"] + ["0"] * 15 + [str(threads), "0", str(started)]
    return f"{pid} (name ) with spaces) " + " ".join(fields)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        isolate_own_pid(self)

    def make_process(self, root, pid, prefix, state="S", argv0=SOFTDENCHI_PROXY, threads=1):
        directory = root / str(pid)
        directory.mkdir()
        (directory / "stat").write_text(stat_text(pid, state, threads))
        (directory / "environ").write_bytes(
            os.fsencode(f"WINEPREFIX={prefix}\0SteamGameId=test-game\0SECRET=do-not-log\0"))
        (directory / "cmdline").write_bytes(os.fsencode(argv0 + "\0/m\0do-not-log\0"))
        return directory

    def test_prefix_isolation_zombies_and_sensitive_arguments(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.make_process(root, 100001, "/test/pfx")
            self.make_process(root, 100002, "/other/pfx")
            self.make_process(root, 100003, "/test/pfx", state="Z")
            found, unreadable = snapshot("/test/pfx", root)
            self.assertEqual(set(found), {(100001, 123)})
            self.assertEqual(unreadable, 0)
            tracker = Tracker("/games/launch.exe", "test-game")
            output = json.dumps(tracker.update(found, unreadable, 0))
            self.assertNotIn("do-not-log", output)
            self.assertNotIn("SECRET", output)

    def test_missing_environment_is_not_silently_treated_as_matching(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            entry = self.make_process(root, 100001, "/test/pfx")
            (entry / "environ").write_bytes(b"OTHER=value\0")
            self.assertEqual(snapshot("/test/pfx", root), ({}, 0))

    def test_permission_failure_marks_snapshot_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.make_process(root, 100001, "/test/pfx")
            with patch.object(Path, "read_bytes", side_effect=PermissionError):
                self.assertEqual(snapshot("/test/pfx", root), ({}, 1))

    def test_stat_parser(self):
        fields = ["S", "42"] + ["0"] * 17 + ["456"]
        self.assertEqual(read_stat("10 (name ) spaces) " + " ".join(fields)), ("S", 42, 456))
        self.assertEqual(read_stat(stat_text(10, threads=3)), ("S", 1, 123))


    def test_non_utf8_command_name_is_readable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            entry = self.make_process(root, 100001, "/test/pfx")
            fields = ["S", "1"] + ["0"] * 15 + ["1", "0", "123"]
            # comm is cut to 15 bytes, possibly inside a multibyte character.
            (entry / "stat").write_bytes(b"100001 (\xe3\x83\xb3\xe3\x83) " + " ".join(fields).encode())
            self.assertEqual(set(snapshot("/test/pfx", root)[0]), {(100001, 123)})


    def test_native_executable_identity_uses_inode_not_command_name(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            reference = root / "reference"
            reference.write_bytes(b"native executable fixture")
            other = root / "other"
            other.write_bytes(b"another executable")
            valid = self.make_process(root, 100001, "/test/pfx", argv0="dbus-launch")
            (valid / "exe").symlink_to(reference)
            spoof = self.make_process(root, 100002, "/test/pfx", argv0="/usr/bin/dbus-launch")
            (spoof / "exe").symlink_to(other)
            found, unreadable = snapshot("/test/pfx", root, {"/usr/bin/dbus-launch": reference})
            self.assertEqual(unreadable, 0)
            self.assertEqual(found[(100001, 123)].native_program, "/usr/bin/dbus-launch")
            identity = reference.stat()
            self.assertEqual(found[(100001, 123)].executable_id, f"{identity.st_dev}:{identity.st_ino}")
            self.assertEqual(found[(100002, 123)].native_program, "")

    def test_missing_executable_proof_is_recorded_not_assumed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.make_process(root, 100001, "/test/pfx", argv0="dbus-launch")
            found, _ = snapshot("/test/pfx", root)
            self.assertEqual(found[(100001, 123)].native_program, "")
            self.assertEqual(found[(100001, 123)].executable_error, "FileNotFoundError")

    def test_observer_lifecycle_never_sends_signal(self):
        output = io.StringIO()
        with patch("softdenchi_observer.snapshot", return_value=({}, 0)), \
                patch("os.kill", side_effect=AssertionError("must not signal")):
            observer = Observer({"WINEPREFIX": "/test/pfx", "PROTON_SOFTDENCHI_CLEANUP": "0"}, "/games/launch.exe", output)
            observer.start()
            observer.stop()
        events = [json.loads(line.split(" ", 1)[1]) for line in output.getvalue().splitlines()]
        self.assertEqual(events[0]["event"], "start")
        self.assertEqual(events[-1]["event"], "stop")
        self.assertTrue(events[-1]["observe_only"])

    def test_output_failure_does_not_raise_into_launcher(self):
        output = io.StringIO()
        output.close()
        Observer({"WINEPREFIX": "/test/pfx"}, "/games/launch.exe", output).stop()

    def test_mirror_receives_records_even_when_proton_log_is_closed(self):
        output = io.StringIO()
        output.close()
        mirror = io.StringIO()
        Observer({"WINEPREFIX": "/test/pfx"}, "/games/launch.exe", output, mirror=mirror).stop()
        event = json.loads(mirror.getvalue().split(" ", 1)[1])
        self.assertEqual(event["schema"], 6)
        self.assertEqual(event["event"], "stop")

    def test_same_output_is_not_duplicated(self):
        output = io.StringIO()
        Observer({"WINEPREFIX": "/test/pfx"}, "/games/launch.exe", output, mirror=output).stop()
        self.assertEqual(len(output.getvalue().splitlines()), 1)


def events_of(output):
    return [json.loads(line.split(" ", 1)[1]) for line in output.getvalue().splitlines()]


class TimingTests(unittest.TestCase):
    def setUp(self):
        self.wall = [1000.0]
        self.mono = [50.0]
        patches = [patch("softdenchi_observer.time.time", lambda: self.wall[0]),
                   patch("softdenchi_observer.time.monotonic", lambda: self.mono[0])]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        self.output = io.StringIO()
        self.observer = Observer({"WINEPREFIX": "/test/pfx"}, "/games/launch.exe", self.output)

    def advance(self, seconds):
        self.wall[0] += seconds
        self.mono[0] += seconds

    def test_every_event_has_wall_time_and_schema_6(self):
        with patch("softdenchi_observer.snapshot", return_value=({}, 0)), \
                patch("threading.Thread.start"):
            self.observer.start()
        self.observer.stop()
        events = events_of(self.output)
        self.assertTrue(all(event["schema"] == 6 and event["wall"] == 1000.0 for event in events))

    def test_wall_time_does_not_repeat_unchanged_decisions(self):
        with patch("softdenchi_observer.snapshot", return_value=({}, 0)):
            self.observer.poll()
            self.advance(1)
            self.observer.poll()
        self.assertEqual([event["event"] for event in events_of(self.output)], ["decision"])

    def test_stop_reports_launcher_return_and_last_observation_without_rereading(self):
        game = process(10, r"Z:\games\launch.exe")
        with patch("softdenchi_observer.snapshot", return_value=({game.identity: game}, 0)):
            self.advance(1)
            self.observer.poll()
        self.advance(2)
        self.observer.launcher_returned()
        self.advance(0.5)
        with patch("softdenchi_observer.snapshot", side_effect=AssertionError("no /proc read at stop")):
            self.observer.stop(returncode=3)
        stop = events_of(self.output)[-1]
        self.assertEqual(stop["launcher_returncode"], 3)
        self.assertEqual((stop["launcher_returned_wall"], stop["launcher_returned_elapsed"]), (1003.0, 3.0))
        self.assertEqual((stop["wall"], stop["elapsed"]), (1003.5, 3.5))
        observation = stop["last_observation"]
        self.assertEqual((observation["kind"], observation["wall"], observation["elapsed"]), ("periodic", 1001.0, 1.0))
        self.assertEqual(observation["processes"], [{"pid": 10, "started": 10, "image": game.image, "static_role": "game_image"}])
        self.assertFalse(stop["observer_join_timed_out"])

    def test_stop_without_launcher_return_or_observation(self):
        self.observer.stop()
        stop = events_of(self.output)[-1]
        self.assertIsNone(stop["launcher_returned_wall"])
        self.assertIsNone(stop["launcher_returned_elapsed"])
        self.assertIsNone(stop["last_observation"])

    def test_pre_send_read_becomes_last_observation(self):
        observer = Observer({"WINEPREFIX": "/test/pfx", "PROTON_SOFTDENCHI_CLEANUP": "1"}, "/games/launch.exe", self.output)
        with patch("softdenchi_observer.snapshot", return_value=({}, 2)):
            observer.cleaner.reader("/test/pfx")
        self.assertEqual(observer.last_observation[1], 2)
        self.assertEqual(observer.last_observation[4], "pre_send")

    def test_last_observation_bytes_are_bounded(self):
        long = "Z:\\" + "x" * 5000 + ".exe"
        processes = {(pid, 1): process(pid, long, started=1) for pid in range(1, 65)}
        with patch("softdenchi_observer.snapshot", return_value=(processes, 0)):
            self.observer.poll()
        self.observer.stop()
        line = self.output.getvalue().splitlines()[-1]
        self.assertLess(len(line), 20000)
        observation = json.loads(line.split(" ", 1)[1])["last_observation"]
        self.assertEqual(len(observation["processes"]) + observation["omitted"], 64)
        self.assertTrue(all(len(item["image"]) <= 260 for item in observation["processes"]))

    def test_last_observation_is_capped(self):
        processes = {(pid, 1): process(pid, SOFTDENCHI_PROXY, started=1) for pid in range(1, 71)}
        with patch("softdenchi_observer.snapshot", return_value=(processes, 0)):
            self.observer.poll()
        self.observer.stop()
        observation = events_of(self.output)[-1]["last_observation"]
        self.assertEqual((len(observation["processes"]), observation["omitted"]), (64, 6))

    def test_join_timeout_is_reported(self):
        waits = []
        self.observer.thread = SimpleNamespace(ident=1, join=lambda timeout: waits.append(timeout), is_alive=lambda: True)
        self.observer.stop()
        self.assertEqual(waits, [2])
        self.assertTrue(events_of(self.output)[-1]["observer_join_timed_out"])

    def test_pre_send_read_after_periodic_is_reported_by_stop(self):
        observer = Observer({"WINEPREFIX": "/test/pfx", "PROTON_SOFTDENCHI_CLEANUP": "1"}, "/games/launch.exe", self.output)
        with patch("softdenchi_observer.snapshot", return_value=({}, 0)):
            observer.poll()
            self.advance(1)
            observer.cleaner.reader("/test/pfx")
        self.advance(1)
        observer.stop()
        observation = events_of(self.output)[-1]["last_observation"]
        self.assertEqual((observation["kind"], observation["wall"], observation["elapsed"]), ("pre_send", 1001.0, 1.0))

    def test_wall_time_does_not_repeat_unchanged_process_events(self):
        game = process(10, r"Z:\games\launch.exe")
        with patch("softdenchi_observer.snapshot", return_value=({game.identity: game}, 0)):
            self.observer.poll()
            self.advance(1)
            self.observer.poll()
        self.assertEqual([event["event"] for event in events_of(self.output)].count("process"), 1)


    def test_summary_failure_still_writes_stop(self):
        with patch.object(Observer, "observation_summary", side_effect=RuntimeError):
            self.observer.stop()
        self.assertEqual(events_of(self.output)[-1]["last_observation"], {"error_type": "RuntimeError"})


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.tracker = Tracker("/games/Another Title/launch.exe", "test-game")
        def wine(p):
            return replace(p, executable="/test/wine-preloader", executable_id="1:300")
        self.root = wine(process(70, r"C:\windows\system32\steam.exe", parent=1, started=1))
        self.services = wine(process(71, r"C:\windows\system32\services.exe", parent=70, started=2))
        self.service = wine(process(30, r"C:\Program Files (x86)\SoftDenchi\UCManSvc.exe", parent=71, started=3))
        self.parent = wine(process(20, SOFTDENCHI_PROXY, parent=30))
        self.child = wine(process(21, SOFTDENCHI_PROXY, parent=20, started=11))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        server_file = Path(temp.name) / "wineserver"
        server_file.write_bytes(b"wineserver fixture")
        identity = server_file.stat()
        self.server = replace(process(72, str(server_file), parent=70, started=3),
                              executable=str(server_file), executable_id=f"{identity.st_dev}:{identity.st_ino}")
        self.game = process(10, r"Z:\games\Another Title\launch.exe")
        self.payload = process(11, r"Z:\games\Another Title\payload.log", parent=10)
        self.current = {p.identity: p for p in [self.root, self.services, self.service, self.parent,
                                              self.child, self.server]}
        sample(self.tracker, [], 0)
        sample(self.tracker, [self.game, self.payload] + list(self.current.values()), 1)
        self.tracker.update(self.current, 0, 2)
        self.tracker.update(self.current, 0, 7)
        self.events = []
        self.reader = unittest.mock.Mock(return_value=(self.current, 0))
        self.stopped = unittest.mock.Mock(return_value=False)
        self.cleaner = ProxyCleanup("/test/pfx", self.tracker, self.events.append, self.stopped,
                                    reader=self.reader, launcher_pid=1, wineserver_path=str(server_file))

    def attempt(self, open_error=None, send_error=None):
        with patch.object(os, "pidfd_open", create=True, side_effect=open_error or (lambda pid, flags: pid + 1000)) as opened, \
                patch.object(signal, "pidfd_send_signal", create=True, side_effect=send_error) as sent, \
                patch.object(os, "close") as closed, \
                patch.object(os, "kill", side_effect=AssertionError("PID fallback forbidden")):
            self.cleaner.attempt(self.current, 7)
        return opened, sent, closed

    def test_only_revalidated_proxies_receive_one_sigterm_batch(self):
        opened, sent, closed = self.attempt()
        self.assertEqual(opened.call_args_list, [unittest.mock.call(20, 0), unittest.mock.call(21, 0)])
        self.assertEqual(sent.call_args_list, [unittest.mock.call(1020, signal.SIGTERM, None, 0),
                                              unittest.mock.call(1021, signal.SIGTERM, None, 0)])
        self.assertEqual(closed.call_count, 2)
        self.assertEqual(len(self.cleaner.signalled), 2)
        self.assertEqual(self.attempt()[0].call_count, 0)

    def observe_game_proxies(self, unreadable=0, game_changes=None):
        self.tracker = Tracker("/games/Another Title/launch.exe", "test-game")
        self.cleaner.tracker = self.tracker
        self.game = replace(self.game, parent=self.root.pid, started=4,
                            executable=self.root.executable, executable_id=self.root.executable_id)
        if game_changes:
            self.game = replace(self.game, **game_changes)
        self.payload = replace(self.payload, started=5, executable=self.root.executable,
                               executable_id=self.root.executable_id)
        original_parent = replace(self.parent, parent=self.game.pid)
        live = {p.identity: p for p in [self.root, self.services, self.service, self.server,
                                       self.game, self.payload, original_parent, self.child]}
        sample(self.tracker, [], 0)
        self.tracker.update(live, unreadable, 1)
        self.cleaner.observe_origins(live, unreadable)
        self.current = {p.identity: p for p in [self.root, self.services, self.service, self.server,
                                              replace(self.parent, parent=self.root.pid), self.child]}
        self.tracker.update(self.current, 0, 2)
        self.cleaner.observe_origins(self.current, 0)
        self.tracker.update(self.current, 0, 7)
        self.reader.return_value = (self.current, 0)


    def test_observed_game_proxy_survives_game_exit_and_reparenting(self):
        self.observe_game_proxies()
        self.assertEqual(set(self.cleaner.game_origins), {self.parent.identity, self.child.identity})
        _, sent, _ = self.attempt()
        self.assertEqual(sent.call_count, 2)
        self.assertEqual([e["origin"] for e in self.events if e["event"] == "cleanup_sigterm_sent"],
                         ["observed_game_ancestry", "observed_game_ancestry"])

    def test_unobserved_proxy_under_launcher_is_not_accepted(self):
        self.current[self.parent.identity] = replace(self.parent, parent=self.root.pid)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_incomplete_observation_does_not_establish_game_origin(self):
        self.observe_game_proxies(unreadable=1)
        self.assertEqual(self.cleaner.game_origins, {})
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_game_origin_requires_current_launcher_and_same_wine(self):
        for change in [{"parent": 900}, {"game_id": "other"}, {"executable_id": "1:999"},
                       {"executable": "/other/wine"}, {"executable_error": "PermissionError"},
                       {"started": 99}]:
            with self.subTest(change=change):
                self.cleaner.game_origins.clear()
                self.observe_game_proxies(game_changes=change)
                self.assertEqual(self.cleaner.game_origins, {})
                self.assertEqual(self.attempt()[1].call_count, 0)

    def test_game_proof_does_not_survive_proxy_pid_or_executable_change(self):
        for changes in [{"started": 99}, {"executable_id": "1:999"},
                        {"image": r"c:\other\sdproxy.exe"}, {"game_id": "other"}]:
            with self.subTest(changes=changes):
                self.cleaner.game_origins.clear()
                self.observe_game_proxies()
                fresh = dict(self.current)
                fresh.pop(self.parent.identity)
                changed = replace(self.current[self.parent.identity], **changes)
                fresh[changed.identity] = changed
                self.reader.return_value = (fresh, 0)
                self.assertEqual(self.attempt()[1].call_count, 0)

    def test_reused_launcher_invalidates_game_origin(self):
        self.observe_game_proxies()
        fresh = dict(self.current)
        fresh.pop(self.root.identity)
        root = replace(self.root, started=99)
        fresh[root.identity] = root
        self.reader.return_value = (fresh, 0)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_unexpected_parent_after_game_exit_blocks_cleanup(self):
        self.observe_game_proxies()
        unknown_parent = replace(self.services, pid=90)
        fresh = {**self.current, unknown_parent.identity: unknown_parent,
                 self.parent.identity: replace(self.parent, parent=unknown_parent.pid)}
        self.reader.return_value = (fresh, 0)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_missing_child_origin_blocks_entire_batch(self):
        self.observe_game_proxies()
        self.cleaner.game_origins.pop(self.child.identity)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_new_child_after_game_exit_does_not_acquire_origin(self):
        self.observe_game_proxies()
        extra = replace(self.child, pid=25, started=12)
        self.current[extra.identity] = extra
        self.cleaner.observe_origins(self.current, 0)
        self.assertNotIn(extra.identity, self.cleaner.game_origins)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_preexisting_game_proxy_does_not_acquire_origin(self):
        self.observe_game_proxies()
        self.tracker.baseline.add(self.parent.identity)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_missing_launcher_clears_game_origins(self):
        self.observe_game_proxies()
        fresh = dict(self.current)
        fresh.pop(self.root.identity)
        self.reader.return_value = (fresh, 0)
        self.assertEqual(self.attempt()[1].call_count, 0)
        self.assertEqual(self.cleaner.game_origins, {})

    def test_game_reappearing_prevents_signals(self):
        fresh = {**self.current, self.game.identity: self.game}
        self.reader.return_value = (fresh, 0)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_unknown_process_or_read_failure_prevents_signals(self):
        unknown = process(88, r"C:\unknown.exe")
        self.reader.return_value = ({**self.current, unknown.identity: unknown}, 0)
        self.assertEqual(self.attempt()[1].call_count, 0)
        self.reader.return_value = (self.current, 1)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_proxy_pid_reuse_prevents_signals(self):
        fresh = dict(self.current)
        fresh.pop(self.parent.identity)
        reused = replace(self.parent, started=99)
        fresh[reused.identity] = reused
        self.reader.return_value = (fresh, 0)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_executable_path_change_prevents_signal(self):
        changed = replace(self.parent, executable="/other/wine-preloader")
        self.reader.return_value = ({**self.current, changed.identity: changed}, 0)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_handoff_not_observed_prevents_authentication_only_cleanup(self):
        self.tracker.seen_handoff = False
        opened, sent, _ = self.attempt()
        self.assertEqual(opened.call_count, 0)
        self.assertEqual(sent.call_count, 0)
        self.assertEqual(self.events[-1]["reason"], "game_handoff_not_observed")

    def test_missing_game_id_prevents_cleanup(self):
        self.tracker.game_id = ""
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_preexisting_proxy_prevents_cleanup(self):
        self.tracker.baseline.add(self.parent.identity)
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_foreign_game_or_wrong_wine_loader_prevents_cleanup(self):
        self.current[self.parent.identity] = replace(self.parent, game_id="another-game")
        self.assertEqual(self.attempt()[0].call_count, 0)
        self.current[self.parent.identity] = replace(self.parent, executable_id="1:999")
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_service_must_belong_to_current_launcher(self):
        self.current[self.services.identity] = replace(self.services, parent=900)
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_service_origin_is_rechecked_after_pidfd_open(self):
        changed = replace(self.services, parent=900)
        self.reader.return_value = ({**self.current, changed.identity: changed}, 0)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_launcher_must_be_direct_child_of_this_proton(self):
        self.current[self.root.identity] = replace(self.root, parent=900)
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_native_wineserver_must_match_installed_binary(self):
        self.current[self.server.identity] = replace(self.server, executable_id="1:999")
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_infrastructure_basename_in_other_directory_is_not_enough(self):
        unknown = process(80, r"C:\other\services.exe")
        self.current[unknown.identity] = unknown
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_no_pidfd_api_has_no_pid_fallback(self):
        with patch.object(os, "pidfd_open", None, create=True), \
                patch.object(os, "kill", side_effect=AssertionError("forbidden")):
            self.cleaner.attempt(self.current, 7)
        self.assertTrue(self.cleaner.unavailable)
        self.assertEqual(self.events[-1]["reason"], "pidfd_api_unavailable")

    def test_partial_pidfd_open_failure_closes_pinned_handle(self):
        _, sent, closed = self.attempt(open_error=[1020, PermissionError(errno.EPERM, "denied")])
        self.assertEqual(sent.call_count, 0)
        closed.assert_called_once_with(1020)
        self.assertTrue(self.cleaner.unavailable)

    def test_signal_failure_has_no_escalation(self):
        _, sent, closed = self.attempt(send_error=PermissionError(errno.EPERM, "denied"))
        self.assertEqual(sent.call_count, 1)
        self.assertEqual(closed.call_count, 2)
        self.assertTrue(self.cleaner.unavailable)
        self.assertEqual(self.cleaner.signalled, [])

    def test_child_already_exited_after_parent_signal_is_skipped(self):
        gone = {k: p for k, p in self.current.items() if p.image != SOFTDENCHI_PROXY}
        self.reader.side_effect = [(self.current, 0), (gone, 0)]
        _, sent, closed = self.attempt()
        self.assertEqual(sent.call_count, 1)
        self.assertEqual(closed.call_count, 2)

    def test_child_is_still_signalled_after_parent_exit_and_reparenting(self):
        fresh = dict(self.current)
        fresh.pop(self.parent.identity)
        fresh[self.child.identity] = replace(self.child, parent=1)
        self.reader.side_effect = [(self.current, 0), (fresh, 0)]
        _, sent, closed = self.attempt()
        self.assertEqual(sent.call_count, 2)
        self.assertEqual(closed.call_count, 2)

    def test_new_proxy_during_parent_exit_is_not_added_to_batch(self):
        extra = replace(self.child, pid=25, started=99)
        fresh = {**self.current, extra.identity: extra}
        self.reader.side_effect = [(self.current, 0), (fresh, 0)]
        self.assertEqual(self.attempt()[1].call_count, 1)

    def test_game_reappearing_between_signals_stops_batch(self):
        fresh = {**self.current, self.game.identity: self.game}
        self.reader.side_effect = [(self.current, 0), (fresh, 0)]
        self.assertEqual(self.attempt()[1].call_count, 1)


    def test_stop_request_before_send_cancels_cleanup(self):
        self.stopped.side_effect = [False, False, True]
        opened, sent, closed = self.attempt()
        self.assertEqual(opened.call_count, 2)
        self.assertEqual(sent.call_count, 0)
        self.assertEqual(closed.call_count, 2)

    def test_native_auxiliaries_are_never_targets(self):
        device = process(80, r"C:\windows\system32\winedevice.exe")
        daemon = process(81, "/usr/bin/dbus-daemon", parent=80, native_program="/usr/bin/dbus-daemon")
        self.current.update({p.identity: p for p in [device, daemon]})
        self.tracker.update(self.current, 0, 8)
        opened, sent, _ = self.attempt()
        self.assertEqual(opened.call_count, 2)
        self.assertEqual(sent.call_count, 2)
        self.assertEqual(len(self.tracker.last_decision["native_auxiliary_processes"]), 1)

    def test_followup_reports_remaining_without_retry(self):
        self.attempt()
        self.cleaner.report(self.current, 12)
        self.assertEqual(self.events[-1]["event"], "cleanup_followup")
        self.assertEqual(len(self.events[-1]["remaining_signalled"]), 2)

    def test_preflight_failure_is_reported_without_entering_cleanup(self):
        output = io.StringIO()
        with patch("softdenchi_observer.pidfd_preflight", return_value={"available": False, "returncode": -31}), \
                patch("softdenchi_observer.snapshot", return_value=({}, 0)), \
                patch.object(os, "kill", side_effect=AssertionError("forbidden")):
            observer = Observer({"WINEPREFIX": "/test/pfx", "PROTON_SOFTDENCHI_CLEANUP": "1"},
                                "/games/launch.exe", output)
            observer.start()
            observer.stop()
        self.assertTrue(observer.cleaner.unavailable)
        self.assertIn('"reason": "pidfd_preflight_failed"', output.getvalue())

    def test_preflight_uses_only_signal_zero_in_isolated_helper(self):
        with patch.object(os, "pidfd_open", create=True), \
                patch.object(signal, "pidfd_send_signal", create=True), \
                patch("softdenchi_observer.subprocess.run", return_value=SimpleNamespace(returncode=0)) as run:
            self.assertTrue(pidfd_preflight()["available"])
        self.assertIn("o.pidfd_send_signal(fd,0)", run.call_args.args[0][2])
        self.assertIn(repr(str(DIST)), run.call_args.args[0][2])
        self.assertEqual(run.call_args.kwargs["timeout"], 5)


    @unittest.skipUnless(callable(getattr(os, "pidfd_open", None)), "needs pidfd")
    def test_preflight_helper_uses_glibc_when_python_answers_enosys(self):
        # The helper runs in a Python whose pidfd calls answer ENOSYS, as under DroidDeck's hook.
        with tempfile.TemporaryDirectory() as folder:
            starter = Path(folder) / "python"
            starter.write_text(
                "#!" + sys.executable + " -IB\n"
                "import errno, os, signal, sys\n"
                "def enosys(*arguments):\n"
                "    raise OSError(errno.ENOSYS, 'hooked')\n"
                "os.pidfd_open = signal.pidfd_send_signal = enosys\n"
                "exec(compile(sys.argv[2], '<helper>', 'exec'), {'__name__': '__main__'})\n")
            starter.chmod(0o755)
            with patch.object(softdenchi_observer.sys, "executable", str(starter)):
                result = pidfd_preflight()
        function, _ = softdenchi_observer._libc("pidfd_open", lambda c: (c.c_int, c.c_uint))
        self.assertEqual(result["available"], function is not None, result)


class EndToEndTests(unittest.TestCase):
    """snapshot() over a fake /proc feeds Tracker and ProxyCleanup.attempt() unchanged."""

    PREFIX = "/test/pfx"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "proc"
        self.root.mkdir()
        isolate_own_pid(self)
        self.wine = self.base / "wine-preloader"
        self.wine.write_bytes(b"wine fixture")
        self.server = self.base / "wineserver"
        self.server.write_bytes(b"wineserver fixture")
        self.tracker = Tracker("/games/Another Title/launch.exe", "test-game")
        self.events = []
        self.cleaner = ProxyCleanup(self.PREFIX, self.tracker, self.events.append, lambda: False,
                                    reader=lambda prefix: snapshot(prefix, self.root), launcher_pid=1,
                                    wineserver_path=str(self.server))

    def add(self, pid, ppid, started, image, exe=None, environ=None):
        entry = self.root / str(pid)
        entry.mkdir()
        fields = ["S", str(ppid)] + ["0"] * 15 + ["1", "0", str(started)]
        (entry / "stat").write_text(f"{pid} (p) " + " ".join(fields))
        (entry / "environ").write_bytes(
            os.fsencode(f"WINEPREFIX={self.PREFIX}\0SteamGameId=test-game\0") if environ is None else environ)
        (entry / "cmdline").write_bytes(os.fsencode(image + "\0"))
        (entry / "exe").symlink_to(self.wine if exe is None else exe)
        return entry

    def remove(self, pid):
        entry = self.root / str(pid)
        for child in entry.iterdir():
            child.unlink()
        entry.rmdir()

    def update(self, now):
        found, unreadable = snapshot(self.PREFIX, self.root)
        self.tracker.update(found, unreadable, now)
        self.cleaner.observe_origins(found, unreadable)
        return found

    def armed(self):
        self.update(0)
        self.add(70, 1, 1, r"C:\windows\system32\steam.exe")
        self.add(71, 70, 2, r"C:\windows\system32\services.exe")
        self.add(72, 70, 3, str(self.server), exe=self.server)
        self.add(30, 71, 3, r"C:\Program Files (x86)\SoftDenchi\UCManSvc.exe")
        self.add(20, 30, 10, SOFTDENCHI_PROXY)
        self.add(21, 20, 11, SOFTDENCHI_PROXY)
        self.add(10, 70, 4, r"Z:\games\Another Title\launch.exe")
        self.add(11, 10, 5, r"Z:\games\Another Title\payload.log")
        self.update(1)
        self.remove(11)
        self.remove(10)
        self.update(2)
        found = self.update(7)
        self.assertEqual(self.tracker.last_decision["phase"], "helpers_remaining_candidate")
        return found

    def attempt(self, found, after_first=None):
        # /proc order decides which proxy is signalled first: act on that one.
        def send(fd, signum, info, flags):
            if after_first is not None and send.count == 0:
                after_first(fd - 1000)
            send.count += 1
        send.count = 0
        with patch.object(os, "pidfd_open", create=True, side_effect=lambda pid, flags: pid + 1000), \
                patch.object(signal, "pidfd_send_signal", create=True, side_effect=send), \
                patch.object(os, "close"), \
                patch.object(os, "kill", side_effect=AssertionError("PID fallback forbidden")):
            self.cleaner.attempt(found, 7)
        return send.count

    def test_two_proxies_receive_one_batch(self):
        self.assertEqual(self.attempt(self.armed()), 2)


    def test_signalled_proxy_exiting_with_same_identity_does_not_stop_batch(self):
        found = self.armed()
        # After the SIGTERM the proxy's address space is gone; same PID and start time.
        self.assertEqual(self.attempt(found, lambda pid: (self.root / str(pid) / "environ").write_bytes(b"")), 2)

    def test_signalled_proxy_gone_does_not_stop_batch(self):
        found = self.armed()
        self.assertEqual(self.attempt(found, self.remove), 2)


ZYGOTE = 4000
LAUNCH = "a" * 32


class HandoffTests(unittest.TestCase):
    """DroidDeck 0.8.0's handoff, shaped as the device log of 2026-12-10: every handed-off process has
    zygote (not a prefix process) as its parent; wineserver and dbus-launch fork children of their own."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        server_file = Path(temp.name) / "wineserver"
        server_file.write_bytes(b"wineserver fixture")
        identity = server_file.stat()
        self.server_path = str(server_file)
        server_id = f"{identity.st_dev}:{identity.st_ino}"

        def wine(pid, image, started, parent=ZYGOTE, launch=LAUNCH):
            return replace(process(pid, image, parent=parent, started=started),
                           executable="/test/wine", executable_id="1:300", launch=launch)

        def native(pid, image, program, started, parent=ZYGOTE, launch=LAUNCH):
            return replace(process(pid, image, parent=parent, started=started, native_program=program,
                                   executable_id="1:" + str(400 + len(program))), launch=launch)

        self.wine, self.native = wine, native
        self.root = wine(70, r"C:\windows\system32\steam.exe", 1)
        self.server = replace(process(72, self.server_path, parent=ZYGOTE, started=2),
                              executable=self.server_path, executable_id=server_id, launch=LAUNCH)
        self.forked_server = replace(self.server, pid=73, started=3, parent=72)
        self.services = wine(71, r"C:\windows\system32\services.exe", 3)
        self.device = wine(74, r"C:\windows\system32\winedevice.exe", 4)
        self.dbus = native(80, "dbus-launch", "/usr/bin/dbus-launch", 5)
        self.dbus_child = native(81, "dbus-launch", "/usr/bin/dbus-launch", 6, parent=80)
        self.daemon = native(82, "/usr/bin/dbus-daemon", "/usr/bin/dbus-daemon", 6, parent=80)
        self.service = wine(30, r"C:\Program Files (x86)\SoftDenchi\UCManSvc.exe", 8)
        self.game = wine(10, r"Z:\games\Another Title\launch.exe", 7)
        self.payload = wine(11, r"Z:\games\Another Title\payload.log", 12)
        self.proxy = wine(20, SOFTDENCHI_PROXY, 9)
        self.second = wine(21, SOFTDENCHI_PROXY, 11)
        self.helpers = [self.root, self.server, self.forked_server, self.services, self.device, self.dbus,
                        self.dbus_child, self.daemon, self.service]
        self.events = []
        self.tracker = Tracker("/games/Another Title/launch.exe", "test-game", launch=LAUNCH)
        self.reader = unittest.mock.Mock()
        self.cleaner = ProxyCleanup("/test/pfx", self.tracker, self.events.append, lambda: False,
                                    reader=self.reader, launcher_pid=900, wineserver_path=self.server_path)

    def run_launch(self, during=None, after=None):
        """Baseline, the game with its proxies, the game gone; the decision after the grace."""
        during = self.helpers + [self.game, self.payload, self.proxy, self.second] if during is None else during
        after = self.helpers + [self.proxy, self.second] if after is None else after
        for now, listed in ((0, []), (1, during), (2, after), (7, after)):
            current = {p.identity: p for p in listed}
            self.tracker.update(current, 0, now)
            self.cleaner.observe_origins(current, 0)
        self.current = {p.identity: p for p in after}
        self.reader.return_value = (self.current, 0)
        return self.tracker.last_decision

    def attempt(self):
        with patch.object(os, "pidfd_open", create=True, side_effect=lambda pid, flags: pid + 1000) as opened, \
                patch.object(signal, "pidfd_send_signal", create=True) as sent, \
                patch.object(os, "close"), \
                patch.object(os, "kill", side_effect=AssertionError("PID fallback forbidden")):
            self.cleaner.attempt(self.current, 7)
        return opened, sent

    def skipped(self):
        return [event["reason"] for event in self.events if event["event"] == "cleanup_skipped"]

    def test_device_shape_cleans_up_both_proxies(self):
        decision = self.run_launch()
        self.assertEqual(decision["phase"], "helpers_remaining_candidate")
        self.assertEqual(decision["blockers"], [])
        self.assertEqual({p["pid"] for p in decision["native_auxiliary_processes"]}, {80, 81, 82})
        handed = next(p for p in decision["native_auxiliary_processes"] if p["pid"] == 80)
        self.assertEqual(handed["native_origin"]["basis"], "launch_environment")
        self.assertTrue(handed["launch_match"])
        _, sent = self.attempt()
        self.assertEqual(sent.call_args_list, [unittest.mock.call(1020, signal.SIGTERM, None, 0),
                                              unittest.mock.call(1021, signal.SIGTERM, None, 0)])
        self.assertEqual({e["origin"] for e in self.events if e["event"] == "cleanup_sigterm_sent"},
                         {"launch_environment"})

    def test_exe_bin_exe_shape_cleans_up_both_proxies(self):
        # A game on the device (2026-12-15): Title.exe -> Title.bin -> Title.exe again, every one
        # handed off (zygote as the parent), so only the .bin shows the handoff past authentication.
        payload = self.wine(11, r"Z:\games\Another Title\launch.bin", 12)
        again = self.wine(12, r"Z:\games\Another Title\launch.exe", 13)
        decision = self.run_launch(during=self.helpers + [self.game, payload, again, self.proxy, self.second])
        self.assertEqual(decision["phase"], "helpers_remaining_candidate")
        self.assertEqual(decision["blockers"], [])
        self.assertTrue(decision["game_handoff_observed"])
        _, sent = self.attempt()
        self.assertEqual(sent.call_count, 2)
        self.assertEqual(self.skipped(), [])

    def test_bin_of_another_launch_or_name_is_not_a_handoff(self):
        # Authentication cancelled while a .bin of another launch, or of another name, ran in the folder.
        for payload in (self.wine(11, r"Z:\games\Another Title\launch.bin", 12, launch="b" * 32),
                        self.wine(11, r"Z:\games\Another Title\launch.bin", 12, launch=""),
                        self.wine(11, r"Z:\games\Another Title\helper.bin", 12)):
            self.setUp()
            decision = self.run_launch(during=self.helpers + [self.game, payload, self.proxy, self.second])
            self.assertFalse(decision["game_handoff_observed"], payload)
            opened, sent = self.attempt()
            self.assertEqual((opened.call_count, sent.call_count), (0, 0))

    def test_log_of_another_launch_is_not_a_handoff(self):
        payload = self.wine(11, r"Z:\games\Another Title\payload.log", 12, launch="b" * 32)
        decision = self.run_launch(during=self.helpers + [self.game, payload, self.proxy, self.second])
        self.assertFalse(decision["game_handoff_observed"])

    def test_stages_seen_one_read_at_a_time_clean_up(self):
        # The device shapes, each stage in a read of its own: .exe -> .log -> second .exe, and .exe -> .bin -> .exe.
        for payload, again in ((self.wine(11, r"Z:\games\Another Title\payload.log", 12),
                                self.wine(12, r"Z:\games\Another Title\second.exe", 13)),
                               (self.wine(11, r"Z:\games\Another Title\launch.bin", 12),
                                self.wine(12, r"Z:\games\Another Title\launch.exe", 13))):
            self.setUp()
            proxies = [self.proxy, self.second]
            stages = [[], self.helpers + [self.game] + proxies, self.helpers + [self.game, payload] + proxies,
                      self.helpers + [payload, again] + proxies, self.helpers + proxies, self.helpers + proxies]
            for now, listed in zip((0, 1, 2, 3, 4, 9), stages):
                current = {p.identity: p for p in listed}
                self.tracker.update(current, 0, now)
                self.cleaner.observe_origins(current, 0)
            self.current = {p.identity: p for p in stages[-1]}
            self.reader.return_value = (self.current, 0)
            self.assertEqual(self.tracker.last_decision["phase"], "helpers_remaining_candidate", payload.image)
            _, sent = self.attempt()
            self.assertEqual(sent.call_count, 2, payload.image)

    def test_launched_exe_alone_is_not_a_handoff(self):
        # Authentication cancelled: only the launched EXE ran, so the proxies are left alone.
        again = self.wine(12, r"Z:\games\Another Title\launch.exe", 13)
        decision = self.run_launch(during=self.helpers + [self.game, again, self.proxy, self.second])
        self.assertFalse(decision["game_handoff_observed"])
        opened, sent = self.attempt()
        self.assertEqual((opened.call_count, sent.call_count), (0, 0))
        self.assertEqual(self.skipped(), ["game_handoff_not_observed"])

    def test_without_the_launch_value_the_device_shape_still_stops(self):
        # 0.7.11 and a launch without the handoff: no value given, judged by lineage as before.
        self.tracker.launch = None
        decision = self.run_launch()
        self.assertEqual(decision["phase"], "indeterminate")
        self.assertIn("unclassified_prefix_process", decision["blockers"])
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_value_of_another_launch_is_not_this_launch(self):
        other = "b" * 32
        self.proxy, self.second = (replace(p, launch=other) for p in (self.proxy, self.second))
        self.run_launch()
        self.assertEqual(self.attempt()[0].call_count, 0)
        self.assertIn("proxy_identity_not_confirmed", self.skipped())

    def test_one_proxy_without_the_value_stops_the_batch(self):
        self.second = replace(self.second, launch="")
        self.run_launch()
        self.assertNotIn(self.second.identity, self.cleaner.game_origins)
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_proxy_by_an_ordinary_exec_is_proved_by_the_value(self):
        # Codex review of 1.4.3, 2nd medium 1: the handoff can fall back for the proxy alone; its visible
        # parent then proves nothing either way, and the value of this launch does.
        stranger = self.wine(85, r"C:\windows\system32\explorer.exe", 4)  # Known, so nothing else blocks.
        self.second = replace(self.second, parent=85)
        self.helpers.append(stranger)
        self.run_launch()
        self.assertIn(self.second.identity, self.cleaner.game_origins)
        self.assertEqual(self.attempt()[1].call_count, 2)

    def test_proxy_by_an_ordinary_exec_without_the_value_is_not_proved(self):
        self.second = replace(self.second, parent=self.proxy.pid, launch="")
        self.run_launch()
        self.assertNotIn(self.second.identity, self.cleaner.game_origins)
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_launcher_with_a_visible_parent_other_than_this_proton_is_not_the_launcher(self):
        stranger = self.wine(85, r"C:\windows\system32\explorer.exe", 0)
        self.helpers[0] = replace(self.root, parent=85)
        self.helpers.append(stranger)
        self.run_launch()
        self.assertEqual(self.attempt()[0].call_count, 0)
        self.assertIn("launcher_identity_not_confirmed", self.skipped())

    def test_proxy_of_another_wine_path_gets_no_proof(self):
        # The same file identity under another path is not the launcher's Wine (same_wine).
        self.second = replace(self.second, executable="/other/wine")
        self.run_launch()
        self.assertNotIn(self.second.identity, self.cleaner.game_origins)
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_proxy_first_seen_after_the_game_is_not_taken(self):
        late = self.wine(22, SOFTDENCHI_PROXY, 20)
        self.run_launch(after=self.helpers + [self.proxy, self.second, late])
        self.assertNotIn(late.identity, self.cleaner.game_origins)
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_proxy_seen_only_beside_a_game_of_another_launch_is_not_taken(self):
        self.game, self.payload = (replace(p, launch="") for p in (self.game, self.payload))
        self.run_launch()
        self.assertEqual(self.cleaner.game_origins, {})
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_handed_off_helper_without_the_value_blocks(self):
        self.helpers[self.helpers.index(self.dbus)] = replace(self.dbus, launch="")
        decision = self.run_launch()
        self.assertEqual(decision["phase"], "indeterminate")
        self.assertEqual([p["pid"] for p in decision["unclassified_processes"]], [80, 81, 82])

    def test_helper_with_a_visible_unknown_parent_is_not_taken_by_the_value(self):
        # A visible parent is judged as under 0.7.11 (a Windows system process would be proof); an unknown
        # one leaves the helper unclassified, whatever value it carries.
        stranger = self.wine(85, r"C:\other\tool.exe", 4)
        self.helpers[self.helpers.index(self.dbus)] = replace(self.dbus, parent=85)
        self.helpers.append(stranger)
        decision = self.run_launch()
        self.assertEqual(decision["phase"], "indeterminate")
        self.assertEqual([p["pid"] for p in decision["unclassified_processes"]], [80, 81, 82, 85])

    def test_value_gone_before_the_signal_stops_the_batch(self):
        # Fable review of 1.4.3, L9: the read right before sending checks the value again.
        self.run_launch()
        fresh = {**self.current, self.second.identity: replace(self.second, launch="")}
        self.reader.return_value = (fresh, 0)
        self.assertEqual(self.attempt()[1].call_count, 0)

    def test_game_by_an_ordinary_exec_still_proves_handed_off_proxies(self):
        # Codex review of 1.4.3, medium 1: the handoff can fall back for the game alone.
        self.game, self.payload = replace(self.game, parent=self.root.pid), replace(self.payload, parent=self.game.pid)
        self.run_launch()
        self.assertEqual(set(self.cleaner.game_origins), {self.proxy.identity, self.second.identity})
        self.assertEqual(self.attempt()[1].call_count, 2)

    def test_value_changed_before_the_second_signal_stops_it(self):
        # Codex review of 1.4.3, medium 2: every signal is preceded by a read that checks the value too.
        self.run_launch()
        reads = [(self.current, 0), ({**self.current, self.second.identity: replace(self.second, launch="b" * 32)}, 0)]
        self.reader.side_effect = lambda prefix: reads.pop(0) if len(reads) > 1 else reads[0]
        self.assertEqual(self.attempt()[1].call_count, 1)
        self.assertIn("proxy_changed_before_signal", self.skipped())

    def test_child_proxy_of_another_value_under_a_proved_proxy_is_not_taken(self):
        # Codex review of 1.4.3, 3rd medium 1: lineage does not carry a proof to a proxy without the value.
        # The game and the parent proxy are seen under the launcher (an ordinary exec), so the lineage
        # loop runs; each of the two guards stops it on its own (Fable review, 2nd L1).
        self.game, self.payload = replace(self.game, parent=self.root.pid), replace(self.payload, parent=self.game.pid)
        self.proxy = replace(self.proxy, parent=self.root.pid)
        child = replace(self.wine(22, SOFTDENCHI_PROXY, 12), parent=self.proxy.pid, launch="b" * 32)
        self.run_launch(during=self.helpers + [self.game, self.payload, self.proxy, self.second, child],
                        after=self.helpers + [self.proxy, self.second, child])
        self.assertIn(self.proxy.identity, self.cleaner.game_origins)
        self.assertNotIn(child.identity, self.cleaner.game_origins)
        self.assertEqual(self.attempt()[0].call_count, 0)
        self.assertIn("proxy_identity_not_confirmed", self.skipped())

    def test_value_with_the_lineage_seen_goes_by_the_lineage(self):
        # The handoff fell back to an ordinary exec: the parents are visible, the value is there too.
        lineage = {self.root.pid: 900, self.services.pid: self.root.pid, self.service.pid: self.services.pid,
                   self.proxy.pid: self.service.pid, self.second.pid: self.proxy.pid, self.game.pid: self.root.pid,
                   self.payload.pid: self.game.pid, self.server.pid: self.root.pid, self.device.pid: self.services.pid,
                   self.dbus.pid: self.device.pid}
        self.helpers = [replace(p, parent=lineage.get(p.pid, p.parent)) for p in self.helpers]
        self.root, self.services, self.service = self.helpers[0], self.helpers[3], self.helpers[-1]
        self.game, self.payload, self.proxy, self.second = (replace(p, parent=lineage[p.pid])
                                                            for p in (self.game, self.payload, self.proxy, self.second))
        decision = self.run_launch()
        self.assertEqual(decision["phase"], "helpers_remaining_candidate")
        self.assertEqual(self.attempt()[1].call_count, 2)
        # The lineage proves the batch as before; the value proves the proxies as well.
        self.assertEqual({e["origin"] for e in self.events if e["event"] == "cleanup_sigterm_sent"},
                         {"launch_environment"})

    def test_wineserver_without_the_value_stops_cleanup(self):
        self.helpers[self.helpers.index(self.server)] = replace(self.server, launch="")
        self.run_launch()
        self.assertEqual(self.attempt()[0].call_count, 0)
        self.assertIn("unverified_infrastructure_process", self.skipped())

    def test_launcher_without_the_value_is_not_this_launch(self):
        self.helpers[0] = replace(self.root, launch="")
        self.run_launch()
        self.assertEqual(self.attempt()[0].call_count, 0)
        self.assertIn("launcher_identity_not_confirmed", self.skipped())

    def test_proxy_identity_change_after_proof_stops_cleanup(self):
        self.run_launch(after=self.helpers + [replace(self.proxy, executable="/other/wine"), self.second])
        self.assertEqual(self.attempt()[0].call_count, 0)

    def test_different_game_id_in_the_prefix_still_blocks(self):
        foreign = replace(self.wine(90, r"Z:\games\Other\other.exe", 4), game_id="other-game")
        decision = self.run_launch(after=self.helpers + [foreign, self.proxy, self.second])
        self.assertIn("different_game_id_in_prefix", decision["blockers"])

    def test_preexisting_process_with_the_value_is_not_of_this_launch(self):
        old = self.wine(5, SOFTDENCHI_PROXY, 0)
        self.tracker.update({old.identity: old}, 0, 0)
        self.assertFalse(self.tracker.in_launch(old))

    def test_value_is_never_written_to_events(self):
        self.run_launch()
        self.attempt()
        self.assertNotIn(LAUNCH, json.dumps(self.events))
        self.assertNotIn(LAUNCH, json.dumps(self.tracker.last_decision))


class LaunchValueTests(unittest.TestCase):
    def test_value_only_under_the_handoff(self):
        for env, active in (({"DD_SPAWN": "/run/s", "DD_HANDOFF": "wine"}, True), ({"DD_HANDOFF": "wine"}, False),
                            ({"DD_SPAWN": "/run/s"}, False), ({"DD_SPAWN": "", "DD_HANDOFF": "wine"}, False), ({}, False)):
            with self.subTest(env=env):
                env = dict(env)
                self.assertEqual(handoff_active(env), active)
                value = mark_launch(env)
                self.assertEqual(value is not None, active)
                self.assertEqual(env.get(LAUNCH_KEY), value)
        first, second = ({"DD_SPAWN": "s", "DD_HANDOFF": "*"} for _ in range(2))
        self.assertNotEqual(mark_launch(first), mark_launch(second))
        self.assertRegex(first[LAUNCH_KEY], r"\A[0-9a-f]{32}\Z")

    def test_observer_puts_the_value_into_the_launch_environment_before_the_baseline(self):
        env = {"WINEPREFIX": "/test/pfx", "SteamGameId": "test-game", "DD_SPAWN": "s", "DD_HANDOFF": "wine"}
        with patch("softdenchi_observer.snapshot", return_value=({}, 0)) as read, \
                patch("softdenchi_observer.pidfd_preflight", return_value={"available": True}), \
                patch("threading.Thread.start"):
            observer = Observer(env, "/games/launch.exe", io.StringIO())
            self.assertEqual(env[LAUNCH_KEY], observer.tracker.launch)
            read.assert_not_called()
            observer.start()
        start = next(e for e in events_of(observer.output) if e["event"] == "start")
        self.assertTrue(start["handoff_launch_value"])
        self.assertNotIn(env[LAUNCH_KEY], observer.output.getvalue())

    def test_no_value_without_the_handoff(self):
        env = {"WINEPREFIX": "/test/pfx", "SteamGameId": "test-game"}
        observer = Observer(env, "/games/launch.exe", io.StringIO())
        self.assertNotIn(LAUNCH_KEY, env)
        self.assertIsNone(observer.tracker.launch)

    def test_snapshot_reads_the_value(self):
        isolate_own_pid(self)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            entry = root / "100001"
            entry.mkdir()
            (entry / "stat").write_text(stat_text(100001))
            (entry / "environ").write_bytes(os.fsencode(
                f"WINEPREFIX=/test/pfx\0SteamGameId=test-game\0{LAUNCH_KEY}={LAUNCH}\0"))
            (entry / "cmdline").write_bytes(os.fsencode(SOFTDENCHI_PROXY + "\0"))
            found, _ = snapshot("/test/pfx", root)
            self.assertEqual([p.launch for p in found.values()], [LAUNCH])


class DefaultsTests(unittest.TestCase):
    def test_cleanup_is_on_unless_zero(self):
        self.assertTrue(cleanup_enabled({}))
        self.assertTrue(cleanup_enabled({"PROTON_SOFTDENCHI_CLEANUP": "1"}))
        self.assertTrue(cleanup_enabled({"PROTON_SOFTDENCHI_CLEANUP": ""}))
        self.assertFalse(cleanup_enabled({"PROTON_SOFTDENCHI_CLEANUP": "0"}))

    def test_observer_is_wanted_for_cleanup_or_observation(self):
        self.assertTrue(observer_wanted({}))
        self.assertFalse(observer_wanted({"PROTON_SOFTDENCHI_CLEANUP": "0"}))
        self.assertFalse(observer_wanted({"PROTON_SOFTDENCHI_CLEANUP": "0", "PROTON_SOFTDENCHI_OBSERVE": "0"}))
        self.assertTrue(observer_wanted({"PROTON_SOFTDENCHI_CLEANUP": "0", "PROTON_SOFTDENCHI_OBSERVE": "1"}))
        self.assertTrue(observer_wanted({"PROTON_SOFTDENCHI_CLEANUP": "0", "PROTON_SOFTDENCHI_DIAG": "1"}))
        self.assertFalse(observer_wanted({"PROTON_SOFTDENCHI_CLEANUP": "0", "PROTON_SOFTDENCHI_DIAG": "0"}))

    def test_observer_without_flag_cleans_up(self):
        observer = Observer({"WINEPREFIX": "/test/pfx"}, "/games/launch.exe", io.StringIO())
        self.assertTrue(observer.cleanup_enabled)
        self.assertIsNotNone(observer.cleaner)
        observer = Observer({"WINEPREFIX": "/test/pfx", "PROTON_SOFTDENCHI_CLEANUP": "0"}, "/games/launch.exe",
                            io.StringIO())
        self.assertIsNone(observer.cleaner)


class DiagnosticTests(unittest.TestCase):
    """PROTON_SOFTDENCHI_DIAG=1: process samples while the launch runs, and Wine's module loads."""

    def setUp(self):
        self.mono = [50.0]
        clock = patch("softdenchi_observer.time.monotonic", lambda: self.mono[0])
        clock.start()
        self.addCleanup(clock.stop)

    def observer(self, value="1", winedebug=softdenchi_observer.DIAGNOSTIC_WINEDEBUG):
        self.output = io.StringIO()
        env = {"WINEPREFIX": "/test/pfx", "PROTON_SOFTDENCHI_DIAG": value, "WINEDEBUG": winedebug}
        return Observer(env, "/games/launch.exe", self.output)

    def events(self, name):
        return [event for event in events_of(self.output) if event["event"] == name]

    def run_polls(self, observer, readings, detail):
        """One poll and one diagnose per second, as Observer.run does."""
        with patch("softdenchi_observer.process_detail", side_effect=detail):
            for listed in readings:
                with patch("softdenchi_observer.snapshot", return_value=({p.identity: p for p in listed}, 0)):
                    observer.poll()
                if observer.diagnostics:
                    observer.diagnose(self.mono[0])
                    if observer.diagnostic_worker is not None:
                        observer.diagnostic_worker.join(5)
                self.mono[0] += 1

    def test_samples_every_ten_seconds_once_the_game_is_seen(self):
        observer = self.observer()
        game = process(10, r"Z:\games\launch.exe")
        ticks = iter(range(0, 1000, 7))
        detail = lambda pid, started: {"state": "S", "threads": 3, "cpu_ticks": next(ticks),
                                       "thread_states": {"S": 3}, "wchan": "0"}
        self.run_polls(observer, [[]] * 3 + [[game]] * 21, detail)
        samples = self.events("diagnostic_sample")
        self.assertEqual(len(samples), 3)
        self.assertEqual([round(s["observed_elapsed"]) for s in samples], [3, 13, 23])
        first, second, third = (sample["processes"][0] for sample in samples)
        self.assertEqual((first["pid"], first["game"], first["state"], first["threads"]), (10, True, "S", 3))
        self.assertIsNone(first["cpu_ticks_since_last"])
        self.assertEqual((second["cpu_ticks_since_last"], third["cpu_ticks_since_last"]), (7, 7))

    def test_samples_thin_out_after_five_minutes(self):
        observer = self.observer()
        game = process(10, r"Z:\games\launch.exe")
        self.run_polls(observer, [[]] + [[game]] * 421, lambda pid, started: {"state": "S"})
        times = [round(s["observed_elapsed"]) for s in self.events("diagnostic_sample")]
        self.assertEqual(times, list(range(1, 292, 10)) + [351, 411])

    def test_sample_is_bounded_and_keeps_only_its_own_fields(self):
        observer = self.observer()
        listed = [replace(process(10 + n, rf"Z:\games\x{n}.exe"), launch=LAUNCH) for n in range(70)]
        detail = lambda pid, started: {"state": "S", "threads": 1, "cpu_ticks": 0,
                                       "thread_states": {"S": 1}, "wchan": "0"}
        self.run_polls(observer, [[], listed], detail)
        sample = self.events("diagnostic_sample")[0]
        self.assertEqual((len(sample["processes"]), sample["omitted"]), (64, 6))
        self.assertNotIn(LAUNCH, json.dumps(sample))
        allowed = {"pid", "started", "image", "static_role", "game", "gone", "state", "threads", "cpu_ticks",
                   "cpu_ticks_since_last", "thread_states", "thread_states_error", "thread_states_omitted",
                   "wchan", "wchan_error", "error"}
        self.assertTrue(all(set(item) <= allowed for item in sample["processes"]))
        long = [process(10 + n, "Z:\\games\\" + "x" * 250 + str(n) + ".exe") for n in range(64)]
        observer = self.observer()
        self.run_polls(observer, [[], long], detail)
        sample = self.events("diagnostic_sample")[0]
        self.assertLess(len(sample["processes"]), 64)
        self.assertEqual(len(sample["processes"]) + sample["omitted"], 64)
        self.assertLessEqual(sum(len(json.dumps(item)) for item in sample["processes"]), 16384)
        self.assertTrue(observer.diagnostics)
        self.assertTrue(observer.winedebug)
        self.assertFalse(self.observer(winedebug="+relay").winedebug)

    def test_no_samples_without_the_flag(self):
        observer = self.observer(value="0")
        game = process(10, r"Z:\games\launch.exe")
        self.run_polls(observer, [[]] + [[game]] * 25, lambda pid, started: {"state": "S"})
        self.assertTrue(observer.tracker.seen_game)
        self.assertEqual(self.events("diagnostic_sample"), [])
        self.assertIsNone(observer.winedebug)

    def test_gone_process_is_marked(self):
        observer = self.observer()
        game = process(10, r"Z:\games\launch.exe")
        self.run_polls(observer, [[], [game]], lambda pid, started: None)
        self.assertEqual(self.events("diagnostic_sample")[0]["processes"][0]["gone"], True)

    def test_sample_failure_does_not_stop_the_observation(self):
        observer = self.observer()
        game = process(10, r"Z:\games\launch.exe")
        self.run_polls(observer, [[]] + [[game]] * 12, lambda pid, started: (_ for _ in ()).throw(RuntimeError()))
        self.assertEqual([e["error_type"] for e in self.events("diagnostic_failed")], ["RuntimeError", "RuntimeError"])
        self.assertEqual(self.events("observation_failed"), [])

    def test_sample_runs_beside_the_observation_and_is_skipped_while_one_runs(self):
        observer = self.observer()
        game = process(10, r"Z:\games\launch.exe")
        release = threading.Event()
        seen = []

        def slow(pid, started):
            seen.append(threading.current_thread().name)
            release.wait(5)
            return {"state": "S"}

        with patch("softdenchi_observer.process_detail", side_effect=slow):
            for listed in ([], [game]):
                with patch("softdenchi_observer.snapshot", return_value=({p.identity: p for p in listed}, 0)):
                    observer.poll()
            observer.diagnose(self.mono[0])
            self.mono[0] += 10
            observer.diagnose(self.mono[0])  # returns at once although the first sample still waits
            self.assertEqual([e["reason"] for e in self.events("diagnostic_skipped")], ["previous_sample_running"])
            release.set()
            observer.diagnostic_worker.join(5)
        self.assertEqual(seen, ["softdenchi-diagnostics"])
        self.assertEqual(len(self.events("diagnostic_sample")), 1)


    def test_sample_keeps_the_observation_it_was_started_with(self):
        observer = self.observer()
        game = process(10, r"Z:\games\launch.exe")
        entered, release = threading.Event(), threading.Event()

        def slow(pid, started):
            entered.set()
            release.wait(5)
            return {"state": "S"}

        with patch("softdenchi_observer.process_detail", side_effect=slow):
            for listed in ([], [game]):
                with patch("softdenchi_observer.snapshot", return_value=({p.identity: p for p in listed}, 0)):
                    observer.poll()
                self.mono[0] += 1
            observer.diagnose(self.mono[0])
            self.assertTrue(entered.wait(5))
            other = process(11, r"Z:\games\other.exe")
            with patch("softdenchi_observer.snapshot", return_value=({other.identity: other}, 0)):
                self.mono[0] += 5
                observer.poll()      # the observation moves on while the sample still reads
            release.set()
            observer.diagnostic_worker.join(5)
        sample = self.events("diagnostic_sample")[0]
        self.assertEqual([(p["pid"], p["game"]) for p in sample["processes"]], [(10, True)])
        self.assertEqual((sample["phase"], round(sample["observed_elapsed"])), ("game_processes_present", 1))

    def test_stop_waits_briefly_for_a_sample_being_read(self):
        observer = self.observer()
        game = process(10, r"Z:\games\launch.exe")
        release = threading.Event()
        with patch("softdenchi_observer.process_detail", side_effect=lambda pid, started: release.wait(5) and {}):
            for listed in ([], [game]):
                with patch("softdenchi_observer.snapshot", return_value=({p.identity: p for p in listed}, 0)):
                    observer.poll()
            observer.diagnose(self.mono[0])
            threading.Timer(0.2, release.set).start()
            observer.stop(returncode=0)
        names = [e["event"] for e in events_of(self.output)]
        self.assertLess(names.index("diagnostic_sample"), names.index("stop"))
        self.assertIs(self.events("stop")[0]["diagnostic_join_timed_out"], False)
        observer = self.observer(value="0")
        observer.stop(returncode=0)
        self.assertIsNone(self.events("stop")[0]["diagnostic_join_timed_out"])

    def test_run_loop_samples_only_with_the_flag(self):
        for value, calls in (("1", 2), ("0", 0)):
            observer = self.observer(value=value)
            with patch.object(observer.stop_event, "wait", side_effect=[False, False, True]), \
                    patch.object(observer, "poll"), patch.object(observer, "diagnose") as diagnose:
                observer.run()
            self.assertEqual(diagnose.call_count, calls)

    def test_start_records_the_flag_and_winedebug(self):
        observer = self.observer()
        with patch("softdenchi_observer.snapshot", return_value=({}, 0)), patch("threading.Thread.start"):
            observer.start()
        start = self.events("start")[0]
        self.assertTrue(start["diagnostics"])
        self.assertIs(start["diagnostic_winedebug_default"], True)
        observer = self.observer(winedebug="+relay,secret-looking-value")
        with patch("softdenchi_observer.snapshot", return_value=({}, 0)), patch("threading.Thread.start"):
            observer.start()
        self.assertNotIn("secret-looking-value", self.output.getvalue())
        self.assertIs(self.events("start")[0]["diagnostic_winedebug_default"], False)

    def test_process_detail_reads_threads_cpu_and_wchan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            entry = root / "100001"
            (entry / "task" / "100001").mkdir(parents=True)
            (entry / "task" / "100002").mkdir()
            fields = ["S", "1"] + ["0"] * 9 + ["40", "2"] + ["0"] * 4 + ["2", "0", "123"]
            (entry / "stat").write_text("100001 (a b) c) " + " ".join(fields))
            (entry / "task" / "100001" / "stat").write_text(stat_text(100001, "S"))
            (entry / "task" / "100002" / "stat").write_text(stat_text(100002, "R"))
            (entry / "wchan").write_text("futex_wait_queue")
            detail = process_detail(100001, 123, root)
            self.assertEqual(detail, {"state": "S", "threads": 2, "cpu_ticks": 42,
                                      "thread_states": {"R": 1, "S": 1}, "wchan": "futex_wait_queue"})
            self.assertIsNone(process_detail(100001, 999, root))
            self.assertIsNone(process_detail(100009, 123, root))
            (entry / "wchan").write_text("w" * 100)
            self.assertEqual(process_detail(100001, 123, root)["wchan"], "w" * 64)
            with patch.object(softdenchi_observer, "THREAD_LIMIT", 1):
                capped = process_detail(100001, 123, root)
            self.assertEqual((sum(capped["thread_states"].values()), capped["thread_states_omitted"]), (1, True))
            (entry / "task" / "100002" / "stat").write_text("unreadable")
            self.assertEqual(process_detail(100001, 123, root)["thread_states"], {"?": 1, "S": 1})
            (entry / "wchan").unlink()
            self.assertEqual(process_detail(100001, 123, root)["wchan_error"], "FileNotFoundError")

    def test_proton_gives_wine_the_channels_only_with_the_flag(self):
        source = (DIST / "proton").read_text()
        line = 'self.env.setdefault("WINEDEBUG", "' + softdenchi_observer.DIAGNOSTIC_WINEDEBUG + '")'
        guard = 'if self.env.get("PROTON_SOFTDENCHI_DIAG") == "1":'
        self.assertEqual(source.count(line), 1)
        self.assertLess(source.index(guard), source.index(line))
        self.assertLess(source.index(line), source.index('self.env.setdefault("WINEDEBUG", "-all")'))
        # After PROTON_LOG's channels, so a PROTON_LOG launch keeps its own.
        self.assertLess(source.index('self.env.setdefault("WINEDEBUG", "+timestamp,+pid,+tid,+seh'), source.index(guard))
        self.assertIn(guard + "\n            " + line, source)
        # Nothing between it and the default replaces the value given to Wine.
        between = source[source.index(line) + len(line):source.index('self.env.setdefault("WINEDEBUG", "-all")')]
        self.assertNotIn("WINEDEBUG", between.replace("#for performance, logging is disabled by default", ""))


class NativePidfdTests(unittest.TestCase):
    """Python's pidfd calls answer ENOSYS under DroidDeck's hook; glibc's are tried then only."""

    def native(self, result=7, number=0):
        calls = []

        def function(*arguments):
            calls.append(arguments)
            return result
        ctypes = SimpleNamespace(get_errno=lambda: number)
        return calls, patch("softdenchi_observer._libc", return_value=(function, ctypes))

    def test_enosys_uses_glibc(self):
        calls, native = self.native(9)
        with patch.object(os, "pidfd_open", create=True, side_effect=OSError(errno.ENOSYS, "no")), native:
            self.assertEqual(pidfd_open(42), 9)
        self.assertEqual(calls, [(42, 0)])
        calls, native = self.native(0)
        with patch.object(signal, "pidfd_send_signal", create=True, side_effect=OSError(errno.ENOSYS, "no")), native:
            pidfd_send_signal(5, signal.SIGTERM)
        self.assertEqual(calls, [(5, signal.SIGTERM, None, 0)])

    def test_python_success_does_not_touch_glibc(self):
        with patch.object(os, "pidfd_open", create=True, return_value=3), \
                patch.object(signal, "pidfd_send_signal", create=True) as sent, \
                patch("softdenchi_observer._libc", side_effect=AssertionError("glibc only on ENOSYS")):
            self.assertEqual(pidfd_open(42), 3)
            pidfd_send_signal(3, 0)
        sent.assert_called_once_with(3, 0, None, 0)

    def test_other_errors_are_raised_unchanged(self):
        with patch.object(os, "pidfd_open", create=True, side_effect=ProcessLookupError(errno.ESRCH, "gone")), \
                patch("softdenchi_observer._libc", side_effect=AssertionError("glibc only on ENOSYS")), \
                self.assertRaises(ProcessLookupError):
            pidfd_open(42)
        with patch.object(signal, "pidfd_send_signal", create=True, side_effect=PermissionError(errno.EPERM, "no")), \
                patch("softdenchi_observer._libc", side_effect=AssertionError("glibc only on ENOSYS")), \
                self.assertRaises(PermissionError):
            pidfd_send_signal(3, 0)

    def test_missing_symbol_keeps_enosys(self):
        error = OSError(errno.ENOSYS, "no")
        with patch.object(os, "pidfd_open", create=True, side_effect=error), \
                patch("softdenchi_observer._libc", return_value=(None, None)), \
                self.assertRaises(OSError) as raised:
            pidfd_open(42)
        self.assertIs(raised.exception, error)

    def test_glibc_failure_carries_its_errno(self):
        _, native = self.native(-1, errno.ESRCH)
        with patch.object(signal, "pidfd_send_signal", create=True, side_effect=OSError(errno.ENOSYS, "no")), native, \
                self.assertRaises(ProcessLookupError):
            pidfd_send_signal(5, signal.SIGTERM)
        _, native = self.native(-1, errno.ENOSYS)
        with patch.object(os, "pidfd_open", create=True, side_effect=OSError(errno.ENOSYS, "no")), native, \
                self.assertRaises(OSError) as raised:
            pidfd_open(42)
        self.assertEqual(raised.exception.errno, errno.ENOSYS)

    def test_glibc_wrappers_exist_or_are_absent_without_crashing(self):
        # The real lookup: present on glibc 2.36 and later, None elsewhere; never raises.
        function, _ = softdenchi_observer._libc("pidfd_open", lambda c: (c.c_int, c.c_uint))
        self.assertTrue(function is None or callable(function))

    def test_cleanup_sends_through_the_wrappers(self):
        self.assertIn("pidfd_open(p.pid)", Path(softdenchi_observer.__file__).read_text())


class WithoutProotIdentityTests(unittest.TestCase):
    """Under DDNATV_ROOT /proc/PID/exe stats as the loader; readlink names the program."""

    def setUp(self):
        isolate_own_pid(self)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.loader = self.root / "ld.so"
        self.loader.write_bytes(b"loader")
        self.program = self.root / "program"
        self.program.write_bytes(b"program")

    def entry(self, pid, target, link=None):
        directory = SnapshotTests.make_process(None, self.root, pid, "/test/pfx")
        # exe as the hook shows it: readlink gives the program, stat gives the loader.
        (directory / "exe").symlink_to(self.loader if link is None else link)
        return directory, target

    def test_no_ddnatv_root_keeps_the_stat_of_exe(self):
        self.assertIsNone(loader_identities({"DDNATV_EXEC": str(self.loader)}))
        directory, _ = self.entry(100001, self.program)
        _, _, error, identity = executable_identity(directory, {})
        info = self.loader.stat()
        self.assertEqual((error, identity), ("", f"{info.st_dev}:{info.st_ino}"))

    def test_loaders_include_ddnatv_exec_and_skip_missing(self):
        with patch.object(softdenchi_observer, "GUEST_LOADERS", (str(self.root / "missing"),)):
            found = loader_identities({"DDNATV_ROOT": "/r", "DDNATV_EXEC": str(self.loader)})
        self.assertEqual(len(found), 1)
        self.assertTrue(os.path.samestat(found[0], self.loader.stat()))

    def test_program_path_is_the_identity(self):
        directory = self.root / "100001"
        directory.mkdir()
        (directory / "exe").symlink_to(self.program)
        path, _, error, identity = executable_identity(directory, {}, [self.loader.stat()])
        info = self.program.stat()
        self.assertEqual((path, error, identity), (str(self.program), "", f"{info.st_dev}:{info.st_ino}"))

    def test_program_path_is_used_while_exe_stats_as_the_loader(self):
        directory = self.root / "100001"
        directory.mkdir()
        (directory / "exe").symlink_to(self.program)
        loader = self.loader.stat()
        real_stat = Path.stat

        def hooked(path, *arguments, **keywords):
            return loader if path.name == "exe" else real_stat(path, *arguments, **keywords)
        with patch.object(Path, "stat", hooked):
            _, native, error, identity = executable_identity(directory, {"helper": str(self.program)}, [loader])
        info = self.program.stat()
        self.assertEqual((native, error, identity), ("helper", "", f"{info.st_dev}:{info.st_ino}"))

    def test_loader_path_is_not_an_identity(self):
        directory = self.root / "100001"
        directory.mkdir()
        (directory / "exe").symlink_to(self.loader)
        _, native, error, identity = executable_identity(directory, {str(self.loader): self.loader},
                                                         [self.loader.stat()])
        self.assertEqual((native, error, identity), ("", "executable_is_loader", ""))

    def test_snapshot_compares_owners_by_fstat_of_proc_entries(self):
        SnapshotTests.make_process(None, self.root, 100001, "/test/pfx")
        SnapshotTests.make_process(None, self.root, 100002, "/test/pfx")
        (self.root / "4194305").mkdir()
        owners = {"4194305": 10000, "100001": 10000, "100002": 10001}
        loaders = [self.loader.stat()]
        # getuid() is 0 under the hook; the owner comes from this process's own /proc entry.
        with patch("softdenchi_observer._directory_owner", side_effect=lambda path: owners[Path(path).name]), \
                patch.object(Path, "stat", side_effect=AssertionError("stat reports owner 0 without proot")), \
                patch.object(os, "getuid", return_value=0):
            found, unreadable = snapshot("/test/pfx", self.root, {}, loaders=loaders)
        self.assertEqual((set(found), unreadable), ({(100001, 123)}, 0))

    def test_real_directory_owner(self):
        self.assertEqual(softdenchi_observer._directory_owner(self.root), os.fstat(os.open(self.root, os.O_RDONLY)).st_uid)
        with self.assertRaises(OSError):
            softdenchi_observer._directory_owner(self.loader)

    def test_observer_records_the_mode(self):
        output = io.StringIO()
        with patch("softdenchi_observer.snapshot", return_value=({}, 0)) as snap, \
                patch("softdenchi_observer.pidfd_preflight", return_value={"available": False}):
            observer = Observer({"WINEPREFIX": "/test/pfx", "DDNATV_ROOT": "/r"}, "/games/launch.exe", output)
            observer.start()
            observer.stop()
        self.assertIsNotNone(snap.call_args.kwargs["loaders"])
        self.assertIn('"without_proot": true', output.getvalue())


class LauncherTests(unittest.TestCase):
    def run_launcher(self, enabled, run_proc, cleanup="0", real_log=False, stderr=None, extra=None,
                     threads=1, debugger=None):
        """cleanup None leaves PROTON_SOFTDENCHI_CLEANUP out of the environment."""
        tree = ast.parse((DIST / "proton").read_text())
        session = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Session")
        method = next(node for node in session.body if isinstance(node, ast.FunctionDef) and node.name == "run")
        self.become = unittest.mock.Mock(side_effect=SystemExit(0))
        scope = {"os": os, "shutil": SimpleNamespace(which=lambda _: None), "sys": sys,
                 "threading": SimpleNamespace(active_count=lambda: threads),
                 "subprocess": SimpleNamespace(Popen=lambda *a, **kw: debugger),
                 "g_proton": SimpleNamespace(host_pe_arch="aarch64-windows", wine_bin="wine", wineserver_bin="wineserver"),
                 "log": lambda _: None, "PFX": "Proton: "}
        if real_log:
            log_def = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "log")
            exec(compile(ast.Module(body=[log_def], type_ignores=[]), "proton", "exec"), scope)  # noqa: S102
        # Execute only Session.run from the checked-out (or packaged) trusted source.
        exec(compile(ast.Module(body=[method], type_ignores=[]), "proton", "exec"), scope)  # noqa: S102
        env = {"PROTON_SOFTDENCHI_OBSERVE": enabled, "WINEPREFIX": "/test/pfx", **(extra or {})}
        if cleanup is not None:
            env["PROTON_SOFTDENCHI_CLEANUP"] = cleanup
        self.session_env = env
        session = SimpleNamespace(env=env, become=self.become, remote_debug_cmd=["/debug"] if debugger else None,
                                  log_file=io.StringIO(), cmdlineappend=[], run_proc=run_proc)
        self.log = session.log_file
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(sys, "argv", ["proton", "run", "/games/launch.exe"]), \
                patch.object(sys, "stderr", session.log_file if stderr is None else stderr):
            return scope["run"](session)

    def test_only_an_unobserved_single_thread_can_exec(self):
        run = unittest.mock.Mock(return_value=7)
        with patch("softdenchi_observer.Observer", side_effect=AssertionError("must stay disabled")):
            with self.assertRaises(SystemExit):
                self.run_launcher("0", run)
            command = ["wine", r"c:\windows\system32\steam.exe", "/games/launch.exe"]
            self.become.assert_called_once_with(command)
            run.assert_not_called()
            self.assertEqual(self.run_launcher("0", run, threads=2), 7)
            run.assert_called_once_with(command)
            self.become.assert_not_called()

    def test_debugger_keeps_parent_and_is_reaped(self):
        debugger = unittest.mock.Mock()
        self.assertEqual(self.run_launcher("0", lambda _: 23, debugger=debugger), 23)
        self.become.assert_not_called()
        debugger.kill.assert_called_once_with()
        debugger.communicate.assert_called_once_with(timeout=2)

    def test_become_falls_back_only_before_changing_process_state(self):
        tree = ast.parse((DIST / "proton").read_text())
        session = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Session")
        method = next(node for node in session.body if isinstance(node, ast.FunctionDef) and node.name == "become")
        streams = SimpleNamespace(stdout=io.StringIO(), stderr=None)
        system = unittest.mock.Mock()
        signals = unittest.mock.Mock()
        scope = {"sys": streams, "os": system, "signal": signals}
        exec(compile(ast.Module(body=[method], type_ignores=[]), "proton", "exec"), scope)  # noqa: S102
        run = unittest.mock.Mock(return_value=19)
        target = SimpleNamespace(env={}, log_file=None, run_proc=run)
        closed = io.StringIO()
        closed.close()
        broken = unittest.mock.Mock(closed=False)
        broken.flush.side_effect = BrokenPipeError
        for stream in (None, closed, broken):
            streams.stderr = stream
            self.assertEqual(scope["become"](target, ["wine"]), 19)
            run.assert_called_once_with(["wine"])
            run.reset_mock()
        signals.signal.assert_not_called()
        system.execvpe.assert_not_called()
        streams.stderr = io.StringIO()
        system.execvpe.side_effect = OSError("exec failed")
        with self.assertRaisesRegex(OSError, "exec failed"):
            scope["become"](target, ["wine"])
        system.execvpe.assert_called_once_with("wine", ["wine"], target.env)
        run.assert_not_called()

    def test_cleanup_is_on_without_the_flag(self):
        observer = unittest.mock.MagicMock()
        with patch("softdenchi_observer.Observer", return_value=observer) as made:
            self.assertEqual(self.run_launcher("0", lambda _: 7, cleanup=None), 7)
        observer.start.assert_called_once()
        self.assertNotIn("PROTON_SOFTDENCHI_CLEANUP", made.call_args.args[0])

    def test_cleanup_zero_with_observe_starts_observer_only(self):
        observer = unittest.mock.MagicMock()
        with patch("softdenchi_observer.Observer", return_value=observer) as made:
            self.assertEqual(self.run_launcher("1", lambda _: 7, cleanup="0"), 7)
        observer.start.assert_called_once()
        self.assertFalse(cleanup_enabled(made.call_args.args[0]))

    def test_cleanup_flag_alone_starts_monitor_and_records_returncode(self):
        observer = unittest.mock.MagicMock()
        with patch("softdenchi_observer.Observer", return_value=observer):
            self.assertEqual(self.run_launcher("0", lambda _: 7, cleanup="1"), 7)
        observer.start.assert_called_once()
        observer.stop.assert_called_once_with(returncode=7)
        observer.launcher_returned.assert_called_once_with()
        self.assertLess(observer.method_calls.index(unittest.mock.call.launcher_returned()),
                        observer.method_calls.index(unittest.mock.call.stop(returncode=7)))

    def test_observer_start_failure_preserves_game_launch_and_status(self):
        with patch("softdenchi_observer.Observer.start", side_effect=OSError):
            self.assertEqual(self.run_launcher("1", lambda _: 7), 7)

    def test_thread_start_failure_preserves_game_launch_and_status(self):
        with patch("softdenchi_observer.snapshot", return_value=({}, 0)), \
                patch("threading.Thread.start", side_effect=RuntimeError):
            self.assertEqual(self.run_launcher("1", lambda _: 7), 7)
        stop = [event for event in events_of(self.log) if event.get("event") == "stop"]
        self.assertEqual(len(stop), 1)
        self.assertIsNone(stop[0]["launcher_returned_wall"])
        self.assertIsNone(stop[0]["launcher_returncode"])

    def test_observer_failures_with_closed_stderr_keep_status_and_launch_error(self):
        closed = io.StringIO()
        closed.close()
        observer = unittest.mock.MagicMock()
        observer.launcher_returned.side_effect = RuntimeError
        observer.stop.side_effect = RuntimeError
        with patch("softdenchi_observer.Observer", return_value=observer):
            self.assertEqual(self.run_launcher("1", lambda _: 7, real_log=True, stderr=closed), 7)
            def fail(_):
                raise OSError("launch failed")
            with self.assertRaisesRegex(OSError, "launch failed"):
                self.run_launcher("1", fail, real_log=True, stderr=closed)
        observer.start.side_effect = RuntimeError
        with patch("softdenchi_observer.Observer", return_value=observer):
            self.assertEqual(self.run_launcher("1", lambda _: 7, real_log=True, stderr=closed), 7)

    def test_observer_failures_after_launch_keep_the_status(self):
        observer = unittest.mock.MagicMock()
        observer.launcher_returned.side_effect = RuntimeError
        observer.stop.side_effect = RuntimeError
        with patch("softdenchi_observer.Observer", return_value=observer):
            self.assertEqual(self.run_launcher("1", lambda _: 7), 7)

    def test_observer_stops_on_game_launch_exception(self):
        observer = unittest.mock.MagicMock()
        with patch("softdenchi_observer.Observer", return_value=observer):
            def fail(_):
                raise OSError("launch failed")
            with self.assertRaises(OSError):
                self.run_launcher("1", fail)
        observer.stop.assert_called_once()
        observer.launcher_returned.assert_not_called()

    def test_wine_launcher_gets_the_launch_value_under_the_handoff(self):
        seen = []

        def run_proc(_):
            seen.append(dict(self.session_env))
            return 7
        for extra, expected in (({"DD_SPAWN": "/run/s", "DD_HANDOFF": "wine"}, True), ({}, False)):
            with self.subTest(extra=extra), patch("softdenchi_observer.snapshot", return_value=({}, 0)), \
                    patch("softdenchi_observer.pidfd_preflight", return_value={"available": True}), \
                    patch("threading.Thread.start"):
                self.assertEqual(self.run_launcher("1", run_proc, extra=extra), 7)
                self.assertEqual(LAUNCH_KEY in seen[-1], expected)

    def test_nonzero_launcher_status_still_records_return(self):
        observer = unittest.mock.MagicMock()
        with patch("softdenchi_observer.Observer", return_value=observer):
            self.assertEqual(self.run_launcher("1", lambda _: 53), 53)
        observer.launcher_returned.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
