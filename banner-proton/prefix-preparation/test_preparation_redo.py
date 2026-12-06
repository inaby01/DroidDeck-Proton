#!/usr/bin/env python3
"""recovery.sh 7 (1.0.0): prepare a game again under the same registration, and finishing an
interrupted placement record in prepare.sh."""

import json
import os
import runpy
import sys
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
BATCH = runpy.run_path(str(HERE / 'test_preparation_batch.py'))
setUpModule = BATCH['setUpModule']  # As an ordinary user with a machine-id of its own (also as UID 0).
UPDATE = BATCH['UPDATE']
ONE = BATCH['ONE']
import preparation_batch as batch
import preparation_game_prefix as game_prefix
import preparation_proton_update as update
import preparation_redo as redo
from preparation_slot_manifest import placed_slots
from preparation_store import PrivateStore


def own_tests_only(cls):
    """The fixture classes' own tests already run in their modules."""
    for base in cls.__mro__[1:]:
        for name in vars(base):
            if name.startswith('test') and name not in vars(cls):
                setattr(cls, name, None)
    return cls


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class RedoTests(BATCH['NewGameBatchTests']):
    def redo(self, text):
        return self.script('recovery', '7\n' + text)

    def records(self, directory):
        with PrivateStore(self.f.store_root) as store:
            return redo._records_of(store, directory, '42')[0]

    def test_an_initialized_game_is_prepared_again_under_the_same_registration(self):
        self.initialize()
        self.assertTrue(self.game_compat.is_dir())
        self.assertTrue(self.records('game-prefixes'))
        status, report, output = self.redo('1\ny\n')
        self.assertEqual(status, 2, output)
        self.assertEqual((report['mode'], report['status'], report['prefix']), ('game-redo-result', 'done', 'removed'))
        self.assertEqual(report['retired'], {'game-prefixes': 1})
        work_root = self.home / redo.WORK_ROOT
        self.assertFalse(os.path.lexists(work_root / '42'))
        self.assertTrue((work_root / ('retired-' + report['redo_id'].removeprefix('redo-'))).is_dir())
        self.assertFalse(os.path.lexists(self.game_compat))
        self.assertEqual(self.records('game-prefixes'), [])
        retired = self.f.store_root / 'retired' / report['redo_id'] / 'game-prefixes'
        self.assertEqual(len(list(retired.iterdir())), 1)
        with PrivateStore(self.f.store_root) as store:
            record, _ = store.read_record(redo.REDOS, report['redo_id'] + '.json')
        self.assertEqual((record['status'], record['prefix'], record['app_id']), ('done', 'removed', '42'))
        self.assertIn('prepare.sh を実行すると、このゲームが新しく準備するゲームとして一覧に出ます', output)
        _, _, listed = self.first_screen('q\n')
        self.assertIn('[ID 42] を新しく準備する', listed)
        status, report, output = self.first_screen('1\n')
        self.assertEqual(status, 2, output)
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('new'), 'done', output)

    def test_a_prefix_made_before_preparation_is_removed_without_following_links(self):
        outside = self.f.root / 'outside.txt'
        outside.write_text('keep')
        (self.game_compat / 'pfx/drive_c/users').mkdir(parents=True)
        (self.game_compat / 'pfx/dosdevices').mkdir()
        (self.game_compat / 'pfx/dosdevices/z:').symlink_to(self.f.root)
        (self.game_compat / 'pfx/link.txt').symlink_to(outside)
        locked = self.game_compat / 'pfx/drive_c/locked'
        locked.mkdir()
        (locked / 'file').write_text('x')
        locked.chmod(0o500)
        _, _, listed = self.first_screen('q\n')
        self.assertIn('recovery.sh の7でprefixを消して', listed)
        _status, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['retired']), ('done', {}), output)
        self.assertFalse(os.path.lexists(self.game_compat))
        self.assertEqual(outside.read_text(), 'keep')
        self.assertTrue(self.f.root.is_dir())

    def test_a_prepared_game_is_offered_only_with_its_registration_id_typed(self):
        status, report, output = self.first_screen('1\n')
        self.assertEqual(status, 2, output)
        before = sorted(p.name for p in self.game_compat.iterdir())
        for answer in ('1\ny\n', '1\n43\n', '1\n\n'):
            with self.subTest(answer=answer):
                status, report, output = self.redo(answer)
                self.assertEqual((status, report), (0, None), output)
                self.assertIn('1. Example [ID 42]（認証がやり直しになります）', output)
                self.assertIn('ソフト電池の認証は消えます。もう一度認証が要ります。', output)
                self.assertIn('このゲームの登録ID（42）を入力してください', output)
                self.assertEqual(before, sorted(p.name for p in self.game_compat.iterdir()))
        status, report, output = self.redo('1\n42\n')
        self.assertEqual((report['status'], report['prefix'], report['strong']), ('done', 'removed', True), output)
        self.assertEqual((report['retired']['bindings'], report['retired']['binding-notes'],
                          report['retired']['game-prefixes']), (1, 1, 1))
        self.assertFalse(os.path.lexists(self.game_compat))
        for directory in redo.RETIRED:
            self.assertEqual(self.records(directory) if (self.f.store_root / directory).exists() else [], [], directory)
        # The settings still choose the preparation Proton; the next run records the assignment again.
        _, report, output = self.first_screen('1\n')
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('new'), 'done', output)
        self.assertEqual(len(self.records(redo.BINDINGS)), 1)

    def test_any_binding_record_asks_for_the_registration_id(self):
        self.initialize()
        with PrivateStore(self.f.store_root, create=True) as store, store.locked('e' * 64):
            store.write_record(redo.BINDINGS, 'binding-' + '1' * 32 + '.json',
                               {'schema_version': 1, 'app_id': '42', 'status': 'binding-failed'})
        _, _report, output = self.redo('1\ny\n')
        self.assertIn('[ID 42]（認証がやり直しになります）', output)
        self.assertTrue(self.game_compat.is_dir())

    def installer_record(self, installer, name=None):
        (initialized,) = self.records('game-prefixes')
        with PrivateStore(self.f.store_root, create=True) as store, store.locked('e' * 64):
            trial_id = store.read_record('game-prefixes', initialized)[0]['trial_id']
            store.write_record('dependency-installs', 'install-' + (name or installer) + '.json',
                               {'schema_version': 1, 'app_id': '42', 'trial_id': trial_id,
                                'installer': {'status': installer}})

    def test_a_signed_form_prefix_is_redone_and_two_forms_are_refused(self):
        self.assertEqual(redo.prefix_names(str(2**32 - 42)), [str(2**32 - 42), '-42'])
        self.assertEqual(redo.prefix_names('42'), ['42'])
        import shutil
        signed = self.game_compat.parent / 'signed-42'
        signed.mkdir(parents=True)
        with unittest.mock.patch.object(redo, 'prefix_names', side_effect=lambda key: [key, 'signed-' + key]):
            _, report, output = self.redo('1\ny\n')
            self.assertEqual((report['status'], report['prefix']), ('done', 'removed'), output)
            self.assertIn(str(signed), output)
            self.assertFalse(os.path.lexists(signed))
            signed.mkdir()
            self.game_compat.mkdir()
            _, _, output = self.redo('q\n')
        self.assertIn('[ID 42]（このゲームのprefixが、IDの書き方違いで2つあります', output)
        self.assertTrue(signed.is_dir() and self.game_compat.is_dir())
        shutil.rmtree(signed)

    def test_softdenchi_in_an_initialized_prefix_without_an_install_record_is_refused(self):
        self.initialize()
        (self.game_compat / 'pfx/drive_c/Program Files (x86)/SoftDenchi').mkdir(parents=True)
        _, _, output = self.redo('q\n')
        self.assertIn('[ID 42]（ツールが入れた記録のないソフト電池がprefixに入っています', output)

    def test_only_a_run_of_the_tool_installer_explains_softdenchi_in_the_prefix(self):
        self.initialize()
        (self.game_compat / 'pfx/drive_c/Program Files (x86)/SoftDenchi').mkdir(parents=True)
        for installer, offered in (('staged', False), ('exited', True)):
            with self.subTest(installer=installer):
                self.installer_record(installer)
                _, _, output = self.redo('q\n')
                # The marker shows it is the initialized prefix: the ordinary confirmation.
                self.assertEqual('1. Example [ID 42]\n' in output, offered, output)
                if not offered:
                    self.assertIn('[ID 42]（ツールが入れた記録のないソフト電池がprefixに入っています', output)

    def test_without_its_marker_an_explained_softdenchi_needs_the_registration_id(self):
        self.initialize()
        (self.game_compat / 'pfx/drive_c/Program Files (x86)/SoftDenchi').mkdir(parents=True)
        self.installer_record('exited')
        (self.game_compat / game_prefix.PREFIX_MARKER).unlink()
        _, report, output = self.redo('1\ny\n')
        self.assertIsNone(report, output)
        self.assertIn('1. Example [ID 42]（認証がやり直しになります）', output)
        self.assertIn('このprefixにはソフト電池が入っています', output)
        self.assertTrue(self.game_compat.is_dir())
        _, report, output = self.redo('1\n42\n')
        self.assertEqual((report['status'], report['strong']), ('done', True), output)

    def test_a_default_tool_of_softdenchi_protects_a_game_without_an_entry_of_its_own(self):
        self.initialize()
        (self.game_compat / 'pfx/drive_c/Program Files (x86)/SoftDenchi').mkdir(parents=True)
        self.installer_record('exited')
        _, _, output = self.redo('q\n')
        self.assertIn('1. Example [ID 42]\n', output)  # Explained by the installer run and the marker.
        config = self.f.steam / 'config/config.vdf'
        raw = config.read_bytes()
        self.assertEqual(raw.count(b'"default-tool"'), 1)
        config.write_bytes(raw.replace(b'"default-tool"', b'"SoftDenchi-Proton-default"'))  # 42 has no entry of its own.
        _, _, output = self.redo('q\n')
        self.assertIn('[ID 42]（ソフト電池用のProtonが選ばれています', output)
        self.assertNotIn('1. Example [ID 42]', output)
        self.assertTrue(self.game_compat.is_dir())

    def test_an_installer_record_does_not_explain_a_prefix_made_again(self):
        self.initialize()
        self.installer_record('exited', 'ran')
        (initialized,) = self.records('game-prefixes')
        with PrivateStore(self.f.store_root) as store:
            identity = store.read_record('game-prefixes', initialized)[0]['prefix_identity']
        import shutil
        shutil.rmtree(self.game_compat)
        (self.game_compat / 'pfx/drive_c/windows/ucharge').mkdir(parents=True)  # Made again, set up by hand.
        # With another inode it is refused; with the same one (reused by the filesystem) the marker
        # is missing, so it never goes on a plain yes.
        for reused in (False, True):
            with self.subTest(reused=reused):
                found = unittest.mock.patch.object(game_prefix, 'prefix_identity', return_value=identity) \
                    if reused else unittest.mock.patch.object(game_prefix, 'prefix_identity',
                                                              return_value={'device': 0, 'inode': 0})
                with found:
                    _, report, output = self.redo('1\ny\n')
                self.assertIsNone(report, output)
                self.assertIn('認証がやり直しになります' if reused else
                              '[ID 42]（ツールが入れた記録のないソフト電池がprefixに入っています', output)
                self.assertTrue((self.game_compat / 'pfx/drive_c/windows/ucharge').is_dir())
        _, _, output = self.redo('1\ny\n')
        self.assertTrue((self.game_compat / 'pfx/drive_c/windows/ucharge').is_dir(), output)

    def test_every_softdenchi_trace_counts_and_links_are_not_followed(self):
        import shutil
        for trace in ('Program Files/SoftDenchi', 'windows/ucharge'):
            with self.subTest(trace=trace):
                (self.game_compat / 'pfx/drive_c' / trace).mkdir(parents=True)
                _, _, output = self.redo('q\n')
                self.assertIn('[ID 42]（ツールが入れた記録のないソフト電池がprefixに入っています', output)
                shutil.rmtree(self.game_compat)
        elsewhere = self.f.root / 'elsewhere'
        (elsewhere / 'drive_c').mkdir(parents=True)
        self.game_compat.mkdir()
        (self.game_compat / 'pfx').symlink_to(elsewhere)
        _, _, output = self.redo('q\n')
        self.assertIn('[ID 42]（prefixの中を読めません', output)

    def test_a_game_started_right_before_the_move_is_not_removed_while_it_runs(self):
        self.initialize()
        clear, busy = {'clear_in_view': True}, {'clear_in_view': False}
        with unittest.mock.patch('preparation_processes.ProcessStopCheck.check', side_effect=[clear, busy]):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['prefix'], report['records']), ('partial', 'in-use', 'retired'), output)
        leftover = Path(report['leftover'])
        self.assertTrue(leftover.is_dir())
        self.assertIn('ゲームを終了してから recovery.sh の7を開くと、残りを消します', output)
        with unittest.mock.patch('preparation_processes.ProcessStopCheck.check', return_value=busy):
            _, _, output = self.redo('q\n')
        self.assertIn('前回消しきれなかったprefixが残っています', output)
        self.assertTrue(leftover.is_dir())
        _, _, output = self.redo('q\n')
        self.assertIn('前回消しきれなかったprefixを消しました（1件）', output)
        self.assertFalse(os.path.lexists(leftover))

    def test_a_failed_save_after_moving_the_records_is_reported(self):
        self.initialize()
        import shutil
        shutil.rmtree(self.game_compat)
        original, calls = PrivateStore.write_record, []

        def failing(store, directory, *args, **kwargs):
            if directory == redo.REDOS:
                calls.append(directory)
                if len(calls) >= 2:
                    raise OSError('full')
            return original(store, directory, *args, **kwargs)
        with unittest.mock.patch.object(PrivateStore, 'write_record', failing):
            status, report, output = self.redo('1\ny\n')
        self.assertEqual((status, report['status'], report['records']), (2, 'partial', 'retired'), output)
        self.assertIn('やり直しの記録を保存できませんでした', output)

    def test_a_failed_sync_after_the_move_still_names_the_hidden_folder(self):
        self.initialize()
        with unittest.mock.patch.object(redo, '_fsync_directory', side_effect=OSError('io')):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['prefix'], report['records']), ('partial', 'moved', 'kept'), output)
        leftover = Path(report['leftover'])
        self.assertTrue(leftover.is_dir())
        self.assertNotIn('prefixはそのままです', output)
        self.assertIn('見えない名前に移しましたが、そのあと途中で止まりました', output)
        self.assertTrue(self.records('game-prefixes'))  # Nothing is retired before the move is durable.
        _, report, output = self.redo('q\n')
        self.assertIn('前のやり直し [ID 42]: 続きを行いました。', output)
        self.assertEqual((report['status'], report['earlier'][0]['outcome'], report['earlier'][0]['prefix']),
                         ('earlier-only', 'done', 'removed'))
        self.assertFalse(os.path.lexists(leftover))
        self.assertEqual(self.records('game-prefixes'), [])

    def test_a_failed_sync_for_a_prefix_without_records_leaves_nothing_to_choose(self):
        (self.game_compat / 'pfx').mkdir(parents=True)  # Made by a launch before any preparation.
        with unittest.mock.patch.object(redo, '_fsync_directory', side_effect=OSError('io')):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['prefix'], report['retired']), ('partial', 'moved', {}), output)
        self.assertNotIn('選び直して', output)
        _, report, output = self.redo('')
        self.assertIn('前のやり直し [ID 42]: 続きを行いました。', output)
        self.assertNotIn('1. Example', output)
        self.assertFalse(os.path.lexists(self.game_compat))
        self.assertFalse([path for path in self.game_compat.parent.iterdir() if path.name.startswith(redo.REMOVING)])

    def test_a_prefix_that_cannot_be_inspected_is_refused(self):
        (self.game_compat / 'pfx/drive_c').mkdir(parents=True)
        (self.game_compat / 'pfx/drive_c/Program Files (x86)').write_text('not a folder')
        _, _, output = self.redo('q\n')
        self.assertIn('[ID 42]（prefixの中を読めません', output)
        self.assertTrue(self.game_compat.is_dir())

    def test_a_prefix_that_appears_after_the_confirmation_is_not_removed(self):
        self.initialize()
        import shutil
        shutil.rmtree(self.game_compat)
        import preparation_batch as batch_module
        original = batch_module.confirm

        def launched(*args):
            self.game_compat.mkdir()  # The game was started and closed before the answer.
            return original(*args)
        with unittest.mock.patch.object(batch_module, 'confirm', side_effect=launched):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['reason']), ('stopped', 'changed-since-confirmation'), output)
        self.assertTrue(self.game_compat.is_dir())
        self.assertTrue(self.records('game-prefixes'))

    def test_only_a_folder_named_by_a_redo_record_is_removed_as_a_leftover(self):
        backup = self.game_compat.parent / (redo.REMOVING + 'backup')
        backup.mkdir(parents=True)
        stopped = self.game_compat.parent / (redo.REMOVING + '2' * 32)
        stopped.mkdir()
        with PrivateStore(self.f.store_root, create=True) as store, store.locked('e' * 64):
            store.write_record(redo.REDOS, 'redo-' + '2' * 32 + '.json',
                               {'schema_version': 1, 'redo_id': 'redo-' + '2' * 32, 'app_id': '42',
                                'status': 'stopped', 'prefix': 'present', 'prefix_name': '42'})
        _, _, output = self.redo('q\n')
        self.assertTrue(backup.is_dir())
        self.assertTrue(stopped.is_dir())
        self.assertNotIn('前回消しきれなかった', output)

    def test_an_interruption_after_moving_the_prefix_is_continued(self):
        self.initialize()
        with unittest.mock.patch.object(PrivateStore, 'retire_record', side_effect=OSError('power')):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['prefix'], report['records']), ('partial', 'moved', 'kept'), output)
        self.assertIn('もう一度 recovery.sh の7を開くと、続きを行います', output)
        self.assertNotIn('prepare.sh で新しく準備できます', output)
        self.assertFalse(os.path.lexists(self.game_compat))
        self.assertTrue(self.records('game-prefixes'))
        _, report, output = self.redo('')
        self.assertEqual(report['earlier'][0]['outcome'], 'done', output)
        self.assertEqual(self.records('game-prefixes'), [])
        self.assertFalse([path for path in self.game_compat.parent.iterdir() if path.name.startswith(redo.REMOVING)])
        self.assertFalse(os.path.lexists(self.home / redo.WORK_ROOT / '42'))

    def test_cancel_and_a_running_game_change_nothing(self):
        self.initialize()
        before = self.records('game-prefixes')
        for answer in ('q\n', '1\nn\n', '9\n'):
            with self.subTest(answer=answer):
                self.assertEqual(self.redo(answer)[:2], (0, None))
        busy = {'clear_in_view': False}
        with unittest.mock.patch('preparation_processes.ProcessStopCheck.check', return_value=busy):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['reason']), ('stopped', 'game-or-wine-running'))
        self.assertIn('このゲームかWineが動いています', output)
        self.assertTrue(self.game_compat.is_dir())
        self.assertEqual(before, self.records('game-prefixes'))

    def test_an_interrupted_batch_run_does_not_block_a_redo(self):
        self.initialize()
        with PrivateStore(self.f.store_root, create=True) as store, store.locked('e' * 64):
            store.write_record(batch.RUNS, 'batch-' + '0' * 32 + '.json',
                               {'schema_version': 1, 'kind': 'batch-run', 'tool_version': '1.0.0',
                                'run_id': 'batch-' + '0' * 32, 'created_ns': 1, 'status': 'running', 'games': []})
        _, report, output = self.redo('1\ny\n')
        self.assertEqual(report['status'], 'done', output)

    def test_a_record_without_a_prefix_can_be_redone(self):
        self.initialize()
        import shutil
        shutil.rmtree(self.game_compat)  # As a stop between saving the record and creating the prefix.
        _, report, _output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['prefix'], report['retired']), ('done', 'absent', {'game-prefixes': 1}))
        _, _, listed = self.first_screen('q\n')
        self.assertIn('[ID 42] を新しく準備する', listed)

    def test_softdenchi_setups_are_never_offered(self):
        (self.game_compat / 'pfx/drive_c/Program Files (x86)/SoftDenchi').mkdir(parents=True)
        _, _, output = self.redo('q\n')
        self.assertIn('[ID 42]（ツールが入れた記録のないソフト電池がprefixに入っています', output)
        import preparation_proton_update as update_module
        chosen = {'config': 'SoftDenchi-Proton-11-12.8-softdenchi3-cleanup2', 'games': None, 'applied': None}
        with unittest.mock.patch.object(update_module, 'current_selection', return_value=chosen):
            _, _, output = self.redo('q\n')
        self.assertIn('[ID 42]（ソフト電池用のProtonが選ばれています', output)
        self.assertTrue(self.game_compat.is_dir())

    def test_a_failure_after_the_first_write_names_the_redo_and_a_leftover_goes_next_time(self):
        self.initialize()
        original = redo._remove_tree
        with unittest.mock.patch.object(redo, '_remove_tree', side_effect=OSError('busy')):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['prefix'], report['error_class']), ('partial', 'moved', 'OSError'))
        self.assertTrue(report['redo_id'].startswith('redo-'))
        leftover = Path(report['leftover'])
        self.assertTrue(leftover.is_dir())
        self.assertIn('消しきれませんでした', output)
        locked = leftover / 'pfx' / 'sealed'
        locked.mkdir(parents=True)
        (locked / 'inner').mkdir()
        (locked / 'inner').chmod(0)
        locked.chmod(0o500)
        _, _, output = self.redo('q\n')
        self.assertIn('前回消しきれなかったprefixを消しました（1件）', output)
        self.assertFalse(os.path.lexists(leftover))
        self.assertIs(redo._remove_tree, original)

    def test_before_the_first_1_1_write_the_leftover_removal_is_asked(self):
        self.initialize()
        with unittest.mock.patch.object(redo, '_remove_tree', return_value=False):
            _, report, _ = self.redo('1\ny\n')
        leftover = Path(report['leftover'])
        marker = self.f.store_root / 'store.json'
        marker.write_text(json.dumps({'schema_version': 1, 'application': 'droiddeck-prefix-preparation'}))
        before = marker.read_bytes()
        _, _, output = self.redo('n\nq\n')
        self.assertIn('このあと1.0の版は使えなくなり、1.1・1.2の版は書き込めなくなります', output)
        self.assertIn('前回のやり直しの続きを行い、消しきれなかったprefixを消しますか？', output)
        self.assertTrue(leftover.is_dir())
        self.assertEqual(marker.read_bytes(), before)
        _, _, output = self.redo('y\nq\n')
        self.assertIn('前回消しきれなかったprefixを消しました（1件）', output)
        self.assertFalse(os.path.lexists(leftover))
        self.assertEqual(json.loads(marker.read_text())['writer'], '1.4.1')

    def test_the_marker_is_claimed_before_a_leftover_removal_and_never_without_the_answer(self):
        self.initialize()
        with unittest.mock.patch.object(redo, '_remove_tree', return_value=False):
            _, report, _ = self.redo('1\ny\n')
        leftover = Path(report['leftover'])
        marker = self.f.store_root / 'store.json'
        marker.write_text(json.dumps({'schema_version': 1, 'application': 'droiddeck-prefix-preparation'}))
        before = marker.read_bytes()
        # Leftovers that appeared after the check before the question: nothing is removed without an answer.
        with unittest.mock.patch.object(redo, 'pending_work', return_value=False):
            _, _, output = self.redo('q\n')
        self.assertIn('残っています', output)
        self.assertTrue(leftover.is_dir())
        self.assertEqual(marker.read_bytes(), before)
        seen = []

        def stops(path):
            seen.append(json.loads(marker.read_text()).get('writer'))
            raise OSError('power lost')
        with unittest.mock.patch.object(redo, '_remove_tree', side_effect=stops):
            self.redo('y\nq\n')
        self.assertEqual(seen, ['1.4.1'])

    def test_an_incomplete_removal_keeps_the_hidden_leftover_and_the_game_is_new(self):
        self.initialize()
        with unittest.mock.patch.object(redo, '_remove_tree', return_value=False):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['prefix']), ('partial', 'removal-incomplete'))
        leftover = Path(report['leftover'])
        self.assertTrue(leftover.name.startswith(redo.REMOVING))
        self.assertTrue(leftover.is_dir())
        self.assertFalse(os.path.lexists(self.game_compat))
        self.assertIn('消しきれませんでした', output)
        _, _, listed = self.first_screen('q\n')
        self.assertIn('[ID 42] を新しく準備する', listed)


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class RedoContinuationTests(BATCH['NewGameBatchTests']):
    """What must not be removed, and finishing an interrupted redo (design: lifecycle 7.4, 7.5)."""

    def redo(self, text):
        return self.script('recovery', '7\n' + text)

    def records(self, directory):
        if not (self.f.store_root / directory).exists():
            return []
        with PrivateStore(self.f.store_root) as store:
            return redo._records_of(store, directory, '42')[0]

    def redo_record(self):
        (path,) = (self.f.store_root / redo.REDOS).glob('redo-*.json')
        return json.loads(path.read_text())

    def prepare(self):
        _, report, output = self.first_screen('1\n')
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('new'), 'done', output)

    def register(self, app, exe):
        source = Path(self.environment['BL_ADDED_GAMES'])
        document = json.loads(source.read_text())
        document.append({'appid': app, 'exe': str(exe), 'name': 'Inside ' + str(app)})
        source.write_text(json.dumps(document))

    def hidden(self):
        return [path for path in self.game_compat.parent.iterdir() if path.name.startswith(redo.REMOVING)]

    def interrupt_before_any_move(self):
        self.initialize()
        with unittest.mock.patch.object(redo, '_carry_out', side_effect=OSError('power')):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['prefix']), ('partial', 'present'), output)

    def interrupt_after_one_record(self):
        self.initialize()
        self.prepare_records = self.records('game-prefixes')
        with PrivateStore(self.f.store_root) as store, store.locked('e' * 64):
            trial_id = store.read_record('game-prefixes', self.prepare_records[0])[0]['trial_id']
            for name in ('install-a.json', 'install-b.json'):
                store.write_record('dependency-installs', name,
                                   {'schema_version': 1, 'app_id': '42', 'trial_id': trial_id,
                                    'installer': {'status': 'staged'}})
        original, calls = PrivateStore.retire_record, []

        def second_fails(store, *args):
            calls.append(args)
            if len(calls) == 2:
                raise OSError('power')
            return original(store, *args)
        with unittest.mock.patch.object(PrivateStore, 'retire_record', second_fails):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['prefix'], report['records']), ('partial', 'moved', 'kept'), output)
        self.assertEqual(self.records('game-prefixes'), [])

    def interrupt_with_a_record_moved_and_the_prefix_in_place(self):
        """A ready game whose redo moved one record while the prefix and work folders stayed."""
        self.prepare()
        with unittest.mock.patch.object(redo, '_carry_out', side_effect=OSError('power')):
            _, report, output = self.redo('1\n42\n')
        self.assertEqual((report['status'], report['prefix']), ('partial', 'present'), output)
        record = self.redo_record()
        item = record['targets']['records'][0]
        with PrivateStore(self.f.store_root) as store, store.locked('e' * 64):
            store.retire_record(item['directory'], item['name'], record['redo_id'])

    def continue_after_changing(self, folder):
        """Continue after something new appeared directly in ``folder``."""
        import time
        time.sleep(0.05)  # So the folder gets other times.
        (folder / 'new').write_text('added after the stop')
        _, report, output = self.redo('q\n')
        (found,) = report['earlier']
        with PrivateStore(self.f.store_root) as store:
            self.assertFalse(redo.unfinished_redo(store, '42'))
        self.assertEqual(self.records('game-prefixes') + self.records('bindings'), [])
        self.assertEqual(self.hidden(), [])
        return found, output

    def assert_a_changed_prefix_is_kept(self, inside):
        self.interrupt_with_a_record_moved_and_the_prefix_in_place()
        folder = self.game_compat / inside
        found, output = self.continue_after_changing(folder)
        self.assertEqual((found['outcome'], found['prefix'], found['skipped']), ('partial', 'kept', ['prefix']), output)
        self.assertEqual((folder / 'new').read_text(), 'added after the stop')
        self.assertEqual(self.redo_record()['prefix'], 'kept')
        # Still set to the preparation Proton with no record: chosen again with the strong confirmation.
        self.assertIn('（認証がやり直しになります）', output)
        _, report, output = self.redo('1\ny\n')
        self.assertIsNone(report, output)
        self.assertTrue(self.game_compat.is_dir())
        _, report, output = self.redo('1\n42\n')
        self.assertEqual(report['status'], 'done', output)
        self.assertFalse(self.game_compat.exists())

    def test_a_continuation_keeps_a_prefix_folder_that_changed(self):
        self.assert_a_changed_prefix_is_kept('.')

    def test_a_continuation_keeps_a_prefix_whose_wine_prefix_changed(self):
        self.assert_a_changed_prefix_is_kept('pfx')

    def test_a_continuation_leaves_a_work_folder_that_changed(self):
        self.interrupt_with_a_record_moved_and_the_prefix_in_place()
        work = self.home / redo.WORK_ROOT / '42'
        found, output = self.continue_after_changing(work)
        self.assertEqual((found['outcome'], found['prefix'], found['skipped']), ('partial', 'removed', ['work']), output)
        self.assertEqual((work / 'new').read_text(), 'added after the stop')
        self.assertFalse(self.game_compat.exists())

    def test_a_game_registered_inside_the_prefix_is_never_removed(self):
        self.initialize()
        inside = self.game_compat / 'pfx/drive_c/other.exe'
        inside.write_bytes(b'game')
        source = Path(self.environment['BL_ADDED_GAMES'])
        original = source.read_bytes()
        self.register(4300, inside)
        _, report, output = self.redo('1\ny\n')
        self.assertIsNone(report, output)
        self.assertIn('消す場所の中に、登録されたゲームの実行ファイルがあります', output)
        self.assertIn('Inside 4300 [ID 4300]', output)
        self.assertTrue(inside.is_file())
        # Registered between the confirmation and the write: the check under the lock stops.
        source.write_bytes(original)
        import preparation_batch as batch_module
        real = batch_module.confirm

        def registers(*args):
            self.register(4300, inside)
            return real(*args)
        with unittest.mock.patch.object(batch_module, 'confirm', side_effect=registers):
            _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['reason']), ('stopped', 'registered-game-inside'), output)
        self.assertTrue(inside.is_file())

    def test_folders_are_compared_by_registered_path_and_by_where_links_lead(self):
        from preparation_target import registered_inside
        real = self.f.root / 'real-folder'
        real.mkdir()
        (real / 'game.exe').write_bytes(b'game')
        (self.f.root / 'alias').symlink_to(real)
        games = {'7': {'title': 'T', 'exe': str(self.f.root / 'alias/game.exe')}}
        for folder in (real, self.f.root / 'alias'):
            self.assertEqual(registered_inside(games, [folder]), ['T [ID 7]'])
        self.assertEqual(registered_inside(games, [self.f.root / 'real', self.f.root / 'alias-other']), [])

    def test_a_leftover_with_a_game_registered_under_its_earlier_name_is_kept(self):
        self.initialize()
        with unittest.mock.patch.object(redo, '_remove_tree', return_value=False):
            self.redo('1\ny\n')
        (leftover,) = self.hidden()
        self.register(4300, self.game_compat / 'pfx/drive_c/other.exe')
        _, _, output = self.redo('q\n')
        self.assertIn('前回消しきれなかったprefixが残っています', output)
        self.assertTrue(leftover.is_dir())

    def test_a_prefix_or_record_changed_after_the_confirmation_is_not_removed(self):
        self.initialize()
        import shutil
        import time

        import preparation_batch as batch_module
        real = batch_module.confirm

        def made_again():
            time.sleep(0.05)  # So the new folders get other times even when their inodes are reused.
            shutil.rmtree(self.game_compat)
            (self.game_compat / 'pfx/drive_c').mkdir(parents=True)
            (self.game_compat / 'pfx/drive_c/new').write_text('new prefix')

        def record_changed():
            (path,) = (self.f.store_root / 'game-prefixes').glob('*.json')
            path.write_text(path.read_text() + '\n')
        for change in (record_changed, made_again):
            with self.subTest(change=change.__name__):
                def changed(*args, change=change):
                    change()
                    return real(*args)
                with unittest.mock.patch.object(batch_module, 'confirm', side_effect=changed):
                    _, report, output = self.redo('1\ny\n')
                self.assertEqual((report['status'], report['reason']), ('stopped', 'changed-since-confirmation'), output)
                self.assertTrue(self.game_compat.is_dir())
                self.assertEqual(len(self.records('game-prefixes')), 1)
        self.assertEqual((self.game_compat / 'pfx/drive_c/new').read_text(), 'new prefix')

    def test_nothing_moved_is_aborted_and_the_game_waits_until_then(self):
        self.interrupt_before_any_move()
        before = self.protected()
        _, report, output = self.first_screen('1\n')
        self.assertIn('やり直しが途中で止まっています（recovery.sh の7を開いて', output)
        _, report, output, commands = self.run_detail('12\n1\n1\n1\n')
        self.assertEqual((report['stage'], report['reason'], commands), ('unfinished-redo', 'redo-unfinished', []), output)
        _, report, output = self.first_screen('2\n')
        self.assertEqual(report['unfinished_redos'], ['42'], output)
        self.assertEqual(before, self.protected())
        _, report, output = self.redo('q\n')
        self.assertIn('何も移していなかったので中止しました', output)
        self.assertEqual(report['earlier'][0]['outcome'], 'aborted')
        self.assertIn('1. Example [ID 42]', output)
        self.assertEqual((self.redo_record()['status'], self.redo_record()['reason']), ('stopped', 'nothing-moved'))
        self.assertEqual(before, self.protected())
        _, report, output = self.redo('1\ny\n')
        self.assertEqual(report['status'], 'done', output)

    def test_nothing_moved_is_aborted_also_when_the_prefix_was_made_again(self):
        self.interrupt_before_any_move()
        import shutil
        shutil.rmtree(self.game_compat)
        (self.game_compat / 'pfx/drive_c').mkdir(parents=True)
        _, report, output = self.redo('q\n')
        self.assertEqual(report['earlier'][0]['outcome'], 'aborted', output)
        self.assertTrue(self.game_compat.is_dir())
        self.assertEqual(len(self.records('game-prefixes')), 1)

    def test_a_continuation_leaves_what_appeared_in_the_old_places(self):
        self.interrupt_after_one_record()
        (self.game_compat / 'pfx/drive_c').mkdir(parents=True)
        (self.game_compat / 'pfx/drive_c/new').write_text('a launch made this')
        work = self.home / redo.WORK_ROOT / '42'
        self.assertTrue(work.is_dir())
        _, report, output = self.redo('q\n')
        (found,) = report['earlier']
        self.assertEqual((found['outcome'], found['prefix'], found['skipped']), ('done', 'removed', []), output)
        self.assertEqual((self.game_compat / 'pfx/drive_c/new').read_text(), 'a launch made this')
        self.assertEqual(self.records('dependency-installs'), [])
        self.assertFalse(work.exists())
        self.assertEqual(self.hidden(), [])
        self.assertEqual(self.redo_record()['records'], 'retired')

    def test_a_changed_record_is_left_and_the_redo_still_finishes(self):
        self.interrupt_after_one_record()
        (pending,) = [path for path in (self.f.store_root / 'dependency-installs').glob('*.json')][:1]
        pending.write_text(pending.read_text() + '\n')
        _, report, output = self.redo('q\n')
        (found,) = report['earlier']
        self.assertEqual((found['outcome'], found['skipped']), ('partial', ['dependency-installs/' + pending.name]), output)
        self.assertIn('確認したときと違うため触れずに残したもの: dependency-installs/' + pending.name, output)
        self.assertTrue(pending.is_file())
        with PrivateStore(self.f.store_root) as store:
            self.assertFalse(redo.unfinished_redo(store, '42'))
        # What was left is an ordinary target of a new redo.
        _, report, output = self.redo('1\ny\n')
        self.assertEqual(report['status'], 'done', output)
        self.assertFalse(pending.exists())

    def test_a_running_game_keeps_the_redo_waiting(self):
        self.interrupt_after_one_record()
        before = sorted(path.name for path in (self.f.store_root / 'dependency-installs').glob('*.json'))
        with unittest.mock.patch('preparation_processes.ProcessStopCheck.check', return_value={'clear_in_view': False}):
            _, _, output = self.redo('q\n')
        self.assertIn('続きを行えません（このゲームかWineが動いています', output)
        self.assertIn('[ID 42]（前のやり直しの続きが終わっていません）', output)
        self.assertEqual(before, sorted(path.name for path in (self.f.store_root / 'dependency-installs').glob('*.json')))
        self.assertEqual(len(self.hidden()), 1)

    def test_a_hidden_folder_without_its_wine_prefix_is_removed_to_the_end(self):
        self.initialize()
        with unittest.mock.patch.object(redo, '_remove_tree', return_value=False):
            self.redo('1\ny\n')
        (leftover,) = self.hidden()
        import shutil
        shutil.rmtree(leftover / 'pfx')  # A removal that stopped after the Wine prefix.
        _, _, output = self.redo('q\n')
        self.assertIn('前回消しきれなかったprefixを消しました（1件）', output)
        self.assertEqual(self.hidden(), [])

    def test_an_initialization_stopped_before_its_wine_prefix_can_be_redone(self):
        self.initialize()
        import shutil
        shutil.rmtree(self.game_compat / 'pfx')
        _, report, output = self.redo('1\ny\n')
        self.assertEqual((report['status'], report['prefix']), ('done', 'removed'), output)

    def test_a_removal_that_lost_its_last_save_still_counts_as_redone(self):
        self.prepare()
        original = PrivateStore.write_record
        calls = []

        def last_fails(store, directory, name, value, *args):
            if directory == redo.REDOS:
                calls.append(1)
                if value.get('status') != 'running':
                    raise OSError('full')
            return original(store, directory, name, value, *args)
        with unittest.mock.patch.object(PrivateStore, 'write_record', last_fails):
            self.redo('1\n42\n')
        self.assertEqual((self.redo_record()['prefix'], self.hidden()), ('moved', []))
        # Set up again by hand with the preparation Proton still chosen: the stronger confirmation, not a refusal.
        (self.game_compat / 'pfx/drive_c/windows/ucharge').mkdir(parents=True)
        _, _, output = self.redo('q\n')
        self.assertIn('1. Example [ID 42]（認証がやり直しになります）', output)

    def test_a_game_prepared_again_that_stopped_after_the_installer_needs_the_id(self):
        self.prepare()
        _, report, output = self.redo('1\n42\n')
        self.assertEqual(report['status'], 'done', output)
        (self.game_compat / 'pfx/drive_c/Program Files (x86)/SoftDenchi').mkdir(parents=True)
        _, report, output = self.redo('1\ny\n')
        self.assertIsNone(report, output)
        self.assertIn('1. Example [ID 42]（認証がやり直しになります）', output)
        self.assertIn('ソフト電池用のProtonが選ばれています。', output)
        _, report, output = self.redo('1\n42\n')
        self.assertEqual(report['status'], 'done', output)
        self.assertFalse(self.game_compat.exists())

    def test_a_manual_setup_with_the_preparation_proton_is_still_refused(self):
        self.prepare()
        import shutil
        shutil.rmtree(self.f.store_root)  # As a device whose settings name the slot without any record.
        shutil.rmtree(self.home / redo.WORK_ROOT)
        _, _, output = self.redo('q\n')
        self.assertIn('[ID 42]（ソフト電池用のProtonが選ばれています', output)
        self.assertTrue(self.game_compat.is_dir())


@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class RedoWaitingMoveTests(BATCH['MoveBatchTests']):
    def test_a_game_with_an_unfinished_redo_is_not_moved_by_the_batch(self):
        redo_id = 'redo-' + '3' * 32
        with PrivateStore(self.f.store_root) as store, store.locked('e' * 64):
            store.write_record(redo.REDOS, redo_id + '.json',
                               {'schema_version': 1, 'redo_id': redo_id, 'app_id': '42', 'status': 'partial',
                                'prefix': 'present', 'targets': {'records': [], 'prefix': None, 'work': None}})
        before = self.selection()
        _, _, output = self.first_screen('1\n')
        self.assertNotIn('へ移す（今: ', output)
        self.assertIn('やり直しが途中で止まっています（recovery.sh の7を開いて', output)
        self.assertEqual(self.selection(), before)


for _name in dir(BATCH['MoveBatchTests']):
    if _name.startswith('test_') and _name not in RedoWaitingMoveTests.__dict__:
        setattr(RedoWaitingMoveTests, _name, None)


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class FinishPlacementTests(BATCH['NewGameBatchTests']):
    def bundle(self):
        return update.bundle_directory(self.config)

    def interrupt(self, phase, status='running', staging=None):
        """Leave a placement record of the bundle slot as an interrupted run would."""
        record = UPDATE['installation_record'](self.bundle(), status=status,
                                                published=phase in ('published', 'post-verified'), phase=phase)
        with PrivateStore(self.f.store_root, create=True) as store, store.locked('e' * 64):
            store.write_record('installations', record['installation_id'] + '.json', record)
        if staging is not None:
            path = self.f.steam / 'compatibilitytools.d' / record['staging_name']
            path.mkdir()
            if staging:
                (path / 'tree').mkdir()
        return record

    def record(self, record):
        with PrivateStore(self.f.store_root) as store:
            return store.read_record('installations', record['installation_id'] + '.json')[0]

    def placed(self):
        with PrivateStore(self.f.store_root) as store:
            return placed_slots(store)[0].get(self.bundle())

    def test_a_published_record_is_finished_and_the_slot_counts_as_placed(self):
        record = self.interrupt('published', staging=False)
        self.assertIsNone(self.placed())  # A running record keeps the slot from counting as placed.
        _, _, listed = self.first_screen('q\n')
        self.assertIn('このProtonを置いた記録を仕上げる', listed)
        status, report, output = self.first_screen('1\n')
        self.assertEqual(status, 2, output)
        self.assertEqual(report['items'][0]['kind'], 'finish-placement')
        self.assertEqual(report['items'][0]['outcome'], 'done', output)
        finished = self.record(record)
        self.assertEqual((finished['status'], finished['phase'], finished['published']),
                         ('installed-tree-verified', 'post-verified', True))
        self.assertIsNotNone(self.placed())
        self.assertFalse(os.path.lexists(self.f.steam / 'compatibilitytools.d' / record['staging_name']))
        _, _, listed = self.first_screen('q\n')
        self.assertNotIn('置いた記録を仕上げる', listed)

    def test_publish_intent_and_needs_inspection_are_finished_and_an_earlier_running_record_fails(self):
        intent = self.interrupt('publish-intent', status='needs-inspection')
        early = self.interrupt('tree-verified', staging=True)
        _status, report, output = self.first_screen('1\n')
        self.assertEqual(report['items'][0]['outcome'], 'done', output)
        self.assertEqual(self.record(intent)['status'], 'installed-tree-verified')
        self.assertEqual(self.record(early)['status'], 'failed')
        self.assertTrue((self.f.steam / 'compatibilitytools.d' / early['staging_name'] / 'tree').is_dir())

    def test_a_non_empty_staging_folder_of_a_published_record_is_not_finished(self):
        record = self.interrupt('published', staging=True)
        _status, report, output = self.first_screen('1\n')
        entry = report['items'][0]
        self.assertEqual((entry['kind'], entry['outcome'], entry['reason']),
                         ('finish-placement', 'skipped', 'placement-record-not-finished'), output)
        self.assertEqual(entry['state'], 'not-finished')
        self.assertIn('置いた記録の仕上げ: 書き込み前に中止', output)
        self.assertEqual(self.record(record)['status'], 'running')

    def test_a_publish_intent_whose_tree_is_still_staged_did_not_publish(self):
        record = self.interrupt('publish-intent', staging=True)
        other = self.interrupt('published', staging=False)
        _status, report, output = self.first_screen('1\n')
        self.assertEqual(report['items'][0]['outcome'], 'done', output)
        closed = self.record(record)
        self.assertEqual((closed['status'], closed['phase'], closed['published']), ('failed', 'tree-verified', False))
        self.assertTrue((self.f.steam / 'compatibilitytools.d' / record['staging_name'] / 'tree').is_dir())
        self.assertEqual(self.record(other)['status'], 'installed-tree-verified')

    def test_a_slot_without_a_record_of_this_tool_is_named_and_not_finished(self):
        # The fixture places the slot with a record; without any, the slot looks placed by something else.
        installations = self.f.store_root / 'installations'
        aside = self.f.root / 'installations-aside'
        installations.rename(aside)
        self.assertIsNone(self.placed())
        _, _, listed = self.first_screen('q\n')
        self.assertIn('このProtonを置いた記録の仕上げ: ツールが置いた記録がありません', listed)
        self.assertNotIn('このProtonを置いた記録を仕上げる', listed)
        aside.rename(installations)
        _, _, listed = self.first_screen('q\n')
        self.assertNotIn('ツールが置いた記録がありません', listed)
        self.interrupt('published', staging=False)
        _, _, listed = self.first_screen('q\n')
        self.assertNotIn('ツールが置いた記録がありません', listed)
        self.first_screen('1\n')
        _, _, listed = self.first_screen('q\n')
        self.assertNotIn('ツールが置いた記録がありません', listed)

    def test_a_post_verified_record_left_for_inspection_is_finished(self):
        record = self.interrupt('post-verified', status='needs-inspection')
        _status, report, output = self.first_screen('1\n')
        self.assertEqual(report['items'][0]['outcome'], 'done', output)
        self.assertEqual(self.record(record)['status'], 'installed-tree-verified')
        self.assertIsNotNone(self.placed())

    def test_a_partly_finished_placement_is_shown_as_such(self):
        self.interrupt('published', staging=True)
        self.interrupt('published', staging=False)
        _status, report, output = self.first_screen('1\n')
        self.assertEqual(report['items'][0]['state'], 'partial', output)
        self.assertIn('置いた記録の仕上げ: 一部だけ仕上げ・要確認', output)

    def test_a_changed_slot_is_never_finished(self):
        record = self.interrupt('published')
        tool = self.f.steam / 'compatibilitytools.d' / self.bundle()
        (tool / 'files' / 'extra.txt').write_text('changed')
        status, _report, output = self.first_screen('1\n')
        self.assertEqual(status, 1, output)
        self.assertNotIn('置いた記録を仕上げる', output)
        self.assertEqual(self.record(record)['status'], 'running')

if __name__ == '__main__':
    unittest.main()
