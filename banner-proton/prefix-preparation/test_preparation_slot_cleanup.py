#!/usr/bin/env python3
"""recovery.sh 10 (1.2.0): delete unused preparation Protons, replace the bundle slot, remove leftovers."""

import json
import os
import runpy
import shutil
import sys
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
BATCH = runpy.run_path(str(HERE / 'test_preparation_batch.py'))
setUpModule = BATCH['setUpModule']  # As an ordinary user with a machine-id of its own (also as UID 0).
UPDATE = BATCH['UPDATE']
ONE = BATCH['ONE']
import preparation_binding as binding
import preparation_proton_update as update
import preparation_publication as publication
import preparation_redo as redo
import preparation_slot_cleanup as cleanup
import preparation_slot_manifest as manifest
import preparation_slot_removal as removal
import preparation_store as storage
from preparation_common import Invalid
from preparation_store import PrivateStore


def own_tests_only(cls):
    """The fixture classes' own tests already run in their modules."""
    for base in cls.__mro__[1:]:
        for name in vars(base):
            if name.startswith('test') and name not in vars(cls):
                setattr(cls, name, None)
    return cls


class CleanupFixture:
    def tidy(self, text):
        return self.run_menu(text, lambda answers: self.script('recovery', '10\n' + answers))[:3]

    def tools_dir(self):
        return self.f.steam / 'compatibilitytools.d'

    def hidden(self, prefix):
        return sorted(path for path in self.tools_dir().iterdir() if path.name.startswith(prefix))

    def removals(self):
        with PrivateStore(self.f.store_root) as store:
            return [record for _, record in removal.records(store)]

    def installations(self, name):
        found = []
        for path in sorted((self.f.store_root / 'installations').glob('*.json')):
            record = json.loads(path.read_text())
            if record['directory'] == name:
                found.append((record['status'], record['phase'], record['published']))
        return sorted(found)

    def slot_state(self, name):
        with PrivateStore(self.f.store_root) as store:
            return manifest.state(store, name)[0]


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class DeleteSlotTests(CleanupFixture, UPDATE['RevertTests']):
    """The earlier slot after the game moved off it."""

    def setUp(self):
        super().setUp()
        # The fixture links cmd.exe; the check reads kernel32.dll. Point it at the current Proton.
        self.kernel = self.game_compat / 'pfx/drive_c/windows/syswow64/kernel32.dll'
        self.link_to(self.bundle)

    def link_to(self, name):
        """Every builtin link the prefix has (kernel32 and the fixture's cmd.exe) leads into ``name``."""
        for link in (self.kernel, self.kernel.parent / 'cmd.exe'):
            if os.path.lexists(link):
                link.unlink()
            link.symlink_to(self.tools_dir() / name / 'files/lib/wine/i386-windows/cmd.exe')

    def listing(self):
        _status, report, output = self.tidy('')
        return report, output

    def delete(self, answer='y'):
        return self.tidy('1\n1\n' + answer + '\n')

    def test_an_unused_slot_is_deleted_with_its_records_after_one_confirmation(self):
        before = self.protected()
        _, report, output = self.delete('n')
        self.assertIsNone(report, output)
        self.assertEqual(before, self.protected())
        self.assertIn('ツールでこのProtonへ戻せなくなります', output)
        self.assertIn('消せないProton: ' + self.bundle + ': このバンドルのProtonは配布物と一致しています', output)
        self.assertTrue((self.tools_dir() / self.old).is_dir())
        _, report, output = self.delete()
        self.assertEqual((report['status'], report['operation'], report['removable']),
                         ('done', 'delete', [self.old]), output)
        self.assertFalse(os.path.lexists(self.tools_dir() / self.old))
        self.assertEqual(self.hidden(removal.REMOVING), [])
        self.assertEqual(self.installations(self.old), [])
        self.assertEqual(self.slot_state(self.old), 'missing')
        retired = self.f.store_root / 'retired' / report['removal']['removal_id']
        self.assertEqual(sorted(path.name for path in retired.iterdir()), ['installations', 'slot-manifests'])
        self.assertEqual(self.selection()['kind'], 'bound')
        self.assertEqual(self.installations(self.bundle) != [], True)

    def test_each_reference_use_and_link_keeps_the_slot(self):
        import preparation_processes as processes
        tool = update.tool_id_of(self.old)
        request = self.f.settings / 'request.json'
        config = self.f.steam / 'config/config.vdf'
        original = config.read_bytes()
        cases = {
            'DroidDeckの設定がこのProtonを指しています': (
                lambda: config.write_bytes(binding.patch_game_mapping(original, '88', tool)),
                lambda: config.write_bytes(original)),
            'DroidDeckの設定を読めず': (lambda: request.write_text('{broken'), request.unlink),
            'このProtonへリンクしているprefixがあります': (lambda: self.link_to(self.old),
                                                          lambda: self.link_to(self.bundle)),
        }
        for reason, (change, undo) in cases.items():
            with self.subTest(reason=reason):
                change()
                _, output = self.listing()
                undo()
                self.assertIn('消せないProton: ' + self.old + ': ' + reason, output)
        with unittest.mock.patch.object(processes, 'observe_slot_users', return_value={'clear': False}):
            _, output = self.listing()
        self.assertIn(self.old + ': このProtonを使っているプロセスがあります', output)
        request.write_text(json.dumps({'dir': self.old}))
        _, output = self.listing()
        self.assertIn(self.old + ': DroidDeckの設定がこのProtonを指しています（request.json）', output)
        request.unlink()
        source = Path(self.environment['BL_ADDED_GAMES'])
        document = json.loads(source.read_text())
        inside = self.tools_dir() / self.old / 'game.exe'
        inside.write_bytes(b'game')
        document.append({'appid': 4300, 'exe': str(inside), 'name': 'Inside'})
        source.write_text(json.dumps(document))
        _, output = self.listing()
        self.assertIn(self.old + ': 中に登録されたゲームの実行ファイルがあります（Inside [ID 4300]）', output)
        self.assertTrue((self.tools_dir() / self.old).is_dir())

    def test_another_builtin_link_left_behind_keeps_the_slot(self):
        # A launch that stopped while the links were replaced one by one: kernel32 already new.
        self.link_to(self.bundle)
        windows = self.game_compat / 'pfx/drive_c/windows'
        earlier = self.tools_dir() / self.old / 'files/lib/wine/i386-windows/cmd.exe'
        slot = self.tools_dir() / self.old
        self.assertEqual(cleanup.prefix_links(self.f.steam, slot), ([], []))
        for folder in ('syswow64', 'system32'):
            with self.subTest(folder=folder):
                link = windows / folder / 'ole32.dll'
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(slot / 'files/lib/wine/gone.dll')  # A link whose target is gone names nothing.
                self.assertEqual(cleanup.prefix_links(self.f.steam, slot), ([], []))
                link.unlink()
                link.symlink_to(earlier)
                self.assertEqual(cleanup.prefix_links(self.f.steam, slot), (['42'], []))
                link.unlink()
        _, output = self.listing()
        self.assertNotIn(self.old + ': このProtonへリンクしているprefix', output)

    def test_unrelated_prefixes_that_name_nothing_do_not_keep_the_slot(self):
        base = self.game_compat.parent
        (base / '7/pfx/drive_c/windows/syswow64').mkdir(parents=True)
        (base / '7/pfx/drive_c/windows/syswow64/kernel32.dll').write_bytes(b'regular')
        (base / '8/pfx/drive_c/windows/syswow64').mkdir(parents=True)
        (base / '8/pfx/drive_c/windows/syswow64/kernel32.dll').symlink_to(self.f.root / 'gone')
        (base / '9').write_text('not a folder')
        hidden = base / (redo.REMOVING + 'a' * 32) / 'pfx/drive_c/windows/syswow64'
        hidden.mkdir(parents=True)
        (hidden / 'kernel32.dll').symlink_to(self.tools_dir() / self.old / 'files/lib/wine/i386-windows/cmd.exe')
        self.assertEqual(cleanup.prefix_links(self.f.steam, self.tools_dir() / self.old), ([], []))
        (base / '6').symlink_to(base / '42')  # A shared link: followed.
        self.link_to(self.old)
        self.assertEqual(cleanup.prefix_links(self.f.steam, self.tools_dir() / self.old), (['42', '6'], []))
        real = os.lstat

        def denied(path, *args, **kwargs):
            if str(path).endswith('42/pfx/drive_c/windows/syswow64/kernel32.dll'):
                raise PermissionError(13, 'denied')
            return real(path, *args, **kwargs)
        with unittest.mock.patch.object(cleanup.os, 'lstat', side_effect=denied):
            self.assertIn('42', cleanup.prefix_links(self.f.steam, self.tools_dir() / self.old)[1])

    def test_a_slot_changed_after_the_confirmation_is_not_removed(self):
        import preparation_batch as batch_module
        real = batch_module.confirm

        def changed(*args):
            (self.tools_dir() / self.old / 'added').write_text('x')
            return real(*args)
        with unittest.mock.patch.object(batch_module, 'confirm', side_effect=changed):
            _, report, output = self.delete()
        self.assertEqual(report['status'], 'stopped', output)
        self.assertIn('slot changed since confirmation', json.dumps(report))
        self.assertTrue((self.tools_dir() / self.old).is_dir())
        self.assertEqual(self.removals(), [])

    def test_a_stop_before_the_rename_is_aborted(self):
        with unittest.mock.patch.object(cleanup.os, 'rename', side_effect=OSError(5, 'power')):
            _, report, output = self.delete()
        self.assertEqual(report['status'], 'stopped', output)
        self.assertEqual([record['status'] for record in self.removals()], ['running'])
        _, report, output = self.tidy('q\n')
        self.assertIn('何も移していなかったので中止しました', output)
        self.assertEqual([record['status'] for record in self.removals()], ['stopped'])
        self.assertTrue((self.tools_dir() / self.old).is_dir())
        self.assertTrue(self.installations(self.old))

    def test_a_stop_after_the_rename_is_finished_without_touching_later_records(self):
        with unittest.mock.patch.object(cleanup, '_retire', side_effect=OSError(5, 'power')):
            self.delete()
        (hidden,) = self.hidden(removal.REMOVING)
        later = UPDATE['installation_record'](self.old)
        with PrivateStore(self.f.store_root) as store, store.locked('e' * 64):
            store.write_record('installations', later['installation_id'] + '.json', later)
        _, _report, output = self.tidy('')
        self.assertIn('前の整理（' + self.old + '）: 完了しました', output)
        self.assertFalse(os.path.lexists(hidden))
        self.assertEqual(self.installations(self.old), [('installed-tree-verified', 'post-verified', True)])
        self.assertTrue((self.f.store_root / 'installations' / (later['installation_id'] + '.json')).is_file())

    def test_an_incomplete_removal_is_continued_and_another_folder_is_left(self):
        with unittest.mock.patch.object(redo, '_remove_tree', return_value=False):
            _, report, output = self.delete()
        self.assertEqual(report['status'], 'partial', output)
        (hidden,) = self.hidden(removal.REMOVING)
        shutil.rmtree(hidden)
        hidden.mkdir()  # Not the folder the operation moved.
        (hidden / 'keep').write_text('keep')
        _, _, output = self.tidy('q\n')
        self.assertIn('記録と違うフォルダーがあるため、触れずに中止しました', output)
        self.assertEqual((hidden / 'keep').read_text(), 'keep')

    def test_a_listed_record_that_changed_is_left_where_it_is(self):
        with unittest.mock.patch.object(cleanup, '_retire', side_effect=OSError(5, 'power')):
            self.delete()
        (listed,) = [path for path in (self.f.store_root / 'installations').glob('*.json')
                     if json.loads(path.read_text())['directory'] == self.old]
        listed.write_text(listed.read_text() + '\n')
        _, _, output = self.tidy('')
        self.assertIn('完了しました', output)
        self.assertTrue(listed.is_file())
        self.assertEqual(self.slot_state(self.old), 'missing')

    def test_a_removal_whose_folder_is_already_gone_only_retires_its_records(self):
        with unittest.mock.patch.object(cleanup, '_retire', side_effect=OSError(5, 'power')):
            self.delete()
        (hidden,) = self.hidden(removal.REMOVING)
        shutil.rmtree(hidden)
        _, _, output = self.tidy('')
        self.assertIn('完了しました', output)
        self.assertEqual((self.installations(self.old), self.slot_state(self.old)), ([], 'missing'))

    def test_an_incomplete_removal_is_finished_next_time(self):
        with unittest.mock.patch.object(redo, '_remove_tree', return_value=False):
            self.delete()
        (hidden,) = self.hidden(removal.REMOVING)
        shutil.rmtree(hidden / 'files')
        _, _, output = self.tidy('')
        self.assertIn('完了しました', output)
        self.assertEqual(self.hidden(removal.REMOVING), [])


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class ReplaceSlotTests(CleanupFixture, BATCH['NewGameBatchTests']):
    """The bundle slot no longer matches the payload."""

    def setUp(self):
        super().setUp()
        _, report, output = self.first_screen('1\n')
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('new'), 'done', output)
        self.bundle = update.bundle_directory(self.config)
        self.slot = self.tools_dir() / self.bundle
        self.proton = (self.slot / 'proton').read_bytes()
        (self.slot / 'proton').write_bytes(b'#!/bin/sh\n# swapped component\n')
        self.old_inode = self.slot.stat().st_ino

    def replace(self, answer='y'):
        return self.tidy('1\n' + answer + '\n')

    def ready(self):
        _, report, output = self.first_screen('2\n')
        return next(item for item in report['games'] if item['app_id'] == '42'), report, output

    def test_the_slot_is_exchanged_and_the_game_is_ready_again(self):
        _, _, listed = self.first_screen('q\n')
        self.assertIn('配布物と一致しません', listed)
        self.assertIn('recovery.shの10で、新しいProtonを置き直せます', listed)
        before = self.protected()
        _, report, output = self.replace('n')
        self.assertIsNone(report, output)
        self.assertEqual(before, self.protected())
        self.assertIn('このProtonに割り当てているゲーム: Example', output)
        self.assertIn('操作が終わるまで、ゲームを起動しないでください', output)
        seen, shapes = [], []
        real = publication.rename_exchange
        # What a stopped probe leaves: the folders with or without the one inside.
        (self.tools_dir() / (removal.PROBE + 'old-a') / 'tree').mkdir(parents=True)
        (self.tools_dir() / (removal.PROBE + 'old-b')).mkdir()

        def watched(rename, source_fd, source, destination_fd, destination):
            tools = self.tools_dir().stat().st_ino
            shapes.append((source, os.fstat(source_fd).st_ino == tools, os.fstat(destination_fd).st_ino == tools))
            real(rename, source_fd, source, destination_fd, destination)
            seen.append(self.slot.is_dir())
        with unittest.mock.patch.object(publication, 'rename_exchange', side_effect=watched):
            _, report, output = self.replace()
        self.assertEqual((report['status'], report['operation'], report['slot_manifest']),
                         ('done', 'replace', 'created'), output)
        self.assertEqual(seen, [True, True])  # The probe and the exchange; the name was there after both.
        # The probe has the shape of the exchange: from inside a hidden folder to the tools folder.
        self.assertEqual(shapes, [('tree', False, True)] * 2)
        self.assertEqual((self.slot / 'proton').read_bytes(), self.proton)
        (aside,) = self.hidden(removal.ASIDE)
        self.assertEqual((aside / 'tree').stat().st_ino, self.old_inode)
        self.assertEqual(self.hidden(removal.STAGING), [])
        self.assertEqual(self.hidden(removal.PROBE), [])
        self.assertEqual(self.installations(self.bundle), [('installed-tree-verified', 'post-verified', True)])
        self.assertEqual(self.slot_state(self.bundle), 'same')
        entry, _, output = self.ready()
        self.assertEqual(entry['next']['next'], 'ready', output)
        # The old tree is removed by its own operation.
        _, report, output = self.tidy('1\ny\n')
        self.assertEqual((report['operation'], report['status']), ('leftover', 'done'), output)
        self.assertEqual(self.hidden(removal.ASIDE), [])
        self.assertEqual((self.slot / 'proton').read_bytes(), self.proton)

    def unchanged_old(self):
        self.assertEqual(self.slot.stat().st_ino, self.old_inode)
        self.assertEqual((self.slot / 'proton').read_bytes(), b'#!/bin/sh\n# swapped component\n')

    def test_an_environment_that_cannot_exchange_places_nothing(self):
        before = self.installations(self.bundle)
        with unittest.mock.patch.object(publication, 'rename_exchange', side_effect=OSError(22, 'unsupported')):
            _, report, output = self.replace()
        self.assertEqual(report['status'], 'stopped', output)
        self.unchanged_old()
        self.assertEqual((self.removals(), self.installations(self.bundle)), ([], before))
        self.assertEqual(self.hidden(removal.PROBE) + self.hidden(removal.STAGING), [])

    def unassign(self):
        """No setting names the bundle slot (the game is set to another tool and has no choice of its own)."""
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        for name in ('games.json', 'state.json'):
            path = self.f.settings / name
            document = json.loads(path.read_text())
            for key in ('games', 'games_applied'):
                if isinstance(document.get(key), dict):
                    document[key].pop('42', None)
            path.write_text(json.dumps(document))
        for folder in ('syswow64', 'system32'):  # ... and no prefix links into it.
            for link in (self.game_compat / 'pfx/drive_c/windows' / folder).glob('*'):
                if link.is_symlink():
                    link.unlink()

    def test_a_bundle_slot_restored_during_the_confirmation_is_not_deleted(self):
        import preparation_batch as batch_module
        self.unassign()
        real = batch_module.confirm

        def restores(*args):
            (self.slot / 'proton').write_bytes(self.proton)  # What the file was before it was swapped.
            return real(*args)
        with unittest.mock.patch.object(batch_module, 'confirm', side_effect=restores):
            _, report, output = self.tidy('1\n1\ny\n')
        self.assertEqual(report['status'], 'stopped', output)
        self.assertIn('bundle-slot-verified', output)
        self.assertEqual((self.slot / 'proton').read_bytes(), self.proton)
        self.assertEqual(self.removals(), [])

    def test_an_exchange_that_changes_nothing_is_not_trusted(self):
        before = self.installations(self.bundle)
        with unittest.mock.patch.object(publication, 'rename_exchange', side_effect=lambda *args: None):
            _, report, output = self.replace()
        self.assertEqual(report['status'], 'stopped', output)
        self.unchanged_old()
        self.assertEqual((self.removals(), self.installations(self.bundle)), ([], before))
        self.assertEqual(self.hidden(removal.PROBE) + self.hidden(removal.STAGING), [])

    def test_slot_data_that_could_not_be_saved_is_said_when_the_replacement_ends(self):
        with unittest.mock.patch.object(manifest, 'save', return_value='broken'):
            _, report, output = self.replace()
        self.assertEqual((report['status'], report['slot_manifest']), ('done', 'broken'), output)
        self.assertIn('保存済みの照合情報が読めないため', output)
        self.assertEqual([record['reason'] for record in self.removals()], ['slot-data-broken'])

    def test_slot_data_that_could_not_be_saved_is_said_when_a_stop_is_finished(self):
        with unittest.mock.patch.object(cleanup._Replacement, 'set_aside', side_effect=OSError(5, 'power')):
            self.replace()
        with unittest.mock.patch.object(manifest, 'save', return_value='mismatch'):
            _, _, output = self.tidy('q\n')
        self.assertIn('前の整理（' + self.bundle + '）: 完了しました', output)
        self.assertIn('保存済みの照合情報が今の中身と違うため', output)

    def test_declining_the_continuation_changes_neither_the_marker_nor_the_records(self):
        with unittest.mock.patch.object(cleanup._Replacement, 'set_aside', side_effect=OSError(5, 'power')):
            self.replace()
        marker = self.f.store_root / 'store.json'
        marker.write_text(json.dumps(storage.MARKER))  # A store no 1.1+ tool has written to.
        files = self.store_files()
        _, _, output = self.tidy('n\nq\n')
        self.assertIn('このあと1.0の版は使えなくなり、1.1・1.2の版は書き込めなくなります', output)
        self.assertIn('途中で止まった整理の続きを行いますか？', output)
        self.assertEqual(files, self.store_files())
        self.assertEqual([record['status'] for record in self.removals()], ['running'])

    def store_files(self, *directories):
        root = self.f.store_root
        return {str(path.relative_to(root)): path.read_bytes() for path in sorted(root.rglob('*'))
                if path.is_file() and (not directories or path.relative_to(root).parts[0] in directories)}

    def test_a_failed_sync_leaves_the_records_of_a_stopped_replacement_where_they_are(self):
        with unittest.mock.patch.object(cleanup._Replacement, 'set_aside', side_effect=OSError(5, 'power')):
            self.replace()
        kept = ('installations', 'slot-manifests', 'retired', 'slot-removal-data')
        files = self.store_files(*kept)
        with unittest.mock.patch.object(cleanup, '_fsync', side_effect=OSError(5, 'sync')):
            _, _, output = self.tidy('q\n')
        self.assertIn('続きを行えません', output)
        self.assertEqual(files, self.store_files(*kept))
        _, _, output = self.tidy('q\n')
        self.assertIn('前の整理（' + self.bundle + '）: 完了しました', output)
        self.assertEqual(self.installations(self.bundle), [('installed-tree-verified', 'post-verified', True)])

    def test_a_failed_sync_before_the_old_records_move_keeps_them(self):
        with unittest.mock.patch.object(cleanup, '_complete_replacement', side_effect=OSError(5, 'power')):
            self.replace()
        kept = ('retired', 'slot-manifests')
        files = self.store_files(*kept)
        real = cleanup._fsync

        def fails_for_the_tools_folder(path):
            if Path(path).name == 'compatibilitytools.d':
                raise OSError(5, 'sync')
            return real(path)
        with unittest.mock.patch.object(cleanup, '_fsync', side_effect=fails_for_the_tools_folder):
            _, _, output = self.tidy('q\n')
        self.assertIn('続きを行えません', output)
        self.assertEqual(files, self.store_files(*kept))
        _, _, output = self.tidy('q\n')
        self.assertIn('前の整理（' + self.bundle + '）: 完了しました', output)
        self.assertNotEqual(files, self.store_files(*kept))

    def test_a_refused_exchange_leaves_the_old_proton_and_is_closed(self):
        real, calls = publication.rename_exchange, []

        def second_fails(*args):
            calls.append(1)
            if len(calls) == 2:
                raise OSError(22, 'refused')
            return real(*args)
        with unittest.mock.patch.object(publication, 'rename_exchange', side_effect=second_fails):
            _, report, output = self.replace()
        self.assertEqual(report['status'], 'stopped', output)
        self.unchanged_old()
        self.assertIn(('failed', 'tree-verified', False), self.installations(self.bundle))
        # While it is unfinished nothing of this slot is placed or assigned.
        _, _, listed = self.first_screen('1\n')
        self.assertIn('整理（recovery.sh の10）が途中で止まっています', listed)
        self.assertNotIn('この内容で実行しますか', listed)
        _, report, output = self.first_screen('2\n')
        self.assertEqual(report['unfinished_slot_removals'], [self.bundle], output)
        with PrivateStore(self.f.store_root) as store, self.assertRaisesRegex(Invalid, 'slot cleanup unfinished'):
            removal.require_finished(store, self.bundle)
        _, _, output = self.tidy('q\n')
        self.assertIn('入れ替える前で止まっていたため中止しました', output)
        self.assertEqual([record['status'] for record in self.removals()], ['stopped'])
        self.unchanged_old()
        # The staging folder it left can be removed, and the replacement chosen again.
        self.assertEqual(len(self.hidden(removal.STAGING)), 1)
        _, report, output = self.tidy('1\ny\n')
        self.assertEqual((report['operation'], report['status']), ('replace', 'done'), output)

    def test_a_stop_right_after_the_exchange_is_finished_and_prepare_leaves_the_records(self):
        with unittest.mock.patch.object(cleanup._Replacement, 'set_aside', side_effect=OSError(5, 'power')):
            _, report, output = self.replace()
        self.assertEqual(report['status'], 'stopped', output)
        self.assertEqual((self.slot / 'proton').read_bytes(), self.proton)
        (staging,) = self.hidden(removal.STAGING)
        self.assertEqual((staging / 'tree').stat().st_ino, self.old_inode)
        before = self.installations(self.bundle)
        self.assertIn(('needs-inspection', 'published', True), before)
        _, _, listed = self.first_screen('1\n')
        self.assertIn('整理（recovery.sh の10）が途中で止まっています', listed)
        self.assertEqual(self.installations(self.bundle), before)
        _, _, output = self.tidy('q\n')
        self.assertIn('前の整理（' + self.bundle + '）: 完了しました', output)
        self.assertEqual(self.installations(self.bundle), [('installed-tree-verified', 'post-verified', True)])
        (aside,) = self.hidden(removal.ASIDE)
        self.assertEqual((aside / 'tree').stat().st_ino, self.old_inode)
        self.assertEqual(self.slot_state(self.bundle), 'same')

    def test_a_stop_before_the_old_records_move_is_finished_without_the_payload(self):
        with unittest.mock.patch.object(cleanup, '_complete_replacement', side_effect=OSError(5, 'power')):
            _, report, output = self.replace()
        self.assertEqual(report['status'], 'stopped', output)
        archive = next(self.f.fixture.source.root.glob('DroidDeck-Proton-*.tar.gz'))
        archive.rename(archive.with_suffix('.moved'))
        _, _, output = self.tidy('q\n')
        self.assertIn('完了しました', output)
        self.assertEqual(self.installations(self.bundle), [('installed-tree-verified', 'post-verified', True)])
        self.assertEqual(self.slot_state(self.bundle), 'same')

    def test_a_published_tree_that_differs_is_not_recorded_as_verified(self):
        with unittest.mock.patch.object(cleanup, '_complete_replacement', side_effect=OSError(5, 'power')):
            self.replace()
        (self.slot / 'proton').write_bytes(b'#!/bin/sh\n# changed again\n')
        _, _, output = self.tidy('q\n')
        self.assertIn('置き直したProtonの中身が違うため中止しました', output)
        # Only the record of the earlier placement stays verified; the new one needs inspection.
        self.assertEqual(self.installations(self.bundle), [('installed-tree-verified', 'post-verified', True),
                                                           ('needs-inspection', 'published', True)])
        with PrivateStore(self.f.store_root) as store:
            self.assertNotIn(self.bundle, manifest.placed_slots(store)[0])
        _, report, output = self.tidy('1\ny\n')
        self.assertEqual((report['operation'], report['status']), ('replace', 'done'), output)
        self.assertEqual(self.installations(self.bundle), [('installed-tree-verified', 'post-verified', True)])

    def test_a_stop_before_the_placement_record_is_closed(self):
        import preparation_tool_writer as writer
        with unittest.mock.patch.object(writer, 'validate_installation_record', side_effect=Invalid('stop')):
            _, report, output = self.replace()
        self.assertEqual(report['status'], 'stopped', output)
        self.unchanged_old()
        _, _, output = self.tidy('q\n')
        self.assertIn('入れ替える前で止まっていたため中止しました', output)
        self.assertEqual([record['status'] for record in self.removals()], ['stopped'])

    def test_a_running_game_or_too_little_space_changes_nothing(self):
        import preparation_installation as installation
        with unittest.mock.patch('preparation_processes.ProcessStopCheck.check', return_value={'clear_in_view': False}):
            _, report, output = self.replace()
        self.assertIn('is running', json.dumps(report), output)
        self.unchanged_old()
        self.assertEqual(self.removals(), [])
        with unittest.mock.patch.object(installation, 'RESERVE', 1 << 60):
            _, report, output = self.replace()
        self.assertEqual(report['status'], 'stopped', output)
        self.unchanged_old()

    def test_a_replacement_whose_old_tree_is_gone_is_judged_by_the_new_one(self):
        with unittest.mock.patch.object(cleanup, '_complete_replacement', side_effect=OSError(5, 'power')):
            self.replace()
        (aside,) = self.hidden(removal.ASIDE)
        shutil.rmtree(aside)
        _, _, output = self.tidy('')
        self.assertIn('完了しました', output)
        self.assertEqual(self.installations(self.bundle), [('installed-tree-verified', 'post-verified', True)])

    def test_a_slot_with_a_registered_game_inside_is_not_replaced(self):
        source = Path(self.environment['BL_ADDED_GAMES'])
        document = json.loads(source.read_text())
        inside = self.slot / 'game.exe'
        inside.write_bytes(b'game')
        document.append({'appid': 4300, 'exe': str(inside), 'name': 'Inside'})
        source.write_text(json.dumps(document))
        _, report, output = self.replace()
        self.assertIn('registered game inside', json.dumps(report), output)
        self.unchanged_old()
        self.assertEqual(self.removals(), [])

    def test_a_folder_made_again_under_a_leftover_name_is_left(self):
        self.replace()
        (aside,) = self.hidden(removal.ASIDE)
        with unittest.mock.patch.object(redo, '_remove_tree', return_value=False):
            self.tidy('1\ny\n')
        shutil.rmtree(aside)
        aside.mkdir()
        (aside / 'keep').write_text('keep')
        _, _, output = self.tidy('q\n')
        self.assertIn('記録と違うフォルダーがあるため、触れずに中止しました', output)
        self.assertEqual((aside / 'keep').read_text(), 'keep')

    def test_a_leftover_removal_stopped_after_the_tree_is_continued(self):
        self.replace()
        (aside,) = self.hidden(removal.ASIDE)

        def tree_only(path):
            shutil.rmtree(Path(path) / 'tree')
            return False
        with unittest.mock.patch.object(redo, '_remove_tree', side_effect=tree_only):
            _, report, output = self.tidy('1\ny\n')
        self.assertEqual(report['status'], 'partial', output)
        self.assertTrue(aside.is_dir())
        _, _, output = self.tidy('')
        self.assertIn('完了しました', output)
        self.assertEqual(self.hidden(removal.ASIDE), [])


for _name in dir(UPDATE['RevertTests']):
    if _name.startswith('test_') and _name not in DeleteSlotTests.__dict__:
        setattr(DeleteSlotTests, _name, None)


if __name__ == '__main__':
    unittest.main()
