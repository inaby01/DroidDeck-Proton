#!/usr/bin/env python3
"""1.2.0: the binding decision (design lifecycle 7.1) and recovery.sh 8, repairing an assignment."""

import json
import runpy
import sys
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
BATCH = runpy.run_path(str(HERE / 'test_preparation_batch.py'))
UPDATE = BATCH['UPDATE']
ONE = BATCH['ONE']
setUpModule = BATCH['setUpModule']  # As an ordinary user with a machine-id of its own (also as UID 0).
import preparation_binding as binding
import preparation_proton_update as update
import preparation_repair as repair
from preparation_store import PrivateStore


def own_tests_only(cls):
    """The fixture classes' own tests already run in their modules."""
    for base in cls.__mro__[1:]:
        for name in vars(base):
            if name.startswith('test') and name not in vars(cls):
                setattr(cls, name, None)
    return cls


class BindingRecords:
    """Helpers over the private binding records of registration 42."""

    def bindings(self):
        with PrivateStore(self.f.store_root) as store:
            return update.history(store, '42')[0]

    def record_paths(self):
        return sorted((self.f.store_root / 'bindings').glob('binding-*.json'))

    def forget_bindings(self):
        """Settings stay assigned while no record is left, as after a game was prepared again."""
        for path in self.record_paths():
            path.unlink()
            note = self.f.store_root / update.NOTES / path.name
            if note.exists():
                note.unlink()

    def set_binding(self, **values):
        (path,) = self.record_paths()
        record = {**json.loads(path.read_text()), **values}
        path.write_text(json.dumps(record, sort_keys=True, ensure_ascii=True, indent=2) + '\n')

    def settings_bytes(self):
        return {path.name: path.read_bytes() for path in (
            self.f.steam / 'config/config.vdf', self.f.settings / 'games.json', self.f.settings / 'state.json')}


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class BindingDecisionTests(BindingRecords, BATCH['NewGameBatchTests']):
    def prepare(self):
        _, report, output = self.first_screen('1\n')
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('new'), 'done', output)

    def test_an_assigned_game_without_a_record_gets_one_and_the_settings_stay(self):
        self.prepare()
        self.forget_bindings()
        before = self.settings_bytes()
        _, report, output = self.first_screen('2\n')
        entry = next(item for item in report['games'] if item['app_id'] == '42')
        # Not ready until a completed record exists (design: lifecycle 7.1).
        self.assertEqual((entry['next']['next'], entry['next']['actions']), ('continue', ['binding']), output)
        _, _, listed = self.first_screen('q\n')
        self.assertIn('[ID 42] の準備を続きから進める（準備用Protonに割り当てる）', listed)
        _, report, output = self.first_screen('1\n')
        self.assertEqual([item['outcome'] for item in report['items']], ['done'], output)
        (item,) = self.bindings()
        self.assertEqual((item['status'], item['completed_files'], item['note']['note_kind']),
                         ('binding-verified', [], 'apply'))
        self.assertEqual(self.settings_bytes(), before)
        _, _, output = self.first_screen('q\n')
        self.assertIn('することはありません', output)

    def test_a_binding_left_running_without_a_record_of_completion_stops_and_names_the_repair(self):
        self.prepare()
        self.set_binding(status='binding-running', completed_files=[])
        before = self.settings_bytes()
        _, report, output = self.first_screen('2\n')
        entry = next(item for item in report['games'] if item['app_id'] == '42')
        self.assertEqual(entry['next']['reason'], 'binding-record-incomplete', output)
        self.assertIn('recovery.sh の8', output)
        _, _, listed = self.first_screen('q\n')
        self.assertIn('recovery.sh の8', listed)
        self.assertEqual(self.settings_bytes(), before)

def fail_replacement(number):
    """The ``number``-th replacement of a settings file fails, as a full disk would."""
    original, calls = binding._atomic, []

    def failing(*args, **kwargs):
        calls.append(1)
        if len(calls) == number:
            raise OSError(28, 'synthetic write failure')
        return original(*args, **kwargs)
    return unittest.mock.patch.object(binding, '_atomic', side_effect=failing)


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class RepairToBundleTests(BindingRecords, BATCH['NewGameBatchTests']):
    def setUp(self):
        super().setUp()
        _, report, output = self.first_screen('1\n')
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('new'), 'done', output)
        self.bundle = update.bundle_directory(self.config)

    def repair(self, text):
        return self.run_menu(text, lambda answers: self.script('recovery', '8\n' + answers))[:3]

    def entry(self):
        _, report, output = self.first_screen('2\n')
        return next(item for item in report['games'] if item['app_id'] == '42'), output

    def break_binding(self):
        """The game's settings and record as after a binding that stopped after its first file."""
        for path in self.record_paths():
            path.unlink()
            (self.f.store_root / update.NOTES / path.name).unlink()
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        state_path = self.f.settings / 'state.json'
        state = json.loads(state_path.read_text())
        state['games_applied'].pop('42')
        state_path.write_text(json.dumps(state))
        with fail_replacement(2):
            self.first_screen('3\n1\n1\n1\n')

    def test_a_kept_sid_missing_from_the_prefix_stops_the_repair(self):
        import preparation_user_sid as user_sid
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        self.set_binding(status='binding-failed', completed_files=['games'])
        (self.f.steam / 'steamapps/compatdata/42/pfx' / user_sid.SID_FILE).unlink()
        before = self.protected()
        _, report, output = self.repair('1\n1\ny\n')
        self.assertFalse(report['binding_written'], output)
        self.assertIn('user-sid-missing', report['blockers'])
        self.assertIn(user_sid.ADD_TEXT, output)
        self.assertEqual(before, self.protected())

    def test_a_sid_change_is_shown_before_the_confirmation(self):
        import preparation_user_sid as user_sid
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        self.set_binding(status='binding-failed', completed_files=['games'])
        with unittest.mock.patch('preparation_repair.sid_changes', return_value=True):
            _, report, output = self.repair('1\n1\ny\n')
        self.assertIs(report['user_sid_changes'], True, output)
        self.assertLess(output.index(user_sid.SID_CHANGE_TEXT), output.index('この内容でそろえ直しますか'))

    def test_a_game_that_was_never_assigned_is_not_offered(self):
        _, report, output = self.repair('')
        self.assertEqual(report['status'], 'nothing-to-repair', output)
        self.assertIn('割り当てをそろえ直すゲームはありません', output)

    def test_a_partial_assignment_is_brought_to_the_bundle_slot_and_the_record_resolved(self):
        games = json.loads((self.f.settings / 'games.json').read_text())
        state_path = self.f.settings / 'state.json'
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        state = json.loads(state_path.read_text())
        state['games_applied']['42'] = {'valve': True, 'dir': 'proton_other'}
        state_path.write_text(json.dumps(state))
        self.set_binding(status='binding-failed', completed_files=['games'])
        old = self.bindings()[0]['binding_id']
        entry, output = self.entry()
        self.assertEqual(entry['repair'], 'not-one-slot', output)
        self.assertIn('recovery.sh の8でそろえ直せます', output)
        before = self.protected()
        _, report, output = self.repair('1\n1\nn\n')
        self.assertIsNone(report, output)
        self.assertEqual(before, self.protected())
        self.assertIn('途中で止まった割り当ての記録1件は残したまま', output)
        self.assertIn('DroidDeckの画面でProtonを変えないでください', output)
        _, report, output = self.repair('1\n1\ny\n')
        self.assertTrue(report['binding_written'], output)
        (item,) = self.bindings()  # The failed record stays on disk and is no longer counted.
        self.assertEqual((item['status'], item['note']['note_kind'], item['note']['resolved_bindings'],
                          item['note']['previous_directory'], item['note']['cache_move']),
                         ('binding-verified', 'repair', [old], None, None))
        self.assertEqual(len(self.record_paths()), 2)
        self.assertEqual(json.loads((self.f.settings / 'games.json').read_text())['games']['42'], games['games']['42'])
        entry, output = self.entry()
        self.assertEqual(entry['next']['next'], 'ready', output)
        self.assertNotIn('repair', entry)
        with PrivateStore(self.f.store_root) as store:
            self.assertEqual(update.history_state(update.history(store, '42')[0]), (True, None))

    def test_a_slot_with_an_unfinished_cleanup_is_refused_before_the_confirmation(self):
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        self.set_binding(status='binding-failed', completed_files=['games'])
        UPDATE['write_unfinished_removal'](self.f.store_root, self.bundle)
        before = self.protected()
        _, report, output = self.repair('1\n1\n')
        self.assertIn('slot-cleanup-unfinished', report['blockers'], output)
        self.assertIn('整理（recovery.sh の10）が途中で止まっています', output)
        self.assertNotIn('検査停止', output)
        self.assertEqual(before, self.protected())

    def test_a_stopped_repair_is_finished_by_running_it_again(self):
        self.set_binding(status='binding-running', completed_files=[])
        entry, output = self.entry()
        self.assertEqual(entry['repair'], 'unfinished-record', output)
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        state_path = self.f.settings / 'state.json'
        state = json.loads(state_path.read_text())
        state['games_applied'].pop('42')
        state_path.write_text(json.dumps(state))
        with fail_replacement(2):  # Stops after one of the two files was replaced.
            _, report, output = self.repair('1\n1\ny\n')
        self.assertEqual((report['status'], report['stage']), ('stopped', 'repair-apply'), output)
        self.assertEqual(report['writes'][0], {'scope': 'partial-repair-preserve'})
        self.assertIn('もう一度 recovery.sh の8', output)
        self.assertEqual(sorted(item['status'] for item in self.bindings()), ['binding-failed', 'binding-running'])
        _, report, output = self.repair('1\n1\ny\n')
        self.assertTrue(report['binding_written'], output)
        # Both the earlier running record and the failed repair are resolved by this one.
        (verified,) = self.bindings()
        self.assertEqual((verified['status'], len(verified['note']['resolved_bindings'])), ('binding-verified', 2))
        self.assertEqual(len(self.record_paths()), 3)
        entry, output = self.entry()
        self.assertEqual(entry['next']['next'], 'ready', output)

    def test_settings_changed_after_the_confirmation_stop_before_any_write(self):
        self.set_binding(status='binding-running', completed_files=[])
        real = repair._check_unchanged

        def changed(screen, store, chosen, targets, planned, fresh):
            return real(screen, store, chosen, dict(targets, config='Another-Tool'), planned, fresh)
        before = self.protected()
        with unittest.mock.patch.object(repair, '_check_unchanged', side_effect=changed):
            _, report, output = self.repair('1\n1\ny\n')
        self.assertEqual(report['status'], 'stopped', output)
        self.assertIn('confirmed target items changed', json.dumps(report))
        self.assertEqual(len(self.record_paths()), 1)
        self.assertEqual(before, self.protected())

    def test_a_changed_game_is_sent_to_9_first(self):
        self.set_binding(status='binding-running', completed_files=[])
        import preparation_selection as selection
        exe = Path(selection.registration_catalog(self.environment)[2]['42']['exe'])
        with exe.open('ab') as stream:
            stream.write(b'changed')
        before = self.protected()
        _, report, output = self.repair('1\n')
        self.assertEqual((report['reason'], report['changed']), ('game-identity-changed', ['executable']), output)
        self.assertIn('先に recovery.sh の9', output)
        self.assertEqual(before, self.protected())


@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class RepairToOtherSlotTests(BindingRecords, UPDATE['RevertTests']):
    """A game moved to the bundle slot is brought back to the earlier one by 8."""

    def repair(self, text):
        return self.run_menu(text, lambda answers: self.script('recovery', '8\n' + answers))[:3]

    def test_a_partial_game_is_brought_to_the_earlier_slot_with_its_caches(self):
        cache = self.add_cache(self.old)
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        _, report, output = self.repair('1\n2\ny\n')
        self.assertTrue(report['binding_written'], output)
        self.assertEqual(report['to'], self.old)
        self.assertIn('このバンドルへ移す前のProton', output)
        self.assertFalse(cache.exists())
        latest = max((item for item in self.bindings() if item['note']), key=lambda item: item['note']['created_ns'])
        self.assertEqual((latest['note']['note_kind'], latest['note']['directory'], latest['note']['previous_directory'],
                          len(latest['note']['cache_move']['moved'])), ('repair', self.old, self.bundle, 1))
        # As after a revert: the batch run leaves it where it is.
        self.assertEqual((self.selection()['kind'], self.selection()['reason'], self.selection()['batch']),
                         ('move', 'returned-from-this-slot', False))

    def test_without_proot_only_the_earlier_slot_is_offered(self):
        # As when the runtime check stopped it up to 1.4.1: not this bundle's Proton (1.4.2).
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        self.environment = dict(self.environment, DDNATV_ROOT='/nonexistent-native-root')
        before = self.protected()
        _, _, output = self.repair('1\nq\n')
        self.assertIn('このバンドルのProtonへはそろえられません（running without proot）', output)
        self.assertIn('1. ' + self.old, output)
        self.assertNotIn('. ' + self.bundle + '（このバンドル', output)
        self.assertEqual(before, self.protected())

    def test_a_game_without_records_is_offered_no_earlier_slot(self):
        self.forget_bindings()
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        _, _, output = self.repair('1\n')
        self.assertIn('1. ' + self.bundle, output)
        self.assertNotIn(self.old, output)
        self.assertNotIn('そろえる先にできないProton', output)

    def test_an_earlier_slot_with_an_unfinished_cleanup_is_refused_before_the_confirmation(self):
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        UPDATE['write_unfinished_removal'](self.f.store_root, self.old)
        before = self.protected()
        _, report, output = self.repair('1\n2\n')
        self.assertIn('slot-cleanup-unfinished', report['blockers'], output)
        self.assertIn('整理（recovery.sh の10）が途中で止まっています', output)
        self.assertNotIn('検査停止', output)
        self.assertEqual(before, self.protected())

    def test_a_stop_while_moving_the_caches_is_shown_and_8_finishes_it(self):
        self.add_cache(self.old)
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        with unittest.mock.patch.object(update, 'move_caches', side_effect=OSError(18, 'refused')):
            _, report, output = self.repair('1\n2\ny\n')
        self.assertEqual(report['status'], 'stopped', output)
        status = self.status_output()
        self.assertIn('そろえ直すときのキャッシュの退避が途中で止まりました', status)
        self.assertIn('recovery.sh の8をもう一度実行してください', status)
        _, report, output = self.repair('1\n2\ny\n')
        self.assertTrue(report['binding_written'], output)
        self.assertNotIn('途中で止まりました（', self.status_output())

    def test_a_revert_stopped_after_a_replacement_is_finished_by_8(self):
        self.add_cache(self.old)
        with fail_replacement(2):
            self.revert_menu('1\n1\n1\n')
        status = self.status_output()
        self.assertIn('戻すときに、設定（3つのファイル）の書き換えが途中で止まりました', status)
        self.assertIn('recovery.sh の8でそろえ直せます', status)
        _, report, output = self.repair('1\n1\ny\n')
        self.assertTrue(report['binding_written'], output)
        self.assertEqual(self.selection()['kind'], 'bound')
        self.assertNotIn('書き換えが途中で止まりました', self.status_output())


for _name in dir(UPDATE['RevertTests']):
    if _name.startswith('test_') and _name not in RepairToOtherSlotTests.__dict__:
        setattr(RepairToOtherSlotTests, _name, None)


if __name__ == '__main__':
    unittest.main()
