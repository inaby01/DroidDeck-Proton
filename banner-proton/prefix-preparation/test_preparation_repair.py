#!/usr/bin/env python3
"""1.2.0: the binding decision (design lifecycle 7.1) and recovery.sh 8, repairing an assignment."""

import json
import runpy
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
BATCH = runpy.run_path(str(HERE / 'test_preparation_batch.py'))
UPDATE = BATCH['UPDATE']
ONE = BATCH['ONE']
import preparation_proton_update as update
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


if __name__ == '__main__':
    unittest.main()
