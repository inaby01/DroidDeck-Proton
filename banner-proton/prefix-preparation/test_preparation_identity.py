#!/usr/bin/env python3
"""recovery.sh 9 (1.2.0): accepting a changed game EXE or registration name."""

import json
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
import preparation_game_prefix as game_prefix
import preparation_identity as identity
from preparation_common import Invalid
from preparation_store import PrivateStore


def own_tests_only(cls):
    """The fixture classes' own tests already run in their modules."""
    for base in cls.__mro__[1:]:
        for name in vars(base):
            if name.startswith('test') and name not in vars(cls):
                setattr(cls, name, None)
    return cls


class ProfileRevisionTests(unittest.TestCase):
    def test_a_later_revision_may_pin_the_initialized_or_the_accepted_executable(self):
        profile = {'profile_id': 'p', 'revision': 2, 'exe_sha256': 'b' * 64}
        recorded = {'profile_id': 'p', 'revision': 1, 'profile_digest': '0' * 64, 'exe_sha256': 'a' * 64}
        with self.assertRaisesRegex(Invalid, 'game profile changed'):
            game_prefix.profile_revision_change(profile, recorded)
        self.assertEqual(game_prefix.profile_revision_change(profile, recorded, ('a' * 64, 'b' * 64, 'c' * 64))['current_revision'], 2)
        # A revision already used for the initialized EXE stays usable after others were accepted.
        profile['exe_sha256'] = 'a' * 64
        self.assertEqual(game_prefix.profile_revision_change(profile, recorded, ('c' * 64,))['current_revision'], 2)


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class IdentityTests(BATCH['NewGameBatchTests']):
    def setUp(self):
        super().setUp()
        _, report, output = self.first_screen('1\n')
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('new'), 'done', output)

    def accept(self, text):
        return self.run_menu(text, lambda answers: self.script('recovery', '9\n' + answers))[:3]

    def status(self):
        _, report, output = self.first_screen('2\n')
        return next(item for item in report['games'] if item['app_id'] == '42'), output

    def source(self):
        return Path(self.environment['BL_ADDED_GAMES'])

    def registered_exe(self):
        entry = next(item for item in json.loads(self.source().read_text()) if str(item['appid']) == '42')
        return Path(entry['exe'])

    def change_executable(self, body=b'updated'):
        with self.registered_exe().open('ab') as stream:
            stream.write(body)

    def rename(self, title):
        document = json.loads(self.source().read_text())
        next(item for item in document if str(item['appid']) == '42')['name'] = title
        self.source().write_text(json.dumps(document))

    def records(self):
        return sorted(path.name for path in (self.f.store_root / identity.RECORDS).glob('*.json'))

    def test_a_changed_executable_is_accepted_and_the_prefix_stays(self):
        self.change_executable()
        entry, output = self.status()
        self.assertEqual(entry['identity'], {'result': 'changed', 'changed': ['executable']}, output)
        self.assertIn('recovery.sh の9で受け入れられます', output)
        before = self.protected()
        _, report, output = self.accept('1\nn\n')
        self.assertIsNone(report, output)
        self.assertEqual(before, self.protected())
        self.assertIn('prefixと認証は変えません', output)
        compat = game_prefix.prefix_identity(self.game_compat)
        _, report, output = self.accept('1\ny\n')
        self.assertEqual((report['status'], report['revision'], report['changed']), ('accepted', 1, ['executable']), output)
        # The result names only what differed, never the title or the path.
        self.assertNotIn(str(self.registered_exe()), json.dumps(report))
        self.assertNotIn('Example', json.dumps(report))
        self.assertEqual(self.records(), ['42-1.json'])
        self.assertEqual(game_prefix.prefix_identity(self.game_compat), compat)
        entry, output = self.status()
        self.assertEqual((entry['identity']['result'], entry['next']['next']), ('same', 'ready'), output)
        _, report, _ = self.accept('')
        self.assertEqual(report['status'], 'nothing-to-accept')

    def test_every_accepted_executable_stays_usable_for_a_profile_revision(self):
        self.change_executable()
        self.accept('1\ny\n')
        self.change_executable(b'again')
        self.accept('1\ny\n')
        with PrivateStore(self.f.store_root) as store:
            record, _ = store.read_record('game-prefixes', next(
                (self.f.store_root / 'game-prefixes').glob('*.json')).name)
            found = identity.executables(store, record)
        hashes = [json.loads((self.f.store_root / identity.RECORDS / name).read_text())['exe_sha256']
                  for name in ('42-1.json', '42-2.json')]
        self.assertEqual(found, (record['profile']['exe_sha256'], *hashes))
        self.assertEqual(len(set(found)), 3)

    def test_a_rename_and_a_second_change_add_revisions(self):
        self.rename('Renamed')
        _, report, output = self.accept('1\ny\n')
        self.assertEqual(report['changed'], ['title'], output)
        self.change_executable()
        _, report, output = self.accept('1\ny\n')
        self.assertEqual((report['revision'], report['changed']), (2, ['executable']), output)
        self.assertEqual(self.records(), ['42-1.json', '42-2.json'])
        self.assertEqual(self.status()[0]['identity']['result'], 'same')

    def test_a_pinned_profile_is_warned_about(self):
        self.change_executable()
        self.config['game_preparation']['profiles'][0]['exe_sha256'] = 'a' * 64
        _, _, output = self.accept('1\nq\n')
        self.assertIn('依存の指定は前の実行ファイルから決めたものです', output)

    def test_a_change_after_the_screen_writes_nothing(self):
        self.change_executable()
        real = identity.accept

        def changed(*args, **kwargs):
            self.change_executable(b'again')
            return real(*args, **kwargs)
        with unittest.mock.patch.object(identity, 'accept', side_effect=changed):
            _, report, output = self.accept('1\ny\n')
        self.assertEqual(report['status'], 'stopped', output)
        self.assertIn('game changed since confirmation', json.dumps(report))
        self.assertEqual(self.records(), [])

    def test_a_running_game_writes_nothing(self):
        self.change_executable()
        with unittest.mock.patch('preparation_processes.ProcessStopCheck.check', return_value={'clear_in_view': False}):
            _, report, output = self.accept('1\ny\n')
        self.assertIn('target process view not clear', json.dumps(report), output)
        self.assertEqual(self.records(), [])

    def test_an_unreadable_record_stops_only_its_game(self):
        self.rename('Renamed')
        self.accept('1\ny\n')
        path = self.f.store_root / identity.RECORDS / '42-1.json'
        path.write_text('{}')
        with PrivateStore(self.f.store_root) as store:
            with self.assertRaisesRegex(Invalid, 'game identity record unreadable'):
                identity.accepted(store, '42')
            self.assertEqual(identity.accepted(store, '4'), [])  # Another ID does not open it.
        entry, output = self.status()
        self.assertEqual(entry['identity']['result'], 'unreadable', output)
        _, report, output = self.accept('')
        self.assertEqual([item['app_id'] for item in report['unreadable_games']], ['42'], output)
        self.assertIn(identity.RECORDS + '/42-1.json', self.status()[1])

    def test_a_record_under_another_name_is_unreadable(self):
        self.rename('Renamed')
        self.accept('1\ny\n')
        folder = self.f.store_root / identity.RECORDS
        (folder / '42-1.json').rename(folder / '42-2.json')
        with PrivateStore(self.f.store_root) as store, \
                self.assertRaisesRegex(Invalid, 'game identity record unreadable'):
            identity.accepted(store, '42')


if __name__ == '__main__':
    unittest.main()
