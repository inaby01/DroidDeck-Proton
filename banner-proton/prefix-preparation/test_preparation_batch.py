#!/usr/bin/env python3
"""The 0.31.0 first screen: the list of what this bundle would do, run after one confirmation."""

import contextlib
import hashlib
import io
import json
import os
import runpy
import shutil
import sys
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
UPDATE = runpy.run_path(str(HERE / 'test_preparation_proton_update.py'))
ONE = UPDATE['ONE']
import preparation_batch as batch
import preparation_proton_update as update
import preparation_slot_manifest as manifest
from preparation_store import PrivateStore

setUpModule = UPDATE['setUpModule']  # As an ordinary user with a machine-id of its own (also as UID 0).


class BatchFixture:
    def first_screen(self, text):
        """prepare.sh (no patched list), with the one-pass fixture's launch patches.

        Inputs keep 0.31.0's first-screen numbers: 1 is "y", q is "n", 2 runs status.sh and 3 the
        individual operations as mapped by entry_menu (1.0.0)."""
        first, _, rest = text.partition('\n')
        if first == '2':
            menu, text = (lambda answer: self.script('status', answer)), rest
        elif first == '3':
            menu, text = self.entry_menu, rest
        else:
            menu = self.menu
            text = '\n'.join({'1': 'y', 'q': 'n'}.get(line, line) for line in text.split('\n'))
        status, report, output, _ = self.run_menu(text, menu)
        return status, report, output

    def forget_manifest(self):
        """As for a slot placed by 0.30.0 (no saved verification data)."""
        path = self.f.store_root / manifest.DIRECTORY / manifest.record_name(update.bundle_directory(self.config))
        if path.exists():
            path.unlink()

    def manifest_state(self):
        with PrivateStore(self.f.store_root) as store:
            return manifest.state(store, update.bundle_directory(self.config))[0]


@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class NewGameBatchTests(BatchFixture, ONE['OnePassTests']):
    """A registered game without a prefix is prepared with the automatic profile."""

    def test_list_shows_the_new_game_consent_and_the_slot_data(self):
        self.forget_manifest()
        before = self.protected()
        status, report, output = self.first_screen('q\n')
        self.assertEqual((status, report), (0, None))
        self.assertEqual(before, self.protected())  # The list writes nothing.
        self.assertIn('すること', output)
        self.assertIn('このProtonの照合情報を保存する', output)
        self.assertIn('[ID 42] を新しく準備する', output)
        self.assertRegex(output, r'利用者のSID（prefixに固定する値）: S-1-5-21-\d+-\d+-\d+-1000\n')
        self.assertIn('使用許諾に同意したうえで導入します。下の確認で y を選ぶと、その同意を含みます。', output)
        self.assertIn('この内容で実行しますか？（y: はい / n: いいえ）', output)
        self.assertNotIn('1. すべて実行する', output)
        self.assertIn('起動する前に prepare.sh を実行してください', output)
        self.assertFalse(self.game_compat.exists())

    def test_run_saves_the_slot_data_and_prepares_the_game(self):
        self.forget_manifest()
        status, report, output = self.first_screen('1\n')
        self.assertEqual(status, 2, output)
        self.assertEqual(report['mode'], batch.MODE)
        outcomes = {item['kind']: item['outcome'] for item in report['items']}
        self.assertEqual(outcomes, {'save-manifest': 'done', 'new': 'done'}, output)
        self.assertEqual(self.manifest_state(), 'same')
        self.assertIn('起動してよいゲーム: Example', output)
        self.assertIn('ソフト電池の認証', output)
        # Nothing is left to do now.
        _, _, again = self.first_screen('q\n')
        self.assertIn('することはありません', again)
        self.assertNotIn('1. すべて実行する', again)

    def test_changed_game_after_the_list_is_skipped_before_writing(self):
        original = batch.build

        def changed(ctx):
            listing = original(ctx)
            for item in listing['items']:
                if item['kind'] == 'new':
                    item['plan'] = dict(item['plan'], actions=['binding'])  # Confirmed fewer actions than needed.
            return listing
        with unittest.mock.patch.object(batch, 'build', side_effect=changed):
            _, report, output = self.first_screen('1\n')
        outcomes = {item['kind']: item['outcome'] for item in report['items']}
        self.assertEqual(outcomes['new'], 'skipped', output)
        self.assertIn('書き込み前に中止', output)
        self.assertFalse(self.game_compat.exists())

    def test_non_ascii_path_and_unknown_profiles_are_not_prepared_by_the_batch(self):
        self.config['game_preparation']['profiles'][0]['exe_sha256'] = 'a' * 64
        _, _, output = self.first_screen('q\n')
        self.assertIn('自動で選べる作品プロファイルがありません', output)

    def test_not_done_entries_carry_no_settings_into_the_result(self):
        self.game_compat.mkdir(parents=True)  # A prefix without a record of this tool.
        listing = batch.build(self.batch_context())
        entries = listing['skipped'] + [item for group in listing['groups'].values() for item in group]
        self.assertTrue(entries)
        self.assertFalse(any('targets' in item for item in entries))

    def test_a_prefix_without_a_record_is_listed_once_with_its_remedy(self):
        (self.game_compat / 'pfx').mkdir(parents=True)
        _, _, output = self.first_screen('q\n')
        self.assertIn('ツールの記録がなく、prefixがあるゲーム（1本）', output)
        self.assertEqual(output.count('recovery.sh の7でprefixを消して'), 1)
        self.assertNotIn('名前を変えて', output)

    def test_payload_missing_offers_no_run(self):
        archive = next(self.f.fixture.source.root.glob('DroidDeck-Proton-*.tar.gz'))
        archive.rename(archive.with_suffix('.moved'))
        status, _, output = self.first_screen('1\n')
        self.assertEqual(status, 1)
        self.assertIn('配布物を照合できません', output)
        self.assertNotIn('この内容で実行しますか', output)
        self.assertNotIn('することはありません', output)
        self.assertIn('照合できなかったため、何も変更していません。', output)

    def test_interrupted_run_is_shown(self):
        with PrivateStore(self.f.store_root, create=True) as store, store.locked('e' * 64):
            store.write_record(batch.RUNS, 'batch-' + '0' * 32 + '.json',
                               {'schema_version': 1, 'kind': 'batch-run', 'tool_version': '0.31.0',
                                'run_id': 'batch-' + '0' * 32, 'created_ns': 1, 'status': 'running',
                                'games': [{'app_id': '42', 'step': 'new', 'started_ns': 1, 'outcome': 'running'}]})
        _, _, output = self.first_screen('q\n')
        self.assertIn('前回のまとめての実行が途中で終わっています', output)
        self.assertIn('ID 42: 書き込み前に中止', output)  # Started, but nothing with its IDs was written.

    def test_a_stop_after_writing_ends_the_run(self):
        self.forget_manifest()
        calls = []
        original = batch.build

        def twice(ctx):
            listing = original(ctx)
            new = next(item for item in listing['items'] if item['kind'] == 'new')
            listing['items'].append(dict(new))  # A following game (the same one) must not start.
            return listing

        def partial(ctx, item, journal):
            calls.append(item['kind'])
            return 'partial', {'report': {'status': 'stopped', 'reason': 'synthetic', 'stage': 'initialize'}}
        with unittest.mock.patch.object(batch, 'build', side_effect=twice), \
                unittest.mock.patch.object(batch, '_run_one_pass', side_effect=partial), \
                unittest.mock.patch.object(batch, '_save_manifest', side_effect=batch._save_manifest) as saved:
            _, report, output = self.first_screen('1\n')
        self.assertEqual(calls, ['new'])
        self.assertTrue(saved.called)
        self.assertEqual([item['outcome'] for item in report['items']], ['done', 'partial', 'not-started'])
        self.assertIn('一部適用・要確認', output)
        self.assertIn('「prefixの初期化」の途中かその後で止まりました', output)
        self.assertIn('再実行では続きから準備します', output)
        self.assertIn('このあとのゲームは実行していません', output)
        self.assertNotIn('backups/', output)

    def test_partial_text_by_stage_names_the_backup_only_when_it_exists(self):
        import types
        ctx = types.SimpleNamespace(management=self.f.store_root)
        binding = 'binding-' + 'a' * 32
        entry = {'outcome': 'partial', 'ids': {'binding': {'binding_id': binding}}}
        lines = '\n'.join(batch._partial_lines(ctx, {'kind': 'move'}, entry))
        self.assertIn('バックアップは作られていません', lines)
        self.assertIn('再実行では飛ばされます', lines)
        (self.f.store_root / 'backups' / binding).mkdir(parents=True)
        lines = '\n'.join(batch._partial_lines(ctx, {'kind': 'new'}, entry))
        self.assertIn('「設定（3つのファイル）の書き換え」', lines)
        self.assertIn(f'backups/{binding}', lines)
        lines = '\n'.join(batch._partial_lines(ctx, {'kind': 'new'}, {'ids': {'binding': {'binding_id': '../x'}}}))
        self.assertNotIn('backups/', lines)

    def test_target_items_changed_after_the_check_stop_under_the_lock(self):
        original = batch.build
        confirmed = {}

        def changed(ctx):
            listing = original(ctx)
            for item in listing['items']:
                if item['kind'] == 'new':
                    item['targets'] = dict(item['targets'], picked=not item['targets']['picked'])
                    confirmed['targets'] = item['targets']
            return listing
        with unittest.mock.patch.object(batch, 'build', side_effect=changed), \
                unittest.mock.patch.object(batch, '_targets_now', side_effect=lambda ctx, key: confirmed['targets']):
            _, report, output = self.first_screen('1\n')
        entry = next(item for item in report['items'] if item['kind'] == 'new')
        self.assertEqual(entry['outcome'], 'skipped', output)
        self.assertIn('confirmed-target-items-changed', json.dumps(entry['report']))
        self.assertFalse(self.game_compat.exists())

    def write_run(self, ids):
        with PrivateStore(self.f.store_root, create=True) as store, store.locked('e' * 64):
            name = 'batch-' + os.urandom(16).hex()
            store.write_record(batch.RUNS, name + '.json',
                               {'schema_version': 1, 'kind': 'batch-run', 'tool_version': '0.31.0', 'run_id': name,
                                'created_ns': 1, 'status': 'running',
                                'games': [{'app_id': '42', 'step': 'new', 'started_ns': 1, 'outcome': 'running',
                                           'ids': ids}]})
            return name

    def test_interrupted_runs_are_reconciled_from_their_ids_and_closed_by_the_next_run(self):
        self.first_screen('1\n')
        with PrivateStore(self.f.store_root) as store:
            trial = store.inventory()['game_prefixes'][0]['trial_id']
            items, _ = update.history(store, '42')
        binding = items[-1]['binding_id']
        self.write_run({'initialize': {'trial_id': trial}, 'binding': {'binding_id': binding}})
        self.write_run({'initialize': {'trial_id': trial}, 'softdenchi-silent': {'install_id': 'depinstall-' + 'f' * 32}})
        self.write_run({'softdenchi-silent': {'install_id': 'depinstall-' + 'f' * 32}})
        _, _, output = self.first_screen('q\n')
        self.assertEqual(output.count('前回のまとめての実行が途中で終わっています'), 3)
        self.assertIn('ID 42: 完了', output)
        self.assertIn('ID 42: 一部適用・要確認', output)
        self.assertIn('ID 42: 書き込み前に中止', output)
        self.forget_manifest()
        self.first_screen('1\n')  # A new run marks them reviewed.
        _, _, output = self.first_screen('q\n')
        self.assertNotIn('前回のまとめての実行が途中で終わっています', output)

    def test_artifacts_without_records_count_and_a_note_alone_does_not(self):
        install = 'depinstall-' + 'b' * 32
        binding = 'binding-' + 'c' * 32
        self.write_run({'softdenchi-silent': {'install_id': install}})
        self.write_run({'binding': {'binding_id': binding}})
        _, _, output = self.first_screen('q\n')
        self.assertEqual(output.count('ID 42: 書き込み前に中止'), 2, output)
        for name in list(self.f.store_root.joinpath(batch.RUNS).iterdir()):
            name.unlink()
        (self.home / '.local/share/droiddeck-preparation-work/42/inputs' / install).mkdir(parents=True)
        (self.f.store_root / 'backups' / binding).mkdir(parents=True)
        self.write_run({'softdenchi-silent': {'install_id': install}})
        self.write_run({'binding': {'binding_id': binding}})
        _, _, output = self.first_screen('q\n')
        self.assertEqual(output.count('ID 42: 一部適用・要確認'), 2, output)

    def test_unfinished_binding_with_every_file_written_is_final_check_only(self):
        self.first_screen('1\n')
        with PrivateStore(self.f.store_root) as store:
            items, _ = update.history(store, '42')
        binding = items[-1]['binding_id']
        with PrivateStore(self.f.store_root) as store, store.locked('e' * 64):
            record, digest = store.read_record('bindings', binding + '.json')
            store.write_record('bindings', binding + '.json', dict(record, status='binding-running'), digest)
        self.write_run({'binding': {'binding_id': binding}})
        _, _, output = self.first_screen('q\n')
        self.assertIn('ID 42: 一部適用・要確認（設定はすべて書き換え済みで、最後の確認だけが済んでいません', output)

    def test_final_check_only_holds_when_another_game_changed_the_shared_files(self):
        self.first_screen('1\n')
        with PrivateStore(self.f.store_root) as store:
            items, _ = update.history(store, '42')
        binding = items[-1]['binding_id']
        with PrivateStore(self.f.store_root) as store, store.locked('e' * 64):
            record, digest = store.read_record('bindings', binding + '.json')
            store.write_record('bindings', binding + '.json', dict(record, status='binding-running'), digest)
        games = json.loads(self.games_config.read_text())
        games['games']['99'] = dict(games['games']['42'])  # Another game's entry: the whole-file hash no longer matches.
        self.games_config.write_text(json.dumps(games, indent=2) + '\n')
        self.write_run({'binding': {'binding_id': binding}})
        _, _, output = self.first_screen('q\n')
        self.assertIn('ID 42: 一部適用・要確認（設定はすべて書き換え済みで、最後の確認だけが済んでいません', output)

    def test_result_keeps_each_game_report_and_ids(self):
        _, report, _ = self.first_screen('1\n')
        entry = next(item for item in report['items'] if item['kind'] == 'new')
        self.assertEqual(entry['report']['status'], 'ready-to-launch')
        self.assertIn('binding_id', entry['ids']['binding'])
        self.assertIn('groups', report)

    def test_plan_mode_writes_nothing_and_a_run_with_other_fixed_values_stops(self):
        ctx = batch.Context(self.f.fixture.source.root, self.f.fixture.options['renderer'], self.config,
                            input_stream=None, output_stream=None, environment=self.environment, steam=self.f.steam,
                            settings=self.f.settings, home=self.home, runtime_root=self.f.root)
        profile = self.config['game_preparation']['profiles'][0]['profile_id']
        before = self.protected()
        _, plan, _, _ = self.run_menu('', lambda text: (0, ctx.one_pass(select=('42', profile), mode='plan')[1], ''))
        self.assertIn('fixed', plan, plan)
        self.assertEqual(before, self.protected())
        self.assertFalse(self.game_compat.exists())
        expected = dict(plan, fixed={**plan['fixed'], 'dlls': 'changed'})
        _, report, _, _ = self.run_menu('', lambda text: (0, ctx.one_pass(select=('42', profile), mode='run',
                                                                          expected=expected)[1], ''))
        self.assertEqual((report['stage'], report['reason']), ('batch-confirmation', 'confirmed-values-changed:dlls'))
        self.assertFalse(self.game_compat.exists())
        expected = dict(plan, user_sid='S-1-5-21-1-2-3-1000')  # The SID changed after the screen.
        _, report, _, _ = self.run_menu('', lambda text: (0, ctx.one_pass(select=('42', profile), mode='run',
                                                                          expected=expected)[1], ''))
        self.assertEqual((report['stage'], report['reason']),
                         ('batch-confirmation', 'confirmed-values-changed:user_sid'))
        self.assertFalse(self.game_compat.exists())

    def test_a_resumed_record_with_a_user_sid_shows_it(self):
        import functools

        import preparation_game_prefix
        from preparation_user_sid import current_sid
        sid = current_sid(self.environment)[0]
        with unittest.mock.patch.object(preparation_game_prefix, 'GamePrefixSession',
                                        functools.partial(preparation_game_prefix.GamePrefixSession, user_sid=sid)):
            self.initialize()
        _, _, output = self.first_screen('q\n')
        self.assertIn('の準備を続きから進める（', output)
        self.assertIn('     利用者のSID（prefixに固定する値）: ' + sid + '\n', output)

    def test_a_record_whose_sid_is_no_longer_the_current_one_is_not_listed_to_resume(self):
        import functools

        import preparation_game_prefix
        with unittest.mock.patch.object(preparation_game_prefix, 'GamePrefixSession',
                                        functools.partial(preparation_game_prefix.GamePrefixSession,
                                                          user_sid='S-1-5-21-1-2-3-1000')):
            self.initialize()
        _, _, output = self.first_screen('q\n')
        self.assertNotIn('続きから進める', output)
        self.assertIn('user-sid-changed', output.split('しないこと', 1)[1])  # Already on the list, not at the run.

    def without_proot(self):
        self.environment = dict(self.environment, DDNATV_ROOT='/nonexistent-native-root')

    def test_without_proot_or_as_user_id_0_a_new_game_is_listed_as_not_done(self):
        # prepare.sh is not refused as a whole (design: app update 8): new games only.
        before = self.protected()
        import preparation_common
        for text, root in (('proot なしで動いているため、利用者のSIDを計算できず、準備を進めません', False),
                           ('利用者番号が0（root）のため、利用者のSIDを計算できず、準備を進めません', True)):
            environment = self.environment
            if not root:
                self.without_proot()
            with unittest.mock.patch.object(preparation_common, 'root_user', return_value=root):
                status, report, output = self.first_screen('1\n')
            self.environment = environment
            self.assertEqual((status, report), (0, None), output)
            self.assertIn('[ID 42]: ' + text, output.split('しないこと', 1)[1])
            self.assertNotIn('を新しく準備する', output)
        self.assertEqual(before, self.protected())
        self.assertFalse(self.game_compat.exists())

    def test_without_proot_a_resume_is_listed_as_not_done(self):
        # 1.4.3 (user, 2026-12-10): without proot prepare.sh places and moves only. A resume is listed
        # under "not done" even with the value in the prefix and a Proton that reads it.
        import functools

        import preparation_game_prefix
        import preparation_user_sid as user_sid
        sid = user_sid.current_sid(self.environment)[0]
        with unittest.mock.patch.object(preparation_game_prefix, 'GamePrefixSession',
                                        functools.partial(preparation_game_prefix.GamePrefixSession, user_sid=sid)):
            self.initialize()
        user_sid.write_value(self.game_compat / 'pfx', sid)
        self.without_proot()
        before = self.protected()
        with unittest.mock.patch.object(user_sid, 'proton_reads_value', return_value=True):
            status, report, output, spawned = self.run_menu('y\n', self.menu)
        self.assertNotIn('続きから進める', output)
        self.assertIn('[ID 42]: ' + batch.SKIP_TEXT['resume-without-proot'], output.split('しないこと', 1)[1])
        self.assertEqual((status, report, spawned), (0, None, []), output)
        self.assertEqual(before, self.protected())

    def resume_without_proot_as_in_1_4_1(self):
        """What 1.4.1 did without proot (a resume with the value and a Proton that reads it), kept in the
        code for a later version: the tests below lift 1.4.3's stop to check it."""
        self.without_proot()
        self.enterContext(unittest.mock.patch.object(batch, 'RESUME_WITHOUT_PROOT', True))

    def test_without_proot_a_resume_needs_the_value_and_a_proton_that_reads_it(self):
        import functools

        import preparation_game_prefix
        import preparation_user_sid as user_sid
        sid = user_sid.current_sid(self.environment)[0]
        with unittest.mock.patch.object(preparation_game_prefix, 'GamePrefixSession',
                                        functools.partial(preparation_game_prefix.GamePrefixSession, user_sid=sid)):
            self.initialize()
        user_sid.write_value(self.game_compat / 'pfx', sid)
        self.resume_without_proot_as_in_1_4_1()
        before = self.protected()
        _, _, output = self.first_screen('q\n')
        self.assertNotIn('続きから進める', output)  # It would start Wine with a Proton that ignores the value.
        self.assertIn(user_sid.BLOCKER_TEXT['proton-ignores-user-sid'], output.split('しないこと', 1)[1])
        with unittest.mock.patch.object(user_sid, 'proton_reads_value', return_value=True):
            (self.game_compat / 'pfx' / user_sid.SID_FILE).unlink()
            _, _, output = self.first_screen('q\n')
            self.assertIn('proot なしで動いているため、利用者のSIDを計算できず', output.split('しないこと', 1)[1])
            self.assertEqual(before, self.protected())
            user_sid.write_value(self.game_compat / 'pfx', sid)
            _, report, output = self.first_screen('1\n')
        self.assertEqual([(item['kind'], item['outcome']) for item in report['items']], [('resume', 'done')], output)

    def test_without_proot_a_record_without_a_sid_resumes_only_with_the_value(self):
        # A 1.3.0 record: only the new condition (not the record's SID) stops it.
        import preparation_user_sid as user_sid
        sid = user_sid.current_sid(self.environment)[0]
        self.initialize()
        self.resume_without_proot_as_in_1_4_1()
        with unittest.mock.patch.object(user_sid, 'proton_reads_value', return_value=True):
            _, _, output = self.first_screen('q\n')
            self.assertNotIn('続きから進める', output)
            self.assertIn('user-sid-missing', output.split('しないこと', 1)[1])
            user_sid.write_value(self.game_compat / 'pfx', sid)
            _, report, output = self.first_screen('1\n')
        self.assertEqual([(item['kind'], item['outcome']) for item in report['items']], [('resume', 'done')], output)

    def test_as_user_id_0_under_proot_a_resume_is_listed_as_not_done(self):
        import preparation_common
        import preparation_user_sid as user_sid
        sid = user_sid.current_sid(self.environment)[0]
        self.initialize()
        user_sid.write_value(self.game_compat / 'pfx', sid)  # Even with the value: Wine would run as user 0.
        before = self.protected()
        with unittest.mock.patch.object(preparation_common, 'root_user', return_value=True), \
                unittest.mock.patch.object(user_sid, 'proton_reads_value', return_value=True):
            status, report, output, spawned = self.run_menu('y\n', self.menu)
        self.assertNotIn('続きから進める', output)
        self.assertIn('[ID 42]: 利用者番号が0（root）のため', output.split('しないこと', 1)[1])
        self.assertEqual((status, report, spawned), (0, None, []), output)
        self.assertEqual(before, self.protected())

    def test_without_proot_a_value_gone_after_the_list_stops_the_resume_before_wine(self):
        import preparation_user_sid as user_sid
        sid = user_sid.current_sid(self.environment)[0]
        self.initialize()
        user_sid.write_value(self.game_compat / 'pfx', sid)
        self.resume_without_proot_as_in_1_4_1()
        original = batch.build

        def listed(ctx):
            listing = original(ctx)
            (self.game_compat / 'pfx' / user_sid.SID_FILE).unlink()
            return listing
        with unittest.mock.patch.object(user_sid, 'proton_reads_value', return_value=True), \
                unittest.mock.patch.object(batch, 'build', side_effect=listed):
            _, report, output, spawned = self.run_menu('y\n', self.menu)
        entry = next(item for item in report['items'] if item['kind'] == 'resume')
        self.assertEqual((entry['outcome'], entry.get('reason')), ('skipped', 'user-sid-missing'), output)
        self.assertEqual(spawned, [])

    def test_an_initialized_game_is_resumed_by_the_batch(self):
        self.initialize()
        _, _, output = self.first_screen('q\n')
        self.assertIn('[ID 42]', output)
        self.assertNotIn('[ID 42] を新しく準備する', output)
        self.assertIn('の準備を続きから進める（', output)  # What it will do, as in the status check.
        self.assertNotIn('利用者のSID', output)  # A record without a SID (1.3.0): no value is written.
        self.assertIn('準備用Protonに割り当てる', output)
        _, report, output = self.first_screen('1\n')
        outcomes = {item['kind']: item['outcome'] for item in report['items']}
        self.assertEqual(outcomes.get('resume'), 'done', output)

    def test_a_run_records_every_listed_game_before_the_first_step(self):
        self.forget_manifest()
        with unittest.mock.patch.object(batch, '_save_manifest', side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.first_screen('1\n')
        with PrivateStore(self.f.store_root) as store:
            records = [store.read_record(batch.RUNS, path.name)[0] for path in (self.f.store_root / batch.RUNS).glob('batch-*.json')]
        games = {(item['app_id'], item['step']): item['outcome'] for item in records[0]['games']}
        self.assertEqual(games, {('-', 'save-manifest'): 'running', ('42', 'new'): 'not-started'})

    def test_a_lock_held_elsewhere_stops_menu_1_before_any_write_and_ends_the_run(self):
        from preparation_store import PrivateStore as Store
        original = Store.locked

        def locked(store, key):
            if key == hashlib.sha256(str(self.game_compat).encode()).hexdigest():
                raise batch.Invalid('preparation already locked')
            return original(store, key)
        with unittest.mock.patch.object(Store, 'locked', locked):
            _, report, output = self.first_screen('1\n')
        entry = next(item for item in report['items'] if item['kind'] == 'new')
        self.assertEqual(entry['outcome'], 'skipped', output)  # Not "partially applied": nothing was written.
        self.assertTrue(entry['run_stopped'])
        self.assertFalse(self.game_compat.exists())

    def test_an_interrupted_run_lists_the_games_it_never_reached(self):
        journal = batch.Journal(self.batch_context())
        journal.listed([{'kind': 'save-manifest'}, {'kind': 'new', 'app_id': '42'}, {'kind': 'new', 'app_id': '43'}])
        journal.save()
        journal.step('42', 'new', 'running')
        with PrivateStore(self.f.store_root) as store:
            record, _ = store.read_record(batch.RUNS, journal.run_id + '.json')
            outcomes = batch.reconcile(store, record)
        self.assertEqual(outcomes, {'-': 'not-started', '42': 'skipped', '43': 'not-started'})

    def test_each_dll_keeps_its_own_id_in_the_progress_record(self):
        journal = batch.Journal(self.batch_context())
        journal.listed([{'kind': 'resume', 'app_id': '42'}])
        journal.save()
        with PrivateStore(self.f.store_root) as store, store.locked('a' * 64):
            journal.ids(store, '42', 'prefix-dll:first', {'record_id': 'prefixdll-' + '1' * 32})
            journal.ids(store, '42', 'prefix-dll:second', {'record_id': 'prefixdll-' + '2' * 32})
        ids = journal.record['games'][0]['ids']
        self.assertEqual(sorted(value['record_id'] for value in ids.values()),
                         ['prefixdll-' + '1' * 32, 'prefixdll-' + '2' * 32])
        lines = batch._partial_lines(self.batch_context(), {'kind': 'resume'}, {'ids': ids})
        self.assertIn('「prefixのDLLの用意」の途中かその後で止まりました。', lines)

    def test_a_run_stops_when_the_diagnostic_option_changed_after_the_list(self):
        ctx = self.batch_context()
        profile = self.config['game_preparation']['profiles'][0]['profile_id']
        _, plan, _, _ = self.run_menu('', lambda text: (0, ctx.one_pass(select=('42', profile), mode='plan')[1], ''))
        self.config['diagnostics'] = {'installer_log': True}
        _, report, _, _ = self.run_menu('', lambda text: (0, ctx.one_pass(select=('42', profile), mode='run',
                                                                          expected=plan)[1], ''))
        self.assertEqual(plan['fixed']['asset']['mode'], 'silent', plan['fixed']['asset'])
        self.assertEqual((report.get('stage'), report.get('reason')), ('batch-confirmation', 'confirmed-values-changed:installer_log'),
                         report)
        self.assertFalse(self.game_compat.exists())

    def test_a_run_of_another_kind_than_confirmed_stops(self):
        ctx = self.batch_context()
        profile = self.config['game_preparation']['profiles'][0]['profile_id']
        _, plan, _, _ = self.run_menu('', lambda text: (0, ctx.one_pass(select=('42', profile), mode='plan')[1], ''))
        expected = dict(plan, label='続きから')
        _, report, _, _ = self.run_menu('', lambda text: (0, ctx.one_pass(select=('42', profile), mode='run',
                                                                          expected=expected)[1], ''))
        self.assertEqual((report['stage'], report['reason']), ('batch-confirmation', 'confirmed-values-changed:kind'))
        self.assertFalse(self.game_compat.exists())

    def test_a_stop_while_the_details_are_swapped_out_is_still_shown(self):
        import io

        import preparation_one_pass as one_pass
        self.initialize()
        ctx = self.batch_context()
        _, plan, _, _ = self.run_menu('', lambda text: (0, ctx.one_pass(select=('42', None), mode='plan')[1], ''))
        shown = io.StringIO()
        with unittest.mock.patch.object(one_pass, 'action_text', side_effect=ValueError('display failed')):
            _, report, _, _ = self.run_menu('', lambda text: (0, ctx.one_pass(select=('42', None), mode='run',
                                                                              expected=plan, output=shown)[1], ''))
        self.assertEqual(report['status'], 'stopped')
        self.assertIn('検査停止', shown.getvalue())

    def test_a_failed_slot_data_save_is_reported_and_the_run_goes_on(self):
        self.forget_manifest()
        with unittest.mock.patch.object(batch, '_save_manifest_locked', side_effect=OSError(28, 'no space')):
            _, report, output = self.first_screen('1\n')
        entries = {item['kind']: item for item in report['items']}
        self.assertEqual((entries['save-manifest']['outcome'], entries['save-manifest']['reason']),
                         ('skipped', 'manifest-save-failed'))
        self.assertEqual(entries['save-manifest']['error']['error_class'], 'OSError')
        self.assertEqual(entries['new']['outcome'], 'done', output)
        self.assertIn('戻す先には使えません', output)

    def test_slot_data_of_other_contents_is_listed_under_not_done(self):
        path = self.f.store_root / manifest.DIRECTORY / manifest.record_name(update.bundle_directory(self.config))
        path.write_bytes(path.read_bytes().replace(b'"version_value":"', b'"version_value":"changed '))
        _, _, output = self.first_screen('q\n')
        self.assertIn('このProtonの照合情報の保存: ' + batch.MANIFEST_SKIP_TEXT['mismatch'], output)
        self.assertNotIn('このProtonの照合情報を保存する', output)

    def test_the_list_reads_the_payload_once(self):
        import preparation_installation as installation
        import preparation_recheck as recheck
        calls = []

        def counting(real):
            def read(*args, **kwargs):
                calls.append(1)
                return real(*args, **kwargs)
            return read
        with unittest.mock.patch.object(recheck, 'inspect_archive_from_folder',
                                        side_effect=counting(recheck.inspect_archive_from_folder)), \
                unittest.mock.patch.object(installation, 'inspect_archive_from_folder',
                                           side_effect=counting(installation.inspect_archive_from_folder)):
            _, _, output = self.first_screen('q\n')
        self.assertIn('[ID 42] を新しく準備する', output)
        self.assertEqual(len(calls), 1)

    def batch_context(self):
        return batch.Context(self.f.fixture.source.root, self.f.fixture.options['renderer'], self.config,
                             input_stream=None, output_stream=None, environment=self.environment, steam=self.f.steam,
                             settings=self.f.settings, home=self.home, runtime_root=self.f.root)

    def test_the_journal_holds_each_id_before_its_record_is_written(self):
        order = []
        ids = batch.Journal.ids
        write = PrivateStore.write_record

        def noted(journal, store, app_id, step, values):
            order.extend(('journal', value) for value in values.values())
            return ids(journal, store, app_id, step, values)

        def written(store, directory, name, *args, **kwargs):
            if directory in batch.ID_RECORDS.values():
                order.append(('record', name.removesuffix('.json')))
            return write(store, directory, name, *args, **kwargs)
        with unittest.mock.patch.object(batch.Journal, 'ids', autospec=True, side_effect=noted), \
                unittest.mock.patch.object(PrivateStore, 'write_record', autospec=True, side_effect=written):
            _, report, output = self.first_screen('1\n')
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('new'), 'done', output)
        journaled = [value for kind, value in order if kind == 'journal']
        self.assertGreaterEqual(len(journaled), 3, order)  # initialize, softdenchi-silent, binding
        for value in journaled:
            self.assertLess(order.index(('journal', value)), order.index(('record', value)), order)

    def test_changed_target_items_skip_the_game(self):
        original = batch.build

        def changed(ctx):
            listing = original(ctx)
            for item in listing['items']:
                if item['kind'] == 'new':
                    item['targets'] = dict(item['targets'], picked=not item['targets']['picked'])
            return listing
        with unittest.mock.patch.object(batch, 'build', side_effect=changed):
            _, report, output = self.first_screen('1\n')
        entry = next(item for item in report['items'] if item['kind'] == 'new')
        self.assertEqual((entry['outcome'], entry['reason']), ('skipped', 'confirmed-target-items-changed'), output)
        self.assertFalse(self.game_compat.exists())

    def test_one_shared_result_is_rewritten_after_each_step(self):
        before = set(self.f.fixture.source.root.glob('plan-*.json'))
        _, report, _ = self.first_screen('1\n')
        after = set(self.f.fixture.source.root.glob('plan-*.json')) - before
        self.assertEqual(len(after), 1, after)
        self.assertEqual(json.loads(next(iter(after)).read_text())['run_id'], report['run_id'])

    def test_a_stop_before_binding_continues_on_the_next_run(self):
        import types
        ctx = types.SimpleNamespace(management=self.f.store_root)
        entry = {'outcome': 'partial', 'ids': {'initialize': {'trial_id': 'gprefix-' + 'a' * 32}},
                 'report': {'stage': 'binding', 'reason': 'binding-blocked:process:target-process-view-not-clear'}}
        lines = '\n'.join(batch._partial_lines(ctx, {'kind': 'new'}, entry))
        self.assertIn('「設定（3つのファイル）の書き換え」の前で止まりました', lines)
        self.assertIn('再実行では続きから準備します', lines)
        self.assertNotIn('再実行では飛ばされます', lines)
        self.assertNotIn('バックアップは作られていません', lines)
        # A move stopped at binding keeps the earlier text.
        lines = '\n'.join(batch._partial_lines(ctx, {'kind': 'move'}, {**entry, 'ids': {}}))
        self.assertIn('再実行では飛ばされます', lines)
        # A plan changed right before the write (the game started in between) is a stop before binding too.
        changed = {**entry, 'report': {'stage': 'binding', 'reason': 'game binding plan changed'}}
        lines = '\n'.join(batch._partial_lines(ctx, {'kind': 'new'}, changed))
        self.assertIn('再実行では続きから準備します', lines)
        self.assertNotIn('再実行では飛ばされます', lines)
        # A binding history that needs a look keeps the earlier text.
        for reason in batch.BINDING_HISTORY_STOPS:
            stopped = {**entry, 'report': {'stage': 'binding', 'reason': reason}}
            lines = '\n'.join(batch._partial_lines(ctx, {'kind': 'new'}, stopped))
            self.assertIn('再実行では飛ばされます', lines)

    def test_the_default_profile_chooses_among_profiles_without_a_hash(self):
        profiles = self.config['game_preparation']['profiles']
        profiles.append(dict(profiles[0], profile_id='no-dependencies', title='Without dependencies', dependencies=[]))
        _, _, output = self.first_screen('q\n')
        self.assertIn('自動で選べる作品プロファイルがありません', output)
        self.config['game_preparation']['default_profile'] = 'no-dependencies'
        _, _, output = self.first_screen('q\n')
        self.assertIn('[ID 42] を新しく準備する（Without dependencies）', output)
        self.assertNotIn('ソフト電池の認証', output)
        self.assertNotIn('使用許諾', output)
        status, report, output = self.first_screen('1\n')
        self.assertEqual(status, 2, output)
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('new'), 'done', output)
        self.assertNotIn('ソフト電池の認証', output)

    def test_a_batch_stopped_before_binding_resumes_the_game_next_time(self):
        import preparation_one_pass as one_pass
        profiles = self.config['game_preparation']['profiles']
        profiles[0]['dependencies'] = []
        original = one_pass.plan_game_binding

        def running(**arguments):
            with unittest.mock.patch('preparation_processes.ProcessStopCheck.check', return_value={'clear_in_view': False}):
                return original(**arguments)
        with unittest.mock.patch.object(one_pass, 'plan_game_binding', side_effect=running):
            _, report, output = self.first_screen('1\n')
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('new'), 'partial', output)
        self.assertIn('の前で止まりました（設定は書き換えていません）', output)
        self.assertIn('再実行では続きから準備します', output)
        self.assertNotIn('再実行では飛ばされます', output)
        _, _, output = self.first_screen('q\n')
        self.assertIn('[ID 42] の準備を続きから進める', output)
        _, report, output = self.first_screen('1\n')
        self.assertEqual({item['kind']: item['outcome'] for item in report['items']}.get('resume'), 'done', output)

    def test_a_matching_pinned_profile_is_mentioned(self):
        import hashlib
        exe = next(Path(game['exe']) for key, game in
                   ONE['GAME']['DEP']['TRIAL']['BASE']['selection'].registration_catalog(self.environment)[2].items()
                   if key == '42')
        pinned = dict(self.config['game_preparation']['profiles'][0], profile_id='pinned-game', title='Pinned game',
                      exe_sha256=hashlib.sha256(exe.read_bytes()).hexdigest())
        self.config['game_preparation']['profiles'].append(pinned)
        _, _, output = self.first_screen('q\n')
        self.assertIn('このゲームはPinned gameのプロファイルとも一致します', output)


@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class MoveBatchTests(BatchFixture, UPDATE['MoveFixture'], ONE['OnePassTests']):
    """A game on an older slot this bundle replaces is moved by the batch run."""

    def test_move_is_listed_and_run(self):
        _, _, output = self.first_screen('q\n')
        self.assertIn('へ移す（今: ' + self.old, output)
        from preparation_user_sid import SID_CHANGE_TEXT
        self.assertNotIn(SID_CHANGE_TEXT, output)
        with unittest.mock.patch('preparation_user_sid.sid_changes', return_value=True):
            _, _, changed = self.first_screen('q\n')
        self.assertIn('     ' + SID_CHANGE_TEXT, changed)  # The game would run with another SID (design 7).
        _, report, output = self.first_screen('1\n')
        outcomes = {item['kind']: item['outcome'] for item in report['items']}
        self.assertEqual(outcomes.get('move'), 'done', output)
        self.assertEqual(self.selection()['kind'], 'bound')
        self.assertIn('最初の起動が長くなることがあります', output)

    def test_without_proot_a_move_needs_a_proton_that_reads_the_value(self):
        import preparation_user_sid as user_sid
        self.environment = dict(self.environment, DDNATV_ROOT='/nonexistent-native-root')
        _, _, output = self.first_screen('q\n')
        self.assertIn('移すと途中で止まる状態です（proton-ignores-user-sid）。' + user_sid.BLOCKER_TEXT['proton-ignores-user-sid'],
                      output.split('しないこと', 1)[1])
        with unittest.mock.patch.object(user_sid, 'proton_reads_value', return_value=True):
            _, report, output = self.first_screen('1\n')
        self.assertEqual([(item['kind'], item['outcome']) for item in report['items']], [('move', 'done')], output)
        self.assertEqual(self.selection()['kind'], 'bound')

    def test_without_proot_the_slot_records_are_written_only_with_a_move(self):
        # Codex review of 1.4.3, high 2 (user 2026-12-11): placing saves them itself; alone they wait.
        import preparation_user_sid as user_sid
        self.forget_manifest()
        self.environment = dict(self.environment, DDNATV_ROOT='/nonexistent-native-root')
        before = self.protected()
        status, report, output = self.first_screen('1\n')  # The move stops on the SID: nothing to run.
        self.assertEqual((status, report), (0, None), output)
        self.assertNotIn('このProtonの照合情報を保存する', output)
        self.assertIn('このProtonの照合情報の保存: proot なしでは、この版は移すゲームがあるときだけ一緒に行います',
                      output.split('しないこと', 1)[1])
        self.assertEqual(before, self.protected())
        self.assertEqual(self.manifest_state(), 'missing')
        with unittest.mock.patch.object(user_sid, 'proton_reads_value', return_value=True):
            _, report, output = self.first_screen('1\n')
        self.assertEqual([(item['kind'], item['outcome']) for item in report['items']],
                         [('move', 'done'), ('save-manifest', 'done')], output)  # After the move.
        self.assertEqual(self.manifest_state(), 'same')

    def test_without_proot_a_move_skipped_at_the_run_writes_no_slot_record(self):
        # Codex review of 1.4.3, 2nd high 1: the move was confirmed, then its settings changed.
        import preparation_user_sid as user_sid
        self.forget_manifest()
        self.environment = dict(self.environment, DDNATV_ROOT='/nonexistent-native-root')
        with unittest.mock.patch.object(user_sid, 'proton_reads_value', return_value=True), \
                unittest.mock.patch.object(batch, '_targets_now', return_value=('changed',)):
            _, report, output = self.first_screen('1\n')
        self.assertEqual([(item['kind'], item['outcome'], item.get('reason')) for item in report['items']],
                         [('move', 'skipped', 'confirmed-target-items-changed'),
                          ('save-manifest', 'skipped', 'records-without-a-move')], output)
        self.assertEqual(self.manifest_state(), 'missing')

    def test_slot_not_replaced_by_this_bundle_is_not_moved(self):
        self.config['supersedes'] = []
        _, _, output = self.first_screen('1\n')
        self.assertIn('置き換える版ではありません（recovery.sh の2で移せます）', output)
        self.assertEqual(self.selection()['kind'], 'move')

    def test_status_shows_the_move_decision(self):
        _, report, output = self.first_screen('2\n')
        self.assertIn('からこのバンドルの準備用Protonへ移します', output)
        entry = next(item for item in report['games'] if item['app_id'] == '42')
        self.assertEqual(entry['next']['next'], 'move')
        self.config['supersedes'] = []
        _, report, output = self.first_screen('2\n')
        self.assertIn('置き換える版ではありません', output)

    def test_a_move_the_run_would_stop_is_listed_under_not_done_and_in_the_status(self):
        with unittest.mock.patch.object(update, 'proton_prefix_version', return_value='2.0-1'):
            _, _, output = self.first_screen('q\n')
            self.assertIn('移すと途中で止まる状態です（prefix-version-differs）', output)
            self.assertNotIn('へ移す（今: ', output)
            self.assertNotIn('1. すべて実行する', output)
            _, report, output = self.first_screen('2\n')
        entry = next(item for item in report['games'] if item['app_id'] == '42')
        self.assertEqual((entry['next']['next'], entry['next']['blockers']), ('move-blocked', ['prefix-version-differs']))
        self.assertIn('依存: ', output)
        self.assertIn('移すと途中で止まる状態です', output)
        self.assertEqual(self.selection()['kind'], 'move')

    def test_status_shows_the_dependencies_of_a_move(self):
        _, report, output = self.first_screen('2\n')
        entry = next(item for item in report['games'] if item['app_id'] == '42')
        self.assertTrue(entry['dependencies'], output)
        # The process checks of the move plan are kept (Codex review of 1.4.2, low 6).
        self.assertIn('move', {item['check'] for item in entry['process_observations']})

    def test_align_is_listed_and_run_keeping_the_screen_choice(self):
        games = json.loads(self.games_config.read_text())
        games['games']['42'] = {'valve': False, 'dir': self.bundle, 'name': update.tool_id_of(self.bundle)}
        self.games_config.write_text(json.dumps(games, indent=2) + '\n')
        before = self.games_config.read_bytes()
        _, report, output = self.first_screen('1\n')
        outcomes = {item['kind']: item['outcome'] for item in report['items']}
        self.assertEqual(outcomes.get('align'), 'done', output)
        self.assertEqual(before, self.games_config.read_bytes())
        self.assertEqual(self.selection()['kind'], 'bound')

    def test_a_lock_held_elsewhere_ends_the_run(self):
        # A real lock held by another run also blocks the progress record, so the run stops before any game;
        # this is the race where only the game's lock is taken in between.
        original, game = PrivateStore.locked, self.lock()

        def locked(store, key):
            if key == game:
                raise batch.Invalid('preparation already locked')
            return original(store, key)
        with unittest.mock.patch.object(PrivateStore, 'locked', locked):
            _, report, output = self.first_screen('1\n')
        entry = next(item for item in report['items'] if item['kind'] == 'move')
        self.assertEqual(entry['outcome'], 'skipped', output)
        self.assertTrue(entry['run_stopped'])
        self.assertIn('このゲームによらない理由で止まった', output)
        self.assertEqual(self.selection()['kind'], 'move')

    def test_the_droiddeck_settings_lock_held_elsewhere_ends_the_run(self):
        import preparation_binding as binding

        def locked(settings):
            raise batch.Invalid('DroidDeck settings are locked')
        with unittest.mock.patch.object(binding, 'droiddeck_lock', side_effect=locked):
            _, report, output = self.first_screen('1\n')
        entry = next(item for item in report['items'] if item['kind'] == 'move')
        self.assertEqual(entry['outcome'], 'skipped', output)
        self.assertTrue(entry['run_stopped'])
        self.assertEqual(self.selection()['kind'], 'move')

    def test_games_on_preparation_slots_are_preferred_for_confirmation(self):
        self.assertIn('42', batch._assigned_to_slots(batch.Context(
            self.f.fixture.source.root, self.f.fixture.options['renderer'], self.config, input_stream=None,
            output_stream=None, environment=self.environment, steam=self.f.steam, settings=self.f.settings,
            home=self.home, runtime_root=self.f.root)))

    def test_recovery_offers_moving_one_game_and_reverting(self):
        _, _, output = self.first_screen('3\nq\n')
        self.assertIn('2. ゲームを1本だけ新しいProtonへ移す', output)
        self.assertIn('3. 前のProtonへ戻す', output)
        self.assertNotIn('詳細メニュー', output)
        _, report, output = self.first_screen('3\n5\n1\n1\n')
        self.assertTrue(report['binding_written'], output)


@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class PlacementBatchTests(BatchFixture, ONE['OnePassTests']):
    """Without the bundle slot, only the placement is listed; the rest is listed again after it."""

    def test_place_then_list_again_and_confirm_again(self):
        slot = self.f.steam / 'compatibilitytools.d' / update.bundle_directory(self.config)
        shutil.rmtree(slot)
        _, _, output = self.first_screen('q\n')
        self.assertIn('新しいProtonを準備用slotに置く', output)
        self.assertNotIn('[ID 42] を新しく準備する', output)
        _, report, output = self.first_screen('1\nq\n')
        self.assertTrue(slot.is_dir(), output)
        self.assertEqual(report['placement']['confirmation'], '42')
        self.assertIn('置く確認に使った登録: Example [ID 42]', output)
        self.assertIn('[ID 42] を新しく準備する', output.split('新しいProtonを置きました', 1)[1])
        self.assertIn('取り消しました（新しいProtonは置いたままです）', output)
        self.assertFalse(self.game_compat.exists())

    def test_without_proot_the_proton_is_placed_and_new_games_are_not_prepared(self):
        slot = self.f.steam / 'compatibilitytools.d' / update.bundle_directory(self.config)
        shutil.rmtree(slot)
        self.environment = dict(self.environment, DDNATV_ROOT='/nonexistent-native-root')
        _, report, output = self.first_screen('1\n')
        self.assertTrue(slot.is_dir(), output)  # Placing starts no Wine and needs no SID (design: app update 8).
        self.assertEqual(report['placement']['confirmation'], '42')
        self.assertIn('利用者のSIDを計算できず', output.split('新しいProtonを置きました', 1)[1])
        self.assertFalse(self.game_compat.exists())

    def test_a_stop_in_the_list_after_placement_is_saved_with_its_reason(self):
        slot = self.f.steam / 'compatibilitytools.d' / update.bundle_directory(self.config)
        shutil.rmtree(slot)
        real = batch.build
        calls = []

        def build(ctx):
            calls.append(1)
            listing = real(ctx)
            if len(calls) == 2:
                listing['global'].update(slot='unverified', error={'check': 'batch-payload-and-slot',
                                                                   'reason': 'runtime source/library/label changed since audit'})
                listing['global'].pop('runtime', None)
                listing['items'] = []
            return listing

        with unittest.mock.patch.object(batch, 'build', side_effect=build):
            status, report, output = self.first_screen('1\n')
        self.assertTrue(slot.is_dir(), output)
        self.assertEqual(status, 2)
        self.assertEqual((report['status'], report['stage'], report['reason']),
                         ('stopped-after-placement', 'batch-payload-and-slot', 'runtime source/library/label changed since audit'))
        self.assertIn('新しいProtonは置きました。そのあとの照合で止まったため', output)
        self.assertNotIn('何も変更して', output)
        self.assertFalse(self.game_compat.exists())

    def context(self):
        return batch.Context(self.f.fixture.source.root, self.f.fixture.options['renderer'], self.config,
                             input_stream=None, output_stream=None, environment=self.environment, steam=self.f.steam,
                             settings=self.f.settings, home=self.home, runtime_root=self.f.root)

    def test_a_candidate_that_cannot_confirm_is_skipped_and_the_next_one_used(self):
        import preparation_selection as selection
        import preparation_static_placement as placement
        slot = self.f.steam / 'compatibilitytools.d' / update.bundle_directory(self.config)
        shutil.rmtree(slot)
        catalog = selection.registration_catalog

        def with_extra(environment):
            source, document, games = catalog(environment)
            return source, document, {**games, '43': dict(games['42'], title='Missing')}
        candidates = placement._confirmation_candidates

        def plus(games, *args):
            selectable, excluded = candidates({key: value for key, value in games.items() if key != '43'}, *args)
            return ['43', *selectable], excluded
        with unittest.mock.patch.object(selection, 'registration_catalog', side_effect=with_extra), \
                unittest.mock.patch.object(placement, '_confirmation_candidates', side_effect=plus):
            # Preferred, but absent from the source.
            _, result, _, _ = self.run_menu('', lambda text: (0, batch.place_automatically(self.context(), ('43',)), ''))
        self.assertEqual(result['confirmation'], '42', result)
        self.assertEqual([item['app_id'] for item in result['skipped_candidates']], ['43'])
        self.assertTrue(slot.is_dir())

    def test_when_no_candidate_can_confirm_the_reasons_and_the_remedy_are_shown(self):
        import preparation_target as target
        slot = self.f.steam / 'compatibilitytools.d' / update.bundle_directory(self.config)
        shutil.rmtree(slot)
        with unittest.mock.patch.object(target, 'pin_registration', side_effect=batch.Invalid('registration EXE missing')):
            _, report, output = self.first_screen('1\n')
        self.assertEqual(report['status'], 'stopped')
        self.assertEqual([(item['app_id'], item['reason']) for item in report['skipped_candidates']],
                         [('42', 'registration EXE missing')])
        self.assertIn('使えなかった登録: ID 42（registration EXE missing）', output)
        self.assertIn('DroidDeckにゲームを1本登録し', output)
        self.assertFalse(slot.exists())

    def test_a_registration_failing_under_the_lock_gives_way_to_the_next_candidate(self):
        import preparation_static_placement as placement
        slot = self.f.steam / 'compatibilitytools.d' / update.bundle_directory(self.config)
        shutil.rmtree(slot)
        original, calls = placement.plan_confirmed_placement, []

        def second_fails(*args, **kwargs):
            calls.append(1)
            if len(calls) == 2:  # The plan made again under the lock.
                error = batch.Invalid('registration EXE missing')
                error.preparation_check = 'target-registration-exe'
                raise error
            return original(*args, **kwargs)
        with unittest.mock.patch.object(placement, 'plan_confirmed_placement', side_effect=second_fails), \
                self.assertRaises(batch.Invalid) as stopped:
            self.run_menu('', lambda text: (0, batch.place_automatically(self.context()), ''))
        self.assertEqual(str(stopped.exception), 'no registered game can confirm the placement')
        self.assertEqual(stopped.exception.skipped_candidates, [{'app_id': '42', 'reason': 'registration EXE missing'}])
        self.assertFalse(slot.exists())

    def test_a_check_common_to_every_candidate_stops_once(self):
        import preparation_static_placement as placement
        slot = self.f.steam / 'compatibilitytools.d' / update.bundle_directory(self.config)
        shutil.rmtree(slot)
        calls = []

        def broken(*args, **kwargs):
            calls.append(1)
            raise batch.Invalid('runtime differs')
        with unittest.mock.patch.object(placement, 'plan_confirmed_placement', side_effect=broken), \
                self.assertRaises(batch.Invalid):
            self.run_menu('', lambda text: (0, batch.place_automatically(self.context()), ''))
        self.assertEqual(len(calls), 1)
        self.assertFalse(slot.exists())


@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class DllBatchTests(BatchFixture, ONE['PrefixDllOnePassTests']):
    """A new game with a prefix DLL, prepared by the batch run."""

    def test_each_dll_id_is_recorded_under_its_own_key(self):
        _, report, output = self.first_screen('1\n')
        entry = next(item for item in report['items'] if item['kind'] == 'new')
        self.assertEqual(entry['outcome'], 'done', output)
        self.assertIn('prefix-dll:mfc42-prefix', entry['ids'])
        self.assertNotIn('prefix-dll', entry['ids'])

    def test_a_prepared_game_is_not_listed_when_the_asset_files_are_gone(self):
        # As on the device on 2026-11-23: a folder without mfc42.dll listed the ready game under "not done".
        _, report, output = self.first_screen('1\n')
        self.assertEqual(next(item for item in report['items'] if item['kind'] == 'new')['outcome'], 'done', output)
        (self.f.fixture.source.root / 'mfc42.dll').unlink()
        _, _, output = self.first_screen('q\n')
        self.assertNotIn('[ID 42]', output)
        self.assertIn('することはありません', output)


# Only the fixtures of the one-pass tests are reused, not their tests.
for _class in (NewGameBatchTests, MoveBatchTests, PlacementBatchTests, DllBatchTests):
    for _name in dir(ONE['PrefixDllOnePassTests'] if _class is DllBatchTests else ONE['OnePassTests']):
        if _name.startswith('test_') and _name not in _class.__dict__:
            setattr(_class, _name, None)
del _class, _name


class TextTests(unittest.TestCase):
    def test_reasons_are_shown_in_words(self):
        self.assertIn('DroidDeckの画面と同期のコマンドで移せます', batch._skip_text('slot-folder-missing-or-unregistered'))
        self.assertTrue(batch._skip_text('unreadable:OSError').startswith('記録や設定を読めません（OSError）'))
        self.assertIn('もう一度', batch._skip_text('binding-partially-applied', 'もう一度確かめてください'))
        for reason in ('not-a-preparation-slot', 'slot-not-placed-by-this-tool', 'slot-tool-id-differs',
                       'binding-running-record', 'binding-failed-after-writing', 'no-verified-binding',
                       'not-assigned-to-a-placed-slot'):
            self.assertIn(reason, batch.SKIP_TEXT)


def own_tests_only(cls):
    """The fixture classes' own tests already run above."""
    for base in cls.__mro__[1:]:
        for name in vars(base):
            if name.startswith('test') and name not in vars(cls):
                setattr(cls, name, None)
    return cls


class MutatingStream(io.StringIO):
    """Answers like the operator and changes something right before the numbered answer is read."""

    def __init__(self, text, at, change):
        super().__init__(text)
        self.at, self.change, self.count = at, change, 0

    def readline(self, *args):
        self.count += 1
        if self.count == self.at:
            self.change()
        return super().readline(*args)


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class RuntimePinTests(NewGameBatchTests):
    """Every writing step of a run holds DroidDeck's runtime to the confirmed screen (design: lifecycle 3.4)."""

    def update_droiddeck(self):
        path = self.f.root / 'usr/local/bin/droiddeck-proton-run'
        path.write_bytes(path.read_bytes() + b'\n# updated while the screen was open\n')

    def answer(self, text, at, change=None):
        output = io.StringIO()
        change = self.update_droiddeck if change is None else change

        def menu(_):
            stream = MutatingStream(text, at, change)
            status, name = batch.interactive_workflow(
                self.f.fixture.source.root, self.f.fixture.options['renderer'], self.config, input_stream=stream,
                output_stream=output, environment=self.environment, steam=self.f.steam, settings=self.f.settings,
                home=self.home, runtime_root=self.f.root)
            report = json.loads((self.f.fixture.source.root / name).read_bytes()) if name else None
            return status, report, output.getvalue()
        status, report, shown, _ = self.run_menu(text, menu)
        return status, report, shown

    def records(self, directory):
        path = self.f.store_root / directory
        return sorted(item.name for item in path.iterdir()) if path.is_dir() else []

    def test_a_difference_is_shown_confirmed_and_recorded(self):
        self.update_droiddeck()
        _, report, output = self.answer('y\n', 0)
        self.assertIn('このツールを作ったときとDroidDeckの中の環境が違います。確認していない状態で書き込みます。', output)
        self.assertLess(output.index('違い: script: usr/local/bin/droiddeck-proton-run'),
                        output.index('この内容で実行しますか'))
        self.assertEqual({item['outcome'] for item in report['items']}, {'done'}, output)
        self.assertEqual([item['name'] for item in report['runtime_drift']], ['usr/local/bin/droiddeck-proton-run'])

    def test_no_difference_adds_nothing_to_the_screen(self):
        _, report, output = self.answer('y\n', 0)
        self.assertNotIn('環境が違います', output)
        self.assertNotIn('runtime_drift', report)

    def test_a_change_after_the_screen_writes_no_record_at_all(self):
        self.forget_manifest()
        marker = self.f.store_root / 'store.json'
        marker.write_text(json.dumps({'schema_version': 1, 'application': 'droiddeck-prefix-preparation'}))
        before = marker.read_bytes()
        _, report, output = self.answer('y\n', 1)
        self.assertEqual((report['status'], report['reason']), ('stopped', batch.RUNTIME_CHANGED), output)
        self.assertIn('停止: 確認したときから、DroidDeckの中の環境が変わりました', output)
        self.assertEqual(marker.read_bytes(), before)
        self.assertEqual(self.records(batch.RUNS), [])
        self.assertEqual(self.manifest_state(), 'missing')
        self.assertFalse(self.game_compat.exists())

    def test_an_earlier_run_is_not_closed_after_a_change(self):
        record = {'schema_version': 1, 'kind': 'batch-run', 'tool_version': '1.0.1', 'run_id': 'batch-' + 'a' * 32,
                  'created_ns': 1, 'status': 'running', 'games': []}
        with PrivateStore(self.f.store_root, create=True) as store, store.locked(batch.RUNS_LOCK):
            store.write_record(batch.RUNS, record['run_id'] + '.json', record)
        marker = self.f.store_root / 'store.json'
        marker.write_text(json.dumps({'schema_version': 1, 'application': 'droiddeck-prefix-preparation'}))
        before = marker.read_bytes()
        _, report, output = self.answer('y\n', 1)
        self.assertEqual(report['reason'], batch.RUNTIME_CHANGED, output)
        saved = json.loads((self.f.store_root / batch.RUNS / (record['run_id'] + '.json')).read_text())
        self.assertEqual(saved['status'], 'running')
        self.assertEqual(marker.read_bytes(), before)

    def changed_under_the_runs_lock(self):
        """DroidDeck changes right after the run records' lock is first taken."""
        original, fired = PrivateStore.locked, []

        @contextlib.contextmanager
        def locked(store, key):
            with original(store, key) as held:
                if key == batch.RUNS_LOCK and not fired:
                    fired.append(1)
                    self.update_droiddeck()
                yield held
        return unittest.mock.patch.object(PrivateStore, 'locked', locked)

    def test_the_first_record_is_held_to_the_screen_under_its_lock(self):
        with self.changed_under_the_runs_lock():
            _, report, output = self.answer('y\n', 0)
        self.assertEqual(report.get('reason'), batch.RUNTIME_CHANGED, output)
        self.assertEqual(self.records(batch.RUNS), [])
        self.assertNotIn('run_id', report)

    def test_an_earlier_run_is_held_to_the_screen_under_its_lock(self):
        record = {'schema_version': 1, 'kind': 'batch-run', 'tool_version': '1.0.1', 'run_id': 'batch-' + 'a' * 32,
                  'created_ns': 1, 'status': 'running', 'games': []}
        with PrivateStore(self.f.store_root, create=True) as store, store.locked(batch.RUNS_LOCK):
            store.write_record(batch.RUNS, record['run_id'] + '.json', record)
        with self.changed_under_the_runs_lock():
            _, report, output = self.answer('y\n', 0)
        self.assertEqual(report.get('reason'), batch.RUNTIME_CHANGED, output)
        saved = json.loads((self.f.store_root / batch.RUNS / (record['run_id'] + '.json')).read_text())
        self.assertEqual(saved['status'], 'running')

    def test_a_change_after_the_screen_gives_a_new_device_no_store(self):
        shutil.rmtree(self.f.store_root)
        _, report, output = self.answer('y\n', 1)
        self.assertEqual(report.get('reason'), batch.RUNTIME_CHANGED, output)
        self.assertFalse(self.f.store_root.exists())
        self.assertNotIn('run_id', report)

    def test_a_change_during_the_run_writes_nothing_of_any_item(self):
        original = batch.Journal.save
        saves = []

        def changed(journal):  # After the first record of the run, before the first item's check.
            original(journal)
            if not saves:
                self.update_droiddeck()
            saves.append(1)
        with unittest.mock.patch.object(batch.Journal, 'save', changed):
            _, report, output = self.answer('y\n', 0)
        saved = json.loads((self.f.store_root / batch.RUNS / (report['run_id'] + '.json')).read_text())
        self.assertEqual({item['started_ns'] for item in saved['games']}, {None})  # Never recorded as running.
        first, *rest = report['items']
        self.assertEqual((first['kind'], first['outcome'], first['reason']),
                         ('new', 'skipped', batch.RUNTIME_CHANGED), output)
        self.assertEqual({item['outcome'] for item in rest} - {'not-started'}, set())
        self.assertIn('DroidDeckの中の環境が変わりました', output)
        self.assertFalse(self.game_compat.exists())

    def test_a_change_between_the_item_check_and_the_lock_stops_under_the_lock(self):
        original = batch._save_manifest_locked
        self.forget_manifest()

        def changed(ctx, listing):
            self.update_droiddeck()
            return original(ctx, listing)
        with unittest.mock.patch.object(batch, '_save_manifest_locked', side_effect=changed):
            _, report, output = self.answer('y\n', 0)
        entry, *rest = report['items']
        self.assertEqual((entry['kind'], entry['state']), ('save-manifest', 'failed'), output)
        self.assertEqual((entry['reason'], entry['run_stopped']), (batch.RUNTIME_CHANGED, True))
        self.assertEqual({item['outcome'] for item in rest}, {'not-started'})
        self.assertIn('DroidDeckの中の環境が変わりました', output)
        self.assertNotIn('戻す先には使えません', output)
        self.assertEqual(self.manifest_state(), 'missing')

    def test_a_slot_data_save_that_fails_says_why(self):
        self.forget_manifest()
        with unittest.mock.patch.object(batch, '_save_manifest_locked', side_effect=batch.Invalid('slot tree differs')):
            _, report, output = self.answer('y\n', 0)
        self.assertEqual(report['items'][0]['reason'], 'manifest-save-failed', output)
        self.assertIn('戻す先には使えません／理由: slot tree differs', output)

    def test_finishing_a_placement_record_is_held_to_the_screen_under_the_lock(self):
        record = UPDATE['installation_record'](update.bundle_directory(self.config), status='running', published=True,
                                               phase='published')
        with PrivateStore(self.f.store_root, create=True) as store, store.locked('e' * 64):
            store.write_record('installations', record['installation_id'] + '.json', record)
        original = batch._finish_placement_locked

        def changed(ctx, listing):
            self.update_droiddeck()
            return original(ctx, listing)
        with unittest.mock.patch.object(batch, '_finish_placement_locked', side_effect=changed):
            _, report, output = self.answer('y\n', 0)
        self.assertEqual((report['items'][0]['kind'], report['items'][0]['state']), ('finish-placement', 'failed'), output)
        self.assertEqual((report['items'][0]['reason'], report['items'][0]['run_stopped']), (batch.RUNTIME_CHANGED, True))
        with PrivateStore(self.f.store_root) as store:
            self.assertEqual(store.read_record('installations', record['installation_id'] + '.json')[0]['status'], 'running')

    def test_the_notice_of_the_first_write_is_shown_only_before_it(self):
        marker = self.f.store_root / 'store.json'
        marker.write_text(json.dumps({'schema_version': 1, 'application': 'droiddeck-prefix-preparation'}))
        _, _, output = self.first_screen('q\n')
        self.assertIn('このあと1.0の版は使えなくなり、1.1・1.2の版は書き込めなくなります', output)
        self.assertNotIn('writer', json.loads(marker.read_text()))  # Cancelled: the old version still works.
        self.forget_manifest()
        _, _, output = self.first_screen('1\n')
        self.assertEqual(json.loads(marker.read_text())['writer'], '1.4.3')
        self.forget_manifest()
        _, _, output = self.first_screen('q\n')
        self.assertIn('この内容で実行しますか', output)
        self.assertNotIn('書き込めなくなり', output)
        # A store an earlier 1.1.0 wrote: it can still read, but no longer write after this one.
        marker.write_text(json.dumps({'schema_version': 1, 'application': 'droiddeck-prefix-preparation',
                                      'writer': '1.1.0'}))
        _, _, output = self.first_screen('q\n')
        self.assertIn('このあと1.1.0の版は書き込めなくなり、状態の表示も正しくないことがあります。', output)
        self.assertNotIn('これより古い版', output)


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class MoveRuntimePinTests(MoveBatchTests):
    def test_a_move_planned_after_droiddeck_changed_writes_nothing(self):
        original = batch.plan_move_for
        calls = []

        def changed(ctx, *args):
            if calls:  # The list planned it once; now the run plans it, after DroidDeck changed.
                path = self.f.root / 'usr/local/bin/droiddeck-proton-run'
                path.write_bytes(path.read_bytes() + b'\n# updated\n')
            calls.append(1)
            return original(ctx, *args)
        before = self.selection()
        with unittest.mock.patch.object(batch, 'plan_move_for', side_effect=changed):
            _, report, output = self.first_screen('1\n')
        entry = next(item for item in report['items'] if item['kind'] == 'move')
        self.assertEqual(entry['outcome'], 'skipped', output)
        self.assertEqual(entry['error']['reason'], batch.RUNTIME_CHANGED)
        self.assertEqual(self.selection(), before)


@own_tests_only
@unittest.skipUnless(sys.platform == 'linux', 'native writer tests require Linux')
class PlacementRuntimePinTests(PlacementBatchTests):
    def test_a_placement_after_droiddeck_changed_places_nothing(self):
        tools = self.f.steam / 'compatibilitytools.d'
        shutil.rmtree(tools / update.bundle_directory(self.config))
        original = batch._assigned_to_slots

        def changed(ctx):  # Right before the placement plans again.
            path = self.f.root / 'usr/local/bin/droiddeck-proton-run'
            path.write_bytes(path.read_bytes() + b'\n# updated\n')
            return original(ctx)
        before = sorted(path.name for path in tools.iterdir()) if tools.is_dir() else []
        with unittest.mock.patch.object(batch, '_assigned_to_slots', side_effect=changed):
            _, report, output = self.first_screen('1\n')
        self.assertEqual((report['status'], report['reason']), ('stopped', batch.RUNTIME_CHANGED), output)
        self.assertEqual(before, sorted(path.name for path in tools.iterdir()) if tools.is_dir() else [])

    def script_file(self, name):
        return self.f.root / 'usr/local/bin' / name

    def append(self, name):
        path = self.script_file(name)
        path.write_bytes(path.read_bytes() + b'\n# updated\n')

    def place(self, answers, first=None, second=None):
        """Place the slot; ``first`` and ``second`` change DroidDeck before each of the two lists."""
        shutil.rmtree(self.f.steam / 'compatibilitytools.d' / update.bundle_directory(self.config))
        real, changes = batch.build, [first, second]

        def build(ctx):
            change = changes.pop(0)
            if change:
                change()
            return real(ctx)
        with unittest.mock.patch.object(batch, 'build', side_effect=build):
            _, report, output = self.first_screen(answers)
        self.assertEqual(changes, [], output)
        return report, output

    def names(self, drift):
        return [item['name'] for item in drift]

    def test_a_change_during_the_second_screen_names_no_run(self):
        shutil.rmtree(self.f.steam / 'compatibilitytools.d' / update.bundle_directory(self.config))
        real, asked = batch.confirm, []

        def confirm(*args):
            asked.append(1)
            if len(asked) == 2:
                self.append('droiddeck-proton-run')
            return real(*args)
        with unittest.mock.patch.object(batch, 'confirm', side_effect=confirm):
            _, report, output = self.first_screen('1\n1\n')
        self.assertEqual((report['status'], report['reason']), ('stopped', batch.RUNTIME_CHANGED), output)
        self.assertIn('placement', report)
        self.assertNotIn('run_id', report)
        runs = self.f.store_root / batch.RUNS
        self.assertEqual(list(runs.iterdir()) if runs.is_dir() else [], [])

    def test_a_difference_gone_after_the_placement_stays_with_the_placement_only(self):
        original = self.script_file('droiddeck-proton-run').read_bytes()
        report, output = self.place('1\n1\n', first=lambda: self.append('droiddeck-proton-run'),
                                    second=lambda: self.script_file('droiddeck-proton-run').write_bytes(original))
        self.assertEqual(self.names(report['placement']['runtime_drift']), ['usr/local/bin/droiddeck-proton-run'], output)
        self.assertEqual({item['outcome'] for item in report['items']}, {'done'}, output)
        self.assertNotIn('runtime_drift', report)

    def test_each_screen_keeps_its_own_differences(self):
        original = self.script_file('droiddeck-proton-run').read_bytes()

        def second():
            self.script_file('droiddeck-proton-run').write_bytes(original)
            self.append('droiddeck-game-env')
        report, output = self.place('1\nq\n', first=lambda: self.append('droiddeck-proton-run'), second=second)
        self.assertEqual(self.names(report['placement']['runtime_drift']), ['usr/local/bin/droiddeck-proton-run'], output)
        self.assertEqual(self.names(report['runtime_drift']), ['usr/local/bin/droiddeck-game-env'])

    def test_a_difference_appearing_after_the_placement_is_not_the_placements(self):
        report, output = self.place('1\nq\n', second=lambda: self.append('droiddeck-game-env'))
        self.assertEqual(report['placement']['runtime_drift'], [], output)
        self.assertEqual(self.names(report['runtime_drift']), ['usr/local/bin/droiddeck-game-env'])


class LogCopyTests(unittest.TestCase):
    def test_a_failure_while_offering_copies_does_not_stop_a_finished_run(self):
        import io
        import types
        view = {'install_id': 'depinstall-' + 'a' * 32, 'app_id': '42', 'state': 'final'}
        report = {'items': [{'app_id': '42', 'report': {'steps': [{'installer_log': view, 'record': {'status': 'partial'}}]}}]}
        ctx = types.SimpleNamespace(output=io.StringIO())
        with unittest.mock.patch.object(batch, '_save_shared_now', side_effect=OSError(5, 'refused')):
            batch._offer_log_copies(ctx, [], report, {'items': [{'app_id': '42', 'title': 'Example'}]})
        self.assertEqual(report['installer_log_copies_error'], 'OSError')
        self.assertNotIn('status', report)
        self.assertIn('結果は保存済みです', ctx.output.getvalue())


class NewDeviceTests(unittest.TestCase):
    def test_a_run_creates_the_private_folders(self):
        import io
        import tempfile
        with tempfile.TemporaryDirectory(dir='/tmp') as root:
            root = Path(root)
            for name in ('home', 'steam', 'settings', 'dist'):
                (root / name).mkdir(mode=0o700)
            ctx = batch.Context(root / 'dist', None, {}, input_stream=io.StringIO(), output_stream=io.StringIO(),
                                environment={}, steam=root / 'steam', settings=root / 'settings', home=root / 'home',
                                runtime_root=None)
            listing = {'bundle': 'b', 'items': [], 'skipped': [], 'groups': {}}
            report = batch.run(ctx, listing, [ctx.steam, ctx.settings])
            self.assertTrue((ctx.management / batch.RUNS / (report['run_id'] + '.json')).is_file())
            self.assertTrue((root / 'home/.local/state/droiddeck-prefix-preparation/reports').is_dir())


if __name__ == '__main__':
    unittest.main()
