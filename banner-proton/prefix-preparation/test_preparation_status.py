#!/usr/bin/env python3
"""Operational entry 2: the read-only game status agrees with what menu 1 (one-pass) then does."""

import dataclasses
import io
import json
import os
import runpy
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ONE = runpy.run_path(str(HERE / 'test_preparation_one_pass.py'))
FOLDER = runpy.run_path(str(HERE / 'test_preparation_folder_reads.py'))
import preparation_binding as binding
import preparation_dependency_install as dep
import preparation_recheck as recheck
import preparation_status as status
import preparation_store as store_module
from preparation_store import PrivateStore

WRITTEN = {'prefix-dll': 'prefix-dll:mfc42-prefix', 'softdenchi-silent': 'softdenchi-silent', 'binding': 'binding'}


def own_tests_only(cls):
    """The fixture classes' own tests already run in their modules."""
    for base in cls.__mro__[1:]:
        for name in vars(base):
            if name.startswith('test') and name not in vars(cls):
                setattr(cls, name, None)
    return cls

setUpModule = ONE['setUpModule']  # As an ordinary user with a machine-id of its own (also as UID 0).


class StatusMixin:
    def status(self, home=None):
        output = io.StringIO()
        code, name = status.interactive_status(self.f.fixture.source.root, self.f.fixture.options['renderer'], self.config,
            output_stream=output, environment=self.environment, steam=self.f.steam, settings=self.f.settings,
            home=home or self.home, runtime_root=self.f.root, recipe=self.recipe, silent_launch=self.silent)
        report = json.loads(Path(name).read_bytes() if Path(name).is_absolute() else
                            (self.f.fixture.source.root / name).read_bytes())
        return code, report, output.getvalue()

    def entry(self, report, key='42'):
        (found,) = [item for item in report['games'] if item['app_id'] == key]
        return found

    def state(self):
        """Every byte, mtime and inode outside the result folder that the status check could touch."""
        result = {}
        roots = [self.home, self.f.steam, self.f.settings, self.f.exe.parent]
        for root in roots:
            for path in [root, *sorted(root.rglob('*'))]:
                info = path.lstat()
                result[str(path)] = (info.st_mode, info.st_size, info.st_mtime_ns, info.st_ino,
                                     path.read_bytes() if path.is_file() and not path.is_symlink() else None)
        return result

    def agrees(self, entry, report):
        """The status check's next step is what menu 1 then did."""
        expected = entry['next']
        if expected['next'] == 'stop':
            self.assertEqual(report['status'], 'stopped', report)
            self.assertEqual((report['stage'], report['reason']), (expected['stage'], expected['reason']))
            return
        self.assertEqual(report['status'], 'ready-to-launch', report)
        done = [WRITTEN[step['step']] for step in report['steps']
                if step['step'] in WRITTEN and not step.get('evaluated') and
                (step['step'] != 'prefix-dll' or 'record' in step)]
        self.assertEqual(done, expected['actions'])
        self.assertEqual(expected['next'] == 'ready', not report['binding_written'])


@own_tests_only
class StatusTests(StatusMixin, ONE['OnePassTests']):
    def test_no_private_store_reports_no_prepared_games(self):
        other = self.f.root / 'empty-home'
        other.mkdir(mode=0o700)
        code, report, output = self.status(home=other)
        self.assertEqual((code, report['status'], report['games']), (2, 'no-prepared-games', []))
        self.assertIn('準備したゲームはありません', output)
        self.assertFalse((other / '.local/state').exists())

    def test_initialized_game_continues_and_menu_1_does_the_same(self):
        self.initialize()
        before = self.state()
        _, report, output = self.status()
        self.assertEqual(before, self.state())
        entry = self.entry(report)
        self.assertEqual(entry['next'], {'next': 'continue', 'actions': ['softdenchi-silent', 'binding']})
        self.assertEqual(entry['assignment']['kind'], 'none')
        self.assertIn('prepare.sh で続きから進めます（ソフト電池を画面なしで入れる・準備用Protonに割り当てる）', output)
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)

    def test_a_release_stop_that_running_again_cannot_clear_is_shown_as_a_stop(self):
        vc, _ = self.inherit_vc()
        with patch.object(vc, 'read_template', side_effect=status.require.__globals__['Invalid']('template tail changed')):
            self.run_detail('12\n1\n1\n1\n')
        before = self.state()
        _, report, output = self.status()
        self.assertEqual(before, self.state())
        entry = self.entry(report)
        self.assertEqual(entry['next'], {'next': 'stop', 'stage': 'softdenchi-state',
                                         'reason': 'inherited-vc-record-template-mismatch', 'actions': []})
        self.assertEqual(entry['inherited_vc_record']['state'], 'failed')
        self.assertIn('受け継いだVC++の記録: 外せませんでした（準備用Protonのひな形の書き足し部分を確かめられません）', output)
        self.assertIn('もう一度実行しても進みません', output)
        self.assertNotIn('続きから進めます', output)

    def test_a_prefix_with_only_the_template_original_is_shown_as_nothing_to_release(self):
        vc, vc_tests = self.inherit_vc()
        (self.f.steam / 'steamapps/compatdata/vc-block.reg').write_text(
            '\n' + ''.join(vc_tests['wine_original'](ident) for ident in vc_tests['ORIGINAL_KEYS']))
        with patch.object(vc, 'read_template_original', return_value=vc_tests['original_of']()):
            self.run_detail('12\n1\n1\n1\n')
        _, report, output = self.status()
        self.assertEqual(self.entry(report)['inherited_vc_record'],
                         {'state': 'template-original', 'reason': None, 'retryable': None})
        self.assertIn('受け継いだVC++の記録: なし（ひな形のもとの値のまま。外すものはありません）', output)

    def test_prepared_game_is_ready_and_nothing_is_written(self):
        self.run_menu('1\n1\n1\n1\n')
        locks = sorted(os.listdir(self.f.store_root / 'locks')) if (self.f.store_root / 'locks').exists() else []
        before = self.state()
        with patch.object(store_module.PrivateStore, 'locked', side_effect=AssertionError('no store lock')), \
                patch.object(binding, 'droiddeck_lock', side_effect=AssertionError('no settings lock')), \
                patch('subprocess.Popen', side_effect=AssertionError('no process')):
            _, report, output = self.status()
        self.assertEqual(before, self.state())
        self.assertEqual(locks, sorted(os.listdir(self.f.store_root / 'locks')) if (self.f.store_root / 'locks').exists() else [])
        entry = self.entry(report)
        self.assertEqual(entry['assignment']['kind'], 'this-slot')
        self.assertEqual(entry['next'], {'next': 'ready', 'actions': []})
        self.assertIn('起動できます', output)
        self.assertEqual([item['state'] for item in entry['dependencies']], ['present-verified'])
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)

    def test_the_user_sid_lines(self):
        import tempfile

        import preparation_user_sid as user_sid
        self.run_menu('1\n1\n1\n1\n')
        before = self.state()
        _, report, output = self.status()
        self.assertEqual(before, self.state())
        self.assertEqual(report['run_mode'], {'mode': 'proot-user', 'current_sid': 'computed'})
        self.assertIn('実行のしかた: prootの下・通常の利用者\n', output)
        self.assertEqual(self.entry(report)['user_sid'], {
            'value': 'valid', 'comparison': 'same', 'marker': 'absent', 'current': 'computed', 'record': 'same',
            'proton_reads_value': False})
        self.assertIn('  利用者のSID: 値あり（今のSIDと同じ） / 記録: 値と同じSID\n'
                      '  prootなしで作った目印: なし\n'
                      '  割り当て先のProton（games.json）: 値を読みません\n', output)
        pfx = self.f.steam / 'steamapps/compatdata/42/pfx'
        (pfx / user_sid.MARKER).write_text('0123456789abcdef\n')
        with patch.object(user_sid, 'proton_reads_value', return_value=True):
            _, report, output = self.status()
        self.assertEqual((self.entry(report)['user_sid']['marker'], self.entry(report)['user_sid']['proton_reads_value']),
                         ('current', True))
        self.assertIn('  prootなしで作った目印: あり（今の machine-id と同じ）\n', output)
        self.assertIn('  割り当て先のProton（games.json）: 値を読みます\n', output)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        other = Path(folder.name) / 'machine-id'
        other.write_text('fedcba9876543210\n')
        with patch.object(user_sid, 'MACHINE_ID', other):
            _, report, output = self.status()
        self.assertEqual(self.entry(report)['user_sid']['comparison'], 'different')
        self.assertIn('  利用者のSID: 値あり（今のSIDと違います） / 記録: 値と同じSID\n', output)
        self.assertIn('  prootなしで作った目印: あり（今の machine-id と違うか、読めません）\n', output)
        with patch.object(user_sid, 'without_proot', return_value=True):
            _, report, output = self.status()
        self.assertEqual(report['run_mode'], {'mode': 'without-proot', 'current_sid': 'without-proot',
                                              'held_without_proot': True})
        self.assertIn('実行のしかた: proot なし（0.7.11 の「proot なしで実行」がオン、または 0.8.0 以降）。今の利用者のSIDは計算できません'
                      '（proot なしで実行中）\n', output)
        self.assertIn('  利用者のSID: 値あり（今のSIDと比べられません：proot なしで実行中） / 記録: 値と同じSID\n', output)
        # A next step that this version does not do without proot is the one under proot (1.4.2, 1.4.3).
        self.assertIn(status.HELD_TEXT, output)
        (pfx / user_sid.SID_FILE).unlink()
        _, report, output = self.status()
        self.assertEqual((self.entry(report)['user_sid']['value'], self.entry(report)['user_sid']['record']),
                         ('absent', 'missing'))
        self.assertIn('  利用者のSID: 値なし / 記録: SIDがあるのに、同じ値がprefixにありません'
                      '（recovery.sh の2・3・5・8はこのゲームで止まります）\n'
                      '  値は、prootの下の通常の利用者のセッションで recovery.sh の11を使うと書けます。\n', output)

    def test_without_proot_or_as_user_id_0_the_next_step_is_the_resume_stop_of_prepare_sh(self):
        import preparation_common
        import preparation_user_sid as user_sid
        self.initialize()  # A record without a SID (1.3.0) and no value in the prefix.
        environment = self.environment
        with patch.object(user_sid, 'proton_reads_value', return_value=True):
            self.environment = dict(environment, DDNATV_ROOT='/nonexistent-native-root')
            _, report, output = self.status()
            self.assertEqual((self.entry(report)['next']['stage'], self.entry(report)['next']['reason']),
                             ('user-sid', 'user-sid-missing'))
            self.assertNotIn('prepare.sh で続きから進めます', output)
            self.assertIn(user_sid.BLOCKER_TEXT['user-sid-missing'] + user_sid.ADD_TEXT, output)
            self.environment = environment
            with patch.object(preparation_common, 'root_user', return_value=True):
                _, report, output = self.status()
            self.assertEqual(self.entry(report)['next']['reason'], 'user-sid-root-user')
            self.assertNotIn('prepare.sh で続きから進めます', output)

    def test_bound_game_with_a_missing_file_stops_in_both(self):
        self.use_folder_dependency()
        dll = self.f.exe.parent / 'mfc42.dll'
        dll.write_bytes(ONE['GAME']['DLL'])
        self.run_menu('1\n1\n1\n')
        dll.unlink()
        _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['next']['reason'], 'binding-blocked:dependency-not-verified:mfc42-game-folder')
        self.assertIn('recovery.sh の1（1本だけ準備する）はここで止まります', output)
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)

    def test_missing_installer_or_low_capacity_stops_in_both(self):
        self.initialize()
        (self.f.fixture.source.root / 'sdrt-fixture.exe').unlink()
        _, report, _ = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['next']['stage'], 'softdenchi-silent')
        self.assertIn('dependency-plan-blocked:', entry['next']['reason'])
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)
        self.use_installer(self.data)
        self.pin_silent()
        with patch.object(dep, 'RESERVE', 1 << 60):
            _, report, _ = self.status()
            entry = self.entry(report)
            self.assertIn('insufficient', entry['next']['reason'])
            _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)

    def test_state_json_alone_differing_is_partial_and_menu_1_stops(self):
        self.run_menu('1\n1\n1\n1\n')
        state_path = self.f.settings / 'state.json'
        state = json.loads(state_path.read_text())
        state['picked'] = [app for app in state['picked'] if app != '42']
        state_path.write_text(json.dumps(state))
        _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual((entry['assignment']['kind'], entry['assignment']['differing_files']), ('partial', ['state.json']))
        self.assertIn('一部だけ（このバンドルの準備用Protonと食い違うファイル: state.json）', output)
        self.assertEqual(entry['next']['reason'], 'binding-partially-applied')
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)

    def other_proton(self, games_entry=True):
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '42', 'Other-Proton-Tool'))
        other = {'valve': True, 'dir': 'proton_other'}
        games = json.loads((self.f.settings / 'games.json').read_text())
        if games_entry:
            games['games']['42'] = other
        (self.f.settings / 'games.json').write_text(json.dumps(games))
        state_path = self.f.settings / 'state.json'
        state = json.loads(state_path.read_text()) if state_path.exists() else {}
        state.setdefault('games_applied', {})['42'] = other
        state_path.write_text(json.dumps(state))

    def test_game_of_another_proton_is_out_of_scope(self):
        self.initialize()
        self.other_proton()
        _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual((entry['assignment']['kind'], entry['assignment']['current_tool']), ('other', 'Other-Proton-Tool'))
        self.assertEqual(entry['next'], {'next': 'out-of-scope'})
        self.assertIn('別のProton（Other-Proton-Tool）', output)
        self.assertIn('このバンドルの対象外', output)
        self.assertNotIn('割り当て直し', output)
        # The dependencies are judged with the verified bundle Proton; nothing is offered (design: lifecycle 4.1).
        self.assertEqual(entry['dependencies_basis'], 'bundle')
        self.assertIn('依存: ', output)
        # Their process checks are kept too (1.4.2).
        self.assertTrue(entry['process_observations'])
        self.assertEqual({item['check'] for item in entry['process_observations']}, {'dependencies'})
        _, _, menu_output, _ = self.run_menu('1\nq\n')
        self.assertIn('今の割り当て: Other-Proton-Tool', menu_output)

    def test_disagreeing_files_of_another_proton_are_shown_as_such(self):
        self.initialize()
        self.other_proton(games_entry=False)
        _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['assignment']['kind'], 'other-disagreeing')
        self.assertIn('games.json', entry['assignment']['differing_files'])
        self.assertIn('3つのファイルで食い違っています', output)
        self.assertNotEqual(entry['next']['next'], 'out-of-scope')

    def test_an_unfinished_installer_log_is_shown(self):
        import preparation_installer_log as log
        from preparation_store import PrivateStore
        self.initialize()
        install_id = 'depinstall-' + 'b' * 32
        with PrivateStore(self.f.store_root) as store, store.locked('c' * 64):
            store.write_record(log.RECORDS, install_id + '.json', log._record(install_id, '42', 'open'))
        _, report, output = self.status()
        self.assertEqual(self.entry(report)['installer_logs_open'], [install_id])
        self.assertIn('導入のログ（未確定）があります（1件', output)

    def test_running_game_cannot_be_checked(self):
        self.initialize()
        # One that could not be read counts as running too; the counts stay in the result (1.4.2).
        observed = {'clear_in_view': False, 'active_count': 0, 'unknown_count': 2, 'inspected_count': 5,
                    'failure_stages': {'prefix-environment': 2}, 'scope': 'same-proc-directory-owner-as-self',
                    'device_namespace_verified': False, 'observations': 2}
        with patch('preparation_processes.ProcessStopCheck.check', return_value=observed):
            _, report, output = self.status()
        self.assertEqual(self.entry(report)['next'], {'next': 'undetermined', 'reason': 'game-running'})
        self.assertEqual(self.entry(report)['process_observations'],
                         [{'check': 'next-step', 'active_count': 0, 'unknown_count': 2, 'inspected_count': 5,
                           'failure_stages': {'prefix-environment': 2}}])
        self.assertIn('確認できません（動作中または変化中）', output)
        self.assertNotIn('prefix-environment', output)

    def test_every_process_check_of_a_game_is_kept(self):
        self.initialize()
        _, report, _ = self.status()
        observations = self.entry(report)['process_observations']
        # The first check, then those of the next-step evaluation (a later one may stop it).
        self.assertGreaterEqual(len(observations), 2)
        for observation in observations:
            self.assertEqual(set(observation), {'check', 'active_count', 'unknown_count', 'inspected_count', 'failure_stages'})
            self.assertEqual((observation['check'], observation['active_count'], observation['unknown_count'],
                              observation['failure_stages']), ('next-step', 0, 0, {}))
            self.assertIs(type(observation['inspected_count']), int)
        # A later check that sees the game running is kept too.
        clear = {'clear_in_view': True, 'active_count': 0, 'unknown_count': 0, 'inspected_count': 3, 'failure_stages': {}}
        running = dict(clear, clear_in_view=False, active_count=1)
        with patch('preparation_processes.ProcessStopCheck.check', side_effect=[clear] + [running] * 20):
            _, report, _ = self.status()
        self.assertEqual([item['active_count'] for item in self.entry(report)['process_observations']][:2], [0, 1])

    def test_two_softdenchi_dependencies_are_satisfied_by_one_installation(self):
        recipes = self.config['game_preparation']['recipes']
        recipes.append({**next(item for item in recipes if item['dependency_id'] == 'softdenchi-runtime'),
                        'dependency_id': 'softdenchi-runtime-alias'})
        self.config['game_preparation']['profiles'][0]['dependencies'] = ['softdenchi-runtime', 'softdenchi-runtime-alias']
        self.initialize()
        _, report, _ = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['next'], {'next': 'continue', 'actions': ['softdenchi-silent', 'binding']})
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)

    def test_running_game_at_resume_asks_to_end_it(self):
        self.initialize()
        with patch('preparation_processes.ProcessStopCheck.check', return_value={'clear_in_view': False}):
            _, menu, _, _ = self.run_menu('1\n1\n')
        self.assertEqual(menu['status'], 'stopped')
        self.assertIn('ゲームとWineを終了してから、もう一度 recovery.sh の1 を実行', menu['next_step'])

    def test_malformed_state_entry_stops_only_that_game(self):
        self.initialize()
        state_path = self.f.settings / 'state.json'
        state = json.loads(state_path.read_text()) if state_path.exists() else {}
        state['games_applied'] = {'42': 'not-an-object'}
        state_path.write_text(json.dumps(state))
        code, report, output = self.status()
        self.assertEqual((code, report['status']), (2, 'reported'))
        self.assertEqual(self.entry(report)['next']['reason'], 'unreadable')
        self.assertIn('照合できません: status-assignment', output)

    def test_store_without_records_says_so(self):
        self.f.store_root.parent.mkdir(parents=True, exist_ok=True)
        with patch.object(status, '_game_records', return_value=([], 0)):
            _, report, output = self.status()
        self.assertEqual((report['status'], report['games']), ('no-prepared-games', []))
        self.assertIn('初期化の記録がありません', output)

    def test_unplaced_slot_or_missing_payload_leaves_dependencies_undetermined(self):
        self.initialize()
        slot = self.f.steam / 'compatibilitytools.d'
        moved = self.f.root / 'moved-tools'
        slot.rename(moved)
        slot.mkdir(mode=0o700)
        try:
            _, report, output = self.status()
        finally:
            slot.rmdir()
            moved.rename(slot)
        self.assertEqual(report['global']['slot'], 'absent')
        self.assertIn('まだ置かれていません（先に prepare.sh で置いてください）', output)
        entry = self.entry(report)
        self.assertEqual(entry['next'], {'next': 'undetermined', 'reason': 'slot-absent'})
        self.assertEqual((entry['assignment']['kind'], entry['assignment']['current_tool']), ('undetermined', None))
        archive = self.f.fixture.source.archive
        archive.rename(archive.with_suffix('.moved'))
        try:
            _, report, output = self.status()
        finally:
            archive.with_suffix('.moved').rename(archive)
        self.assertEqual(report['global']['payload'], 'unverified')
        self.assertIn('配布物を照合できません', output)
        self.assertEqual(self.entry(report)['next']['next'], 'undetermined')

    def test_slot_mismatch_keeps_the_verified_payload_and_bound_games_stay_in_scope(self):
        self.run_menu('1\n1\n1\n1\n')
        import preparation_payload as payload
        with patch.object(payload, 'verify_fex_runtime_tree',
                          side_effect=status.require.__globals__['Invalid']('existing installation differs from approved generated trees')):
            _, report, output = self.status()
        self.assertEqual((report['global']['payload'], report['global']['slot']), ('verified', 'unverified'))
        self.assertIsNotNone(report['global']['directory'])
        self.assertIn('このバンドルの準備用Protonを照合できません（existing installation differs', output)
        self.assertIn('recovery.shの10で置き直せます', output)
        self.assertNotIn('配布物を照合できません', output)
        entry = self.entry(report)
        self.assertEqual(entry['assignment']['kind'], 'undetermined')
        self.assertTrue(entry['assignment']['current_tool'])
        self.assertEqual(entry['next'], {'next': 'undetermined', 'reason': 'slot-unverified'})
        self.assertNotIn('対象外', output)
        archive = self.f.fixture.source.archive
        archive.rename(archive.with_suffix('.moved'))
        try:
            _, report, output = self.status()
        finally:
            archive.with_suffix('.moved').rename(archive)
        entry = self.entry(report)
        self.assertEqual((entry['assignment']['kind'], entry['next']['next']), ('undetermined', 'undetermined'))
        self.assertIn('判定できません', output)
        self.assertNotIn('対象外', output)

    def test_a_bundle_slot_with_several_differences_shows_their_counts(self):
        # Codex review of 1.4.3, low 2 (1st): status.sh lists every difference of this bundle's slot too;
        # prepare.sh stops at the first one (low 1).
        self.run_menu('1\n1\n1\n1\n')
        _, report, _ = self.status()
        tool = self.f.steam / 'compatibilitytools.d' / report['global']['directory']
        (tool / 'proton').write_bytes(b'#!/bin/sh\nexit 1\n')
        (tool / 'extra').write_bytes(b'extra')
        _, report, output = self.status()
        _, _, listed = self.script('prepare', 'n\n')
        found = report['global']['error']['tree_diagnostic']
        self.assertEqual((found['differing_objects'], found['missing_objects']), (2, 0))
        self.assertIn('。違うもの全部で2件・ないもの0件（結果のJSONに一覧））。配布物と中身が違う場合は', output)
        self.assertNotIn('違うもの全部で', listed)

    def test_a_changed_droiddeck_runtime_points_to_diagnose(self):
        self.run_menu('1\n1\n1\n1\n')
        import preparation_runtime_context as context
        with patch.object(context, 'plan_runtime_environment',
                          side_effect=status.require.__globals__['Invalid']('runtime source/library/label changed since audit')):
            _, report, output = self.status()
            listed_code, _, listed = self.script('prepare', 'y\n')
        self.assertEqual((report['global']['payload'], report['global']['slot']), ('verified', 'unverified'))
        self.assertNotIn('runtime', report['global'])
        self.assertIn('DroidDeckの中の環境が、このツールの書き込みに必要な状態ではありません'
                      '（runtime source/library/label changed since audit）', output)
        self.assertIn('書き込む操作に必須の項目が満たされていません', output)
        self.assertIn('diagnose.sh', output)
        self.assertNotIn('このバンドルの準備用Protonを照合できません', output)
        self.assertIn('diagnose.sh を実行して、その結果を置いてください', listed)
        self.assertNotIn('置いてある準備用Protonが配布物と一致しません', listed)
        self.assertNotIn('することはありません', listed)
        self.assertNotIn('この内容で実行しますか', listed)
        self.assertTrue(listed.endswith('照合できなかったため、何も変更していません。\n'), listed)
        self.assertEqual(listed_code, 1)

    def test_unverified_slot_still_shows_disagreeing_files(self):
        self.initialize()
        self.other_proton(games_entry=False)
        slot = self.f.steam / 'compatibilitytools.d'
        moved = self.f.root / 'moved-tools'
        slot.rename(moved)
        slot.mkdir(mode=0o700)
        try:
            _, report, output = self.status()
        finally:
            slot.rmdir()
            moved.rename(slot)
        entry = self.entry(report)
        self.assertEqual((entry['assignment']['kind'], entry['assignment']['files_kind']), ('undetermined', 'other-disagreeing'))
        self.assertIn('3つのファイルで食い違っています', output)
        self.assertIn('判定できません', output)

    def test_input_changing_during_the_check_is_shown_as_not_checkable(self):
        self.initialize()
        with patch.object(status, 'evaluate_resume',
                          side_effect=status.require.__globals__['Invalid']('input changed during read (mtime_ns,ctime_ns)')):
            _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['next'], {'next': 'undetermined', 'reason': 'changing'})
        self.assertIn('確認できません（動作中または変化中）', output)

    def test_record_problems_are_shown_and_the_next_game_follows(self):
        self.initialize()
        with PrivateStore(self.f.store_root) as store:
            listed = store.inventory()['game_prefixes']
        self.assertEqual(len(listed), 1)
        games = json.loads(self.f.added.read_bytes())
        other = self.f.root / 'other-game' / 'Other.exe'
        other.parent.mkdir()
        other.write_bytes(self.f.exe.read_bytes() + b'other')
        # Another registration stays, so the list itself is not empty.
        self.f.added.write_text(json.dumps([game for game in games if game['appid'] != 42] +
                                           [{'appid': 77, 'exe': str(other), 'name': 'Other'}]))
        _, report, output = self.status()
        self.assertEqual(self.entry(report)['next'], {'next': 'not-listed', 'reason': 'registration-missing'})
        self.assertIn('（登録が見つかりません）', output)
        self.f.added.write_text(json.dumps(games))
        with patch.object(status, '_game_records', return_value=([{**listed[0], 'status': 'failed'}], 1)):
            _, report, output = self.status()
        self.assertEqual(self.entry(report)['next'], {'next': 'stop', 'stage': 'resume-state', 'reason': 'initialization-failed'})
        self.assertIn('読めない初期化記録が1件', output)
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.assertEqual(menu['status'], 'ready-to-launch')
        several = ([listed[0], listed[0]], 0)
        with patch.object(status, '_game_records', return_value=several):
            _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['record'], 'several')
        self.assertIn('同じIDの記録が複数', output)
        with patch.object(ONE['one_pass'], '_game_records', return_value=several):
            _, menu, _, _ = self.run_menu('1\n1\n')
        self.agrees(entry, menu)
        profiles = self.config['game_preparation']['profiles']
        self.config['game_preparation']['profiles'] = [{**profiles[0], 'profile_id': 'other-profile'}]
        _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['next']['stage'], 'profile-selection')
        _, menu, _, _ = self.run_menu('1\n1\n')
        self.agrees(entry, menu)

    def test_archive_is_read_once_and_a_given_inventory_must_match(self):
        self.initialize()
        with patch.object(recheck, 'inspect_archive_from_folder', wraps=recheck.inspect_archive_from_folder) as loose:
            _, report, _ = self.status()
        self.assertEqual(self.entry(report)['next']['next'], 'continue')
        self.assertEqual(loose.call_count, 1)
        with patch.object(recheck, 'inspect_archive_from_folder', wraps=recheck.inspect_archive_from_folder) as loose:
            _, menu, _, _ = self.run_menu('1\n1\nq\n')
        self.assertIsNone(menu)
        self.assertEqual(loose.call_count, 1)
        inventory = recheck.read_payload_inventory(self.config, self.f.fixture.source.root)
        source, _, games = ONE['GAME']['DEP']['TRIAL']['BASE']['selection'].registration_catalog(self.environment)
        common = {'config': self.config, 'directory': self.f.fixture.source.root, 'renderer': self.f.fixture.options['renderer'],
                  'source': source, 'games': games, 'steam': self.f.steam, 'settings': self.f.settings, 'home': self.home,
                  'environment': self.environment, 'runtime_root': self.f.root}
        record, digest = self.game_record()
        other = dataclasses.replace(inventory, archive_sha512='0' * 128)
        with self.assertRaisesRegex(status.require.__globals__['Invalid'], 'payload inventory differs'):
            recheck.plan_recheck(record=record, record_sha256=digest, records='game-prefixes', inventory=other, **common)
        self.assertEqual(recheck.plan_recheck(record=record, record_sha256=digest, records='game-prefixes', inventory=inventory,
                                              **common).inventory, inventory)

    def game_record(self):
        with PrivateStore(self.f.store_root) as store:
            (item,) = store.inventory()['game_prefixes']
            return store.read_record('game-prefixes', item['trial_id'] + '.json')

    def test_one_unreadable_game_does_not_stop_the_others(self):
        self.initialize()
        with patch.object(status, 'evaluate_resume', side_effect=status.require.__globals__['Invalid']('fixture failure')):
            code, report, output = self.status()
        self.assertEqual(code, 2)
        self.assertEqual(report['status'], 'reported')
        self.assertEqual(self.entry(report)['error']['reason'], 'fixture failure')
        self.assertIn('照合できません: status-evaluation / fixture failure', output)


@own_tests_only
class EntryTests(StatusMixin, ONE['OnePassTests']):
    """The operational entry screen (design 3 and 7)."""

    def test_other_input_on_either_screen_cancels_without_writing(self):
        self.initialize()
        before = self.state()
        for answer in ('', 'q\n', '7\n', '14\n', 'x\n'):
            with self.subTest(answer=answer):
                status_code, report, output = self.script('recovery', answer)
                self.assertEqual((status_code, report), (0, None))
                self.assertIn('1. 1本だけ準備する', output)
                self.assertTrue(output.endswith('取り消しました。\n'), output)
                self.assertNotIn('詳細メニュー', output)
        self.assertEqual(before, self.state())

    def test_entry_2_is_the_status_check(self):
        self.initialize()
        before = self.state()
        code, report, _, _ = self.run_menu('2\n')
        self.assertEqual(before, self.state())
        self.assertEqual((code, report['mode']), (2, 'game-status-result'))
        self.assertEqual(self.entry(report)['next']['actions'], ['softdenchi-silent', 'binding'])

    def test_entry_1_is_the_one_pass_preparation_with_operational_wording(self):
        self.use_installer(ONE['DEP']['installer'](silent_noop=True))
        self.pin_silent()
        _, report, output, _ = self.run_menu('1\n1\n1\n1\nq\n')
        self.assertEqual(report['mode'], 'one-pass-game-preparation-result')
        self.assertEqual(report['reason'], 'installation-declined')
        self.assertIn('もう一度 recovery.sh の1 を実行', report['next_step'])
        self.assertIn('recovery.sh の5を使ってください', output)
        self.assertNotIn('メニュー', output)

    def test_each_embedded_script_runs_its_own_use(self):
        import subprocess
        selection = ONE['GAME']['DEP']['TRIAL']['BASE']['selection']
        for entry, answer, expected, absent in (
                # Not refused as a whole, as root too (design: app update 8): only new games are left out.
                ('prepare', 'n\n', '配布物・準備用Proton・登録済みのゲームを照合しています', '1. 1本だけ準備する'),
                ('recovery', 'q\n', '1. 1本だけ準備する', 'この内容で実行しますか？'),
                ('status', '', 'ゲームの状態を確認します', 'この内容で実行しますか？'),
                ('diagnose', '', 'DroidDeckの中の環境を測り', 'この内容で実行しますか？')):
            with self.subTest(entry=entry):
                script = self.f.fixture.source.root / (entry + '.sh')
                script.write_text(selection.selection_script(self.config, entry))
                result = subprocess.run(['bash', str(script)], input=answer, text=True, capture_output=True,
                                        env={**os.environ, 'HOME': str(self.home)}, check=False)
                self.assertIn(result.returncode, (0, 1, 2), result.stderr)
                self.assertIn(expected, result.stdout, result.stderr[-3000:])
                self.assertNotIn(absent, result.stdout)
                self.assertNotIn('詳細メニュー', result.stdout)
                if entry == 'diagnose':
                    # The check before a DroidDeck update is embedded too (preparation_update_check).
                    self.assertIn('本体を更新する前の確認', result.stdout)
                    self.assertNotIn('Traceback', result.stderr)
                script.unlink()
        with self.assertRaises(selection.require.__globals__['Invalid']):
            selection.selection_script(self.config, 'detailed')
        # A bundle without the operational layout has no scripts at all since 1.0.1.
        earlier = {key: value for key, value in self.config.items() if key != 'game_preparation'}
        for entry in ('prepare', 'status', 'diagnose', 'recovery'):
            with self.subTest(earlier=entry), self.assertRaises(selection.require.__globals__['Invalid']):
                selection.selection_script(earlier, entry)


@own_tests_only
class DllStatusTests(StatusMixin, ONE['PrefixDllOnePassTests']):
    def test_initialized_game_needs_the_dll_and_menu_1_places_it(self):
        self.initialize()
        _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['next']['actions'], ['prefix-dll:mfc42-prefix', 'softdenchi-silent', 'binding'])
        self.assertIn('DLL（mfc42.dll）を入れる', output)
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)

    def test_placed_dll_needs_no_asset_file_in_both(self):
        # A game with nothing left to do does not need the asset files (a DLL to place still does).
        self.run_menu('1\n1\n1\n1\n')
        (self.f.fixture.source.root / 'mfc42.dll').unlink()
        _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['next']['next'], 'ready', output)
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)

    def test_a_dll_to_place_with_its_asset_gone_stops_before_writing_in_both(self):
        self.initialize()
        (self.f.fixture.source.root / 'mfc42.dll').unlink()
        _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual((entry['next']['stage'], entry['next']['reason']),
                         ('one-pass-precheck', 'dll-asset:mfc42-prefix:asset-missing'), output)
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)
        self.assertEqual((self.dll_records(), (self.wow64() / 'mfc42.dll').exists()), ([], False))

    def test_the_dll_step_under_the_lock_still_refuses_a_missing_asset(self):
        self.initialize()
        (self.f.fixture.source.root / 'mfc42.dll').unlink()
        proceed = {'next': 'continue', 'actions': ['prefix-dll:mfc42-prefix', 'softdenchi-silent', 'binding'], 'steps': []}
        with patch.object(ONE['one_pass'], 'evaluate_resume', return_value=proceed):
            _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.assertEqual(menu['stage'], 'prefix-dll', menu)
        self.assertIn('asset:asset-missing', menu['reason'])
        self.assertEqual((self.dll_records(), (self.wow64() / 'mfc42.dll').exists()), ([], False))

    def test_every_missing_dll_asset_is_reported_at_once(self):
        recipes = self.config['game_preparation']['recipes']
        first = next(item for item in recipes if item['dependency_id'] == 'mfc42-prefix')
        recipes.append({**first, 'dependency_id': 'second-prefix',
                        'asset': {**first['asset'], 'asset_id': 'second-fixture', 'filename': 'second.dll'}})
        self.config['game_preparation']['profiles'][0]['dependencies'].append('second-prefix')
        (self.f.fixture.source.root / 'second.dll').write_bytes((self.f.fixture.source.root / 'mfc42.dll').read_bytes())
        self.initialize()
        for name in ('mfc42.dll', 'second.dll'):
            (self.f.fixture.source.root / name).unlink()
        _, report, output = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['next']['reason'], 'dll-asset:mfc42-prefix:asset-missing,dll-asset:second-prefix:asset-missing',
                         output)

    def test_entry_1_new_and_resumed_pass_while_asset_timestamps_change_on_every_read(self):
        with FOLDER['touching_asset_folder'](self.f.fixture.source.root) as touched:
            _, report, output, _ = self.run_menu('1\n1\n1\n1\n')
        self.assertEqual(report['status'], 'ready-to-launch', output)
        archive = self.f.fixture.source.archive.name
        self.assertTrue({archive, 'mfc42.dll', 'sdrt-fixture.exe'} <= set(touched), touched)

    def test_resume_passes_while_asset_timestamps_change(self):
        self.initialize()
        with FOLDER['touching_asset_folder'](self.f.fixture.source.root) as touched:
            _, report, output, _ = self.run_menu('1\n1\n1\n')
            self.assertEqual(report['status'], 'ready-to-launch', output)
            self.assertIn(self.f.fixture.source.archive.name, touched)

    def test_a_binding_that_cannot_follow_stops_before_the_dll_and_softdenchi_are_written(self):
        self.use_folder_dependency()
        self.config['game_preparation']['profiles'][0]['dependencies'] = ['softdenchi-runtime', 'mfc42-prefix', 'mfc42-game-folder']
        self.initialize()
        _, report, _ = self.status()
        entry = self.entry(report)
        self.assertEqual(entry['next']['reason'], 'binding-blocked:dependency-not-verified:mfc42-game-folder')
        self.assertEqual(entry['next']['actions'], ['prefix-dll:mfc42-prefix', 'softdenchi-silent'])
        _, menu, output, commands = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)
        self.assertNotIn('この内容で準備する場合は1', output)
        self.assertEqual((commands, self.dll_records(), self.installs()), ([], [], []))
        self.assertFalse((self.wow64() / 'mfc42.dll').exists())

    def test_space_for_the_installer_counts_the_dll_written_before_it(self):
        self.initialize()
        real = dep._capacity
        wow64 = self.wow64()

        def capacity(needs):
            # A filesystem with room for either step alone but not both: the DLL written first uses space.
            used = sum((wow64 / name).stat().st_size for name in ('mfc42.dll',) if (wow64 / name).exists())
            result = real(needs)
            required = sum(need for _, need in needs)
            limit = 2 * self.config['dependency_installation']['asset']['expected_size'] + dep.RESERVE + 10
            return {**result, "sufficient": required + used <= limit}
        with patch.object(dep, '_capacity', capacity), patch.object(ONE['prefix_dll'], 'RESERVE', 1):
            _, report, _ = self.status()
            entry = self.entry(report)
            self.assertEqual((entry['next']['stage'], entry['next']['reason']),
                             ('softdenchi-silent', 'dependency-plan-blocked:insufficient-capacity'))
            steps = {step['step']: step for step in entry['evaluated_steps']}
            self.assertFalse(steps['softdenchi-silent']['capacity_after_earlier_steps']['sufficient'])
            _, menu, _, _ = self.run_menu('1\n1\n1\n')
            self.agrees(entry, menu)
            self.assertEqual(self.dll_records(), [])
            # Without the evaluation the run writes the DLL first and its own plan then stops the same way.
            proceed = {'next': 'continue', 'actions': [], 'steps': []}
            with patch.object(ONE['one_pass'], 'evaluate_resume', return_value=proceed):
                _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.assertEqual((menu['stage'], menu['reason']), (entry['next']['stage'], entry['next']['reason']))
        self.assertEqual([record['phase'] for record in self.dll_records()], ['present-verified'])

    def add_second_dll(self):
        data = ONE['GAME']['synthetic_pe'](extra=b'second synthetic prefix library')
        spec = ONE['DEP']['spec_for'](data, asset_id='second-fixture', filename='second.dll', version='1.0.0.0')
        self.config['game_preparation']['recipes'].append({
            'dependency_id': 'second-prefix', 'revision': 1, 'handler': 'prefix-dll', 'status': 'ready',
            'reason': 'synthetic recipe', 'asset': spec, 'destination': 'syswow64'})
        self.config['game_preparation']['profiles'][0]['dependencies'] = ['softdenchi-runtime', 'mfc42-prefix', 'second-prefix']
        (self.f.fixture.source.root / 'second.dll').write_bytes(data)
        return len(data)

    def test_space_for_a_second_dll_counts_the_first_in_the_prefix(self):
        second = self.add_second_dll()
        first = len(ONE['DLL_DATA'])
        self.initialize()
        real = dep._capacity
        prefix = self.game_compat

        def capacity(needs):
            # Only the prefix's filesystem is short: room for either DLL alone, not both.
            used = sum(path.stat().st_size for path in self.wow64().glob('*.dll') if path.name in ('mfc42.dll', 'second.dll'))
            required = sum(need for path, need in needs if Path(path).is_relative_to(prefix))
            return {**real(needs), "sufficient": required + used <= max(first, second) + 1 + 5}
        with patch.object(dep, '_capacity', capacity), patch.object(ONE['prefix_dll'], 'RESERVE', 1):
            _, report, _ = self.status()
            entry = self.entry(report)
            self.assertEqual((entry['next']['stage'], entry['next']['reason']),
                             ('prefix-dll', 'prefix-dll-blocked:insufficient-capacity'))
            proceed = {'next': 'continue', 'actions': [], 'steps': []}
            with patch.object(ONE['one_pass'], 'evaluate_resume', return_value=proceed):
                _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.assertEqual((menu['stage'], menu['reason']), (entry['next']['stage'], entry['next']['reason']))
        self.assertEqual(len(self.dll_records()), 1)

    def test_different_dll_asset_stops_in_both(self):
        self.initialize()
        path = self.f.fixture.source.root / 'mfc42.dll'
        path.write_bytes(path.read_bytes() + b'changed')
        _, report, _ = self.status()
        entry = self.entry(report)
        self.assertTrue(entry['next']['reason'].startswith('dll-asset:mfc42-prefix:'))
        _, menu, _, _ = self.run_menu('1\n1\n1\n')
        self.agrees(entry, menu)
        self.assertEqual(self.dll_records(), [])


@own_tests_only
class LifecycleStatusTests(StatusMixin, ONE['OnePassTests']):
    """status.sh without depending on the bundle Proton (design: lifecycle 4.1), and what 1.1.0 reads."""

    def prepare(self):
        _, report, output, _ = self.run_menu('1\n1\n1\n1\n')
        self.assertEqual(report['status'], 'ready-to-launch', output)
        self.bundle = next(path.name for path in (self.f.steam / 'compatibilitytools.d').iterdir()
                           if path.name.startswith('SoftDenchi-Prep-Proton '))

    def slot(self, report, name=None):
        (found,) = [item for item in report['slots'] if item['directory'] == (name or self.bundle)]
        return found

    def as_written_by_1_0_0(self):
        """The records, marker and bundle reference in the form 1.0.0 writes."""
        for path in self.f.store_root.rglob('*.json'):
            value = json.loads(path.read_bytes())
            if type(value) is dict and 'tool_version' in value:
                value['tool_version'] = '1.0.0'
                path.write_text(json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2) + '\n')
        (self.f.store_root / 'store.json').write_text(
            json.dumps(store_module.MARKER, sort_keys=True, ensure_ascii=True, indent=2) + '\n')
        for source in self.config['runtime_reference']['runtime_sources'].values():
            source['status'] = 'matched'

    def test_records_of_1_0_0_are_ready_and_nothing_is_written(self):
        self.prepare()
        self.as_written_by_1_0_0()
        before = self.state()
        _, report, output = self.status()
        self.assertEqual(before, self.state())  # store.json included.
        entry = self.entry(report)
        self.assertEqual(entry['next'], {'next': 'ready', 'actions': []}, output)
        self.assertEqual(entry['binding_records'], {'verified': 1, 'running': 0, 'failed_after_writing': 0})
        self.assertEqual(entry['identity'], {'result': 'same', 'changed': []})
        self.assertEqual(report['records'], {'unreadable': [], 'incomplete_assets': [], 'hidden_folders': [],
                                             'old_records': 0})
        self.assertEqual(report['runtime'], {'drift': [], 'unmet': None})
        view = self.slot(report)
        self.assertEqual((view['installation'], view['manifest'], view['contents']), ('recorded', 'usable', 'match'))
        self.assertIn('割り当ての記録: 完了 1件', output)
        self.assertIn('起動できます', output)
        self.assertIn('DroidDeckの中の環境は、このツールを作ったときと同じです。', output)
        self.assertIn('読めない記録、書きかけの資材、残っている隠しフォルダーはありません。', output)

    def test_the_script_names_its_bundle_on_the_first_screen_and_in_the_result(self):
        _, report, output = self.script('status', '')
        digest = self.config['payload']['sha512'][:12]
        first = output.split('\n', 1)[0]
        self.assertIn('ツール 1.4.3 / 束: ' + self.config['payload']['archive'], first)
        self.assertIn(digest, first)
        self.assertEqual(report['bundle_identity'], {'tool_version': '1.4.3', 'archive': self.config['payload']['archive'],
                                                     'sha512_prefix': digest})

    def test_a_droiddeck_update_is_shown_and_a_prepared_game_stays_ready(self):
        self.prepare()
        (self.f.root / 'usr/local/bin/droiddeck-proton-run').write_bytes(b'#!/bin/sh\n# updated\n')
        helper = self.f.root / 'usr/local/bin/steam-compatibility'
        helper.write_text(helper.read_text().replace(repr('\nBL_STORE_SETUP\n'), repr('\nBL_STORE_SETUP updated\n')))
        tool = self.f.steam / 'compatibilitytools.d' / self.bundle
        wrapper = tool / 'droiddeck-proton-wrap'
        wrapper.write_bytes(wrapper.read_bytes() + b'\n# rewritten by DroidDeck\n')
        _, report, output = self.status()
        self.assertEqual([item['name'] for item in report['runtime']['drift']],
                         ['usr/local/bin/steam-compatibility', 'usr/local/bin/droiddeck-proton-run'])
        self.assertIn('違い: script: usr/local/bin/droiddeck-proton-run', output)
        self.assertEqual(self.entry(report)['next'], {'next': 'ready', 'actions': []}, output)
        self.assertEqual((self.slot(report)['manifest'], self.slot(report)['contents']), ('usable', 'match'))

    def test_an_unusable_droiddeck_helper_or_label_is_reported_as_the_runtime_not_the_proton(self):
        self.prepare()
        helper = self.f.root / 'usr/local/bin/steam-compatibility'
        label = self.f.root / 'etc/steam-compatibility-label'
        original = helper.read_bytes()
        cases = (('runtime template not assigned exactly once', lambda: helper.write_bytes(original + b"\nBL_STORE_SETUP += 'x'\n")),
                 ('unsupported runtime label control character', lambda: label.write_bytes(b'a\x01b')))
        for reason, change in cases:
            with self.subTest(reason=reason):
                helper.write_bytes(original)
                change()
                before = self.state()
                _, report, output = self.status()
                _, _, listed = self.script('prepare', 'y\n')
                self.assertNotIn('runtime', report['global'])
                self.assertEqual(report['runtime']['unmet']['reason'], reason)
                for text in (output, listed):
                    self.assertIn('DroidDeckの中の環境が、このツールの書き込みに必要な状態ではありません（' + reason, text)
                    self.assertIn('diagnose.sh', text)
                    self.assertNotIn('準備用Protonを照合できません', text)
                    self.assertNotIn('準備用Protonが配布物と一致しません', text)
                self.assertNotIn('この内容で実行しますか', listed)
                self.assertEqual({name: value for name, value in before.items()},
                                 {name: value for name, value in self.state().items()})

    def test_every_slot_is_listed_with_its_records_contents_and_references(self):
        self.prepare()
        tools = self.f.steam / 'compatibilitytools.d'
        loose = 'SoftDenchi-Prep-Proton loose'
        (tools / loose).mkdir()
        (self.f.settings / 'request.json').write_text(json.dumps({'dir': loose}))
        state_path = self.f.settings / 'state.json'
        state = json.loads(state_path.read_text())
        state['default'] = {'valve': False, 'dir': loose}
        state['pending'] = {'77': {'valve': False, 'dir': loose}}
        state['tools'] = [self.bundle, loose]  # DroidDeck's own list of tools is not a reference.
        state_path.write_text(json.dumps(state))
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '88', loose.replace(' ', '-', 1)))
        before = self.state()
        _, report, output = self.status()
        self.assertEqual(before, self.state())
        view = self.slot(report)
        self.assertEqual(view['references'], [{'file': name, 'app_id': '42'} for name in
                                              ('config.vdf', 'games.json', 'state.json')])
        other = self.slot(report, loose)
        self.assertEqual((other['installation'], other['manifest'], other['contents']), ('none', 'missing', 'unknown'))
        self.assertEqual(sorted((item['file'], item['app_id'] or '') for item in other['references']),
                         [('config.vdf', '88'), ('request.json', ''), ('state.json', ''), ('state.json', '77')])
        self.assertIn('参照: ID 42（config.vdf、games.json、state.json）', output)
        self.assertIn('置いた記録: なし / 照合データ: なし / 中身: 確かめられない', output)
        self.assertEqual(report['unreadable_settings'], [])
        (self.f.settings / 'request.json').write_text('{broken')
        _, report, output = self.status()
        self.assertEqual(report['unreadable_settings'], ['request.json'])
        self.assertIn('読めない設定ファイル: request.json', output)

    def test_the_tool_id_a_folder_registers_is_a_reference_too(self):
        self.prepare()
        tools = self.f.steam / 'compatibilitytools.d'
        odd = 'SoftDenchi-Prep-Proton odd'
        (tools / odd).mkdir()
        for name in ('compatibilitytool.vdf', 'toolmanifest.vdf', 'droiddeck-proton-wrap', 'proton'):
            shutil.copy2(tools / self.bundle / name, tools / odd / name)
        catalog = tools / odd / 'compatibilitytool.vdf'
        catalog.write_text(catalog.read_text().replace(self.bundle.replace(' ', '-', 1), 'Registered-Odd-Tool'))
        config = self.f.steam / 'config/config.vdf'
        config.write_bytes(binding.patch_game_mapping(config.read_bytes(), '88', 'Registered-Odd-Tool'))
        _, report, output = self.status()
        self.assertEqual(self.slot(report, odd)['references'], [{'file': 'config.vdf', 'app_id': '88'}], output)

    def test_a_slot_that_no_longer_matches_its_saved_data_says_why(self):
        self.prepare()
        tool = self.f.steam / 'compatibilitytools.d' / self.bundle
        archive = next(self.f.fixture.source.root.glob('DroidDeck-Proton-*.tar.gz'))
        archive.rename(archive.with_suffix('.moved'))  # Judged from the saved data alone.
        _, report, output = self.status()
        self.assertEqual(self.slot(report)['contents'], 'match', output)
        entry = self.entry(report)
        self.assertEqual(entry['dependencies_basis'], 'assigned-slot', output)
        self.assertEqual(entry['dependencies_slot'], self.bundle)
        self.assertIn('依存の判定の基準: 割り当て先の ' + self.bundle, output)
        self.assertEqual([item['state'] for item in entry['dependencies']], ['present-verified'])
        self.assertEqual(entry['next']['next'], 'undetermined')
        self.assertEqual(entry['assignment_names']['games.json'], self.bundle)
        self.assertIn('次にすること: 判定できません', output)
        games_path = self.f.settings / 'games.json'
        state_path = self.f.settings / 'state.json'
        for path, field in ((games_path, 'games'), (state_path, 'games_applied')):
            with self.subTest(field=field):
                original = path.read_bytes()
                changed = json.loads(original)
                changed[field]['42'] = {'valve': False, 'dir': 'Other-Proton'}
                path.write_text(json.dumps(changed))
                _, report, output = self.status()
                path.write_bytes(original)
                self.assertNotIn('dependencies', self.entry(report), output)
                self.assertEqual(self.entry(report)['dependencies_unavailable'],
                                 '3つの設定が同じ準備用Protonを指していません', output)
        original_proton = (tool / 'proton').read_bytes()
        (tool / 'proton').write_bytes(b'#!/bin/sh\nexit 1\n')
        _, report, output = self.status()
        self.assertEqual(self.slot(report)['contents'], 'differs')
        self.assertIn('中身: 違う（entry-differs proton）', output)
        self.assertNotIn('違うもの全部で', output)  # One difference: shown as before.
        extra = tool / 'extra'
        extra.write_bytes(b'extra')
        _, more_report, more_output = self.status()
        extra.unlink()
        self.assertIn('。違うもの全部で2件・ないもの0件（結果のJSONに一覧））', more_output)
        found = self.slot(more_report)['contents_error']['tree_diagnostic']
        self.assertEqual(sorted((item['check'], item['relative_path'] or '') for item in [found] + found['more']),
                         [('entry-differs', 'proton'), ('unexpected-object', '')])
        entry = self.entry(report)
        self.assertNotIn('dependencies', entry, output)
        self.assertEqual(entry['dependencies_unavailable'], '割り当て先の中身が照合データと一致しません')
        self.assertIn('依存: 判定できません（このバンドルのProtonを照合できず、割り当て先の中身が照合データと一致しません）', output)
        with patch('preparation_payload.verify_fex_runtime_tree', side_effect=OSError(5, 'io')):
            _, report, output = self.status()
        self.assertEqual(self.entry(report)['dependencies_unavailable'], '割り当て先の中身を確かめられません', output)
        # Fable review of 1.4.3, M1: a match with DroidDeck's hook's rewrite is shown and kept.
        (tool / 'proton').write_bytes(original_proton)
        with patch('preparation_payload.verify_fex_runtime_tree', return_value={'hook_rewritten': ['protonfixes/files/bin/zenity']}):
            _, report, output = self.status()
        self.assertEqual(self.slot(report)['hook_rewritten'], ['protonfixes/files/bin/zenity'])
        self.assertIn('DroidDeckのフックが書き換えた形で一致: protonfixes/files/bin/zenity', output)

    def test_unreadable_records_assets_hidden_folders_and_old_records_are_named(self):
        self.prepare()
        (self.f.store_root / 'bindings' / ('binding-' + 'f' * 32 + '.json')).write_text('{broken')
        (self.f.store_root / 'bindings' / ('binding-' + 'f' * 32 + '.json')).chmod(0o600)
        redos = self.f.store_root / 'redos'
        redos.mkdir(mode=0o700, exist_ok=True)
        (redos / 'redo-x.json').write_text('{}')
        (redos / 'redo-x.json').chmod(0o600)
        (self.f.store_root / 'assets/half-r1').mkdir(mode=0o700, parents=True)
        runs = self.f.store_root / 'runs'
        runs.mkdir(mode=0o700, exist_ok=True)
        (runs / 'old.json').write_text('not read')
        probe = self.f.store_root.parent / 'probe-store'
        probe.mkdir(mode=0o700)
        (probe / 'store.json').write_text('{}')
        broken_manifest = self.f.store_root / 'slot-manifests' / ('m' + '0' * 64 + '.json')
        broken_manifest.write_text('{broken')
        broken_manifest.chmod(0o600)
        hidden = self.f.steam / 'steamapps/compatdata/.prefix-preparation-removing-' / 'x'
        hidden.mkdir(parents=True)
        staging = self.f.steam / 'compatibilitytools.d/.prefix-preparation-staging-x'
        staging.mkdir()
        _, report, output = self.status()
        records = report['records']
        self.assertEqual(sorted(records['unreadable']), ['bindings/binding-' + 'f' * 32 + '.json', 'redos/redo-x.json',
                                                        'slot-manifests/m' + '0' * 64 + '.json'])
        self.assertEqual(records['incomplete_assets'], ['half-r1'])
        self.assertEqual(records['hidden_folders'], [str(hidden.parent), str(staging)])
        self.assertEqual(records['old_records'], 2)
        self.assertIn('古い版の記録: 2件', output)
        self.assertIn('書きかけの資材（1件）', output)
        # The unreadable binding record stops only what needs the history; the rest is still shown.
        self.assertEqual(self.entry(report)['binding_records'], 'unreadable')
        self.assertEqual(self.slot(report)['installation'], 'recorded')

    def test_a_changed_game_is_named(self):
        self.prepare()
        added = json.loads(self.added_games().read_text())
        for game in added:
            game['name'] = 'Renamed'
        self.added_games().write_text(json.dumps(added))
        _, report, output = self.status()
        self.assertEqual(self.entry(report)['identity'], {'result': 'changed', 'changed': ['title']})
        self.assertIn('ゲームの照合: 初期化したときと違います（登録の名前）。', output)
        entry = self.entry(report)
        self.assertEqual(entry['error']['check'], 'recheck-game-registration')
        self.assertEqual((entry['dependencies_basis'], [item['state'] for item in entry['dependencies']]),
                         ('bundle', ['present-verified']))

    def added_games(self):
        return Path(self.environment['BL_ADDED_GAMES'])

    def test_unreadable_registrations_still_show_the_slots_and_recorded_ids(self):
        self.prepare()
        self.added_games().write_text('{broken')
        code, report, output = self.status()
        self.assertEqual((code, report['status'], report['games'], report['recorded_app_ids']), (2, 'reported', [], ['42']))
        self.assertEqual(self.slot(report)['contents'], 'match')
        self.assertIn('初期化の記録があるID: 42', output)


class CountedStopCheckTests(unittest.TestCase):
    def test_kept_up_to_a_bound_and_the_rest_counted(self):
        # Codex review of 1.4.2, low 7: the result stays within its size.
        observed = {'clear_in_view': True, 'active_count': 0, 'unknown_count': 0, 'inspected_count': 1,
                    'failure_stages': {}}
        seen = []
        check = status.CountedStopCheck(Path('/nonexistent'), seen=seen, purpose='move')
        with patch('preparation_processes.ProcessStopCheck.check', return_value=observed):
            for _ in range(status.MAX_OBSERVATIONS + 3):
                self.assertEqual(check.check(), observed)
        self.assertEqual(len(seen), status.MAX_OBSERVATIONS + 1)
        self.assertEqual(seen[0], {'check': 'move', 'active_count': 0, 'unknown_count': 0, 'inspected_count': 1,
                                   'failure_stages': {}})
        self.assertEqual(seen[-1], {'check': 'omitted', 'count': 3})


if __name__ == '__main__':
    unittest.main()
