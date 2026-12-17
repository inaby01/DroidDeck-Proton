#!/usr/bin/env python3
"""Game profiles and recipes, and the read-only check of a file in a game's folder."""

import hashlib
import os
import runpy
import struct
import tempfile
import unittest
from pathlib import Path

runpy.run_path(str(Path(__file__).with_name("prepare_game.py")))
import preparation_game_prefix as game
from preparation_common import Invalid

PROFILE = {'profile_id': 'example-game', 'revision': 1, 'title': 'Synthetic game profile', 'edition': 'unconfirmed edition',
           'edition_status': 'unconfirmed', 'dependencies': ['softdenchi-runtime', 'mfc42-candidate'], 'exe_sha256': None}
RECIPES = [{'dependency_id': 'softdenchi-runtime', 'revision': 1, 'handler': 'softdenchi-interactive', 'status': 'ready',
            'reason': 'synthetic recipe'},
           {'dependency_id': 'mfc42-candidate', 'revision': 1, 'handler': 'mfc-local', 'status': 'blocked',
            'reason': 'terms and layout unresolved'}]


def synthetic_pe(machine=0x14C, extra=b''):
    """Smallest header the asset reader accepts; never executed."""
    data = bytearray(0x200)
    data[0:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<H', data, 0x84, machine)
    struct.pack_into('<H', data, 0x94, 0xE0 if machine == 0x14C else 0xF0)
    struct.pack_into('<H', data, 0x98, 0x10B if machine == 0x14C else 0x20B)
    return bytes(data) + extra


DLL = synthetic_pe(extra=b'synthetic runtime library')
EXE_HASH = 'a' * 64


def folder_recipe(exe_hash=EXE_HASH, data=DLL, status='ready', name='mfc42.dll'):
    return {'dependency_id': 'mfc42-game-folder', 'revision': 1, 'handler': 'game-folder-file', 'status': status,
            'reason': 'synthetic game-folder check',
            'file': {'name': name, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(), 'pe_machine': 'x86'},
            'required_by': {'exe_sha256': exe_hash, 'import': 'MFC42.DLL'}}


class ConfigTests(unittest.TestCase):
    def test_a_ready_prefix_dll_recipe_needs_a_reviewed_declaration(self):
        # The one caller of asset_blockers (Fable review 5, L2).
        asset = {'asset_id': 'mfc42-x86', 'revision': 1, 'version': '1', 'purpose': 'synthetic', 'filename': 'mfc42.dll',
                 'format': 'pe', 'pe_machine': 'x86', 'expected_size': len(DLL), 'expected_sha256': hashlib.sha256(DLL).hexdigest(),
                 'hash_kind': 'external-reference', 'hash_reference': 'synthetic', 'source_kind': 'official',
                 'source_reference': 'synthetic', 'acquired_on': '2026-11-19', 'provenance_status': 'operator-reviewed',
                 'terms_status': 'personal-use-reviewed'}
        recipe = {'dependency_id': 'mfc42-prefix', 'revision': 1, 'handler': 'prefix-dll', 'status': 'ready',
                  'reason': 'synthetic', 'destination': 'syswow64', 'asset': asset}
        profile = {**PROFILE, 'dependencies': ['softdenchi-runtime', 'mfc42-prefix']}
        game.validate_game_config({'profiles': [profile], 'recipes': RECIPES + [recipe]})
        for change in ({'provenance_status': 'unconfirmed'}, {'source_kind': 'unknown'}, {'terms_status': 'unconfirmed'},
                       {'expected_sha256': None}, {'expected_size': None}, {'hash_kind': 'local-measurement'},
                       {'hash_reference': None}):
            changed = {**recipe, 'asset': {**asset, **change}}
            with self.subTest(change=change), self.assertRaisesRegex(Invalid, 'not reviewed for use'):
                game.validate_game_config({'profiles': [profile], 'recipes': RECIPES + [changed]})
            game.validate_game_config({'profiles': [PROFILE], 'recipes': RECIPES + [{**changed, 'status': 'blocked'}]})

    def test_game_folder_recipe_is_ready_only_with_a_pinned_profile_exe(self):
        profile = {**PROFILE, 'dependencies': ['softdenchi-runtime', 'mfc42-game-folder'], 'exe_sha256': EXE_HASH}
        _profiles, recipes = game.validate_game_config({'profiles': [profile], 'recipes': RECIPES + [folder_recipe()]})
        self.assertEqual(recipes['mfc42-game-folder']['status'], 'ready')
        broken_recipes = (
            {k: v for k, v in folder_recipe().items() if k != 'file'},
            {**folder_recipe(), 'file': {**folder_recipe()['file'], 'name': '../mfc42.dll'}},
            {**folder_recipe(), 'file': {**folder_recipe()['file'], 'name': 'mfc42.exe'}},
            {**folder_recipe(), 'file': {**folder_recipe()['file'], 'pe_machine': 'arm64'}},
            {**folder_recipe(), 'file': {**folder_recipe()['file'], 'sha256': 'x'}},
            {**folder_recipe(), 'required_by': {'exe_sha256': EXE_HASH}},
            {**RECIPES[1], 'file': folder_recipe()['file']},
            {**folder_recipe(), 'required_by': {'exe_sha256': EXE_HASH, 'import': 'OTHER.DLL'}})
        for recipe in broken_recipes:
            with self.subTest(recipe=recipe), self.assertRaises(Invalid):
                game.validate_game_config({'profiles': [profile], 'recipes': RECIPES + [recipe]})
        for entry in ('not-an-object', ['list'], None, 7):
            with self.subTest(entry=entry), self.assertRaises(Invalid):
                game.validate_game_config({'profiles': [profile], 'recipes': RECIPES + [entry]})
        for changed in ({**profile, 'exe_sha256': None}, {**profile, 'exe_sha256': 'b' * 64}):
            with self.subTest(profile=changed), self.assertRaisesRegex(Invalid, 'game-folder dependency requires'):
                game.validate_game_config({'profiles': [changed], 'recipes': RECIPES + [folder_recipe()]})

    def test_game_folder_file_is_only_read_and_matched_exactly(self):
        spec = folder_recipe()['file']
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            folder = root / 'Game'
            folder.mkdir()
            exe = folder / 'Game.exe'
            exe.write_bytes(synthetic_pe())
            self.assertEqual(game.inspect_game_folder_file(exe, spec)['state'], 'absent')
            (folder / 'MFC42.DLL').write_bytes(DLL)
            before = sorted((p.name, p.stat().st_mtime_ns) for p in folder.iterdir())
            self.assertEqual(game.inspect_game_folder_file(exe, spec), {'state': 'present-verified'})
            self.assertEqual(before, sorted((p.name, p.stat().st_mtime_ns) for p in folder.iterdir()))
            (folder / 'MFC42.DLL').write_bytes(DLL + b'changed')
            self.assertEqual(game.inspect_game_folder_file(exe, spec)['state'], 'incompatible')
            (folder / 'MFC42.DLL').write_bytes(synthetic_pe(0x8664))
            self.assertEqual(game.inspect_game_folder_file(exe, {**spec, 'size': len(synthetic_pe(0x8664))})['state'],
                             'incompatible')
            # Declared x64 and present as x64, but the game executable is x86.
            x64 = synthetic_pe(0x8664)
            declared = {**spec, 'size': len(x64), 'sha256': hashlib.sha256(x64).hexdigest(), 'pe_machine': 'x86_64'}
            self.assertEqual(game.inspect_game_folder_file(exe, declared),
                             {'state': 'incompatible', 'reason': 'architecture differs from the game executable'})
            # Only ASCII names match: the Kelvin sign is not the letter k.
            (folder / '\u212a.dll').write_bytes(DLL)
            self.assertEqual(game.inspect_game_folder_file(exe, {**spec, 'name': 'k.dll'})['state'], 'absent')
            (folder / '\u212a.dll').unlink()
            (folder / 'MFC42.DLL').unlink()
            (root / 'elsewhere.dll').write_bytes(DLL)
            (folder / 'mfc42.dll').symlink_to(root / 'elsewhere.dll')
            self.assertEqual(game.inspect_game_folder_file(exe, spec)['state'], 'incompatible')
            (folder / 'mfc42.dll').unlink()
            os.link(root / 'elsewhere.dll', folder / 'mfc42.dll')
            self.assertEqual(game.inspect_game_folder_file(exe, spec)['state'], 'incompatible')
            (folder / 'mfc42.dll').unlink()
            (folder / 'mfc42.dll').write_bytes(DLL)
            (folder / 'MFC42.dll').write_bytes(DLL)
            if len({p.name for p in folder.iterdir()}) == 3:  # case-sensitive filesystem
                self.assertEqual(game.inspect_game_folder_file(exe, spec)['state'], 'incompatible')


    def test_game_config_rejects_unsafe_declarations(self):
        profiles, _recipes = game.validate_game_config({'profiles': [PROFILE], 'recipes': RECIPES})
        self.assertEqual(list(profiles), ['example-game'])
        for change in ({'recipes': [dict(RECIPES[0]), {**RECIPES[1], 'status': 'ready'}]},
                       {'profiles': [{**PROFILE, 'dependencies': ['unknown-dependency']}]},
                       {'profiles': [{**PROFILE, 'exe_sha256': 'x'}]},
                       {'profiles': [PROFILE, PROFILE]}):
            value = {'profiles': [PROFILE], 'recipes': RECIPES, **change}
            with self.subTest(change=change), self.assertRaises(Invalid):
                game.validate_game_config(value)

    def test_profile_without_dependencies_and_the_default_profile(self):
        bare = {**PROFILE, 'profile_id': 'no-dependencies', 'dependencies': []}
        profiles, _recipes = game.validate_game_config({'profiles': [PROFILE, bare], 'recipes': RECIPES})
        self.assertEqual(profiles['no-dependencies']['dependencies'], [])
        value = {'profiles': [PROFILE, bare], 'recipes': RECIPES}
        # Two profiles without an EXE hash: none is automatic unless the bundle names one.
        value['default_profile'] = 'example-game'
        game.validate_game_config(value)
        pinned = {**PROFILE, 'profile_id': 'pinned', 'exe_sha256': EXE_HASH}
        for wrong in ('unknown', 'pinned', None, 1):
            with self.subTest(default=wrong), self.assertRaises(Invalid):
                game.validate_game_config({'profiles': [PROFILE, bare, pinned], 'recipes': RECIPES, 'default_profile': wrong})
        with self.assertRaises(Invalid):
            game.validate_game_config({'profiles': [PROFILE], 'recipes': RECIPES, 'other': 1})



if __name__ == "__main__":
    unittest.main()
