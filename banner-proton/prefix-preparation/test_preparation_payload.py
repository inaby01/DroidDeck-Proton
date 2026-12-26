#!/usr/bin/env python3
"""Payload identity with generated archives only; no real runtime is executed."""

import gzip
import hashlib
import io
import json
import os
import runpy
import sys
import tarfile
import unittest
from pathlib import Path
from unittest.mock import patch

FIXTURES = runpy.run_path(str(Path(__file__).with_name("test_prepare_game.py")))
import preparation_payload as payload
from preparation_common import Invalid

ROOT = "Example Proton 日本語"
MEMBERS = [("files", "directory", None, 0o755), ("files/bin-arm64", "directory", None, 0o755),
           ("proton", "file", b"#!/bin/sh\nexit 0\n", 0o755),
           ("files/bin-arm64/wine", "file", b"dummy-wine-not-executed", 0o755),
           ("wine", "symlink", "files/bin-arm64/wine", 0o777)]


class PayloadTests(unittest.TestCase):
    write_json = FIXTURES["SettingsFixture"].write_json
    snapshot = FIXTURES["SettingsFixture"].snapshot

    def setUp(self):
        FIXTURES["SettingsFixture"].setUp(self)
        self.archive = self.root / "Example Proton.tar.gz"
        self.installed = self.root / "installed"
        self.installed.mkdir()
        for name, kind, data, mode in MEMBERS:
            path = self.installed / name
            if kind == "directory":
                path.mkdir()
            elif kind == "symlink":
                path.symlink_to(data)
            else:
                path.write_bytes(data)
                path.chmod(mode)
        self.make_archive()

    def make_archive(self, entries=None):
        entries = MEMBERS if entries is None else entries
        with tarfile.open(self.archive, "w:gz") as package:
            root = tarfile.TarInfo(ROOT)
            root.type, root.mode = tarfile.DIRTYPE, 0o755
            package.addfile(root)
            for name, kind, data, mode in entries:
                info = tarfile.TarInfo(name if name.startswith("/") else ROOT + "/" + name)
                info.mode = mode
                info.type = {"file":tarfile.REGTYPE, "directory":tarfile.DIRTYPE, "symlink":tarfile.SYMTYPE,
                             "hardlink":tarfile.LNKTYPE, "fifo":tarfile.FIFOTYPE}[kind]
                if kind == "file":
                    info.size = len(data)
                    package.addfile(info, io.BytesIO(data))
                else:
                    if data is not None:
                        info.linkname = data
                    package.addfile(info)
        self.sha = hashlib.sha512(self.archive.read_bytes()).hexdigest()

    def inspect(self, **kwargs):
        return payload.inspect_archive(kwargs.get("path",self.archive),kwargs.get("sha",self.sha),kwargs.get("root",ROOT))

    def fex_fixture(self):
        self.installed.chmod(0o755)
        (self.installed / 'files/share/fex-emu').mkdir(parents=True)
        self.make_archive(MEMBERS + [('files/share', 'directory', None, 0o755),
                                    ('files/share/fex-emu', 'directory', None, 0o755)])
        directory = self.installed / payload.FEX_RUNTIME_DIRECTORY
        directory.mkdir(mode=0o700)
        return directory, self.inspect()

    def test_fex_contract_accepts_only_the_empty_runtime_directory_without_weakening_strict_verifier(self):
        directory, inventory = self.fex_fixture()
        before = self.snapshot()
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed, inventory)
        result = payload.verify_fex_runtime_tree(self.installed, inventory)
        self.assertEqual(result['runtime_contract'], payload.FEX_RUNTIME_CONTRACT)
        self.assertTrue(result['runtime_directory_empty'])
        self.assertFalse(result['execution_authorized'])
        self.assertEqual(before, self.snapshot())
        self.assertTrue(directory.exists())

    def test_fex_contract_refuses_nonempty_directory_without_reading_configuration(self):
        directory, inventory = self.fex_fixture()
        file = directory / 'DUMMY_PRIVATE.json'
        file.write_text('{"DUMMY_SECRET": true}')
        with patch.object(payload, '_verify_tree') as walk, self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        walk.assert_not_called()
        self.assertIn('DUMMY_SECRET', file.read_text())

    def test_fex_contract_refuses_wrong_modes_and_symlink(self):
        directory, inventory = self.fex_fixture()
        directory.chmod(0o755)
        with self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        directory.chmod(0o700)
        directory.rmdir()
        directory.symlink_to(self.root)
        with self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)

    def test_fex_contract_does_not_ignore_other_extras_or_unprivate_parent(self):
        _directory, inventory = self.fex_fixture()
        extra = self.installed / 'unexpected'
        extra.write_bytes(b'x')
        with self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        extra.unlink()
        self.root.chmod(0o755)
        self.addCleanup(self.root.chmod, 0o700)
        with self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)

    def test_fex_contract_refuses_source_owned_directory_collision(self):
        _directory, _ = self.fex_fixture()
        self.make_archive(MEMBERS + [('files/share', 'directory', None, 0o755),
            ('files/share/fex-emu', 'directory', None, 0o755),
            (payload.FEX_RUNTIME_DIRECTORY, 'directory', None, 0o700)])
        with self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, self.inspect())

    REG = b'WINE REGISTRY Version 2\n;; All keys relative to \\\\Machine\n\n[Software\\\\Wine] 1\n"Version"="synthetic"\n'
    TAIL = (b'\n[Software\\\\Valve\\\\Steam\\\\Apps\\\\CommonRedist\\\\vcredist\\\\2019] 1795176401\n'
            b'"x86 14.28.29334.0"=dword:00000001\n'
            b'\n[Software\\\\Wow6432Node\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes\\\\x86] 1795176401\n'
            b'"Installed"=dword:00000001\n"Version"="v14.51.36247.00"\n')

    def redist_fixture(self, shipped=False):
        """FEX contract tree plus a default prefix template, as DroidDeck sees the preparation slot."""
        self.installed.chmod(0o755)
        template = self.installed / payload.REDIST_TEMPLATE
        template.mkdir(parents=True)
        (template / 'system.reg').write_bytes(self.REG)
        (template / 'system.reg').chmod(0o644)
        (self.installed / 'files/share/fex-emu').mkdir()
        path = payload.FEX_RUNTIME_DIRECTORY
        directory = self.installed / path
        directory.mkdir(mode=0o700)
        extra = []
        if shipped:
            directory.chmod(0o755)
            (directory / 'one.json').write_bytes(b'{}')
            (directory / 'one.json').chmod(0o644)
            extra = [(path, 'directory', None, 0o755), (path + '/one.json', 'file', b'{}', 0o644)]
        self.make_archive(MEMBERS + [('files/share', 'directory', None, 0o755),
                                    ('files/share/fex-emu', 'directory', None, 0o755),
                                    ('files/share/default_pfx_arm64', 'directory', None, 0o755),
                                    (payload.REDIST_REGISTRY, 'file', self.REG, 0o644)] + extra)
        return template, self.inspect()

    def droiddeck_redist_step(self, template, tail=None):
        with open(template / 'system.reg', 'ab') as handle:
            handle.write(self.TAIL if tail is None else tail)
        (template / '.droiddeck-redists').write_bytes(b'synthetic marker list\n')
        (template / '.droiddeck-redists').chmod(0o644)
        (template / '.droiddeck-redists-checked').write_bytes(b'')
        (template / '.droiddeck-redists-checked').chmod(0o644)

    def test_runtime_contract_accepts_only_droiddeck_redist_markers_and_strict_verifier_stays_strict(self):
        template, inventory = self.redist_fixture()
        self.assertIsNone(payload.verify_fex_runtime_tree(self.installed, inventory)['droiddeck_redist'])
        self.droiddeck_redist_step(template)
        before = self.snapshot()
        result = payload.verify_fex_runtime_tree(self.installed, inventory)['droiddeck_redist']
        self.assertEqual(result['contract'], payload.DROIDDECK_REDIST_CONTRACT)
        self.assertEqual((result['registry_sections'], result['registry_appended_bytes']), (2, len(self.TAIL)))
        self.assertEqual(result['registry_tail_sha256'], hashlib.sha256(self.TAIL).hexdigest())
        self.assertEqual(sorted(result['markers']), ['.droiddeck-redists', '.droiddeck-redists-checked'])
        self.assertEqual(before, self.snapshot())
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed, inventory)
        # The checked marker may still be missing right after the step.
        (template / '.droiddeck-redists-checked').unlink()
        payload.verify_fex_runtime_tree(self.installed, inventory)

    def test_slot_check_accepts_the_redist_step_before_the_first_launch_makes_appconfig(self):
        # DroidDeck's redist step runs on the Steam start that adopts the slot; FEX makes AppConfig on the
        # slot's first game launch. Between the two the slot still matches the payload.
        from preparation_installation import verify_slot
        template, inventory = self.redist_fixture()
        (self.installed / payload.FEX_RUNTIME_DIRECTORY).rmdir()
        self.droiddeck_redist_step(template)
        with self.assertRaises(Invalid):
            payload.verify_published_tree(self.installed, inventory)
        result = verify_slot(self.installed, inventory, None)
        self.assertFalse(result['runtime_directory_present'])
        self.assertEqual(result['droiddeck_redist']['registry_sections'], 2)
        # Without AppConfig nothing of FEX's is accepted, so the parent's mode does not matter; with it, it does.
        self.root.chmod(0o755)
        self.addCleanup(self.root.chmod, 0o700)
        verify_slot(self.installed, inventory, None)
        (self.installed / payload.FEX_RUNTIME_DIRECTORY).mkdir(mode=0o700)
        with self.assertRaises(Invalid):
            verify_slot(self.installed, inventory, None)
        self.root.chmod(0o700)
        verify_slot(self.installed, inventory, None)
        # An AppConfig made into a file still differs.
        (self.installed / payload.FEX_RUNTIME_DIRECTORY).rmdir()
        (self.installed / payload.FEX_RUNTIME_DIRECTORY).write_bytes(b'{}')
        with self.assertRaises(Invalid):
            verify_slot(self.installed, inventory, None)

    def test_slot_check_fails_when_appconfig_comes_or_goes_during_the_walk(self):
        from preparation_installation import verify_slot
        _template, inventory = self.redist_fixture()
        directory = self.installed / payload.FEX_RUNTIME_DIRECTORY
        walk = payload._verify_tree
        for present in (False, True):
            if not present:
                directory.rmdir()
            else:
                directory.mkdir(mode=0o700)

            def changing(*args, present=present, **kwargs):
                result = walk(*args, **kwargs)
                directory.rmdir() if present else directory.mkdir(mode=0o700)
                return result
            with patch.object(payload, "_verify_tree", changing), self.assertRaises(Invalid):
                verify_slot(self.installed, inventory, None)
            directory.rmdir() if not present else directory.mkdir(mode=0o700)

    def test_shipped_appconfig_matches_the_archive_before_and_after_redist(self):
        from preparation_installation import verify_slot
        template, inventory = self.redist_fixture(shipped=True)
        payload.verify_tree(self.installed, inventory)
        result = verify_slot(self.installed, inventory, None)
        self.assertEqual(result['runtime_contract'], 'fex-appconfig-shipped-json-v1')
        self.assertTrue(result['runtime_directory_present'])
        self.assertFalse(result['runtime_directory_empty'])
        self.assertIsNone(result['droiddeck_redist'])
        self.droiddeck_redist_step(template)
        self.assertTrue(verify_slot(self.installed, inventory, None, collect=True)['droiddeck_redist'])
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed, inventory)

    def test_shipped_appconfig_rejects_changes(self):
        from preparation_installation import verify_slot
        _, inventory = self.redist_fixture(shipped=True)
        directory = self.installed / payload.FEX_RUNTIME_DIRECTORY
        file = directory / 'one.json'

        def rejected():
            with self.assertRaises(Invalid) as caught:
                verify_slot(self.installed, inventory, None, collect=True)
            return caught.exception

        self.installed.parent.chmod(0o755)
        rejected()
        self.installed.parent.chmod(0o700)
        directory.chmod(0o700)
        self.assertEqual(rejected().tree_diagnostic['differing_fields'], ['mode'])
        directory.chmod(0o755)
        cache = directory / '__pycache__'
        cache.mkdir()
        with patch.object(payload, '_python_cache', return_value={'bytes': 0}) as check:
            rejected()
            check.assert_not_called()
        cache.rmdir()
        extra = directory / 'two.json'
        extra.write_bytes(b'{}')
        rejected()
        extra.unlink()
        file.chmod(0o600)
        rejected()
        file.chmod(0o644)
        file.write_bytes(b'[]')
        self.assertEqual(rejected().tree_diagnostic['differing_fields'], ['sha256'])
        file.write_bytes(b'{}')
        other = self.root / 'outside'
        os.link(file, other)
        rejected()
        file.unlink()
        file.symlink_to(other)
        rejected()
        file.unlink()
        rejected()
        directory.rmdir()
        rejected()

    def test_shipped_appconfig_detects_replacement_after_walk(self):
        _, inventory = self.redist_fixture(shipped=True)
        directory = self.installed / payload.FEX_RUNTIME_DIRECTORY
        walk = payload._verify_tree

        def replace(*args, **kwargs):
            result = walk(*args, **kwargs)
            directory.rename(self.root / 'original')
            directory.mkdir()
            return result

        with patch.object(payload, '_verify_tree', replace), self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)

    def test_unsupported_appconfig_payloads(self):
        path = payload.FEX_RUNTIME_DIRECTORY
        base = MEMBERS + [('files/share', 'directory', None, 0o755), (payload.FEX_FOLDER, 'directory', None, 0o755)]
        valid = (path + '/one.json', 'file', b'{}', 0o644)
        for mode, children in [(0o700, [valid]), (0o755, []), (0o755, [valid, (path + '/dir', 'directory', None, 0o755)]),
                               (0o755, [(path + '/one.json', 'file', b'{}', 0o600)]),
                               (0o755, [(path + '/one.ini', 'file', b'{}', 0o644)]),
                               (0o755, [valid, (path + '/link.json', 'symlink', 'one.json', 0o777)]),
                               (0o755, [valid, (path + '/link.json', 'hardlink', ROOT + '/' + valid[0], 0o644)])]:
            with self.subTest(mode=mode, children=children):
                self.make_archive(base + [(path, 'directory', None, mode)] + children)
                inventory = self.inspect()
                with self.assertRaises(Invalid):
                    payload.fex_contract(inventory)

    def test_saved_fex_rule_must_match_the_inventory(self):
        import preparation_slot_manifest as manifest
        _, inventory = self.redist_fixture(shipped=True)
        slot = 'SoftDenchi-Prep-Proton test'
        record = manifest.build(slot, 't', inventory, {}, 'v')
        self.assertEqual(record['contracts']['fex'], 'fex-appconfig-shipped-json-v1')
        payload.verify_fex_runtime_tree(self.installed, manifest.inventory_of(record))
        record['contracts']['fex'] = 'fex-appconfig-empty-owned-0700-v1'
        with self.assertRaises(Invalid):
            manifest.inventory_of(record)
        self.make_archive(MEMBERS + [('files/share', 'directory', None, 0o755), (payload.FEX_FOLDER, 'directory', None, 0o755)])
        old = manifest.build(slot, 't', self.inspect(), {}, 'v')
        self.assertEqual(old['contracts']['fex'], 'fex-appconfig-empty-owned-0700-v1')
        manifest.inventory_of(old)

    def test_slot_check_refuses_an_empty_shipped_appconfig(self):
        from preparation_installation import verify_slot
        self.fex_fixture()
        self.make_archive(MEMBERS + [('files/share', 'directory', None, 0o755),
            ('files/share/fex-emu', 'directory', None, 0o755),
            (payload.FEX_RUNTIME_DIRECTORY, 'directory', None, 0o700)])
        with self.assertRaises(Invalid):
            verify_slot(self.installed, self.inspect(), None)

    def test_slot_check_counts_a_fex_folder_made_into_a_file_as_a_difference(self):
        from preparation_installation import verify_slot
        _template, inventory = self.redist_fixture()
        folder = self.installed / 'files/share/fex-emu'
        (folder / 'AppConfig').rmdir()
        folder.rmdir()
        folder.write_bytes(b'')
        with self.assertRaises(payload.TreeMismatch):
            verify_slot(self.installed, inventory, None)

    @unittest.skipIf(os.geteuid() == 0, "root searches any folder")
    def test_slot_check_counts_an_unsearchable_fex_folder_as_a_difference(self):
        from preparation_installation import verify_slot
        _template, inventory = self.redist_fixture()
        folder = self.installed / 'files/share/fex-emu'
        folder.chmod(0o600)
        self.addCleanup(folder.chmod, 0o755)
        with self.assertRaises(payload.TreeMismatch):
            verify_slot(self.installed, inventory, None)

    def test_slot_check_without_fex_in_the_payload_stays_the_plain_check(self):
        from preparation_installation import verify_slot
        self.make_archive(MEMBERS)
        result = verify_slot(self.installed, self.inspect(), None)
        self.assertNotIn('runtime_contract', result)

    def test_runtime_contract_refuses_other_registry_changes_and_unsafe_markers(self):
        cases = {
            'other key': b'\n[Software\\\\Wine\\\\DllOverrides] 1\n"mfc42"="native"\n',
            'other value type': b'\n[Software\\\\Valve\\\\Steam\\\\Apps\\\\CommonRedist\\\\DirectX] 1\n"x"=hex:01\n',
            'value before any section': b'\n"Version"="v1"\n',
            'no trailing newline': self.TAIL[:-1],
        }
        for label, tail in cases.items():
            with self.subTest(label=label):
                template, inventory = self.redist_fixture()
                self.droiddeck_redist_step(template, tail)
                with self.assertRaises(Invalid):
                    payload.verify_fex_runtime_tree(self.installed, inventory)
                self.tearDown()
                self.setUp()
        template, inventory = self.redist_fixture()
        # Archive bytes changed in place, with an allowed tail appended.
        (template / 'system.reg').write_bytes(self.REG.replace(b'synthetic', b'Synthetic') + self.TAIL)
        (template / '.droiddeck-redists').write_bytes(b'x')
        with self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        # An allowed tail without DroidDeck's marker file.
        (template / 'system.reg').write_bytes(self.REG + self.TAIL)
        (template / '.droiddeck-redists').unlink()
        with self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        # Unsafe markers: executable, symlink, another name.
        (template / '.droiddeck-redists').write_bytes(b'x')
        (template / '.droiddeck-redists').chmod(0o755)
        with self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        (template / '.droiddeck-redists').unlink()
        (template / '.droiddeck-redists').symlink_to(self.root)
        with self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        (template / '.droiddeck-redists').unlink()
        (template / '.droiddeck-other').write_bytes(b'x')
        with self.assertRaises(Invalid):
            payload.verify_fex_runtime_tree(self.installed, inventory)

    def test_runtime_contract_redist_grammar_bounds_and_diagnostics(self):
        section = (b'\n[Software\\\\Valve\\\\Steam\\\\Apps\\\\CommonRedist\\\\DirectX\\\\Jun2010] 1795176401\n'
                   b'"dxsetup"=dword:00000001\n')
        rejected = {
            'no leading newline': self.TAIL[1:],
            'three path parts': b'\n[Software\\\\Valve\\\\Steam\\\\Apps\\\\CommonRedist\\\\a\\\\b\\\\c] 1\n"x"=dword:00000001\n',
            'string in CommonRedist': b'\n[Software\\\\Valve\\\\Steam\\\\Apps\\\\CommonRedist\\\\a\\\\b] 1\n"x"="v1"\n',
            'other runtime value': (b'\n[Software\\\\Microsoft\\\\VisualStudio\\\\14.0\\\\VC\\\\Runtimes\\\\x86] 1\n'
                                    b'"Path"=dword:00000001\n'),
            'section without values': section + b'\n[Software\\\\Valve\\\\Steam\\\\Apps\\\\CommonRedist\\\\a\\\\b] 1\n',
            'over the size bound': section * (payload.REDIST_TAIL_LIMIT // len(section) + 1),
        }
        for label, tail in rejected.items():
            with self.subTest(label=label):
                template, inventory = self.redist_fixture()
                self.droiddeck_redist_step(template, tail)
                with self.assertRaises(payload.TreeMismatch) as caught:
                    payload.verify_fex_runtime_tree(self.installed, inventory)
                self.assertEqual(caught.exception.tree_diagnostic['check'], 'redist-registry-tail')
                self.assertEqual(caught.exception.tree_diagnostic['relative_path'], payload.REDIST_REGISTRY)
                self.tearDown()
                self.setUp()
        accepted = {'within the size bound': section * (payload.REDIST_TAIL_LIMIT // len(section)),
                    'the step twice': self.TAIL + self.TAIL}
        for label, tail in accepted.items():
            with self.subTest(label=label):
                template, inventory = self.redist_fixture()
                self.droiddeck_redist_step(template, tail)
                self.assertEqual(payload.verify_fex_runtime_tree(self.installed, inventory)['droiddeck_redist']
                                 ['registry_appended_bytes'], len(tail))
                self.tearDown()
                self.setUp()
        template, inventory = self.redist_fixture()
        # Markers alone (registry untouched), and the checked marker alone.
        (template / '.droiddeck-redists').write_bytes(b'x')
        self.assertNotIn('registry_sections', payload.verify_fex_runtime_tree(self.installed, inventory)['droiddeck_redist'])
        (template / '.droiddeck-redists').unlink()
        (template / '.droiddeck-redists-checked').write_bytes(b'')
        payload.verify_fex_runtime_tree(self.installed, inventory)
        # Unsafe markers carry a located diagnostic.
        (template / '.droiddeck-redists-checked').chmod(0o664)
        with self.assertRaises(payload.TreeMismatch) as caught:
            payload.verify_fex_runtime_tree(self.installed, inventory)
        self.assertEqual(caught.exception.tree_diagnostic['check'], 'redist-marker')
        (template / '.droiddeck-redists-checked').chmod(0o644)
        os.link(template / '.droiddeck-redists-checked', self.root / 'second-link')
        with self.assertRaises(payload.TreeMismatch):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        (self.root / 'second-link').unlink()
        # A tail without the marker file, and a mode change of the registry, are refused.
        self.droiddeck_redist_step(template)
        (template / '.droiddeck-redists').unlink()
        with self.assertRaises(payload.TreeMismatch) as caught:
            payload.verify_fex_runtime_tree(self.installed, inventory)
        self.assertEqual(caught.exception.tree_diagnostic['check'], 'redist-marker-missing')
        (template / '.droiddeck-redists').write_bytes(b'x')
        (template / 'system.reg').chmod(0o600)
        with self.assertRaises(payload.TreeMismatch):
            payload.verify_fex_runtime_tree(self.installed, inventory)

    def pycache_fixture(self):
        """FEX contract tree with two reviewed Python sources, as a launched tool sees them."""
        self.installed.chmod(0o755)
        (self.installed / 'files/share/fex-emu').mkdir(parents=True)
        (self.installed / 'pkg').mkdir()
        sources = {'tool.py': b'VALUE = 1\n', 'pkg/mod.py': b'def f():\n    return 2\n', 'pkg/1234.py': b'X = 1\n',
                   'pkg/umu-x.py': b'Y = 1\n'}
        for name, data in sources.items():
            (self.installed / name).write_bytes(data)
            (self.installed / name).chmod(0o644)
        self.make_archive(MEMBERS + [('files/share', 'directory', None, 0o755), ('files/share/fex-emu', 'directory', None, 0o755),
                                    ('pkg', 'directory', None, 0o755)] +
                          [(name, 'file', data, 0o644) for name, data in sources.items()])
        (self.installed / payload.FEX_RUNTIME_DIRECTORY).mkdir(mode=0o700)
        return self.inspect()

    def write_pyc(self, source, name=None, flags=0, mtime=None, size=None, mode=0o644, magic=None):
        import importlib.util
        import struct
        source = self.installed / source
        info = source.stat()
        cache = source.parent / '__pycache__'
        cache.mkdir(mode=0o755, exist_ok=True)
        path = cache / (name or source.stem + '.' + sys.implementation.cache_tag + '.pyc')
        header = (importlib.util.MAGIC_NUMBER if magic is None else magic) + struct.pack(
            '<III', flags, int(info.st_mtime) if mtime is None else mtime, info.st_size if size is None else size)
        path.write_bytes(header + b'synthetic bytecode, never executed')
        path.chmod(mode)
        return path

    def test_runtime_contract_accepts_cpython_caches_beside_reviewed_sources(self):
        inventory = self.pycache_fixture()
        self.assertIsNone(payload.verify_fex_runtime_tree(self.installed, inventory)['python_caches'])
        self.write_pyc('tool.py')
        self.write_pyc('pkg/mod.py')
        # Module stems that start with a digit or contain '-', and a cache of another CPython version.
        self.write_pyc('pkg/1234.py')
        self.write_pyc('pkg/umu-x.py')
        self.write_pyc('pkg/mod.py', name='mod.cpython-39.pyc', magic=b'\x61\x0d\r\n')
        result = payload.verify_fex_runtime_tree(self.installed, inventory)
        caches = result['python_caches']
        self.assertEqual(caches['contract'], payload.PYTHON_CACHE_CONTRACT)
        self.assertEqual({name: item['files'] for name, item in caches['directories'].items()},
                         {'__pycache__': 1, 'pkg/__pycache__': 4})
        self.assertEqual(payload.runtime_writes(result), {'python_caches': caches})
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed, inventory)

    def test_python_caches_are_accepted_only_with_appconfig(self):
        # Before the first launch only DroidDeck's redist step is expected (stage G saw nothing else there).
        inventory = self.pycache_fixture()
        self.write_pyc('tool.py')
        payload.verify_fex_runtime_tree(self.installed, inventory)
        (self.installed / payload.FEX_RUNTIME_DIRECTORY).rmdir()
        with self.assertRaises(payload.TreeMismatch):
            payload.verify_fex_runtime_tree(self.installed, inventory)

    def test_runtime_contract_refuses_other_python_cache_content(self):
        cases = {
            'no reviewed source': {'source': 'tool.py', 'name': 'other.cpython-314.pyc'},
            'optimized name': {'source': 'tool.py', 'name': 'tool.cpython-314.opt-1.pyc'},
            'not a CPython magic': {'source': 'tool.py', 'magic': b'\x00\x00\x00\x00'},
            'other magic for this tag': {'source': 'tool.py', 'magic': b'\x01\x00\r\n'},
            'hash-based pyc': {'source': 'tool.py', 'flags': 1},
            'other source mtime': {'source': 'tool.py', 'mtime': 1},
            'other source size': {'source': 'tool.py', 'size': 1},
            'executable': {'source': 'tool.py', 'mode': 0o755},
        }
        for label, kwargs in cases.items():
            with self.subTest(label=label):
                inventory = self.pycache_fixture()
                self.write_pyc(**kwargs)
                with self.assertRaises(payload.TreeMismatch) as caught:
                    payload.verify_fex_runtime_tree(self.installed, inventory)
                self.assertEqual(caught.exception.tree_diagnostic['check'], 'python-cache')
                expected_field = {'hash-based pyc': 'pyc-flags', 'not a CPython magic': 'pyc-magic',
                                  'other magic for this tag': 'pyc-magic', 'other source mtime': 'source-mtime-or-size'}
                if label in expected_field:
                    self.assertEqual(caught.exception.tree_diagnostic['differing_fields'], [expected_field[label]])
                self.tearDown()
                self.setUp()
        inventory = self.pycache_fixture()
        self.write_pyc('tool.py')
        (self.installed / '__pycache__/notes.txt').write_bytes(b'x')
        with self.assertRaises(payload.TreeMismatch):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        (self.installed / '__pycache__/notes.txt').unlink()
        (self.installed / '__pycache__').chmod(0o775)
        with self.assertRaises(payload.TreeMismatch):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        (self.installed / '__pycache__').chmod(0o755)
        # A cache somewhere without reviewed sources, or a changed source, is still refused.
        (self.installed / 'files/__pycache__').mkdir()
        with self.assertRaises(payload.TreeMismatch):
            payload.verify_fex_runtime_tree(self.installed, inventory)
        (self.installed / 'files/__pycache__').rmdir()
        (self.installed / 'tool.py').write_bytes(b'VALUE = 2\n')
        with self.assertRaises(payload.TreeMismatch):
            payload.verify_fex_runtime_tree(self.installed, inventory)

    def test_inspection_no_write_extract_or_process(self):
        before = self.snapshot()
        with patch("subprocess.Popen",side_effect=AssertionError("no process")), patch("tarfile.TarFile.extractall",side_effect=AssertionError("no extraction")):
            inventory = self.inspect()
        self.assertEqual(before,self.snapshot())
        self.assertEqual(inventory.entries["files/bin-arm64/wine"]["sha256"],hashlib.sha256(MEMBERS[3][2]).hexdigest())
        self.assertEqual(inventory.summary()["writes"],[])
        self.assertEqual(inventory.summary()["checksum_source"],"operator-declared")
        self.assertIn("payload-provenance-unreviewed",inventory.summary()["blockers"])

    def test_complete_installed_tree_matches_without_writes(self):
        inventory = self.inspect()
        before = self.snapshot()
        result = payload.verify_tree(self.installed,inventory)
        self.assertTrue(result["tree_matches"])
        self.assertFalse(result["preparation_complete"])
        self.assertFalse(result["external_link_targets_checked"])
        self.assertEqual(before,self.snapshot())

    def test_wrong_checksum_or_root_rejected(self):
        for options in ({"sha":"0"*128},{"sha":"x"*128},{"root":"Wrong Root"},{"root":"../Root"}):
            with self.subTest(options=options), self.assertRaises(Invalid):
                self.inspect(**options)

    def test_absolute_and_parent_paths_and_duplicate_members_rejected(self):
        for name in ("/escape","../escape","files/../escape","files//escape",".env","files/.env.local","proton"):
            with self.subTest(name=name):
                self.make_archive(MEMBERS+[(name,"file",b"never-written",0o644)])
                with self.assertRaises(Invalid):
                    self.inspect()
        self.assertFalse((self.root / "escape").exists())

    def test_special_or_privileged_members_rejected(self):
        for member in (("pipe","fifo",None,0o600),("special","file",b"x",0o4755)):
            self.make_archive(MEMBERS+[member])
            with self.assertRaises(Invalid):
                self.inspect()

    def test_file_cannot_be_parent_of_another_member(self):
        self.make_archive(MEMBERS+[("proton/child","file",b"x",0o644)])
        with self.assertRaises(Invalid):
            self.inspect()

    def test_link_cannot_be_parent_of_another_member(self):
        self.make_archive(MEMBERS+[("wine/child","file",b"x",0o644)])
        with self.assertRaises(Invalid):
            self.inspect()

    def test_missing_explicit_parent_rejected(self):
        self.make_archive([("missing/child","file",b"x",0o644)])
        with self.assertRaises(Invalid):
            self.inspect()

    def test_compressed_member_and_expanded_limits(self):
        for key, limit in (("MAX_ARCHIVE",10),("MAX_MEMBER",2),("MAX_EXPANDED",2),("MAX_MEMBERS",2)):
            with self.subTest(key=key), patch.object(payload,key,limit), self.assertRaises(Invalid):
                self.inspect()

    def test_parser_allocation_request_is_bounded(self):
        reader = payload._Reader(io.BytesIO(b"data"),4)
        for size in (-1,payload.CHUNK+1):
            with self.assertRaises(Invalid):
                reader.read(size)
        self.assertEqual(reader.read(4),b"data")

    def test_truncated_gzip_and_invalid_tar_rejected(self):
        original = self.archive.read_bytes()
        for raw in (original[:-12],gzip.compress(b"not a tar"),b"not gzip",
                    b"\x1f\x8b\x08\0\0\0\0\0\0\x03\x07" + b"\0"*8):
            self.archive.write_bytes(raw)
            self.sha = hashlib.sha512(raw).hexdigest()
            with self.assertRaises((Invalid,OSError)):
                self.inspect()

    def test_unexpected_installed_file_or_python_cache_rejected(self):
        inventory = self.inspect()
        extra = self.installed / "__pycache__"
        extra.mkdir()
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)

    def test_missing_or_modified_installed_binary_rejected(self):
        inventory = self.inspect()
        path = self.installed / "files/bin-arm64/wine"
        path.write_bytes(b"modified")
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)
        path.unlink()
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)

    def test_changed_executable_mode_rejected(self):
        inventory = self.inspect()
        (self.installed / "proton").chmod(0o644)
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)

    def test_changed_link_or_linked_regular_file_rejected(self):
        inventory = self.inspect()
        link = self.installed / "wine"
        link.unlink()
        link.symlink_to(self.exe)
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)
        link.unlink()
        link.symlink_to("files/bin-arm64/wine")
        regular = self.installed / "proton"
        regular.unlink()
        regular.symlink_to(self.exe)
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)

    def test_external_symlink_is_not_followed_or_declared_verified(self):
        self.make_archive(MEMBERS+[("outside","symlink",str(self.exe),0o777)])
        (self.installed / "outside").symlink_to(self.exe)
        inventory = self.inspect()
        self.assertEqual(inventory.external_links,1)
        self.assertIn("external-link-targets-unverified",inventory.summary()["blockers"])
        self.assertTrue(payload.verify_tree(self.installed,inventory)["tree_matches"])

    def test_hardlink_identity_and_link_count_checked(self):
        self.make_archive(MEMBERS+[("wine-hard","hardlink",ROOT+"/files/bin-arm64/wine",0o755)])
        os.link(self.installed / "files/bin-arm64/wine",self.installed / "wine-hard")
        inventory = self.inspect()
        self.assertTrue(payload.verify_tree(self.installed,inventory)["tree_matches"])
        os.link(self.installed / "wine-hard",self.root / "external-hardlink")
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)

    def test_independent_copy_cannot_replace_hardlink(self):
        self.make_archive(MEMBERS+[("wine-hard","hardlink",ROOT+"/files/bin-arm64/wine",0o755)])
        copy_path = self.installed / "wine-hard"
        copy_path.write_bytes(MEMBERS[3][2])
        copy_path.chmod(0o755)
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,self.inspect())

    def test_external_hardlink_on_regular_member_rejected(self):
        inventory = self.inspect()
        os.link(self.installed / "proton",self.root / "outside")
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)

    def test_hardlinks_outside_or_missing_target_rejected(self):
        for target in ("/outside",ROOT+"/missing",ROOT+"/wine"):
            self.make_archive(MEMBERS+[("hard","hardlink",target,0o755)])
            with self.assertRaises(Invalid):
                self.inspect()

    def hook_rewrite(self, rewritten=b"dummy-wine-not-execute!"):
        """A fixture rewrite of files/bin-arm64/wine as DroidDeck's hook makes one (same size)."""
        original = hashlib.sha256(MEMBERS[3][2]).hexdigest()
        table = {("files/bin-arm64/wine", original): hashlib.sha256(b"dummy-wine-not-execute!").hexdigest()}
        self.enterContext(unittest.mock.patch.object(payload, "HOOK_REWRITES", table))
        path = self.installed / "files/bin-arm64/wine"
        path.write_bytes(rewritten)
        return path

    def test_the_hooks_rewrite_of_a_static_program_is_accepted_exactly(self):
        inventory = self.inspect()
        self.hook_rewrite()
        result = payload.verify_published_tree(self.installed, inventory)
        self.assertTrue(result["tree_matches"])
        self.assertEqual(result["hook_rewritten"], ["files/bin-arm64/wine"])
        self.assertEqual(result["checked_members"], len(MEMBERS))
        # Fable review of 1.4.3, L2: a staged tree, just unpacked, is never rewritten by the hook.
        with self.assertRaises(payload.TreeMismatch):
            payload.verify_tree(self.installed, inventory)

    def test_other_bytes_mode_or_place_than_the_rewrite_are_rejected(self):
        inventory = self.inspect()
        path = self.hook_rewrite(b"dummy-wine-not-execute?")  # Same size, other bytes.
        with self.assertRaises(payload.TreeMismatch) as caught:
            payload.verify_published_tree(self.installed, inventory)
        self.assertEqual(caught.exception.tree_diagnostic["differing_fields"], ["sha256"])
        path.write_bytes(b"dummy-wine-not-execute!")
        path.chmod(0o700)
        with self.assertRaises(payload.TreeMismatch):
            payload.verify_published_tree(self.installed, inventory)
        path.chmod(0o755)
        self.assertTrue(payload.verify_published_tree(self.installed, inventory)["tree_matches"])
        # The rewrite is known per path and the archive's file: elsewhere the same bytes differ.
        other = {(key[0] + "-other", key[1]): value for key, value in payload.HOOK_REWRITES.items()}
        with unittest.mock.patch.object(payload, "HOOK_REWRITES", other), self.assertRaises(payload.TreeMismatch):
            payload.verify_published_tree(self.installed, inventory)
        # And per the archive's file: for another original the same bytes differ.
        other = {(key[0], "0" * 64): value for key, value in payload.HOOK_REWRITES.items()}
        with unittest.mock.patch.object(payload, "HOOK_REWRITES", other), self.assertRaises(payload.TreeMismatch):
            payload.verify_published_tree(self.installed, inventory)

    def test_the_known_rewrite_is_zenitys(self):
        # protonfixes' static zenity of 11-14.8-softdenchi-r4 to r6 and its rewrite by the hook of DroidDeck
        # 0.8.0085 (static_programs.c, computed from the file). r2 and r3's entry went in 2.0.3.
        self.assertEqual(payload.HOOK_REWRITES, {
        ("protonfixes/files/bin/zenity", "bcb842a9ecdd0c105e9a5629477a620ac5391099e26a764ea7682d6285b9fc6a"):
            "61bf6241478baeab7712554865d177f7649047f81149453dad8d58ef8b183667"})

    def test_every_differing_object_is_listed_once(self):
        inventory = self.inspect()
        (self.installed / "proton").write_bytes(b"#!/bin/sh\nexit 1\n")
        (self.installed / "files/bin-arm64/wine").write_bytes(b"modified")
        (self.installed / "extra").write_bytes(b"extra")
        with self.assertRaises(payload.TreeMismatch) as caught:
            payload.verify_published_tree(self.installed, inventory, collect=True)
        found = caught.exception.tree_diagnostic
        listed = [found] + found["more"]
        self.assertEqual(found["differing_objects"], 3)
        self.assertEqual(found["missing_objects"], 0)
        self.assertEqual(sorted(item.get("relative_path") or "" for item in listed),
                         ["", "files/bin-arm64/wine", "proton"])
        self.assertEqual([item["check"] for item in listed].count("unexpected-object"), 1)
        self.assertNotIn("extra", json.dumps(found))  # An unexpected object's name is not reported.
        (self.installed / "extra").unlink()
        (self.installed / "proton").unlink()
        with self.assertRaises(payload.TreeMismatch) as caught:
            payload.verify_published_tree(self.installed, inventory, collect=True)
        self.assertEqual((caught.exception.tree_diagnostic["relative_path"],
                          caught.exception.tree_diagnostic["missing_objects"]), ("files/bin-arm64/wine", 1))

    def test_one_difference_keeps_the_diagnostic_of_before(self):
        inventory = self.inspect()
        (self.installed / "files/bin-arm64/wine").write_bytes(b"modified")
        for collect in (False, True):
            with self.subTest(collect=collect), self.assertRaises(payload.TreeMismatch) as caught:
                payload.verify_published_tree(self.installed, inventory, collect=collect)
            self.assertEqual(caught.exception.tree_diagnostic, {
                "check": "entry-differs", "relative_path": "files/bin-arm64/wine",
                "differing_fields": ["sha256", "size"], "expected_mode": "0755", "actual_mode": "0755"})

    def test_without_collecting_the_first_difference_stops_the_walk(self):
        # Fable review of 1.4.3, L4: the checks that write (two umask variants) stop at the first one.
        inventory = self.inspect()
        (self.installed / "proton").write_bytes(b"#!/bin/sh\nexit 1\n")
        (self.installed / "files/bin-arm64/wine").write_bytes(b"modified")
        directory = self.installed / "files/bin-arm64"
        for check in (payload.verify_tree, payload.verify_published_tree):
            with self.subTest(check=check.__name__), self.assertRaises(payload.TreeMismatch) as caught:
                check(self.installed, inventory)
            self.assertNotIn("more", caught.exception.tree_diagnostic)
        directory.chmod(0o000)
        self.addCleanup(directory.chmod, 0o755)
        (self.installed / "proton").write_bytes(MEMBERS[2][2])
        with self.assertRaises(payload.TreeMismatch) as caught:
            payload.verify_published_tree(self.installed, inventory)
        self.assertEqual(caught.exception.tree_diagnostic["relative_path"], "files/bin-arm64")

    def test_a_differing_directory_is_not_entered(self):
        # Fable review of 1.4.3, M2: its mode may not let it be read; what is under it is not counted.
        inventory = self.inspect()
        directory = self.installed / "files/bin-arm64"
        directory.chmod(0o000)
        self.addCleanup(directory.chmod, 0o755)
        (self.installed / "proton").write_bytes(b"#!/bin/sh\nexit 1\n")
        with self.assertRaises(payload.TreeMismatch) as caught:
            payload.verify_published_tree(self.installed, inventory, collect=True)
        found = caught.exception.tree_diagnostic
        self.assertEqual(sorted((item["relative_path"], tuple(item["differing_fields"])) for item in [found] + found["more"]),
                         [("files/bin-arm64", ("mode",)), ("proton", ("sha256",))])
        self.assertEqual((found["differing_objects"], found["missing_objects"], found["directories_not_entered"]), (2, 0, 1))
        directory.chmod(0o755)
        (self.installed / "proton").write_bytes(MEMBERS[2][2])
        self.assertTrue(payload.verify_published_tree(self.installed, inventory, collect=True)["tree_matches"])

    def test_only_missing_objects_are_counted_too(self):
        # Codex review of 1.4.3 (2nd), low 1.
        inventory = self.inspect()
        (self.installed / "proton").unlink()
        with self.assertRaises(payload.TreeMismatch) as caught:
            payload.verify_published_tree(self.installed, inventory, collect=True)
        self.assertEqual((caught.exception.tree_diagnostic["check"], caught.exception.tree_diagnostic["differing_objects"],
                          caught.exception.tree_diagnostic["missing_objects"]), ("missing-objects", 0, 1))
        with self.assertRaises(payload.TreeMismatch) as caught:
            payload.verify_published_tree(self.installed, inventory)
        self.assertNotIn("missing_objects", caught.exception.tree_diagnostic)

    def test_listed_differences_are_bounded(self):
        names = [f"files/x{index:02d}" for index in range(40)]
        self.make_archive(MEMBERS + [(name, "file", b"x", 0o644) for name in names])
        inventory = self.inspect()
        for name in names:
            (self.installed / name).write_bytes(b"y")
        with self.assertRaises(payload.TreeMismatch) as caught:
            payload.verify_published_tree(self.installed, inventory, collect=True)
        self.assertEqual(caught.exception.tree_diagnostic["differing_objects"], 40)
        self.assertEqual(len(caught.exception.tree_diagnostic["more"]), payload.MORE_DIFFERENCES)

    def test_only_explicit_generated_registration_overlays_allowed(self):
        inventory = self.inspect()
        raw = b"generated wrapper, not executed"
        path = self.installed / "droiddeck-proton-wrap"
        path.write_bytes(raw)
        path.chmod(0o755)
        overlay = {path.name:{"kind":"file","mode":0o755,"size":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}}
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)
        self.assertTrue(payload.verify_tree(self.installed,inventory,overlay)["tree_matches"])
        overlay[path.name]["sha256"] = "0"*64
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory,overlay)

    def test_binary_overlay_cannot_override_archive_integrity(self):
        entry = {"kind":"file","mode":0o755,"size":0,"sha256":"0"*64}
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,self.inspect(),{"proton":entry})

    def test_malformed_overlay_rejected(self):
        for entry in ({"kind":"symlink","mode":0o777,"size":0,"sha256":"0"*64},
                      {"kind":"file","mode":0o755,"size":0,"sha256":"x"*64}):
            with self.assertRaises(Invalid):
                payload.verify_tree(self.installed,self.inspect(),{"user_settings.py":entry})

    def test_archive_or_installed_root_symlink_rejected(self):
        link = self.root / "linked.tar.gz"
        link.symlink_to(self.archive)
        with self.assertRaises(Invalid):
            self.inspect(path=link)
        link = self.root / "linked-root"
        link.symlink_to(self.installed,target_is_directory=True)
        with self.assertRaises(Invalid):
            payload.verify_tree(link,self.inspect())

    def test_oversized_extended_header_rejected_before_metadata_read(self):
        info = tarfile.TarInfo(ROOT)
        info.type = tarfile.DIRTYPE
        header = tarfile.TarInfo("pax")
        header.type, header.size = tarfile.XHDTYPE, payload.CHUNK * 2
        raw = gzip.compress(info.tobuf(format=tarfile.USTAR_FORMAT) + header.tobuf(format=tarfile.USTAR_FORMAT) + b"\0" * 1024)
        self.archive.write_bytes(raw)
        self.sha = hashlib.sha512(raw).hexdigest()
        with self.assertRaisesRegex(Invalid,"extended payload header"):
            self.inspect()

    def test_root_permissions_are_part_of_identity(self):
        inventory = self.inspect()
        self.installed.chmod(0o700)
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)

    def test_parent_directory_replaced_by_link_during_hash_is_detected(self):
        inventory = self.inspect()
        original_hash = payload._hash
        old = self.installed / "files/bin-arm64"
        moved = self.installed / "files/moved"
        def mutate(stream, size):
            result = original_hash(stream,size)
            if old.is_dir() and not old.is_symlink():
                old.rename(moved)
                old.symlink_to(self.exe.parent,target_is_directory=True)
            return result
        with patch.object(payload,"_hash",side_effect=mutate), self.assertRaises((Invalid,OSError)):
            payload.verify_tree(self.installed,inventory)

    def test_file_modified_after_hash_is_detected(self):
        inventory = self.inspect()
        original_hash = payload._hash
        def mutate(stream, size):
            result = original_hash(stream,size)
            path = self.installed / "files/bin-arm64/wine"
            path.write_bytes(path.read_bytes()+b"changed")
            return result
        with patch.object(payload,"_hash",side_effect=mutate), self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)

    def test_mutated_inventory_cannot_approve_modified_binary(self):
        inventory = self.inspect()
        raw = b"tampered"
        (self.installed / "proton").write_bytes(raw)
        inventory.entries["proton"].update(size=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        with self.assertRaises(Invalid):
            payload.verify_tree(self.installed,inventory)

    def test_selected_metadata_capture_remains_private_and_hash_bound(self):
        inventory = payload.inspect_archive(self.archive,self.sha,ROOT,capture=("proton",))
        self.assertEqual(inventory.captured["proton"],MEMBERS[2][2])
        self.assertEqual(inventory.digest,self.inspect().digest)
        self.assertNotIn("#!/bin/sh",repr(inventory))
        self.assertNotIn("#!/bin/sh",json.dumps(inventory.summary()))

    def test_metadata_capture_has_fixed_memory_limit(self):
        self.make_archive(MEMBERS+[("large","file",b"x"*(payload.CHUNK+1),0o644)])
        with self.assertRaises(Invalid):
            payload.inspect_archive(self.archive,self.sha,ROOT,capture=("large",))

    def test_invalid_capture_selector_is_refused(self):
        for capture in (("../outside",),("proton","proton")):
            with self.assertRaises(Invalid):
                payload.inspect_archive(self.archive,self.sha,ROOT,capture=capture)

    def test_inventory_repr_omits_full_member_contents(self):
        inventory = self.inspect()
        self.assertNotIn("files/bin-arm64/wine",repr(inventory))
        self.assertNotIn("files/bin-arm64/wine",json.dumps(inventory.summary()))


if __name__ == "__main__":
    unittest.main()
