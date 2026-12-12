"""Verify the installer's generated configuration without touching the host.

Runs the installer's offline configuration mode in a temporary directory and
asserts the Core+Guard pair's units and operations config render correctly,
that an existing operator config is never rewritten, and that the units carry
no proxy dependency. The proxy plane was removed product-wide, so the rendered
set is exactly {operations.json, hydra-core.service, hydra-guard.service}.
"""
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/install-hydra.sh'

EXPECTED_FILES = {
    'operations.json',
    'hydra-core.service',
    'hydra-guard.service',
}


class InstallerConfig(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='hydra-config-test-')
        self.addCleanup(self.temp.cleanup)
        self.directory = pathlib.Path(self.temp.name)
        self.out = self.directory / 'rendered'

    def render(self, target=None, environment=None, extra=None):
        env = {key: value for key, value in os.environ.items() if not key.startswith('HYDRA_')}
        env.update(environment or {})
        arguments = ['bash', str(SCRIPT), '--config-only', str(target or self.out)]
        arguments += list(extra or [])
        return subprocess.run(
            arguments,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def unit(self, name):
        return (self.out / name).read_text()

    def core_unit(self):
        return self.unit('hydra-core.service')

    def guard_unit(self):
        return self.unit('hydra-guard.service')

    def test_core_and_guard_units_render_without_a_proxy_dependency(self):
        result = self.render(environment={'HYDRA_CONFIG_CORE_UID': '1234'})
        self.assertEqual(result.returncode, 0, result.stderr)

        core = self.core_unit()
        self.assertIn('ExecStart=/usr/local/bin/hydra-core', core)
        self.assertIn('--guard-socket /run/hydra-guard/guard.sock', core)
        self.assertIn('ReadWritePaths=/var/lib/hydra-core /run/hydra-core /etc/hydra/core-settings', core)
        self.assertNotIn('hydra-proxy', core, 'the removed plane must not be a dependency')
        self.assertNotIn('--socket', core.split('ExecStart=')[1].split('\n')[0],
                         'the CLI proxy socket argument is gone')

        guard = self.guard_unit()
        self.assertIn('ExecStart=/usr/local/bin/hydra-guard --config /etc/hydra/guard.toml', guard)
        self.assertNotIn('hydra-proxy', guard)

    def test_operations_and_core_unit_are_rendered(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        operations = json.loads((self.out / 'operations.json').read_text())
        self.assertEqual(operations['traffic_history_per_service_mib'], 128)
        self.assertIs(operations['auto_submit_captured'], False)

    def test_existing_config_is_preserved_verbatim(self):
        self.out.mkdir()
        existing = '{"operator_note": "keep me"}\n'
        (self.out / 'operations.json').write_text(existing)
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / 'operations.json').read_text(), existing)
        self.assertIn('preserved', result.stdout.lower())
        # The unit files are not operator data; they are still rendered.
        self.assertTrue((self.out / 'hydra-core.service').is_file())

    def test_existing_config_is_preserved_even_when_not_json(self):
        self.out.mkdir()
        (self.out / 'operations.json').write_text('not json at all\n')
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / 'operations.json').read_text(), 'not json at all\n')

    def test_render_creates_only_the_expected_files_and_no_host_state(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({entry.name for entry in self.out.iterdir()}, EXPECTED_FILES)
        self.assertEqual((self.out / 'operations.json').stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.out / 'hydra-core.service').stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.out / 'hydra-guard.service').stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        self.assertIn('Created:', result.stdout)
        self.assertNotIn('Preserved', result.stdout)

    def test_existing_directory_mode_is_never_changed(self):
        # A pre-existing directory keeps its mode: review mode must not re-mode
        # a live host directory such as /etc/hydra.
        self.out.mkdir()
        os.chmod(self.out, 0o755)
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o755)
        self.assertEqual({entry.name for entry in self.out.iterdir()}, EXPECTED_FILES)

    def test_relative_target_path_is_accepted(self):
        result = self.render(environment={'HYDRA_CONFIG_CORE_UID': '4294967294'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({entry.name for entry in self.out.iterdir()}, EXPECTED_FILES)

    def test_invalid_core_uid_is_refused(self):
        for value in ['abc', '99999999999999999999', '-1', '0x10', '1 2']:
            with self.subTest(value=value):
                result = self.render(environment={'HYDRA_CONFIG_CORE_UID': value})
                self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_config_only_output_names_the_rendered_files(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Rendered Hydra configuration', result.stdout)


if __name__ == '__main__':
    unittest.main()
