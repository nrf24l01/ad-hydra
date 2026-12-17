"""Verify the installer's generated configuration without touching the host.

Runs the installer's offline configuration mode in a temporary directory and
asserts the Core+Guard pair's units and operations config render correctly,
that an existing operator config is never rewritten, and that the units carry
no proxy dependency. The proxy plane was removed product-wide, so the rendered
set is exactly {operations.json, guard.toml, hydra-core.service, hydra-guard.service}.
"""
import ast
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
    'guard.toml',
    'hydra-core.service',
    'hydra-guard.service',
    'hydra-exploit.slice',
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
        # 2026-12-13 amendment: the only stored-traffic limit is the total
        # stored size, default 1 GiB. The per-service key is retired.
        self.assertEqual(operations['traffic_storage_mib'], 1024)
        self.assertNotIn('traffic_history_per_service_mib', operations)
        self.assertIs(operations['auto_submit_captured'], False)

    def test_farm_mode_is_rendered_into_the_core_unit_only_when_requested(self):
        # The default unit stays byte-identical to before the mode existed.
        self.assertEqual(self.render().returncode, 0)
        self.assertNotIn('--mode', self.core_unit())
        self.out = self.directory / 'farm'
        result = self.render(environment={'HYDRA_CONFIG_CORE_UID': '1234'}, extra=['--mode', 'farm'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(self.core_unit(), r'serve .*--mode farm( |$)')
        # Farm mode never starts Guard, so its unit is still rendered but not wanted.
        self.assertIn('After=network.target', self.guard_unit())

    def test_an_unknown_mode_is_refused(self):
        result = self.render(extra=['--mode', 'other'])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--mode', result.stderr)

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

    def test_guard_config_preview_renders_with_the_core_uid(self):
        result = self.render(environment={'HYDRA_CONFIG_CORE_UID': '1234'})
        self.assertEqual(result.returncode, 0, result.stderr)
        guard = (self.out / 'guard.toml').read_text()
        self.assertIn('allowed_core_uid=1234', guard)
        self.assertIn('socket="/run/hydra-guard/guard.sock"', guard)
        self.assertIn('state_file="/var/lib/hydra-guard/last-good.json"', guard)
        self.assertIn('spool_path="/var/lib/hydra-guard/spool"', guard)
        self.assertIn('program_root="/var/lib/hydra-guard/programs"', guard)
        self.assertIn('[inline]', guard)
        self.assertEqual((self.out / 'guard.toml').stat().st_mode & 0o777, 0o600)

    def test_guard_config_preview_is_preserved_verbatim(self):
        self.out.mkdir()
        existing = '# operator tuned this file\n'
        (self.out / 'guard.toml').write_text(existing)
        result = self.render(environment={'HYDRA_CONFIG_CORE_UID': '1234'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / 'guard.toml').read_text(), existing)
        self.assertIn('preserved', result.stdout.lower())

    def installer_function(self, name):
        # Load just the pure helpers, never install or run the entry point.
        source = SCRIPT.read_text().split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        tree = ast.parse(source)
        tree.body = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name in ('require', name)]
        namespace = {'re': re}
        exec(compile(tree, str(SCRIPT), 'exec'), namespace)
        return namespace[name]

    def test_upgrade_checks_the_preserved_console_port(self):
        port = self.installer_function('console_port')
        self.assertEqual(port(18080, ''), 18080)
        result = self.render(extra=['--core-port', '18080'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(port(8080, self.core_unit()), 18080)
        self.assertEqual(port(8080, 'argv[]=hydra-core serve --listen=127.0.0.1:19090 ;'), 19090)

    # Regression: apps/hydra-guard/src/main.rs prints its capability line as
    # lowercase `kernel_capture=true inline_enforcement=true`. The installer
    # used to look for capitalized `True`, which made every real install abort.
    def test_guard_check_parsing_reads_the_real_lowercase_output(self):
        parse = self.installer_function('parse_guard_check')
        self.assertEqual(parse('kernel_capture=true inline_enforcement=true'), (True, True))
        self.assertEqual(parse('kernel_capture=false inline_enforcement=true'), (False, True))
        self.assertEqual(parse('other line\nkernel_capture=true inline_enforcement=false\nlog noise'), (True, False))

    def test_guard_check_parsing_refuses_missing_or_mangled_features(self):
        parse = self.installer_function('parse_guard_check')
        for output in ['', 'kernel_capture=True inline_enforcement=True',  # capitalized: the old bug
                       'kernel_capture=true only', 'kernel_capture=yes inline_enforcement=true']:
            with self.subTest(output=output):
                with self.assertRaises(RuntimeError):
                    parse(output)


if __name__ == '__main__':
    unittest.main()
