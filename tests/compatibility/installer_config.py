"""Verify the installer's generated configuration without touching the host.

Runs the installer's offline configuration mode in a temporary directory and
asserts the fresh Proxy config enables bounded visible-traffic capture on a
path the shipped systemd unit can actually write, that an existing operator
config is never rewritten, and that the unit covers the configured path.
"""
import json
import os
import pathlib
import re
import socket
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/install-hydra.sh'

CAPTURE_PATH = '/var/lib/hydra-proxy/capture-store'
CAPTURE_KEYS = {
    'enabled',
    'path',
    'quota_bytes',
    'ttl_ms',
    'ram_bytes',
    'ram_threshold',
    'append_chunks',
    'append_bytes',
    'workers',
    'jobs',
    'metadata_bytes',
    'gate_ms',
}
EXPECTED_FILES = {
    'proxy.json',
    'operations.json',
    'hydra-core.service',
    'hydra-proxy.service',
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

    def proxy_config(self):
        return json.loads((self.out / 'proxy.json').read_text())

    def unit(self, name='hydra-proxy.service'):
        return (self.out / name).read_text()

    def read_write_paths(self):
        for line in self.unit().splitlines():
            if line.startswith('ReadWritePaths='):
                return line.split('=', 1)[1].split()
        self.fail('hydra-proxy.service has no ReadWritePaths')

    def test_fresh_config_enables_bounded_capture_on_a_writable_path(self):
        result = self.render(environment={'HYDRA_CONFIG_CORE_UID': '1234'})
        self.assertEqual(result.returncode, 0, result.stderr)

        config = self.proxy_config()
        self.assertEqual(config['allowed_core_uid'], 1234)
        self.assertEqual(config['socket_mode'], 432)

        capture = config['capture']
        self.assertEqual(set(capture), CAPTURE_KEYS, 'unexpected capture keys would be rejected by deny_unknown_fields')
        self.assertIs(capture['enabled'], True)
        self.assertEqual(capture['path'], CAPTURE_PATH)
        self.assertEqual(capture['quota_bytes'], 256 * 1024 * 1024)
        self.assertEqual(capture['ttl_ms'], 3_600_000)
        self.assertEqual(capture['ram_bytes'], 64 * 1024 * 1024)
        self.assertEqual(capture['ram_threshold'], 256 * 1024)
        self.assertEqual(capture['append_chunks'], 256)
        self.assertEqual(capture['append_bytes'], 8 * 1024 * 1024)
        self.assertEqual(capture['workers'], 2)
        self.assertEqual(capture['jobs'], 64)
        self.assertEqual(capture['metadata_bytes'], 8 * 1024 * 1024)
        self.assertEqual(capture['gate_ms'], 250)

    def test_capture_path_is_inside_the_unit_writable_paths(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        capture = self.proxy_config()['capture']['path']
        writable = self.read_write_paths()
        self.assertIn('/var/lib/hydra-proxy', writable)
        self.assertIn('/run/hydra-proxy', writable)
        self.assertTrue(
            any(capture == root or capture.startswith(root.rstrip('/') + '/') for root in writable),
            'capture path %s is outside the unit ReadWritePaths %s' % (capture, writable),
        )
        self.assertNotIn('/var/lib/hydra/proxy/capture-store', self.unit())
        self.assertIn('ProtectSystem=strict', self.unit())
        self.assertIn('MemoryMax=512M', self.unit())
        self.assertLess(self.proxy_config()['capture']['ram_bytes'], 512 * 1024 * 1024)

    def test_operations_and_core_unit_are_rendered(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        operations = json.loads((self.out / 'operations.json').read_text())
        self.assertEqual(operations['traffic_history_per_service_mib'], 128)
        self.assertIs(operations['auto_submit_captured'], False)
        core_unit = self.unit('hydra-core.service')
        self.assertIn('ExecStart=/usr/local/bin/hydra-core', core_unit)
        self.assertIn('ReadWritePaths=/var/lib/hydra-core /run/hydra-core /etc/hydra/core-settings', core_unit)

    def test_existing_config_is_preserved_verbatim(self):
        self.out.mkdir()
        existing = '{\n  "capture": {"enabled": false},\n  "operator_note": "keep me"\n}\n'
        (self.out / 'proxy.json').write_text(existing)
        (self.out / 'operations.json').write_text('{"traffic_history_per_service_mib": 7}\n')
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / 'proxy.json').read_text(), existing)
        self.assertEqual((self.out / 'operations.json').read_text(), '{"traffic_history_per_service_mib": 7}\n')
        self.assertIn('preserved', result.stdout.lower())
        # The unit files are not operator data; they are still rendered.
        self.assertTrue((self.out / 'hydra-proxy.service').is_file())

    def test_existing_config_is_preserved_even_when_not_json(self):
        self.out.mkdir()
        (self.out / 'proxy.json').write_text('not json at all\n')
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / 'proxy.json').read_text(), 'not json at all\n')

    def test_render_creates_only_the_expected_files_and_no_host_state(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({entry.name for entry in self.out.iterdir()}, EXPECTED_FILES)
        self.assertEqual((self.out / 'proxy.json').stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.out / 'hydra-proxy.service').stat().st_mode & 0o777, 0o644)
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

    def test_existing_directory_and_config_are_byte_identical_after_render(self):
        self.out.mkdir()
        os.chmod(self.out, 0o750)
        before = self.out.stat()
        existing = '{"capture": {"enabled": false}}\n'
        (self.out / 'proxy.json').write_text(existing)
        os.chmod(self.out / 'proxy.json', 0o640)
        config_before = (self.out / 'proxy.json').stat()

        result = self.render()

        self.assertEqual(result.returncode, 0, result.stderr)
        after = self.out.stat()
        self.assertEqual(after.st_mode, before.st_mode)
        self.assertEqual((self.out / 'proxy.json').read_text(), existing)
        self.assertEqual((self.out / 'proxy.json').stat().st_mode, config_before.st_mode)

    def test_empty_or_whitespace_directory_is_rejected_without_writing(self):
        cwd = self.directory / 'cwd'
        cwd.mkdir()
        os.chmod(cwd, 0o755)
        before = sorted(entry.name for entry in cwd.iterdir())
        env = {key: value for key, value in os.environ.items() if not key.startswith('HYDRA_')}
        for argument in ['', '   ', '\t', '\n']:
            with self.subTest(argument=repr(argument)):
                result = subprocess.run(
                    ['bash', str(SCRIPT), '--config-only', argument],
                    cwd=cwd, env=env, capture_output=True, text=True, timeout=60,
                )
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn('--config-only needs a directory', result.stderr)
                self.assertEqual(sorted(entry.name for entry in cwd.iterdir()), before)
                self.assertEqual(cwd.stat().st_mode & 0o777, 0o755)

    def test_core_uid_above_u32_is_rejected(self):
        for value in ['4294967296', '9999999999']:
            with self.subTest(uid=value):
                result = self.render(environment={'HYDRA_CONFIG_CORE_UID': value})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('HYDRA_CONFIG_CORE_UID', result.stderr)
        accepted = self.render(environment={'HYDRA_CONFIG_CORE_UID': '4294967295'})
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertEqual(self.proxy_config()['allowed_core_uid'], 4294967295)

    def test_second_render_is_idempotent(self):
        first = self.render()
        self.assertEqual(first.returncode, 0, first.stderr)
        before = {name: (self.out / name).read_bytes() for name in EXPECTED_FILES}
        second = self.render()
        self.assertEqual(second.returncode, 0, second.stderr)
        after = {name: (self.out / name).read_bytes() for name in EXPECTED_FILES}
        self.assertEqual(before, after)

    def test_rejects_bad_core_uid_and_missing_argument(self):
        bad = self.render(environment={'HYDRA_CONFIG_CORE_UID': 'root'})
        self.assertNotEqual(bad.returncode, 0)
        self.assertFalse(self.out.exists())

        missing = subprocess.run(['bash', str(SCRIPT), '--config-only'], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn('--config-only needs a directory', missing.stderr)

    def test_install_path_shares_the_rendered_config(self):
        script = SCRIPT.read_text()
        self.assertIn('def proxy_config(core_uid):', script)
        self.assertIn("proxy_config(pwd.getpwnam('hydra-core').pw_uid)", script)
        self.assertIn('write_new(ROOT/\'proxy.json\',proxy_config(', script)

    def test_shell_syntax(self):
        result = subprocess.run(['bash', '-n', str(SCRIPT)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_core_port_defaults_to_8080_in_the_unit(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        unit = self.unit('hydra-core.service')
        self.assertIn('--listen 127.0.0.1:8080', unit)
        self.assertIn('--origin https://localhost:8080', unit)

    def test_core_port_option_renders_the_chosen_port_everywhere(self):
        result = self.render(extra=['--core-port', '18080'])
        self.assertEqual(result.returncode, 0, result.stderr)
        unit = self.unit('hydra-core.service')
        self.assertIn('--listen 127.0.0.1:18080', unit)
        self.assertIn('--origin https://localhost:18080', unit)
        # The address must stay loopback; only the port may change.
        self.assertNotIn('0.0.0.0', unit)
        self.assertNotIn(':8080', unit)

    def test_core_port_rejects_invalid_values(self):
        for value in ['abc', '0', '70000', '1.5', '-1', '']:
            with self.subTest(value=value):
                result = self.render(extra=['--core-port', value])
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn('--core-port', result.stderr)

    def test_privileged_core_port_requires_root(self):
        result = self.render(extra=['--core-port', '80'])
        if os.geteuid() == 0:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('--listen 127.0.0.1:80', self.unit('hydra-core.service'))
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('privileged', result.stderr)

    def test_core_port_preflight_fails_when_the_port_is_bound(self):
        # A real listening socket, so the installer's own probe fails.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        port = str(listener.getsockname()[1])
        env = {key: value for key, value in os.environ.items() if not key.startswith('HYDRA_')}
        result = subprocess.run(
            ['bash', str(SCRIPT), '--core-port', port],
            env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Port %s is already in use' % port, result.stderr)
        self.assertIn('--core-port 18080', result.stderr)

    def test_config_only_does_not_require_core_port(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({entry.name for entry in self.out.iterdir()}, EXPECTED_FILES)

    def test_no_stray_8080_hardcode_outside_the_default(self):
        # Standalone 8080 only; 18080 in the examples is a different port.
        standalone = re.compile(r'(?<![0-9])8080(?![0-9])')
        offenders = [
            line for line in SCRIPT.read_text().splitlines()
            if standalone.search(line) and 'core_port=8080' not in line and 'default 8080' not in line
        ]
        self.assertEqual(offenders, [], 'stray 8080 hardcode: %r' % offenders)

    def test_rerun_warning_for_a_preserved_unit_is_actionable(self):
        script = SCRIPT.read_text()
        self.assertIn('still uses port', script)
        self.assertIn('systemctl daemon-reload && sudo systemctl restart hydra-core', script)

    def test_help_documents_core_port(self):
        result = subprocess.run(['bash', str(SCRIPT), '--help'], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--core-port', result.stdout)
        self.assertIn('127.0.0.1:PORT', result.stdout)

    def test_help_documents_config_only(self):
        result = subprocess.run(['bash', str(SCRIPT), '--help'], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--config-only', result.stdout)


if __name__ == '__main__':
    unittest.main()
