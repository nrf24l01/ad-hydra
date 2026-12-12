"""Core+Guard process-pair contract smoke (the only supported pair).

CI-assertable control-plane contract for the 2026-12-12 proxy removal:

  * a real ``hydra-core`` and a real ``hydra-guard`` (default build: no kernel
    capture, no inline) form a two-process pair over the Guard unix socket;
  * the handshake reports ``installed``/``connected`` from the Guard's own
    status, never a fabricated backend;
  * on a fresh database the shared revision is 0 and the Guard's status
    reports ``desired == applied`` bookkeeping (0 == 0) with no error;
  * creating a guard-backed service bumps the desired revision and, on an
    objectless default build, the apply is refused honestly with
    ``kernel_unavailable`` — the applied revision never advances;
  * the pair stays healthy and shuts down cleanly.

Kernel attach (TCX/eBPF) evidence stays team1-only: CI asserts the
control-plane contract, not a kernel decision. This test opens no sockets
beyond the pair's unix sockets and a loopback HTTP listener; it runs no
capture fixtures and performs no network enforcement.

Run (with built binaries; ``HYDRA_BUILD_PROFILE`` selects the profile,
default ``debug`` like every sibling suite):

    python3 tests/e2e/guard_pair.py -v
"""
import http.client
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "target" / os.environ.get("HYDRA_BUILD_PROFILE", "debug")

ORIGIN = "https://hydra.test"
USER = "guard-pair"
PASSWORD = "test-password-12345"


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def guard_config(tmp, core_uid):
    """Same shape the installer writes; no [inline] block: the default build
    refuses ``[inline].enabled`` without the inline feature."""
    return (
        'socket = "%s"\n'
        'socket_mode = 0o600\n'
        'state_file = "%s"\n'
        "allowed_core_uid = %d\n"
        "\n"
        "[capture]\n"
        'spool_path = "%s"\n'
    ) % (
        tmp / "guard.sock",
        tmp / "guard-last-good.json",
        core_uid,
        tmp / "guard-spool",
    )


class GuardPair(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="hydra-guard-pair-")
        self.tmp = pathlib.Path(self._tmp.name)
        self.procs = []
        self.log = open(self.tmp / "process.log", "w+")
        self.database = self.tmp / "core.db"
        self.http_port = port()

    def tearDown(self):
        self.stop()
        self.log.close()
        self._tmp.cleanup()

    # -- lifecycle -------------------------------------------------------
    def stop(self):
        """Terminate the pair and WAIT for exit; procs stay in the list so a
        caller can inspect ``returncode`` after shutdown."""
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
        for p in self.procs:
            if p.poll() is None:
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
        for p in self.procs:
            if p.poll() is None:
                p.wait(timeout=10)

    def start(self):
        # The pair runs unprivileged, so Core's uid is this process's uid; the
        # Guard refuses a socket peer whose uid does not match allowed_core_uid.
        core_uid = os.getuid()
        (self.tmp / "guard.toml").write_text(guard_config(self.tmp, core_uid))
        if not (self.tmp / "jwt.pem").exists():
            created = subprocess.run(
                [str(BIN / "hydra-core"), "--database", str(self.database),
                 "--key", str(self.tmp / "jwt.pem"), "create", "user", USER, PASSWORD],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(created.returncode, 0, created.stderr)
        self.procs.append(subprocess.Popen(
            [str(BIN / "hydra-guard"), "--config", str(self.tmp / "guard.toml")],
            stdout=self.log, stderr=self.log))
        self.procs.append(subprocess.Popen(
            [str(BIN / "hydra-core"), "--guard-socket", str(self.tmp / "guard.sock"),
             "--database", str(self.database), "--key", str(self.tmp / "jwt.pem"),
             "serve", "--listen", f"127.0.0.1:{self.http_port}", "--origin", ORIGIN],
            stdout=self.log, stderr=self.log))
        token = self.login()
        self.wait_guard_connected(token)
        return token

    def request(self, method, path, payload=None, token=None):
        headers = {"Origin": ORIGIN}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        if token:
            headers["Authorization"] = "Bearer " + token
        conn = http.client.HTTPConnection("127.0.0.1", self.http_port, timeout=10)
        conn.request(method, "/api/v1" + path, body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        conn.close()
        try:
            return response.status, json.loads(raw)
        except ValueError:
            return response.status, raw.decode("utf-8", "replace")

    def fail_with_log(self, message):
        self.log.seek(0)
        self.fail(f"{message}\n--- process log ---\n{self.log.read()}")

    def login(self, timeout=30):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                status, body = self.request("POST", "/auth/login", payload={
                    "username": USER, "password": PASSWORD})
                if status == 200:
                    return body["access_token"]
                last = (status, body)
            except Exception as exc:  # noqa: BLE001 - reported verbatim on timeout
                last = exc
            time.sleep(0.1)
        self.fail_with_log(f"login failed: {last!r}")

    def wait_guard_connected(self, token, timeout=30):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                status, view = self.request("GET", "/system/guard", token=token)
                last = view
                if status == 200 and isinstance(view, dict) \
                        and view.get("installed") and view.get("connected"):
                    return view
            except Exception as exc:  # noqa: BLE001
                last = exc
            time.sleep(0.1)
        self.fail_with_log(f"guard never connected (last={last!r})")

    def guard_view(self, token):
        status, view = self.request("GET", "/system/guard", token=token)
        self.assertEqual(status, 200, view)
        return view

    # -- contract --------------------------------------------------------
    def test_handshake_bookkeeping_and_honest_kernel_refusal(self):
        token = self.start()
        view = self.guard_view(token)
        # Honest handshake: the Guard's own status, never a fabricated backend.
        self.assertTrue(view["installed"])
        self.assertTrue(view["connected"])
        self.assertFalse(view["kernel_available"], "the default build has no kernel capture")

        # A fresh database has revision 0 and nothing was applied: the Guard's
        # own bookkeeping must agree with itself (desired == applied == 0).
        self.assertEqual(view["desired_revision"], 0)
        self.assertEqual(view["applied_revision"], 0)
        self.assertIsNone(view.get("last_error"))

        # A guard-backed service needs kernel capture/attach, which the default
        # build cannot provide. ServiceInput mints the id server-side (no `id`
        # field in the request); the response names the created service.
        service = {
            "name": "game",
            "transport": "tcp",
            "protocol_id": "raw",
            "enabled": True,
            "backend": {
                "kind": "guard",
                # RFC 5737 documentation address: Guard refuses loopback
                # capture by design, and no traffic ever flows here (the
                # default build cannot attach a kernel anyway).
                "interfaces": ["lo"],
                "local_addresses": ["192.0.2.10"],
                "service_ports": [18080],
                "inspection_mode": "observe",
                "on_unavailable": "allow",
            },
            "expected_revision": 0,
        }
        status, created = self.request("POST", "/services", payload=service, token=token)
        self.assertEqual(status, 202, created)
        desired = created["services"]["revision"]
        self.assertEqual(desired, 1, "creating the first service bumps the shared revision")
        service_id = created["id"]

        deadline = time.time() + 30
        while time.time() < deadline:
            view = self.guard_view(token)
            if view["desired_revision"] == desired:
                break
            time.sleep(0.2)
        else:
            self.fail_with_log(f"desired revision {desired} never recorded (last={view!r})")
        deadline = time.time() + 15
        while time.time() < deadline:
            view = self.guard_view(token)
            if view.get("last_error"):
                break
            time.sleep(0.2)
        else:
            self.fail_with_log("the kernel-unavailable refusal must surface through /system/guard")
        self.assertIn("kernel_unavailable", view["last_error"])
        # The applied revision must NOT advance to the refused revision: an
        # objectless build never fakes an apply. It stays at the fresh state (0).
        self.assertEqual(view["applied_revision"], 0)
        status, services = self.request("GET", "/services", token=token)
        self.assertEqual(services["revision"], desired)
        item = next(item for item in services["items"] if item["id"] == service_id)
        self.assertEqual(item["backend_kind"], "guard")

        # The pair stays healthy: no process exited, no panic in the log.
        time.sleep(3)
        for p in self.procs:
            self.assertIsNone(p.poll(), f"a process exited early: {p.args}")
        self.log.seek(0)
        self.assertNotIn("panicked", self.log.read(), "a process panicked")

    def test_shutdown_is_clean(self):
        self.start()
        time.sleep(2)
        for p in self.procs:
            self.assertIsNone(p.poll(), "a process exited before shutdown")
        self.stop()
        for p in self.procs:
            self.assertNotEqual(p.returncode, -9, "a process had to be SIGKILLed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
