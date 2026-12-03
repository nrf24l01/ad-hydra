"""M1 mixed-backend acceptance: Core + Proxy two-process runtime.

Proves the three M1 runtime claims on a real Core+Proxy pair:

  (a) a proxy-only snapshot applies cleanly;
  (b) a mixed snapshot applies ONLY the proxy subset, and the Guard service stays
      pending — the Proxy boots EMPTY, so revision 2 can only arrive via Core;
  (c) a pre-M1 Proxy, also booted EMPTY, accepts Core's scoped request.

Every case starts its own Core and Proxy from the staged binaries on ephemeral
loopback ports with all state in a temp directory. No production endpoint is
contacted and no production service is touched.

Case (c) requires a staged pre-M1 proxy at target/release/hydra-proxy-pre-m1.
If it is absent the case FAILS (not skips): the M1 acceptance is incomplete
without it, and this file never converts absence into a pass.

Run:
    python3 tests/e2e/m1_mixed.py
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
BIN = ROOT / "target" / os.environ.get("HYDRA_BUILD_PROFILE", "release")
PRE_M1 = BIN / "hydra-proxy-pre-m1"

ORIGIN = "https://hydra.test"
USER = "m1-test"
PASSWORD = "test-password-12345"

# Synthetic Guard scope: RFC 5737 TEST-NET-1 address, synthetic interface name
# and an unassigned port. Nothing here names a real NIC, host address or the
# Core console port, so no future Guard attachment could bind production scope.
GUARD_IFACE = "hydra-synth0"
GUARD_ADDR = "192.0.2.10"
GUARD_PORT = 21080


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def proxy_service(sid, listen, upstream):
    """A pre-M1-compatible proxy service document (no backend key)."""
    return {
        "id": sid,
        "transport": "tcp",
        "listen_address": listen,
        "upstream_address": upstream,
        "enabled": True,
        "protocol_id": "raw",
    }


def guard_service(sid):
    """A Guard-backed service with inert, synthetic scope."""
    return {
        "id": sid,
        "transport": "tcp",
        "enabled": True,
        "backend": {
            "kind": "guard",
            "interfaces": [GUARD_IFACE],
            "local_addresses": [GUARD_ADDR],
            "service_ports": [GUARD_PORT],
            "inspection_mode": "shadow",
            "on_unavailable": "allow",
        },
    }


def backend_kind_of(service):
    if "backend_kind" in service:
        return service["backend_kind"]
    backend = service.get("backend")
    if isinstance(backend, str):
        return backend
    if isinstance(backend, dict):
        return backend.get("kind")
    return None


EMPTY_SNAPSHOT = {"revision": 0, "services": []}


class MixedBackend(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="hydra-m1-")
        self.tmp = pathlib.Path(self._tmp.name)
        self.procs = []
        self.log = open(self.tmp / "process.log", "w+")

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
        self.log.close()
        self._tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def fail_with_log(self, message):
        self.log.seek(0)
        self.fail(f"{message}\n--- process log ---\n{self.log.read()}")

    def start_proxy(self, binary, cfg_path):
        p = subprocess.Popen([str(binary), "--config", str(cfg_path)],
                             stdout=self.log, stderr=self.log)
        self.procs.append(p)
        return p

    def create_user(self):
        """Core has no bootstrap user; create one via CLI before serve.

        Mirrors tests/e2e/relay.py:228.
        """
        created = subprocess.run([
            str(BIN / "hydra-core"),
            "--database", str(self.tmp / "core.db"),
            "--key", str(self.tmp / "jwt.pem"),
            "create", "user", USER, PASSWORD,
        ], capture_output=True, text=True, timeout=30)
        self.assertEqual(created.returncode, 0,
                         f"create user failed: {created.stderr}")

    def start_core(self, sock, http_port, snapshot_path):
        p = subprocess.Popen([
            str(BIN / "hydra-core"), "--socket", sock,
            "--database", str(self.tmp / "core.db"),
            "--key", str(self.tmp / "jwt.pem"),
            "serve", "--listen", f"127.0.0.1:{http_port}",
            "--origin", ORIGIN, "--snapshot", str(snapshot_path),
        ], stdout=self.log, stderr=self.log)
        self.procs.append(p)
        return p

    def request(self, http_port, method, path, payload=None, token=None):
        headers = {"Origin": ORIGIN}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        if token:
            headers["Authorization"] = "Bearer " + token
        conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
        conn.request(method, "/api/v1" + path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        try:
            return resp.status, json.loads(raw)
        except Exception:
            return resp.status, raw.decode("utf-8", "replace")

    def wait_connected(self, http_port, token, timeout=30):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                status, view = self.request(http_port, "GET", "/system/proxy", token=token)
                last = view
                if status == 200 and isinstance(view, dict) and view.get("connected"):
                    return view
            except Exception as exc:
                last = exc
            time.sleep(0.1)
        self.fail_with_log(f"Core never reported the Proxy connected (last={last!r})")

    def login(self, http_port):
        deadline = time.time() + 30
        last = None
        while time.time() < deadline:
            try:
                status, body = self.request(http_port, "POST", "/auth/login", payload={
                    "username": USER, "password": PASSWORD})
                if status == 200:
                    return body["access_token"]
                last = (status, body)
            except Exception as exc:
                last = exc
            time.sleep(0.1)
        self.fail_with_log(f"login failed: {last!r}")

    def write_snapshot(self, services, revision):
        snap = {"revision": revision, "services": services}
        path = self.tmp / f"snapshot-{revision}.json"
        path.write_text(json.dumps(snap))
        return path

    def write_proxy_cfg(self, snapshot, tag):
        sock = str(self.tmp / f"proxy-{tag}.sock")
        state = self.tmp / f"last-good-{tag}.json"
        cfg = {
            "socket": sock,
            "state_file": str(state),
            "snapshot": snapshot,
            "limits": {"max_flows": 8, "udp_idle_ms": 2000},
        }
        path = self.tmp / f"proxy-{tag}.json"
        path.write_text(json.dumps(cfg))
        return path, sock, state

    def wait_applied(self, http_port, token, revision, timeout=30):
        """Wait until the Proxy has ACKed the given services revision."""
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                status, view = self.request(http_port, "GET", "/system/proxy", token=token)
                last = view
                if status == 200 and view.get("applied_services_revision") == revision:
                    return view
            except Exception as exc:
                last = exc
            time.sleep(0.1)
        self.fail_with_log(
            f"Proxy never applied services revision {revision} (last={last!r})")

    # -- (a) proxy-only snapshot applies ---------------------------------
    def test_a_proxy_only_snapshot_applies(self):
        up = port()
        lst = port()
        services = [proxy_service("web", f"127.0.0.1:{lst}", f"127.0.0.1:{up}")]
        # Proxy boots empty: revision 1 must arrive from Core.
        cfg, sock, _state = self.write_proxy_cfg(EMPTY_SNAPSHOT, "a")
        proxy = self.start_proxy(BIN / "hydra-proxy", cfg)
        self.create_user()
        http_port = port()
        self.start_core(sock, http_port, self.write_snapshot(services, 1))
        token = self.login(http_port)
        self.wait_connected(http_port, token)
        self.wait_applied(http_port, token, 1)

        status, body = self.request(http_port, "GET", "/services", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(body.get("apply_status"), "applied",
                         f"proxy-only snapshot must be fully applied: {body}")
        items = {s["id"]: s for s in body.get("items", [])}
        self.assertIn("web", items)
        self.assertIsNone(proxy.poll(), "proxy exited unexpectedly")

    # -- (b) mixed snapshot: proxy subset applied, Guard pending ----------
    def test_b_mixed_snapshot_applies_proxy_subset_and_leaves_guard_pending(self):
        up = port()
        lst = port()
        services = [
            proxy_service("web", f"127.0.0.1:{lst}", f"127.0.0.1:{up}"),
            guard_service("game"),
        ]
        # Proxy boots EMPTY at revision 0. Revision 2 can only arrive through
        # Core's scoped request, so reaching 2 proves the scoping happened.
        cfg, sock, state = self.write_proxy_cfg(EMPTY_SNAPSHOT, "b")
        self.start_proxy(BIN / "hydra-proxy", cfg)
        self.create_user()
        http_port = port()
        self.start_core(sock, http_port, self.write_snapshot(services, 2))
        token = self.login(http_port)
        self.wait_connected(http_port, token)
        self.wait_applied(http_port, token, 2)

        status, body = self.request(http_port, "GET", "/services", token=token)
        self.assertEqual(status, 200)
        items = {s["id"]: s for s in body.get("items", [])}
        self.assertIn("web", items)
        self.assertIn("game", items)
        self.assertEqual(backend_kind_of(items["game"]), "guard",
                         f"mixed snapshot must keep the guard backend kind: {items['game']}")

        # The real pending signal: collection-level status is pending because
        # the Guard row is not applied, while the proxy service IS applied.
        self.assertEqual(body.get("apply_status"), "pending",
                         f"mixed snapshot must report pending: {body}")
        web = items["web"]
        game = items["game"]
        self.assertEqual(backend_kind_of(web), "proxy")
        self.assertEqual(web.get("applied_revision"), 2,
                         f"proxy service must be applied at 2: {web}")
        self.assertIsNotNone(web.get("applied_enabled"),
                             f"applied proxy service must carry applied_enabled: {web}")
        self.assertIsNone(game.get("applied_enabled"),
                          f"Guard service must not be applied (applied_enabled null): {game}")
        self.assertEqual(game.get("applied_revision"), 0,
                         f"Guard service applied_revision must stay 0: {game}")

        # Secondary: no Guard status endpoint exists at M1.
        status_guard, _ = self.request(http_port, "GET", "/system/guard", token=token)
        self.assertEqual(status_guard, 404, "M1 must not expose /system/guard")

        # The Proxy's persisted state must contain no guard backend at all.
        self.assertTrue(state.exists(), f"proxy never wrote {state}")
        persisted = state.read_text()
        self.assertNotIn('"guard"', persisted,
                         f"proxy last-good must not persist a guard backend: {persisted[:400]}")
        doc = json.loads(persisted)
        for svc in doc.get("services", []):
            self.assertNotEqual(backend_kind_of(svc), "guard",
                                f"persisted guard service: {svc}")

    # -- (c) pre-M1 Proxy accepts Core's scoped request -------------------
    def test_c_pre_m1_proxy_accepts_core_scoped_request(self):
        if not PRE_M1.exists():
            # Not a skip: full M1 acceptance needs this binary. Failing keeps
            # "NOT RUN is never PASS" true at the suite level.
            self.fail(
                f"pre-M1 proxy not staged at {PRE_M1}; M1 acceptance is incomplete "
                "(stage it with --pre-m1-proxy)")

        up = port()
        lst = port()
        services = [
            proxy_service("web", f"127.0.0.1:{lst}", f"127.0.0.1:{up}"),
            guard_service("game"),
        ]
        # The pre-M1 Proxy boots EMPTY. Core must drive it with the scoped
        # (proxy-only) request; loading a pre-made file would prove nothing.
        cfg, sock, state = self.write_proxy_cfg(EMPTY_SNAPSHOT, "c")
        proxy = self.start_proxy(PRE_M1, cfg)
        self.create_user()
        http_port = port()
        self.start_core(sock, http_port, self.write_snapshot(services, 2))
        token = self.login(http_port)
        self.wait_connected(http_port, token)

        # A pre-M1 Proxy must accept the scoped request and ACK revision 2.
        self.wait_applied(http_port, token, 2)

        status, body = self.request(http_port, "GET", "/services", token=token)
        self.assertEqual(status, 200)
        items = {s["id"]: s for s in body.get("items", [])}
        self.assertEqual(backend_kind_of(items["web"]), "proxy")
        self.assertIsNone(proxy.poll(), "pre-M1 proxy exited unexpectedly")

        # It must never have received the guard service.
        persisted = state.read_text() if state.exists() else ""
        self.assertNotIn('"guard"', persisted,
                         "pre-M1 proxy must never be sent a guard service")


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=2))
