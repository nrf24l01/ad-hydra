"""M1 backend-registry acceptance: migration/backfill and cross-backend filter refusal.

Companion to ``tests/e2e/m1_mixed.py`` (which owns the proxy-only / mixed / pre-M1 claims).
This file owns the two claims that need database inspection or an HTTP refusal:

  (d) an existing (pre-M1) database gains ``backend_instances`` on startup, the proxy row is
      backfilled with the applied revision that was already there, no guard row is invented, and
      a second startup is idempotent;
  (e) a filter scoped to both a proxy and a guard service is refused with 400 "two backends"
      instead of being stored and silently dropped by every plane.

Run on the authorized lab host only (starts real Core+Proxy):

    python3 tests/e2e/m1_backend_registry.py -v

Binaries come from ``target/release`` (override with ``HYDRA_BUILD_PROFILE``), matching
``tests/e2e/m1_mixed.py``.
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

ORIGIN = "https://hydra.test"
USER = "m1-registry"
PASSWORD = "test-password-12345"

EMPTY_SNAPSHOT = {"revision": 0, "services": []}


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def query(database, sql):
    """Read the Core database with the stdlib: the lab host has no sqlite3 CLI."""
    import sqlite3
    connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    try:
        return connection.execute(sql).fetchall()
    finally:
        connection.close()


def execute(database, *statements):
    import sqlite3
    connection = sqlite3.connect(database)
    try:
        for statement in statements:
            connection.execute(statement)
        connection.commit()
    finally:
        connection.close()


def proxy_service(sid, listen, upstream):
    return {
        "id": sid,
        "transport": "tcp",
        "listen_address": listen,
        "upstream_address": upstream,
        "enabled": True,
        "protocol_id": "raw",
    }


def guard_service(sid):
    return {
        "id": sid,
        "transport": "tcp",
        "enabled": True,
        "backend": {
            "kind": "guard",
            "interfaces": ["hydra-synth0"],
            "local_addresses": ["192.0.2.10"],
            "service_ports": [21080],
            "inspection_mode": "shadow",
            "on_unavailable": "allow",
        },
    }


class BackendRegistry(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="hydra-m1-registry-")
        self.tmp = pathlib.Path(self._tmp.name)
        self.procs = []
        self.log = open(self.tmp / "process.log", "w+")
        self.database = self.tmp / "core.db"
        self.sock = str(self.tmp / "proxy.sock")
        self.http_port = port()

    def tearDown(self):
        self.stop()
        self.log.close()
        self._tmp.cleanup()

    # -- lifecycle -------------------------------------------------------
    def stop(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
        self.procs.clear()

    def start(self, services, revision):
        snapshot = {"revision": revision, "services": services}
        snapshot_path = self.tmp / f"snapshot-{revision}.json"
        snapshot_path.write_text(json.dumps(snapshot))
        config = {
            "socket": self.sock,
            "state_file": str(self.tmp / "last-good.json"),
            "snapshot": EMPTY_SNAPSHOT,
            "limits": {"max_flows": 8, "udp_idle_ms": 2000},
        }
        (self.tmp / "proxy.json").write_text(json.dumps(config))
        self.procs.append(subprocess.Popen(
            [str(BIN / "hydra-proxy"), "--config", str(self.tmp / "proxy.json")],
            stdout=self.log, stderr=self.log))
        if not (self.tmp / "jwt.pem").exists():
            created = subprocess.run(
                [str(BIN / "hydra-core"), "--database", str(self.database),
                 "--key", str(self.tmp / "jwt.pem"), "create", "user", USER, PASSWORD],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(created.returncode, 0, created.stderr)
        self.procs.append(subprocess.Popen(
            [str(BIN / "hydra-core"), "--socket", self.sock, "--database", str(self.database),
             "--key", str(self.tmp / "jwt.pem"), "serve",
             "--listen", f"127.0.0.1:{self.http_port}", "--origin", ORIGIN,
             "--snapshot", str(snapshot_path)],
            stdout=self.log, stderr=self.log))
        token = self.login()
        self.wait_connected(token)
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

    def wait_connected(self, token, timeout=30):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                status, view = self.request("GET", "/system/proxy", token=token)
                last = view
                if status == 200 and isinstance(view, dict) and view.get("connected"):
                    return view
            except Exception as exc:  # noqa: BLE001
                last = exc
            time.sleep(0.1)
        self.fail_with_log(f"proxy never connected (last={last!r})")

    def wait_applied(self, token, revision, timeout=30):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                status, view = self.request("GET", "/system/proxy", token=token)
                last = view
                if status == 200 and view.get("applied_services_revision") == revision:
                    return view
            except Exception as exc:  # noqa: BLE001
                last = exc
            time.sleep(0.1)
        self.fail_with_log(f"revision {revision} never applied (last={last!r})")

    # -- (d) migration backfill and idempotence --------------------------
    def test_d_existing_database_backfills_and_restart_is_idempotent(self):
        upstream = port()
        listen = port()
        token = self.start(
            [proxy_service("web", f"127.0.0.1:{listen}", f"127.0.0.1:{upstream}")], 1)
        self.wait_applied(token, 1)
        applied = self.request("GET", "/system/proxy", token=token)[1]["applied_services_revision"]
        rows = query(self.database,
                     "SELECT kind, desired_revision, applied_revision FROM backend_instances "
                     "ORDER BY kind")
        print(f"D: backend_instances after fresh apply = {rows}")
        self.assertEqual([r[0] for r in rows], ["proxy"])
        self.assertEqual(rows[0][2], applied)

        # Turn the database back into its pre-M1 shape, then restart: startup must re-add the
        # table and backfill the proxy row from the applied revision that already exists.
        self.stop()
        execute(self.database,
                "DROP TABLE backend_instances",
                "DELETE FROM schema_migrations WHERE version=30")
        token = self.start(
            [proxy_service("web", f"127.0.0.1:{listen}", f"127.0.0.1:{upstream}")], 1)
        self.wait_connected(token)
        rows = query(self.database,
                     "SELECT kind, desired_revision, applied_revision FROM backend_instances "
                     "ORDER BY kind")
        print(f"D: backend_instances after backfill = {rows}")
        self.assertEqual([r[0] for r in rows], ["proxy"],
                         "a proxy-only install must not invent a guard backend")
        self.assertEqual(rows[0][2], applied,
                         "backfill must preserve the existing applied revision")

        before = query(self.database,
                       "SELECT count(*) FROM audit WHERE action='control.apply'")[0][0]
        self.stop()
        token = self.start(
            [proxy_service("web", f"127.0.0.1:{listen}", f"127.0.0.1:{upstream}")], 1)
        self.wait_connected(token)
        after = query(self.database,
                      "SELECT count(*) FROM audit WHERE action='control.apply'")[0][0]
        print(f"D: control.apply audit rows {before} -> {after}")
        self.assertLessEqual(after, before + 1,
                             "an unchanged snapshot must not keep writing acknowledgements")

    # -- (e) cross-backend filter is refused ------------------------------
    def test_e_cross_backend_filter_is_refused_with_400(self):
        upstream = port()
        listen = port()
        token = self.start(
            [proxy_service("web", f"127.0.0.1:{listen}", f"127.0.0.1:{upstream}"),
             guard_service("game")], 2)
        self.wait_applied(token, 2)
        _, services = self.request("GET", "/services", token=token)
        revision = services["revision"]
        body = {
            "expected_revision": revision,
            "service_id": "web",
            "additional_service_ids": ["game"],
            "name": "spanning",
            "description": "",
            "enabled": True,
            "mode": "shadow",
            "priority": 1,
            "expression": {
                "field": "network.src_ip",
                "op": "eq",
                "value": {"type": "string", "value": "192.0.2.50"},
            },
            "action": {"type": "alert"},
            "backend": "userspace",
        }
        status, refusal = self.request("POST", "/filters", payload=body, token=token)
        print(f"E: cross-backend filter -> {status} {refusal}")
        self.assertEqual(status, 400, f"expected a structured refusal: {refusal}")
        self.assertIn("two backends", json.dumps(refusal))

        # Nothing was stored, so the filter list stays empty.
        _, filters = self.request("GET", "/filters", token=token)
        self.assertEqual(filters["items"], [], f"a refused filter must not be stored: {filters}")


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=2))
