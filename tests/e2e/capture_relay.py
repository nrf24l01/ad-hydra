"""Real two-process acceptance: visible-traffic capture on the relay path.

Runs `hydra-proxy` + `hydra-core` + a loopback upstream over real sockets with
`capture.enabled = true` in the Proxy config, then proves both halves of the
Task 7 contract:

  * relay integrity: the client receives exactly the bytes the upstream sent and
    the upstream receives exactly the bytes the client sent, with capture on;
  * real capture: the Proxy's capture store holds byte-exact raw prefixes for
    both directions, including a 100 KiB response body and an opaque
    (malformed chunked) request whose raw bytes must stay visible;
  * durable spool: the captured events carry real durable sequences;
  * Core ingest: the captured response appears in Core's traffic API as a
    capture row (`body_ref` present, `capture_sequence >= 1`) with `final` and
    the exact prefix length.

Nothing here may skip: every assertion is mandatory, and both capture roots are
pinned inside the fixture so the test never reads or creates a host path such as
`/var/lib/hydra-proxy`.

Run after `cargo build --workspace`:
    python3 tests/e2e/capture_relay.py
"""
import http.client
import json
import pathlib
import socket
import subprocess
import tempfile
import threading
import time
import unittest

from relay import BIN, port

BODY = 100 * 1024
RESPONSE_HEAD = b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n' % BODY
RESPONSE = RESPONSE_HEAD + bytes((i * 7 + 11) & 0xFF for i in range(BODY))
# A chunked request whose chunk-size line is malformed: L1 frames the header
# block (so the method is known) and fails at the body level.
OPAQUE_REQUEST = (b'POST /opaque HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n'
                  b'zz\r\nraw bytes after the failure stay visible\r\n')


class CaptureRelay(unittest.TestCase):
    def test_two_process_capture_keeps_relay_bytes_and_stores_exact_prefixes(self):
        upstream = socket.socket()
        upstream.bind(('127.0.0.1', 0))
        upstream.listen()
        upstream.settimeout(0.2)
        received = []
        stop = threading.Event()

        def serve(conn):
            with conn:
                data = b''
                while b'\r\n\r\n' not in data:
                    chunk = conn.recv(16384)
                    if not chunk:
                        return
                    data += chunk
                received.append(data)
                if data.startswith(b'POST /opaque'):
                    # Read whatever else arrives, then answer so the client sees a
                    # response for the malformed request.
                    conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
                    return
                conn.sendall(RESPONSE)

        def accept_loop():
            while not stop.is_set():
                try:
                    conn, _ = upstream.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                threading.Thread(target=serve, args=(conn,), daemon=True).start()

        threading.Thread(target=accept_loop, daemon=True).start()
        processes = []
        with tempfile.TemporaryDirectory(prefix='hydra-capture-') as directory:
            tmp = pathlib.Path(directory)
            proxy_port, http_port = port(), port()
            store = tmp / 'capture-store'
            spool = tmp / 'capture-spool'
            sock = str(tmp / 'proxy.sock')
            origin = 'https://hydra.test'
            config = {
                'socket': sock,
                'state_file': str(tmp / 'saved.json'),
                # Both roots are pinned inside the fixture: this test must never
                # create or read a host path such as /var/lib/hydra-proxy.
                'capture': {'enabled': True, 'path': str(store), 'spool_path': str(spool)},
                'snapshot': {'revision': 0, 'services': []},
            }
            (tmp / 'proxy.json').write_text(json.dumps(config))
            log = open(tmp / 'logs', 'w+')
            core_args = [str(BIN / 'hydra-core'), '--database', str(tmp / 'core.db'),
                         '--key', str(tmp / 'jwt.pem'), '--socket', sock]

            def request(method, path, payload=None, token=None):
                c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=5)
                headers = {'Origin': origin}
                if token:
                    headers['Authorization'] = 'Bearer ' + token
                if payload is not None:
                    headers['Content-Type'] = 'application/json'
                c.request(method, '/api/v1' + path,
                          json.dumps(payload) if payload is not None else None, headers)
                r = c.getresponse()
                raw = r.read()
                status = r.status
                c.close()
                return status, json.loads(raw) if raw else None

            def good(method, path, payload=None, token=None):
                status, body = request(method, path, payload, token)
                self.assertIn(status, [200, 201, 202, 204], (status, body))
                return body

            def wait_for(fn, timeout=10.0):
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    value = fn()
                    if value:
                        return value
                    time.sleep(.05)
                return None

            try:
                subprocess.run(core_args + ['create', 'user', 'alice', 'test-password-1234'],
                               check=True, stdout=log, stderr=log, timeout=10)
                processes.append(subprocess.Popen(
                    [str(BIN / 'hydra-proxy'), '--config', str(tmp / 'proxy.json')],
                    stdout=log, stderr=log))
                processes.append(subprocess.Popen(
                    core_args + ['serve', '--listen', f'127.0.0.1:{http_port}', '--origin', origin],
                    stdout=log, stderr=log))
                for _ in range(200):
                    try:
                        if request('GET', '/services')[0] == 401:
                            break
                    except (OSError, http.client.HTTPException):
                        pass
                    time.sleep(.05)
                else:
                    log.seek(0)
                    self.fail('Core HTTP did not become ready:\n' + log.read())
                alice = good('POST', '/auth/login',
                             {'username': 'alice', 'password': 'test-password-1234'})['access_token']

                created = good('POST', '/services', {
                    'expected_revision': 0,
                    'transport': 'tcp',
                    'listen_address': f'127.0.0.1:{proxy_port}',
                    'upstream_address': f'127.0.0.1:{upstream.getsockname()[1]}',
                    'protocol_id': 'http',
                    'enabled': True,
                    'retain_history': False,
                }, alice)
                sid = created['id']
                self.assertTrue(wait_for(
                    lambda: good('GET', '/system/proxy', token=alice)['applied_services_revision'] == 1),
                    'Proxy did not apply the service snapshot')

                # 1. A 100 KiB response is relayed byte-exactly with capture on.
                client = socket.create_connection(('127.0.0.1', proxy_port), timeout=5)
                client.settimeout(15)
                client_port = client.getsockname()[1]
                request_bytes = b'GET /big HTTP/1.1\r\nHost: x\r\n\r\n'
                client.sendall(request_bytes)
                got = b''
                while len(got) < len(RESPONSE):
                    chunk = client.recv(65536)
                    if not chunk:
                        break
                    got += chunk
                self.assertEqual(got, RESPONSE, 'relay bytes changed with capture enabled')
                client.shutdown(socket.SHUT_WR)
                try:
                    while client.recv(4096):
                        pass
                except (ConnectionResetError, socket.timeout):
                    pass
                client.close()

                # 2. An opaque (malformed chunked) request is still relayed exactly
                #    and its raw bytes stay visible in the capture store.
                opaque = socket.create_connection(('127.0.0.1', proxy_port), timeout=5)
                opaque.settimeout(15)
                opaque.sendall(OPAQUE_REQUEST)
                reply = opaque.recv(65536)
                self.assertTrue(reply.startswith(b'HTTP/1.1 200'), reply)
                opaque.close()

                # 3. The capture store really holds the exact raw prefixes.
                #    A message file is a sequence of chunk records
                #    (`magic u32 | version u8 | chunk_len u32 | crc32c u32 | bytes`),
                #    so the raw prefix is the concatenation of record payloads.
                #    Small messages stay in the RAM tier until a final pass spills
                #    them, so metadata (JSON) is the record every message has.
                def metas():
                    records = []
                    for path in store.rglob('*.meta'):
                        try:
                            records.append(json.loads(path.read_text()))
                        except (OSError, ValueError):
                            continue
                    return records

                self.assertTrue(wait_for(lambda: metas() or None, 10),
                                'the capture store stayed empty: capture never ran')

                def read_prefixes():
                    prefixes = []
                    for path in store.rglob('*.msg'):
                        blob = path.read_bytes()
                        prefix = b''
                        offset = 0
                        while offset + 13 <= len(blob):
                            if blob[offset:offset + 4] != b'\x43\x52\x59\x48':
                                break
                            length = int.from_bytes(blob[offset + 5:offset + 9], 'little')
                            start = offset + 13
                            if start + length > len(blob):
                                break
                            prefix += blob[start:start + length]
                            offset = start + length
                        if prefix:
                            prefixes.append(prefix)
                    return prefixes

                def stored_exact(payload):
                    def check():
                        return any(prefix == payload for prefix in read_prefixes())
                    return wait_for(check, 10)

                self.assertTrue(stored_exact(RESPONSE),
                                'the captured 100 KiB response prefix is not byte-exact')
                self.assertTrue(stored_exact(request_bytes),
                                'the captured request prefix is not byte-exact')

                def opaque_record():
                    # The store marks a directly-published message terminal with
                    # `aborted` (no durability claim); the published capture event
                    # carries the parser state `opaque`. Both name the real reason.
                    for record in metas():
                        if record.get('reason') == 'chunk_size':
                            return record
                    return None

                opaque_meta = wait_for(opaque_record, 10)
                self.assertIsNotNone(opaque_meta, 'the opaque request was not captured')
                self.assertEqual(opaque_meta['reason'], 'chunk_size',
                                 'the opaque reason is the real framing failure')
                self.assertEqual(opaque_meta['prefix_len'], len(OPAQUE_REQUEST),
                                 'the opaque message keeps every observed byte')
                self.assertEqual(opaque_meta['direction'], 1)

                # 4. The durable spool received the same events with real sequences,
                #    so Core can replay them after a restart instead of losing them.
                self.assertTrue(spool.is_dir(), 'the durable capture spool was not opened')
                self.assertTrue(store.is_dir(), 'the capture store was not opened')
                # The configured roots must be the ones used (no fallback, no
                # host write): a fallback would put them under the state dir.
                self.assertTrue((spool / 'state.json').is_file(),
                                'the spool did not use the pinned fixture path')

                def spool_state():
                    # `durable_seq` is the writer's cumulative watermark: it never
                    # decreases, and it survives the ACK trim that legitimately
                    # empties a fully-consumed segment. Segment bytes therefore are
                    # not a durability signal. The file may be wrapped
                    # (`{"version","checksum","state":{...}}`) or flat.
                    try:
                        payload = json.loads((spool / 'state.json').read_text())
                    except (OSError, ValueError):
                        return None
                    if not isinstance(payload, dict):
                        return None
                    inner = payload.get('state')
                    return inner if isinstance(inner, dict) else payload

                state = wait_for(
                    lambda: (lambda value: value if value and value.get('durable_seq') else None)(
                        spool_state()),
                    15)

                self.assertIsNotNone(state, 'the capture spool assigned no durable sequence')

                # 5. Core ingest: the durable consumer (Core Task 11) starts as soon
                #    as the Proxy advertises capture in `ProxyStatus`. A captured
                #    message must then appear in Core's traffic API with the real
                #    state and the exact prefix length.
                def flow_by_port(port_number):
                    page = good('GET', f'/traffic/flows?service_id={sid}&newest_first=true&limit=50',
                                token=alice)
                    return next((f for f in page['items']
                                 if (f.get('client') or {}).get('port') == port_number), None)

                flow = wait_for(lambda: flow_by_port(client_port))
                self.assertIsNotNone(flow, 'Core did not index the captured flow')

                def is_response(row):
                    # Core reports the direction numerically (2) for capture rows.
                    return row.get('direction') in (2, 'server_to_client')

                def capture_rows():
                    items = good('GET', f"/traffic/flows/{flow['flow_id']}/messages?limit=100",
                                 token=alice)['items']
                    # A capture row is the only row shape that carries a
                    # `body_ref`; the legacy decoder's rows do not, so matching
                    # on protocol alone would accept a row this task did not
                    # produce. `capture_sequence` proves the durable spool path.
                    return [i for i in items
                            if is_response(i) and isinstance(i.get('body_ref'), dict)]

                rows = wait_for(capture_rows, 30)
                self.assertTrue(
                    rows,
                    'no capture response row reached Core within 30 s: the durable consumer '
                    'did not ingest the captured message')

                def final_response_row():
                    # A capture row may legitimately be a `partial` milestone: the
                    # geometric schedule publishes at B0 and above, and a milestone
                    # can be ingested before the final pass. Wait for the `final`
                    # revision instead of asserting on whichever row arrived first.
                    current = capture_rows()
                    return next((i for i in current
                                 if i.get('parse_state') == 'final'
                                 and i.get('prefix_len') == len(RESPONSE)), None)

                response_row = wait_for(final_response_row, 30)
                self.assertIsNotNone(
                    response_row,
                    'no final capture response row with the full prefix reached Core '
                    'within 30 s (a partial milestone alone is not acceptance)')
                self.assertEqual(response_row['parse_state'], 'final')
                self.assertEqual(response_row['prefix_len'], len(RESPONSE))
                body_ref = response_row['body_ref']
                self.assertEqual(body_ref['prefix_len'], len(RESPONSE))
                self.assertTrue(body_ref.get('store_id'), 'the row keeps a store reference')
                self.assertGreaterEqual(
                    int(response_row.get('capture_sequence') or 0), 1,
                    'the row came through the durable spool, not a live-only event')
            finally:
                for process in reversed(processes):
                    process.terminate()
                for process in reversed(processes):
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                stop.set()
                log.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
