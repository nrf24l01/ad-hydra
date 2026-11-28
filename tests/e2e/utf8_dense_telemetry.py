"""Invalid-dense 3 MiB utf8 burst: bounded-lossless telemetry, end to end.

Real ``hydra-proxy`` + ``hydra-core`` (``BIN``/``port``/``read_exact`` reused
from the existing e2e helpers) plus a loopback echo upstream, public HTTP API
only, built-in ``utf8`` service. A warm-up flow is forwarded, closed, indexed
and read back before the baseline counters; the measured flow is a 3 MiB
invalid-dense burst echoed byte-for-byte in both directions.

After a bounded drain (no sleeps, retries or capacity changes) the Proxy
``telemetry_dropped`` and Core ``indexing_dropped`` deltas are 0, every decoded
page reconstructs each direction byte-for-byte from ``utf8.spans`` or
``utf8.text`` under the 4096/12288/64 bounds and a source-byte message-count
bound, closed totals match, and history is the exact last 64 KiB per direction.
No WS/SSE consumer is opened, so a stopped-reading observer cannot fake loss.

Run after ``cargo build --workspace``:
    python3 tests/e2e/utf8_dense_telemetry.py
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
from utf8_telemetry import MAX_DIRECTION_BYTES, read_exact

BURST_BYTES = 3 * 1024 * 1024
SOURCE_BUDGET = 4096
TEXT_BUDGET = 12288
SPAN_BUDGET = 64
ORIGIN = 'https://hydra.test'
WARMUP = b'warm-up utf8 frame\n'


def invalid_dense_payload(size=BURST_BYTES):
    """Two invalid bytes per 20-byte atom: no UTF-8 tails, so every read is
    reconstructable without EOF flushing (which is out of scope)."""
    atom = b'GET /x HTTP/1.1\r\n\xff\xfe'
    return (atom * (size // len(atom) + 1))[:size]


def reconstruct(item):
    """Spans win when present; otherwise the text is the exact valid UTF-8."""
    fields = item.get('fields') or {}
    text = fields.get('utf8.text')
    if not isinstance(text, dict) or text.get('type') != 'string':
        raise AssertionError(f'message has no utf8.text: {item}')
    if len(text['value'].encode('utf-8')) > TEXT_BUDGET:
        raise AssertionError('utf8.text exceeds the UTF-8 budget')
    spans = fields.get('utf8.spans')
    if spans is None:
        return text['value'].encode('utf-8')
    if spans.get('type') != 'list' or len(spans['value']) > SPAN_BUDGET:
        raise AssertionError(f'invalid utf8.spans: {spans}')
    out = bytearray()
    for span in spans['value']:
        if span.get('type') == 'string':
            out += span['value'].encode('utf-8')
        elif span.get('type') == 'bytes':
            out += bytes(span['value'])
        else:
            raise AssertionError(f'unexpected utf8 span: {span}')
    return bytes(out)


class Utf8DenseTelemetry(unittest.TestCase):
    def test_invalid_dense_burst_is_lossless_and_bounded(self):
        payload = invalid_dense_payload()
        stop, processes = threading.Event(), []
        upstream = socket.socket()
        upstream.bind(('127.0.0.1', 0))
        upstream.listen()
        upstream.settimeout(0.2)

        def echo(conn):
            with conn:
                while data := conn.recv(65536):
                    conn.sendall(data)

        def accept_loop():
            while not stop.is_set():
                try:
                    conn, _ = upstream.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                threading.Thread(target=echo, args=(conn,), daemon=True).start()
        threading.Thread(target=accept_loop, daemon=True).start()
        with tempfile.TemporaryDirectory(prefix='hydra-utf8-dense-') as directory:
            tmp = pathlib.Path(directory)
            proxy_port, http_port = port(), port()
            sock = str(tmp / 'proxy.sock')
            (tmp / 'proxy.json').write_text(json.dumps({
                'socket': sock, 'state_file': str(tmp / 'saved.json'),
                'snapshot': {'revision': 0, 'services': []}}))
            log = open(tmp / 'logs', 'w+')
            args = [str(BIN / 'hydra-core'), '--database', str(tmp / 'core.db'),
                    '--key', str(tmp / 'jwt.pem'), '--socket', sock]
            state = {'token': ''}
            def request(method, path, body=None, auth=True, key=None, ok=True):
                headers = {'Origin': ORIGIN}
                if auth: headers['Authorization'] = 'Bearer ' + state['token']
                if key: headers['Idempotency-Key'] = key
                if body is not None: headers['Content-Type'] = 'application/json'
                for attempt in (0, 1):
                    connection = http.client.HTTPConnection('127.0.0.1', http_port,
                                                            timeout=15)
                    try:
                        connection.request(method, '/api/v1' + path,
                                           None if body is None else json.dumps(body),
                                           headers)
                        response = connection.getresponse()
                        raw = response.read()
                        status, reply = response.status, json.loads(raw) if raw else None
                    finally:
                        connection.close()
                    if status == 401 and auth and attempt == 0:
                        login()
                        headers['Authorization'] = 'Bearer ' + state['token']
                        continue
                    break
                if ok: self.assertIn(status, [200, 201, 202, 204], (status, reply))
                return status, reply
            def login():
                status, reply = request('POST', '/auth/login',
                                        {'username': 'alice',
                                         'password': 'test-password-1234'},
                                        auth=False, ok=False)
                self.assertEqual(status, 200, reply)
                state['token'] = reply['access_token']
            def wait_for(action, timeout=20.0):
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    try: value = action()
                    except (OSError, http.client.HTTPException): value = None
                    if value: return value
                    time.sleep(0.05)
                return None
            def settle(timeout, samples=5, interval=0.4):
                deadline, last, stable = time.monotonic() + timeout, None, 0
                while time.monotonic() < deadline:
                    view = request('GET', '/system/proxy')[1]
                    value = (view['telemetry_dropped'], view['indexing_dropped'],
                             view['events_received'])
                    if value != last: last, stable = value, 0
                    else:
                        stable += 1
                        if stable >= samples: return view
                    time.sleep(interval)
                return None
            def flow_by_port(client_port):
                page = request('GET', '/traffic/flows?newest_first=true&limit=50')[1]
                return next((f for f in page['items']
                             if (f.get('client') or {}).get('port') == client_port), None)
            def all_messages(flow_id):
                items, cursor, pages = [], None, 0
                while True:
                    path = f'/traffic/flows/{flow_id}/messages?limit=100'
                    path += '' if cursor is None else f'&after={cursor}'
                    page = request('GET', path)[1]
                    items.extend(page['items'])
                    pages += 1
                    self.assertLess(pages, 100, 'message paging did not terminate')
                    cursor = page.get('next_cursor')
                    if not cursor: return items
            def exchange(data):
                client = socket.create_connection(('127.0.0.1', proxy_port), timeout=30)
                client.settimeout(60)
                client_port = client.getsockname()[1]
                for offset in range(0, len(data), 65536):
                    chunk = data[offset:offset + 65536]
                    client.sendall(chunk)
                    self.assertEqual(read_exact(client, len(chunk)), chunk,
                                     'utf8 service altered forwarded bytes')
                client.shutdown(socket.SHUT_WR)
                try:
                    while client.recv(65536): pass
                except (ConnectionResetError, socket.timeout): pass
                client.close()
                return client_port

            try:
                subprocess.run(args + ['create', 'user', 'alice',
                                       'test-password-1234'],
                               check=True, stdout=log, stderr=log, timeout=15)
                processes.append(subprocess.Popen(
                    [str(BIN / 'hydra-proxy'), '--config', str(tmp / 'proxy.json')],
                    stdout=log, stderr=log))
                processes.append(subprocess.Popen(
                    args + ['serve', '--listen', f'127.0.0.1:{http_port}',
                            '--origin', ORIGIN],
                    stdout=log, stderr=log))
                self.assertTrue(wait_for(
                    lambda: request('GET', '/services', auth=False,
                                    ok=False)[0] == 401, 20),
                    'Core HTTP did not become ready')
                login()
                created = request('POST', '/services', {
                    'expected_revision': 0, 'transport': 'tcp',
                    'listen_address': f'127.0.0.1:{proxy_port}',
                    'upstream_address': f'127.0.0.1:{upstream.getsockname()[1]}',
                    'protocol_id': 'utf8', 'enabled': True, 'retain_history': True,
                }, key='create-utf8-dense')[1]
                self.assertEqual(created['services']['services'][0]['protocol_id'], 'utf8')
                self.assertTrue(wait_for(
                    lambda: request('GET', '/system/proxy')[1]
                    ['applied_services_revision'] == 1),
                    'Proxy did not apply the utf8 service snapshot')
                # Readiness barrier: warm-up forwarded, closed, indexed, readable.
                warm_port = exchange(WARMUP)
                warm_flow = wait_for(lambda: flow_by_port(warm_port))
                self.assertIsNotNone(warm_flow, 'Core did not index the warm-up flow')

                def warm_indexed():
                    items = all_messages(warm_flow['flow_id'])
                    return items if any(reconstruct(i) == WARMUP for i in items) else None

                self.assertIsNotNone(wait_for(warm_indexed),
                                     'warm-up decoded message was not indexed by Core')
                before = settle(20.0)
                self.assertIsNotNone(before, 'counters did not settle after warm-up')
                self.assertTrue(before['connected'], 'Proxy telemetry was not connected')
                before = dict(before)
                # The measured burst: one attempt, lockstep echo.
                client_port = exchange(payload)
                flow = wait_for(lambda: flow_by_port(client_port))
                self.assertIsNotNone(flow, 'Core did not index the invalid-dense flow')
                flow_id = flow['flow_id']
                history = wait_for(lambda: (lambda r: r[1] if r[0] == 200 else None)(
                    request('GET', f'/traffic/flows/{flow_id}/history', ok=False)))
                self.assertIsNotNone(history, 'Proxy did not expose closed history')

                login()
                after = settle(45.0)
                self.assertIsNotNone(after, 'telemetry counters did not drain in 45 s')
                self.assertTrue(after['connected'], 'Proxy telemetry disconnected')
                self.assertEqual(
                    after['telemetry_dropped'] - before['telemetry_dropped'], 0,
                    'Proxy telemetry_dropped moved '
                    f"{before['telemetry_dropped']} -> {after['telemetry_dropped']} "
                    'on a 3 MiB invalid-dense burst')
                self.assertEqual(
                    after['indexing_dropped'], before['indexing_dropped'],
                    'Core indexing_dropped moved '
                    f"{before['indexing_dropped']} -> {after['indexing_dropped']}: "
                    'Core rejected event rows')
                self.assertGreater(after['events_received'], before['events_received'],
                                   'no telemetry events reached Core during the burst')
                self.assertEqual(history['bytes_client_to_server'], len(payload))
                self.assertEqual(history['bytes_server_to_client'], len(payload))
                self.assertTrue(history['history_truncated'])
                self.assertTrue(history['truncated_client_to_server'])
                self.assertTrue(history['truncated_server_to_client'])
                for direction in (1, 2):
                    tail = b''.join(bytes(segment['data'])
                                    for segment in history['segments']
                                    if segment['direction'] == direction)
                    self.assertEqual((len(tail), tail), (MAX_DIRECTION_BYTES,
                                     payload[-MAX_DIRECTION_BYTES:]),
                                     f'history direction {direction} is not the exact tail')
                items = all_messages(flow_id)
                self.assertEqual({item['protocol_id'] for item in items}, {'utf8'})
                minimum = len(payload) // SOURCE_BUDGET
                maximum = 4 * minimum  # slack for transport read fragmentation
                for direction in (1, 2):
                    chunks = sorted((item for item in items
                                     if item['direction'] == direction),
                                    key=lambda item: item['stream_sequence'])
                    self.assertLessEqual(minimum, len(chunks),
                                         f'direction {direction} lost decoded messages')
                    self.assertLessEqual(len(chunks), maximum,
                                         f'direction {direction} message count exploded')
                    joined = bytearray()
                    for item in chunks:
                        chunk = reconstruct(item)
                        self.assertGreater(len(chunk), 0)
                        self.assertLessEqual(len(chunk), SOURCE_BUDGET,
                                             'decoded chunk exceeds the source budget')
                        joined += chunk
                    self.assertEqual(len(joined), len(payload),
                                     f'direction {direction} reconstruction length')
                    self.assertEqual(bytes(joined), payload,
                                     f'direction {direction} is not byte-exact')
            finally:
                for process in processes:
                    if process.poll() is None: process.terminate()
                    process.wait(timeout=10)
                stop.set()
                upstream.close()
                log.close()


if __name__ == '__main__':
    unittest.main()
