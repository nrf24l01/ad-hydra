"""Real two-process UDP accounting gate (D5).

Runs ``hydra-proxy`` + ``hydra-core`` + a loopback UDP echo upstream, drives
128 concurrent UDP clients through the Proxy with capture enabled, and asserts
the accounting invariant:

    every client datagram either gets a byte-exact reply, or the Proxy's
    ``dropped_udp_datagrams`` counter moved by at least as much.

Before the fix the Proxy lost datagrams while ``dropped_udp_datagrams`` stayed
at 0: the receive loop created each new client's session (``bind``/``connect``)
inline, stopped draining the socket, and the kernel discarded whatever arrived
in that window without userspace ever seeing it.

Run after ``cargo build --workspace``:
    python3 tests/e2e/udp_accounting.py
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

CLIENTS = 128
DATAGRAMS = 20
PAYLOAD = 1024


class UdpAccounting(unittest.TestCase):
    def test_no_udp_datagram_is_lost_without_a_counted_drop(self):
        upstream = socket.socket(type=socket.SOCK_DGRAM)
        # The fixture must be able to keep up: a GIL-bound single echo thread
        # overflows its own receive buffer under 128 simultaneous clients and
        # would make this test measure the fixture instead of the Proxy. A
        # larger buffer plus a small echo pool removes that limit (verified with
        # the direct, no-Proxy baseline: 0 lost).
        upstream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        upstream.bind(('127.0.0.1', 0))
        upstream.settimeout(0.2)
        stop = threading.Event()

        backend_seen = [0]

        def echo():
            while not stop.is_set():
                try:
                    data, address = upstream.recvfrom(65_507)
                except socket.timeout:
                    continue
                except OSError:
                    return
                backend_seen[0] += 1
                upstream.sendto(data, address)

        for _ in range(4):
            threading.Thread(target=echo, daemon=True).start()
        processes = []
        with tempfile.TemporaryDirectory(prefix='hydra-udp-accounting-') as directory:
            tmp = pathlib.Path(directory)
            udp_port, http_port = port(socket.SOCK_DGRAM), port()
            sock = str(tmp / 'proxy.sock')
            origin = 'https://hydra.test'
            snapshot = {'revision': 1, 'services': [{
                'id': 'udp',
                'transport': 'udp',
                'listen_address': f'127.0.0.1:{udp_port}',
                'upstream_address': f'127.0.0.1:{upstream.getsockname()[1]}',
                'enabled': True,
                'protocol_id': 'raw',
            }]}
            config = {
                'socket': sock,
                'state_file': str(tmp / 'saved.json'),
                'capture': {'enabled': True,
                            'path': str(tmp / 'capture-store'),
                            'spool_path': str(tmp / 'capture-spool')},
                'limits': {'max_flows': 1024, 'udp_idle_ms': 5000},
                'snapshot': snapshot,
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

            def dropped(token):
                _, body = request('GET', '/system/proxy', token=token)
                return int((body or {}).get('dropped_udp_datagrams') or 0)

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
                token = request('POST', '/auth/login',
                                {'username': 'alice', 'password': 'test-password-1234'})[1]['access_token']
                for _ in range(200):
                    if request('GET', '/system/proxy', token=token)[1].get('connected'):
                        break
                    time.sleep(.05)

                before = dropped(token)
                results = []
                lock = threading.Lock()

                def client(index):
                    lost = 0
                    mismatched = 0
                    sock = socket.socket(type=socket.SOCK_DGRAM)
                    try:
                        sock.bind(('127.0.0.1', 0))
                        sock.settimeout(2)
                        target = ('127.0.0.1', udp_port)
                        for n in range(DATAGRAMS):
                            payload = bytes(((index * 31 + n * 7 + k) & 0xFF)
                                            for k in range(PAYLOAD))
                            sock.sendto(payload, target)
                            try:
                                received, _ = sock.recvfrom(65_507)
                            except (TimeoutError, socket.timeout):
                                lost += 1
                                continue
                            if received != payload:
                                mismatched += 1
                    finally:
                        sock.close()
                    with lock:
                        results.append((lost, mismatched))

                threads = [threading.Thread(target=client, args=(i,)) for i in range(CLIENTS)]
                started = time.monotonic()
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
                elapsed = time.monotonic() - started
                after = dropped(token)
                lost = sum(item[0] for item in results)
                mismatched = sum(item[1] for item in results)
                counted = after - before

                print(json.dumps({
                    'clients': CLIENTS,
                    'datagrams': CLIENTS * DATAGRAMS,
                    'elapsed_s': round(elapsed, 2),
                    'lost': lost,
                    'mismatched': mismatched,
                    'dropped_before': before,
                    'dropped_after': after,
                    'dropped_delta': counted,
                    'backend_seen': backend_seen[0],
                }))

                self.assertEqual(mismatched, 0, 'a reply changed the payload')
                self.assertLessEqual(
                    lost, counted,
                    f'{lost} datagrams were lost with only {counted} counted drops')
            finally:
                for process in reversed(processes):
                    process.terminate()
                for process in reversed(processes):
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                stop.set()
                upstream.close()
                log.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
