"""Pure lookup tests: no sockets, subprocesses or Hydra fixture startup."""
import pathlib
import sys
import unittest
from unittest.mock import patch
from unittest.mock import Mock
import subprocess
import tempfile
import json
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "fixtures"))
import visible_traffic_harness as harness
from visible_traffic_harness import CaptureMismatch, Fixture


def row(flow="new", at=2001, service="svc", transport=1, ip="127.0.0.1"):
    return {
        "flow_id": flow, "service_id": service, "transport": transport,
        "occurred_ms": at, "client": {"ip": ip, "port": 33252},
        "upstream": {"ip": "127.0.0.1", "port": 19000},
    }


class FlowIdentity(unittest.TestCase):
    def fixture(self, snapshots):
        fixture = Fixture.__new__(Fixture)
        fixture.services = [{
            "id": "svc", "transport": "tcp",
            "listen_address": "127.0.0.1:9000",
            "upstream_address": "127.0.0.1:19000",
        }]
        fixture._token = "unused"
        fixture.ports = {"svc": 9000}
        class Api:
            token = "unused"
            def flows(self, *_, **kwargs):
                kwargs["diagnostics"]["last_query_complete"] = True
                return snapshots.pop(0) if len(snapshots) > 1 else snapshots[0]
        fixture.api = Api()
        return fixture

    def lookup(self, fixture, diagnostics=None):
        class Port(int):
            connection = {"client_ip": "127.0.0.1", "started_ms": 2000, "ended_ms": 2010}
        return fixture.flow("svc", Port(33252), timeout=0.1, diagnostics=diagnostics)

    def test_reused_port_waits_past_old_row_until_new_metadata(self):
        fixture = self.fixture([[row("old", 1000)], [row("old", 1000), row()]])
        with patch("visible_traffic_harness.time.sleep"):
            self.assertEqual(self.lookup(fixture)["flow_id"], "new")

    def test_wrong_service_transport_ip_or_upstream_never_matches(self):
        wrong_upstream = row()
        wrong_upstream["upstream"]["port"] = 19001
        fixture = self.fixture([[
            row(service="other"), row(transport=2), row(ip="127.0.0.2"),
            wrong_upstream, row("old", 1000), row("future", 3000),
        ]])
        with self.assertRaises(CaptureMismatch):
            self.lookup(fixture)

    def test_ambiguous_connections_do_not_choose_latest(self):
        fixture = self.fixture([[row("one"), row("two", 2002)]])
        with self.assertRaises(CaptureMismatch):
            self.lookup(fixture)

    def test_port_only_legacy_call_remains_compatible_when_unique(self):
        self.assertEqual(self.fixture([[row()]]).flow("svc", 33252)["flow_id"], "new")

    def test_same_millisecond_boundary_and_stub_are_rejected(self):
        stub = row("stub")
        stub["metadata_missing"] = True
        class Port(int):
            connection = {
                "client_ip": "127.0.0.1", "reserved_ms": 2000,
                "started_ms": 2001, "ended_ms": 2010,
            }
        fixture = self.fixture([[row("boundary", 2000), stub, row("real", 2002)]])
        self.assertEqual(fixture.flow("svc", Port(33252))["flow_id"], "real")

    def test_late_old_metadata_is_not_a_new_connection(self):
        fixture = self.fixture([[], [row("late-old", 1000)], [row("late-old", 1000), row()]])
        with patch("visible_traffic_harness.time.sleep"):
            self.assertEqual(self.lookup(fixture)["flow_id"], "new")

    def test_debug_reports_exact_failed_metadata_predicates_without_copying_rows(self):
        wrong_port = row("wrong-port")
        wrong_port["client"]["port"] = 40000
        upstream = row("wrong-upstream")
        upstream["upstream"]["port"] = 9000
        stub = row("stub")
        stub["metadata_missing"] = True
        diagnostics = {}
        fixture = self.fixture([[
            row(service="other"), row(transport=2), wrong_port, upstream, stub,
            row(ip="127.0.0.2"), row("old", 1000), row(),
        ]])
        self.assertEqual(self.lookup(fixture, diagnostics)["flow_id"], "new")
        self.assertEqual(diagnostics["rejections"], {
            "service_id": 1, "transport": 1, "client_port": 1, "upstream": 1,
            "metadata_stub": 1, "client_ip": 1, "open_time_bounds": 1,
        })
        self.assertNotIn("wrong-upstream", json.dumps(diagnostics))

    def test_identical_reply_bytes_cannot_replace_the_request_tag_check(self):
        response = {
            "flow_id": "new", "message_id": "new:2:0", "direction": 2,
            "ordinal": 0, "generation": 128, "prefix_len": 128, "revision": 3,
            "body_ref": {"message_id": "new:2:0", "generation": 128},
        }
        request = {
            "flow_id": "new", "direction": 1,
            "fields": {"http.path": {"value": "/p/other/fixed?n=128"}},
        }
        with self.assertRaises(CaptureMismatch):
            harness.verify_probe_identity("new", "/p/zzprobe123/fixed?n=128", response, [request])

    def test_probe_identity_checks_generation_revision_and_full_message_key(self):
        response = {
            "flow_id": "new", "message_id": "old:2:0", "direction": 2,
            "ordinal": 0, "generation": 128, "prefix_len": 128, "revision": 3,
        }
        with self.assertRaises(CaptureMismatch):
            harness.verify_probe_identity("new", "/p/zzprobe123/fixed", response, [])

    def test_valid_probe_association_requires_both_uri_and_response_reference(self):
        response = {
            "flow_id": "new", "message_id": "new:2:0", "direction": 2,
            "ordinal": 0, "generation": 128, "prefix_len": 128, "revision": 3,
            "body_ref": {"message_id": "new:2:0", "generation": 128},
        }
        request = {
            "flow_id": "new", "direction": 1,
            "fields": {"http.path": {"value": "/p/zzprobe123/fixed?n=128"}},
        }
        harness.verify_probe_identity("new", "/p/zzprobe123/fixed?n=128", response, [request])
        for field, value in [("revision", 0), ("generation", 0), ("prefix_len", 127)]:
            with self.subTest(field=field), self.assertRaises(CaptureMismatch):
                harness.verify_probe_identity(
                    "new", "/p/zzprobe123/fixed?n=128", dict(response, **{field: value}), [request],
                )

    def test_reservation_precedes_timestamp_boundary_and_connect(self):
        sock = Mock()
        sock.getsockname.return_value = ("127.0.0.1", 33252)
        with patch.object(harness.socket, "socket", return_value=sock), \
             patch.object(harness.time, "time_ns", side_effect=[2_000_100_000, 2_001_100_000]), \
             patch.object(harness.time, "sleep"):
            result, port = harness._identified_connection(9000, 30)
        self.assertIs(result, sock)
        self.assertEqual(port, 33252)
        self.assertEqual(port.connection["reserved_ms"], 2000)
        self.assertEqual(port.connection["started_ms"], 2001)
        self.assertLess(
            sock.method_calls.index(unittest.mock.call.bind(("127.0.0.1", 0))),
            sock.method_calls.index(unittest.mock.call.connect(("127.0.0.1", 9000))),
        )

    def test_nonadvancing_wall_clock_fails_closed_before_connect(self):
        sock = Mock()
        with patch.object(harness.socket, "socket", return_value=sock), \
             patch.object(harness.time, "time_ns", return_value=2_000_100_000), \
             patch.object(harness.time, "sleep"), self.assertRaises(CaptureMismatch):
            harness._identified_connection(9000, 30)
        sock.connect.assert_not_called()
        sock.close.assert_called_once()


class ShutdownEvidence(unittest.TestCase):
    def test_stop_records_graceful_exit_and_forced_kill_separately(self):
        fixture = Fixture.__new__(Fixture)
        core = Mock(pid=20)
        core.poll.return_value = None
        core.wait.side_effect = [subprocess.TimeoutExpired("core", 10), -9]
        core.returncode = -9
        proxy = Mock(pid=10)
        proxy.poll.return_value = None
        proxy.wait.return_value = 0
        proxy.returncode = 0
        fixture.processes = [proxy, core]
        fixture.core, fixture.proxy = core, proxy
        fixture.backend, fixture.log = Mock(), Mock()
        with tempfile.TemporaryDirectory(prefix="hydra-stop-", dir="/tmp/opencode") as directory:
            fixture.workdir = pathlib.Path(directory)
            fixture.stop()
            outcomes = json.loads((fixture.workdir / "shutdown.json").read_text())
        self.assertEqual([item["name"] for item in outcomes], ["core", "proxy"])
        self.assertTrue(outcomes[0]["forced_kill"])
        self.assertFalse(outcomes[1]["forced_kill"])
        self.assertEqual(outcomes[0]["returncode"], -9)
        self.assertGreaterEqual(outcomes[0]["finished_monotonic"], outcomes[0]["started_monotonic"])


class PagedLookup(unittest.TestCase):
    """Run the real API paging/fixture predicate against pure in-memory pages."""

    def api(self, rows):
        api = harness.CoreApi(0, "https://unused.test")
        api.token = "unused"
        api.queries = []

        def good(method, path, **kwargs):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            api.queries.append((query, kwargs))
            selected = []
            newest = query.get("newest_first") == ["true"]
            after = int(query["after"][0]) if "after" in query else None
            for item in rows:
                if query.get("service_id", [item["service_id"]])[0] != item["service_id"]:
                    continue
                if "since_ms" in query and item["occurred_ms"] < int(query["since_ms"][0]):
                    continue
                if "until_ms" in query and item["occurred_ms"] > int(query["until_ms"][0]):
                    continue
                if "transport" in query and item["transport"] != int(query["transport"][0]):
                    continue
                if "source_ip" in query and item["client"]["ip"] != query["source_ip"][0]:
                    continue
                if "destination_ip" in query and item["upstream"]["ip"] != query["destination_ip"][0]:
                    continue
                if after is not None and not (item["seq"] < after if newest else item["seq"] > after):
                    continue
                selected.append(item)
            selected.sort(key=lambda item: item["seq"], reverse=newest)
            limit = int(query["limit"][0])
            page = selected[:limit]
            cursor = page[-1]["seq"] if len(selected) > limit else None
            return {"items": page, "next_cursor": cursor}

        api.good = good
        api.messages = Mock(side_effect=AssertionError("metadata lookup must not await parsing"))
        return api

    def dataset(self):
        # Two real probe opens, then >2000 late-indexed rows whose event time is old.
        rows = [dict(row(f"old-{i}", 1000), seq=i + 1) for i in range(2500)]
        for index, port in enumerate((33252, 33253)):
            probe = dict(row(f"probe-{index}", 2001), seq=500 + index)
            probe["client"]["port"] = port
            rows[index + 499] = probe
        return rows

    def fixture(self, api):
        fixture = FlowIdentity().fixture([[]])
        fixture.api = api
        return fixture

    def test_scoped_lookup_finds_both_probes_beyond_the_unfiltered_1000_row_window(self):
        for index, port in enumerate((33252, 33253)):
            with self.subTest(port=port):
                api = self.api(self.dataset())
                fixture = self.fixture(api)
                client = harness.ClientPort(port, {
                    "client_ip": "127.0.0.1", "reserved_ms": 1999,
                    "started_ms": 2000, "ended_ms": 2010, "listener_port": 9000,
                })
                with patch.object(harness, "_wait_for", side_effect=lambda find, *a, **k: find()):
                    found = fixture.flow("svc", client, timeout=8)
                self.assertEqual(found["flow_id"], f"probe-{index}")
                self.assertEqual(len(api.queries), 1)
                query = api.queries[0][0]
                self.assertEqual(query["since_ms"], ["2000"])
                self.assertEqual(query["until_ms"], ["2010"])
                self.assertEqual(query["newest_first"], ["true"])

    def test_default_aggregate_listing_keeps_its_existing_newest_1000_scope(self):
        api = self.api(self.dataset())
        items = api.flows("svc", "unused")
        self.assertEqual(len(items), 1000)
        self.assertEqual(items[0]["seq"], 2500)
        self.assertEqual(items[-1]["seq"], 1501)
        self.assertEqual([item["seq"] for item in items[:40]], list(range(2500, 2460, -1)))
        self.assertTrue(all("since_ms" not in query and "until_ms" not in query for query, _ in api.queries))

    def client(self):
        return harness.ClientPort(33252, {
            "client_ip": "127.0.0.1", "reserved_ms": 1999,
            "started_ms": 2000, "ended_ms": 2010, "listener_port": 9000,
        })

    def scoped_rows(self, count):
        rows = [dict(row(f"neighbor-{i}", 2001), seq=i + 1) for i in range(count)]
        for item in rows:
            item["client"]["port"] = 40000
        rows[0] = dict(row("probe", 2001), seq=1)
        return rows

    def test_scoped_pagination_records_pages_rejections_and_selected_uuid(self):
        api = self.api(self.scoped_rows(150))
        diagnostics = {}
        found = self.fixture(api).flow("svc", self.client(), timeout=8, diagnostics=diagnostics)
        self.assertEqual(found["flow_id"], "probe")
        self.assertEqual(diagnostics["poll_count"], 1)
        self.assertEqual(diagnostics["page_count"], 2)
        self.assertEqual(diagnostics["returned_rows"], 150)
        self.assertEqual(diagnostics["selected_flow_id"], "probe")
        self.assertEqual(diagnostics["rejections"]["client_port"], 149)
        self.assertEqual([page["returned"] for page in diagnostics["pages"]], [100, 50])
        self.assertTrue(diagnostics["last_query_complete"])
        self.assertGreaterEqual(diagnostics["query_seconds"], 0)
        self.assertTrue(all(0 < kwargs["timeout"] <= 8 for _, kwargs in api.queries))

    def test_scoped_cap_cannot_accept_a_match_while_unseen_rows_may_be_ambiguous(self):
        rows = self.scoped_rows(1002)
        rows[-1] = dict(row("other-probe", 2001), seq=1002)
        api = self.api(rows)
        diagnostics = {}
        with patch.object(harness, "_wait_for", side_effect=lambda find, *a, **k: find()), \
             self.assertRaises(CaptureMismatch):
            self.fixture(api).flow("svc", self.client(), timeout=8, diagnostics=diagnostics)
        self.assertEqual(len(api.queries), 10)
        self.assertEqual(diagnostics["stop_reason"], "page_cap")
        self.assertFalse(diagnostics["last_query_complete"])
        self.assertIsNone(diagnostics["selected_flow_id"])
        self.assertEqual(diagnostics["rejections"]["incomplete_listing"], 1)

    def test_page_debug_samples_stay_bounded_across_many_polls(self):
        api = self.api(self.scoped_rows(1002))
        diagnostics = {}
        def polls(find, *args, **kwargs):
            for _ in range(40):
                self.assertIsNone(find())
        with patch.object(harness, "_wait_for", side_effect=polls), self.assertRaises(CaptureMismatch):
            self.fixture(api).flow("svc", self.client(), timeout=8, diagnostics=diagnostics)
        self.assertEqual(diagnostics["poll_count"], 40)
        self.assertEqual(diagnostics["page_count"], 400)
        self.assertEqual(len(diagnostics["pages"]), 32)
        self.assertEqual(diagnostics["page_samples_dropped"], 368)
        self.assertNotIn("flow_id", json.dumps(diagnostics["pages"]))

    def test_a_query_returning_after_the_metadata_deadline_cannot_pass(self):
        api = self.api([dict(row("probe"), seq=1)])
        original = api.good
        clock = [0.0]
        def slow(*args, **kwargs):
            result = original(*args, **kwargs)
            clock[0] = 9.0
            return result
        api.good = slow
        diagnostics = {}
        with patch.object(harness.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(harness, "_wait_for", side_effect=lambda find, *a, **k: find()), \
             self.assertRaises(CaptureMismatch):
            self.fixture(api).flow("svc", self.client(), timeout=8, diagnostics=diagnostics)
        self.assertEqual(diagnostics["rejections"]["deadline"], 1)
        self.assertIsNone(diagnostics["selected_flow_id"])
        self.assertEqual(diagnostics["elapsed_seconds"], 9)

    def test_query_errors_report_type_and_counts_without_exporting_error_content(self):
        api = self.api([])
        api.good = Mock(side_effect=OSError("secret-content-must-not-be-exported"))
        diagnostics = {}
        def once(find, *args, **kwargs):
            try:
                return find()
            except OSError:
                return None
        with patch.object(harness, "_wait_for", side_effect=once), self.assertRaises(CaptureMismatch):
            self.fixture(api).flow("svc", self.client(), timeout=8, diagnostics=diagnostics)
        self.assertEqual(diagnostics["page_count"], 1)
        self.assertEqual(diagnostics["stop_reason"], "query_error")
        self.assertEqual(diagnostics["rejections"]["query_error"], 1)
        self.assertEqual(diagnostics["pages"][0]["error"], "OSError")
        self.assertNotIn("secret-content", json.dumps(diagnostics))


if __name__ == "__main__":
    unittest.main(verbosity=2)
