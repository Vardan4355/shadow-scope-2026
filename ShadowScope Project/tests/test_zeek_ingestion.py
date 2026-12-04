import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import qrcode
from qrcode.image.svg import SvgPathImage
from core.capture_history import CaptureHistory
from core.rules_detector import DetectorRuleConfig, ExplainableAnomalyDetector
from core.sensor_agent_relay import SensorAgentRelay, SensorAgentUnavailable
from core.telemetry_store import TelemetryStore, verify_ingest_request
from core.zeek_sensor_controller import ZeekSensorController
from core.zeek_ingestor import (
    ZeekValidationError,
    normalize_zeek_record,
    parse_zeek_payload,
)
from scripts.zeek_forwarder import (
    _enrichment_for_record,
    extract_uid_enrichment,
    post_json,
    run_forwarder,
)
from server.app import STORE as API_STORE
from server.app import app as flask_app


def sample_record(**overrides):
    record = {
        "ts": 1733227200.125,
        "uid": "CtestConn001",
        "id.orig_h": "192.168.1.50",
        "id.orig_p": 54322,
        "id.resp_h": "93.184.216.34",
        "id.resp_p": 443,
        "proto": "tcp",
        "service": "ssl",
        "duration": 1.42,
        "orig_bytes": 1240,
        "resp_bytes": 4820,
        "orig_pkts": 8,
        "resp_pkts": 10,
        "conn_state": "SF",
    }
    record.update(overrides)
    return record


class SensorAgentRelayTests(unittest.TestCase):
    def test_commands_require_online_agent_and_are_reported_once(self):
        relay = SensorAgentRelay()
        with self.assertRaises(SensorAgentUnavailable):
            relay.queue_command("start", "eth0", "laptop")

        relay.agent_poll({"supported": True, "auth_configured": True})
        command = relay.queue_command("start", "eth0", "laptop")
        delivered, clients = relay.agent_poll({"supported": True, "auth_configured": True})
        self.assertEqual(delivered, command)
        self.assertEqual(clients, [])
        self.assertIsNone(relay.agent_poll({"supported": True})[0])

        completed = relay.complete_command(
            command["id"],
            {
                "supported": True,
                "auth_configured": True,
                "running": True,
                "healthy": True,
                "interface": "eth0",
                "sensor_id": "laptop",
            },
        )
        self.assertEqual(completed, command)
        self.assertTrue(relay.status()["running"])
        self.assertFalse(relay.status()["command_pending"])

    def test_commands_validate_action_interface_and_sensor_id(self):
        relay = SensorAgentRelay()
        relay.agent_poll({"supported": True})
        with self.assertRaisesRegex(ValueError, "Action"):
            relay.queue_command("shell", "eth0", "laptop")
        with self.assertRaisesRegex(ValueError, "interface"):
            relay.queue_command("start", "eth0;id", "laptop")
        with self.assertRaisesRegex(ValueError, "Sensor ID"):
            relay.queue_command("start", "eth0", "bad/id")

    def test_dashboard_presence_is_relayed_to_the_agent(self):
        relay = SensorAgentRelay()
        relay.dashboard_heartbeat("dashboard-1")
        _, clients = relay.agent_poll({"supported": True})
        self.assertEqual(clients, ["dashboard-1"])
        relay.dashboard_heartbeat("dashboard-1", closed=True)
        _, clients = relay.agent_poll({"supported": True})
        self.assertEqual(clients, [])


class ZeekRecordParsingTests(unittest.TestCase):
    def test_normalizes_conn_metadata_and_discards_payload_fields(self):
        record = normalize_zeek_record(
            sample_record(payload="must not be retained", http_body="also forbidden")
        )

        self.assertEqual(record["src_ip"], "192.168.1.50")
        self.assertEqual(record["src_port"], 54322)
        self.assertEqual(record["dst_ip"], "93.184.216.34")
        self.assertEqual(record["dst_port"], 443)
        self.assertEqual(record["protocol"], "TLS/TCP")
        self.assertEqual(record["duration"], 1.42)
        self.assertEqual(record["bytes_sent"], 1240)
        self.assertEqual(record["bytes_recv"], 4820)
        self.assertTrue(record["payload_stripped"])
        self.assertNotIn("payload", record)
        self.assertNotIn("http_body", record)

    def test_accepts_wrapped_batch_and_keeps_missing_optional_fields_empty(self):
        record = sample_record()
        for field in ("id.orig_p", "id.resp_p", "service", "duration", "orig_bytes", "resp_bytes"):
            record.pop(field)

        valid, errors = parse_zeek_payload({"sensor_id": "lab-1", "records": [record]})

        self.assertEqual(errors, [])
        self.assertEqual(len(valid), 1)
        self.assertEqual(valid[0]["sensor_id"], "lab-1")
        self.assertIsNone(valid[0]["src_port"])
        self.assertIsNone(valid[0]["duration"])
        self.assertFalse(valid[0]["bytes_observed"])
        self.assertIn("duration", valid[0]["missing_fields"])

    def test_invalid_address_port_fractional_counter_and_negative_bytes_are_rejected(self):
        cases = (
            {"id.orig_h": "not-an-address"},
            {"id.orig_p": 443.5},
            {"orig_bytes": 1.5},
            {"resp_bytes": -1},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                with self.assertRaises(ZeekValidationError):
                    normalize_zeek_record(sample_record(**changes))

    def test_invalid_utf8_and_unrepresentable_timestamp_are_rejected(self):
        with self.assertRaisesRegex(ZeekValidationError, "valid UTF-8"):
            parse_zeek_payload(b"\xff")
        with self.assertRaisesRegex(ZeekValidationError, "supported range"):
            normalize_zeek_record(sample_record(ts=1e100))

    def test_tls_record_shows_site_and_encryption_without_claiming_page_activity(self):
        flow = normalize_zeek_record(
            sample_record(service="ssl", server_name="shop.example", version="TLSv13")
        )

        self.assertEqual(flow["site_hostname"], "shop.example")
        self.assertEqual(flow["site_source"], "TLS SNI")
        self.assertEqual(flow["encryption_status"], "encrypted")
        self.assertIn("content and actions are not visible", flow["activity_summary"])

    def test_http_record_reports_method_and_host_but_discards_request_path(self):
        flow = normalize_zeek_record(
            sample_record(
                service="http",
                http_host="example.test",
                http_method="GET",
                http_status_code=200,
                uri="/account/private",
            )
        )

        self.assertEqual(flow["site_hostname"], "example.test")
        self.assertEqual(flow["site_source"], "HTTP Host")
        self.assertEqual(flow["encryption_status"], "cleartext")
        self.assertEqual(flow["activity_summary"], "HTTP GET to example.test (status 200)")
        self.assertNotIn("uri", flow)

    def test_http_status_code_is_validated(self):
        with self.assertRaisesRegex(ZeekValidationError, "between 100 and 599"):
            normalize_zeek_record(sample_record(http_status_code=700))


class LiveIngestionTests(unittest.TestCase):
    def setUp(self):
        self.capture_history_tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.capture_history_tempdir.cleanup)
        history = CaptureHistory(Path(self.capture_history_tempdir.name) / "capture_history.sqlite3")
        history_patcher = patch("server.app.CAPTURE_HISTORY", history)
        history_patcher.start()
        self.addCleanup(history_patcher.stop)

    def test_capture_history_persists_metadata_and_marks_running_capture_interrupted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "capture_history.sqlite3"
            history = CaptureHistory(path, max_captures=2, max_records_per_capture=1)
            capture_id = history.start_capture("scan", "eth0", "test-sensor", started_at=1000)
            history.record_flows([
                {"flow_id": "Ccapture1", "ingested_at": 1001, "src_ip": "192.168.1.2"},
                {"flow_id": "Ccapture2", "ingested_at": 1002, "src_ip": "192.168.1.3"},
                {"flow_id": "Ccapture2", "ingested_at": 1003, "src_ip": "192.168.1.3"},
            ])

            reopened = CaptureHistory(path, max_captures=2, max_records_per_capture=1)
            captures = reopened.list_captures()
            stored = reopened.get_capture(capture_id)

        self.assertEqual(len(captures), 1)
        self.assertEqual(captures[0]["status"], "INTERRUPTED")
        self.assertEqual(captures[0]["record_count"], 1)
        self.assertEqual(captures[0]["records_seen"], 2)
        self.assertTrue(captures[0]["records_truncated"])
        self.assertEqual(stored["flows"][0]["src_ip"], "192.168.1.3")

    def test_capture_report_api_returns_records_and_explainable_summary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            history = CaptureHistory(Path(temp_dir) / "capture_history.sqlite3")
            client = flask_app.test_client()
            API_STORE.clear_live()
            with (
                patch("server.app.CAPTURE_HISTORY", history),
                patch("server.app.SENSOR_CONTROLLER") as controller,
                patch.dict(os.environ, {"ZEEK_INGEST_TOKEN": "capture-test-token"}),
            ):
                controller.start.return_value = {
                    "running": True,
                    "interface": "eth0",
                    "sensor_id": "test-sensor",
                }
                controller.status.return_value = {"running": True}
                controller.stop.return_value = {"running": False}

                started = client.post(
                    "/api/sensor/control",
                    json={"action": "scan", "interface": "eth0"},
                )
                ingested = client.post(
                    "/api/ingest/zeek",
                    json=sample_record(uid="CcaptureReport"),
                    headers={"Authorization": "Bearer capture-test-token"},
                )
                stopped = client.post("/api/sensor/control", json={"action": "stop"})
                captures = client.get("/api/captures").get_json()["captures"]
                report_response = client.get(f"/api/captures/{captures[0]['id']}/report")

        report = report_response.get_json()
        self.assertEqual(started.status_code, 200)
        self.assertEqual(ingested.status_code, 200)
        self.assertEqual(stopped.status_code, 200)
        self.assertEqual(len(captures), 1)
        self.assertEqual(captures[0]["status"], "COMPLETED")
        self.assertEqual(captures[0]["record_count"], 1)
        self.assertEqual(report_response.status_code, 200)
        self.assertEqual(report["capture"]["kind"], "Timed scan")
        self.assertEqual(report["flow_data"]["total_in_session"], 1)
        self.assertEqual(report["stats"]["total_flows"], 1)

    def test_capture_report_api_returns_not_found_for_unknown_capture(self):
        response = flask_app.test_client().get(f"/api/captures/{'a' * 32}/report")
        self.assertEqual(response.status_code, 404)

    def test_deduplicates_and_does_not_mix_sample_flows_into_live_feed(self):
        store = TelemetryStore(init_sample_count=10)
        record = sample_record()

        first_status, first = store.ingest_zeek(record, now=1000)
        second_status, second = store.ingest_zeek(record, now=1001)

        self.assertEqual(first_status, 200)
        self.assertEqual(first["accepted"], 1)
        self.assertEqual(second_status, 200)
        self.assertEqual(second["duplicates_skipped"], 1)
        live = store.get_flows(source="live")
        sample = store.get_flows(source="sample")
        self.assertEqual(live["total_in_session"], 1)
        self.assertEqual(live["data_source"], "live")
        self.assertEqual(sample["total_in_session"], 10)
        self.assertTrue(all(flow["data_source"] == "sample" for flow in sample["flows"]))

    def test_external_scope_excludes_private_connections_and_keeps_sample_separate(self):
        store = TelemetryStore(init_sample_count=5)
        store.ingest_zeek(
            sample_record(uid="Cprivate", **{"id.resp_h": "10.0.0.8"}),
            now=1000,
        )
        store.ingest_zeek(
            sample_record(uid="Cexternal"),
            now=1001,
        )

        live = store.get_flows(source="live", scope="external")
        stats = store.get_stats(source="live", scope="external")
        sample = store.get_flows(source="sample", scope="external")

        self.assertEqual(live["scope"], "external")
        self.assertEqual(live["total_in_session"], 1)
        self.assertEqual(live["excluded_non_external_count"], 1)
        self.assertEqual(live["non_external_count"], 1)
        self.assertEqual([flow["flow_id"] for flow in live["flows"]], ["Cexternal"])
        self.assertEqual(live["flows"][0]["network_scope"], "external unicast")
        all_live = store.get_flows(source="live", scope="all")
        self.assertEqual(all_live["total_in_session"], 2)
        self.assertEqual(all_live["non_external_count"], 1)
        private_flow = next(flow for flow in all_live["flows"] if flow["flow_id"] == "Cprivate")
        self.assertEqual(private_flow["network_scope"], "local/private or network-control")
        self.assertEqual(stats["total_flows"], 1)
        self.assertEqual(stats["excluded_non_external_count"], 1)
        self.assertEqual(stats["non_external_count"], 1)
        self.assertEqual(sample["scope"], "all")
        self.assertEqual(sample["total_in_session"], 5)

    def test_external_scope_excludes_ipv6_link_local_and_multicast_control_traffic(self):
        store = TelemetryStore(init_sample_count=0)
        store.ingest_zeek(
            sample_record(
                uid="Cipv6-control",
                **{
                    "id.orig_h": "fe80::215:5dff:fef5:1d8a",
                    "id.resp_h": "ff02::2",
                    "proto": "icmp",
                    "id.orig_p": None,
                    "id.resp_p": None,
                },
            ),
            now=1000,
        )

        live = store.get_flows(source="live", scope="external")
        stats = store.get_stats(source="live", scope="external")

        self.assertEqual(live["total_in_session"], 0)
        self.assertEqual(live["excluded_non_external_count"], 1)
        self.assertEqual(stats["total_flows"], 0)
        self.assertEqual(stats["excluded_non_external_count"], 1)

    def test_external_scope_api_filters_live_records_and_keeps_samples_available(self):
        API_STORE.clear_live()
        API_STORE.ingest_zeek(
            sample_record(uid="Capi-private", **{"id.resp_h": "10.0.0.8"}),
            now=1000,
        )
        API_STORE.ingest_zeek(sample_record(uid="Capi-external"), now=1001)
        client = flask_app.test_client()

        live = client.get("/api/flows?source=live&scope=external")
        stats = client.get("/api/stats?source=live&scope=external")
        sample = client.get("/api/flows?source=sample&scope=external")

        self.assertEqual(live.get_json()["total_in_session"], 1)
        self.assertEqual(live.get_json()["non_external_count"], 1)
        self.assertEqual(live.get_json()["flows"][0]["flow_id"], "Capi-external")
        self.assertEqual(live.get_json()["flows"][0]["network_scope"], "external unicast")
        self.assertEqual(stats.get_json()["total_flows"], 1)
        self.assertEqual(stats.get_json()["non_external_count"], 1)
        all_live = client.get("/api/flows?source=live&scope=all").get_json()
        self.assertEqual(all_live["total_in_session"], 2)
        self.assertIn("local/private", next(
            flow["network_scope"]
            for flow in all_live["flows"]
            if flow["flow_id"] == "Capi-private"
        ))
        self.assertEqual(sample.get_json()["data_source"], "sample")
        self.assertGreater(sample.get_json()["total_in_session"], 0)

    def test_shared_secret_authentication_fails_closed_and_accepts_bearer(self):
        with patch.dict(
            os.environ,
            {"ZEEK_INGEST_TOKEN": "", "INGEST_SHARED_SECRET": ""},
        ):
            self.assertEqual(verify_ingest_request({})[1], 503)
        with patch.dict(os.environ, {"ZEEK_INGEST_TOKEN": "unit-test-secret"}):
            self.assertEqual(verify_ingest_request({})[1], 401)
            self.assertTrue(
                verify_ingest_request({"Authorization": "Bearer unit-test-secret"})[0]
            )

    def test_forwarder_sends_supplied_token_as_bearer(self):
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = b"{}"
        with patch("scripts.zeek_forwarder.urllib.request.urlopen", return_value=response) as urlopen:
            post_json("http://localhost/ingest", "unit-test-secret", {}, "test-sensor")

        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer unit-test-secret")

    def test_forwarder_enriches_with_only_tls_and_http_metadata(self):
        uid, tls = extract_uid_enrichment(
            {
                "uid": "CtestConn001",
                "server_name": "example.org",
                "version": "TLSv13",
                "cipher": "TLS_AES_128_GCM_SHA256",
                "application_data": "must not be forwarded",
            },
            "ssl",
        )
        http_uid, http = extract_uid_enrichment(
            {
                "uid": "CtestConn002",
                "host": "plain.example",
                "method": "GET",
                "status_code": 200,
                "uri": "/private/path",
                "request_body": "must not be forwarded",
            },
            "http",
        )

        self.assertEqual(uid, "CtestConn001")
        self.assertEqual(tls["server_name"], "example.org")
        self.assertNotIn("application_data", tls)
        self.assertEqual(http_uid, "CtestConn002")
        self.assertEqual(http["http_host"], "plain.example")
        self.assertEqual(http["http_method"], "GET")
        self.assertNotIn("uri", http)
        self.assertNotIn("request_body", http)

    def test_forwarder_dns_hostname_is_marked_approximate_and_expires(self):
        record = {"uid": "CtestConn001", "id.resp_h": "93.184.216.34", "ts": 100.0}
        names = {"93.184.216.34": ("example.org", 90.0)}

        enriched = _enrichment_for_record(record, {}, names, now=100.0)
        expired = _enrichment_for_record(
            {"uid": "old", "id.resp_h": "93.184.216.34", "ts": 500.0},
            {},
            names,
            now=500.0,
        )

        self.assertEqual(enriched, {"dns_name": "example.org"})
        self.assertEqual(expired, {})

    def test_forwarder_joins_tls_and_http_logs_to_connection_records(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            conn_log = root / "conn.log"
            ssl_log = root / "ssl.log"
            http_log = root / "http.log"
            conn_log.write_text(
                json.dumps(sample_record(uid="Ctls", service="ssl")) + "\n"
                + json.dumps(sample_record(uid="Chttp", service="http")) + "\n",
                encoding="utf-8",
            )
            ssl_log.write_text(
                json.dumps({"uid": "Ctls", "server_name": "secure.example", "version": "TLSv13"}) + "\n",
                encoding="utf-8",
            )
            http_log.write_text(
                json.dumps({
                    "uid": "Chttp",
                    "host": "plain.example",
                    "method": "GET",
                    "status_code": 200,
                    "uri": "/private",
                }) + "\n",
                encoding="utf-8",
            )

            with patch("scripts.zeek_forwarder.send_batch", return_value=True) as send_batch:
                result = run_forwarder(
                    log_file=str(conn_log),
                    ssl_log_file=str(ssl_log),
                    http_log_file=str(http_log),
                    endpoint="http://localhost:5000",
                    token="test-token",
                    sensor_id="test-sensor",
                    once=True,
                )

        self.assertEqual(result, 0)
        sent = send_batch.call_args.kwargs["batch"]
        tls_record = next(record for record in sent if record["uid"] == "Ctls")
        http_record = next(record for record in sent if record["uid"] == "Chttp")
        self.assertEqual(tls_record["server_name"], "secure.example")
        self.assertEqual(tls_record["version"], "TLSv13")
        self.assertEqual(http_record["http_host"], "plain.example")
        self.assertEqual(http_record["http_method"], "GET")
        self.assertNotIn("uri", http_record)

    def test_authenticated_http_ingestion_endpoint_accepts_zeek_json(self):
        API_STORE.clear_live()
        client = flask_app.test_client()
        with patch.dict(os.environ, {"ZEEK_INGEST_TOKEN": "unit-test-secret"}):
            unauthorized = client.post("/api/ingest/zeek", json=sample_record())
            accepted = client.post(
                "/api/ingest/zeek",
                json=sample_record(),
                headers={"Authorization": "Bearer unit-test-secret"},
            )
            invalid = client.post(
                "/api/ingest/zeek",
                data=b"\xff",
                content_type="application/json",
                headers={"Authorization": "Bearer unit-test-secret"},
            )

        self.assertEqual(unauthorized.status_code, 401)
        self.assertEqual(accepted.status_code, 200)
        self.assertEqual(accepted.get_json()["accepted"], 1)
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(API_STORE.get_flows(source="live")["total_in_session"], 1)

    def test_dashboard_homepage_serves_index_html(self):
        response = flask_app.test_client().get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"<!DOCTYPE html>", response.data)

    def test_live_reset_requires_remote_control_key_and_allows_loopback(self):
        API_STORE.clear_live()
        API_STORE.ingest_zeek(sample_record(), now=1000)
        API_STORE.record_heartbeat("reset-test")
        client = flask_app.test_client()

        with patch.dict(os.environ, {"DASHBOARD_CONTROL_TOKEN": ""}):
            remote = client.post(
                "/api/live/reset",
                environ_base={"REMOTE_ADDR": "192.0.2.10"},
            )
        self.assertEqual(remote.status_code, 503)
        self.assertEqual(API_STORE.get_flows(source="live")["total_in_session"], 1)

        response = client.post("/api/live/reset")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "success")
        self.assertEqual(API_STORE.get_flows(source="live")["total_in_session"], 0)
        self.assertEqual(API_STORE.get_sensor_status()["status"], "CONNECTED")

    def test_sensor_control_routes_require_remote_key_and_accept_start_action(self):
        client = flask_app.test_client()
        with patch("server.app.SENSOR_CONTROLLER") as controller:
            controller.status.return_value = {"supported": True, "running": False}
            status = client.get("/api/sensor/controller")
            self.assertEqual(status.status_code, 200)

            with patch.dict(os.environ, {"DASHBOARD_CONTROL_TOKEN": ""}):
                remote = client.post(
                    "/api/sensor/control",
                    json={"action": "start"},
                    environ_base={"REMOTE_ADDR": "192.0.2.10"},
                )
            self.assertEqual(remote.status_code, 503)

            controller.start.return_value = {
                "supported": True,
                "running": True,
                "interface": "eth0",
                "sensor_id": "wsl-zeek",
            }
            started = client.post(
                "/api/sensor/control",
                json={"action": "start", "interface": "eth0"},
            )

        self.assertEqual(started.status_code, 200)
        controller.start.assert_called_once()

    def test_remote_sensor_controls_require_configured_shared_key(self):
        client = flask_app.test_client()
        remote_headers = {
            "Host": "192.168.29.168:5000",
            "Origin": "http://192.168.29.168:5000",
        }
        with patch.dict(os.environ, {"DASHBOARD_CONTROL_TOKEN": "strong-test-key"}):
            without_key = client.get(
                "/api/sensor/controller",
                headers=remote_headers,
                environ_base={"REMOTE_ADDR": "192.168.29.20"},
            )
            wrong_key = client.get(
                "/api/sensor/controller",
                headers={**remote_headers, "X-Dashboard-Control-Token": "incorrect"},
                environ_base={"REMOTE_ADDR": "192.168.29.20"},
            )
            with patch("server.app.SENSOR_AGENT_RELAY") as relay:
                relay.status.return_value = {
                    "supported": True,
                    "running": False,
                    "agent_connected": True,
                }
                relay.queue_command.return_value = {"id": "a" * 32}
                authorized = client.get(
                    "/api/sensor/controller",
                    headers={**remote_headers, "X-Dashboard-Control-Token": "strong-test-key"},
                    environ_base={"REMOTE_ADDR": "192.168.29.20"},
                )
                started = client.post(
                    "/api/sensor/control",
                    json={"action": "start", "interface": "eth0"},
                    headers={**remote_headers, "X-Dashboard-Control-Token": "strong-test-key"},
                    environ_base={"REMOTE_ADDR": "192.168.29.20"},
                )
                heartbeat = client.post(
                    "/api/sensor/dashboard-heartbeat",
                    json={"client_id": "phone-dashboard"},
                    headers={**remote_headers, "X-Dashboard-Control-Token": "strong-test-key"},
                    environ_base={"REMOTE_ADDR": "192.168.29.20"},
                )
                relay.dashboard_heartbeat.assert_called_once_with(
                    "phone-dashboard",
                    closed=False,
                )

        self.assertEqual(without_key.status_code, 401)
        self.assertEqual(wrong_key.status_code, 401)
        self.assertEqual(authorized.status_code, 200)
        self.assertEqual(started.status_code, 202)
        relay.queue_command.assert_called_once()
        self.assertEqual(heartbeat.status_code, 200)

    def test_remote_control_rejects_cross_origin_even_with_key(self):
        client = flask_app.test_client()
        with patch.dict(os.environ, {"DASHBOARD_CONTROL_TOKEN": "strong-test-key"}):
            response = client.post(
                "/api/sensor/control",
                json={"action": "start"},
                headers={
                    "Host": "192.168.29.168:5000",
                    "Origin": "http://attacker.example",
                    "X-Dashboard-Control-Token": "strong-test-key",
                },
                environ_base={"REMOTE_ADDR": "192.168.29.20"},
            )

        self.assertEqual(response.status_code, 403)

    def test_remote_sensor_agent_polls_commands_and_reports_completion(self):
        client = flask_app.test_client()
        relay = SensorAgentRelay()
        dashboard_headers = {
            "Host": "dashboard.example",
            "Origin": "https://dashboard.example",
            "X-Forwarded-Proto": "https",
            "X-Dashboard-Control-Token": "strong-test-key",
        }
        with (
            patch.dict(
                os.environ,
                {
                    "DASHBOARD_CONTROL_TOKEN": "strong-test-key",
                    "ZEEK_INGEST_TOKEN": "ingest-test-key",
                },
            ),
            patch("server.app.SENSOR_AGENT_RELAY", relay),
            patch("server.app.CAPTURE_HISTORY") as history,
        ):
            unauthorized = client.post(
                "/api/sensor/agent/poll",
                json={"status": {"supported": True}},
                headers={"Authorization": "Bearer wrong-key"},
            )
            agent_headers = {"Authorization": "Bearer strong-test-key"}
            initial_poll = client.post(
                "/api/sensor/agent/poll",
                json={"status": {"supported": True, "auth_configured": True}},
                headers=agent_headers,
            )
            queued = client.post(
                "/api/sensor/control",
                json={"action": "start", "interface": "eth0"},
                headers=dashboard_headers,
                environ_base={"REMOTE_ADDR": "192.0.2.20"},
            )
            command_poll = client.post(
                "/api/sensor/agent/poll",
                json={"status": {"supported": True, "auth_configured": True}},
                headers=agent_headers,
            )
            command = command_poll.get_json()["command"]
            result = client.post(
                "/api/sensor/agent/result",
                json={
                    "command_id": command["id"],
                    "success": True,
                    "sensor_controller": {
                        "supported": True,
                        "auth_configured": True,
                        "running": True,
                        "healthy": True,
                        "interface": "eth0",
                        "sensor_id": "wsl-zeek",
                    },
                },
                headers=agent_headers,
                environ_base={"REMOTE_ADDR": "192.0.2.20"},
            )

        self.assertEqual(unauthorized.status_code, 401)
        self.assertEqual(initial_poll.status_code, 200)
        self.assertEqual(queued.status_code, 202)
        self.assertTrue(queued.get_json()["queued"])
        self.assertEqual(command["action"], "start")
        self.assertEqual(result.status_code, 200)
        history.start_capture.assert_called_once_with(
            action="start",
            interface="eth0",
            sensor_id="wsl-zeek",
        )

    def test_phone_control_key_is_generated_locally_and_each_generation_replaces_it(self):
        client = flask_app.test_client()
        remote_headers = {
            "Host": "192.168.29.168:5000",
            "Origin": "http://192.168.29.168:5000",
        }
        with patch.dict(os.environ, {"DASHBOARD_CONTROL_TOKEN": "initial-key"}):
            with patch("server.app.SENSOR_CONTROLLER") as controller:
                controller.status.return_value = {"supported": True, "running": False}
                first = client.post("/api/sensor/control-key")
                first_key = first.get_json()["control_key"]
                old_key = client.get(
                    "/api/sensor/controller",
                    headers={**remote_headers, "X-Dashboard-Control-Token": first_key},
                    environ_base={"REMOTE_ADDR": "192.168.29.20"},
                )
                remote_generate = client.post(
                    "/api/sensor/control-key",
                    headers={
                        **remote_headers,
                        "X-Dashboard-Control-Token": first_key,
                    },
                    environ_base={"REMOTE_ADDR": "192.168.29.20"},
                )
                second = client.post("/api/sensor/control-key")
                second_key = second.get_json()["control_key"]
                first_key_after_rotation = client.get(
                    "/api/sensor/controller",
                    headers={**remote_headers, "X-Dashboard-Control-Token": first_key},
                    environ_base={"REMOTE_ADDR": "192.168.29.20"},
                )
                current_key = client.get(
                    "/api/sensor/controller",
                    headers={**remote_headers, "X-Dashboard-Control-Token": second_key},
                    environ_base={"REMOTE_ADDR": "192.168.29.20"},
                )

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(first.headers["Cache-Control"], "no-store")
        self.assertEqual(second.headers["Cache-Control"], "no-store")
        self.assertNotEqual(first_key, "initial-key")
        self.assertNotEqual(first_key, second_key)
        self.assertEqual(old_key.status_code, 200)
        self.assertEqual(remote_generate.status_code, 403)
        self.assertEqual(first_key_after_rotation.status_code, 401)
        self.assertEqual(current_key.status_code, 200)

    def test_phone_control_qr_is_local_only_and_contains_the_active_pairing_url(self):
        client = flask_app.test_client()
        payload = {"control_key": "current-phone-key"}
        remote_headers = {
            "Host": "192.168.29.168:5000",
            "Origin": "http://192.168.29.168:5000",
            "X-Dashboard-Control-Token": "current-phone-key",
        }
        with patch.dict(os.environ, {"DASHBOARD_CONTROL_TOKEN": "current-phone-key"}):
            with patch("server.app._dashboard_lan_ip", return_value="192.168.29.168"):
                with patch("server.app.qrcode.make", wraps=qrcode.make) as make_qr:
                    generated = client.post(
                        "/api/sensor/control-key/qr",
                        json=payload,
                        headers={
                            "Host": "127.0.0.1:5000",
                            "Origin": "http://127.0.0.1:5000",
                        },
                    )
                    remote = client.post(
                        "/api/sensor/control-key/qr",
                        json=payload,
                        headers=remote_headers,
                        environ_base={"REMOTE_ADDR": "192.168.29.20"},
                    )

        self.assertEqual(generated.status_code, 200)
        self.assertEqual(generated.headers["Cache-Control"], "no-store")
        self.assertEqual(generated.get_json()["qr_type"], "link")
        self.assertEqual(generated.get_json()["dashboard_url"], "http://192.168.29.168:5000/")
        self.assertTrue(generated.get_json()["qr_data_url"].startswith("data:image/svg+xml;base64,"))
        make_qr.assert_called_once_with(
            "http://192.168.29.168:5000/#control_key=current-phone-key",
            image_factory=SvgPathImage,
        )
        self.assertEqual(remote.status_code, 403)

    def test_phone_control_key_qr_contains_only_the_short_key(self):
        client = flask_app.test_client()
        with patch.dict(os.environ, {"DASHBOARD_CONTROL_TOKEN": "current-phone-key"}):
            with patch("server.app._dashboard_lan_ip") as get_lan_ip:
                with patch("server.app.qrcode.make", wraps=qrcode.make) as make_qr:
                    response = client.post(
                        "/api/sensor/control-key/qr",
                        json={"control_key": "current-phone-key", "qr_type": "key"},
                        headers={
                            "Host": "127.0.0.1:5000",
                            "Origin": "http://127.0.0.1:5000",
                        },
                    )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["qr_type"], "key")
        self.assertNotIn("dashboard_url", response.get_json())
        self.assertTrue(response.get_json()["qr_data_url"].startswith("data:image/svg+xml;base64,"))
        make_qr.assert_called_once_with("current-phone-key", image_factory=SvgPathImage)
        get_lan_ip.assert_not_called()

    def test_phone_control_qr_rejects_invalid_qr_type(self):
        client = flask_app.test_client()
        with patch.dict(os.environ, {"DASHBOARD_CONTROL_TOKEN": "current-phone-key"}):
            response = client.post(
                "/api/sensor/control-key/qr",
                json={"control_key": "current-phone-key", "qr_type": []},
                headers={
                    "Host": "127.0.0.1:5000",
                    "Origin": "http://127.0.0.1:5000",
                },
            )

        self.assertEqual(response.status_code, 400)

    def test_remote_live_reset_accepts_configured_control_key(self):
        API_STORE.clear_live()
        API_STORE.ingest_zeek(sample_record(), now=1000)
        client = flask_app.test_client()
        with patch.dict(os.environ, {"DASHBOARD_CONTROL_TOKEN": "strong-test-key"}):
            response = client.post(
                "/api/live/reset",
                headers={
                    "Host": "192.168.29.168:5000",
                    "Origin": "http://192.168.29.168:5000",
                    "X-Dashboard-Control-Token": "strong-test-key",
                },
                environ_base={"REMOTE_ADDR": "192.168.29.20"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(API_STORE.get_flows(source="live")["total_in_session"], 0)

    def test_scan_sensor_control_starts_a_two_minute_timed_capture(self):
        client = flask_app.test_client()
        with patch("server.app.SENSOR_CONTROLLER") as controller:
            controller.start.return_value = {
                "supported": True,
                "running": True,
                "interface": "eth0",
                "sensor_id": "wsl-zeek",
                "auto_stop_remaining_seconds": 120,
            }
            response = client.post(
                "/api/sensor/control",
                json={"action": "scan", "interface": "eth0"},
            )

        self.assertEqual(response.status_code, 200)
        controller.start.assert_called_once()
        self.assertEqual(controller.start.call_args.kwargs["auto_stop_seconds"], 120)

    def test_timed_scan_completion_stops_the_managed_sensor(self):
        controller = ZeekSensorController()
        controller._auto_stop_timer = Mock()
        with patch.object(controller, "stop", return_value={}) as stop_sensor:
            controller._stop_after_timed_scan()

        stop_sensor.assert_called_once()
        self.assertIsNone(controller._auto_stop_timer)
        self.assertEqual(controller._error, "Timed Live scan completed after 2 minutes.")

    def test_timed_scan_reuses_an_already_running_sensor(self):
        controller = ZeekSensorController()
        zeek_process = Mock()
        zeek_process.poll.return_value = None
        forwarder_process = Mock()
        forwarder_process.poll.return_value = None
        controller._zeek_process = zeek_process
        controller._forwarder_process = forwarder_process
        controller._interface = "eth0"
        controller._sensor_id = "wsl-zeek"

        with (
            patch("core.zeek_sensor_controller.os.name", "nt"),
            patch.object(controller, "_wsl_executable", return_value="wsl.exe"),
            patch("core.zeek_sensor_controller.get_configured_ingest_secret", return_value="test-token"),
            patch.object(controller, "_run_wsl") as run_wsl,
            patch("core.zeek_sensor_controller.threading.Timer") as timer_factory,
        ):
            timer = timer_factory.return_value
            state = controller.start("eth0", 5000, auto_stop_seconds=120)

        run_wsl.assert_not_called()
        timer_factory.assert_called_once_with(120, controller._stop_after_timed_scan)
        timer.start.assert_called_once()
        self.assertTrue(state["running"])
        self.assertTrue(state["healthy"])
        self.assertGreater(state["auto_stop_remaining_seconds"], 0)

    def test_dashboard_heartbeat_route_tracks_local_dashboard_tabs(self):
        client = flask_app.test_client()
        with patch("server.app.SENSOR_CONTROLLER") as controller:
            active = client.post(
                "/api/sensor/dashboard-heartbeat",
                json={"client_id": "tab-123"},
            )
            closed = client.post(
                "/api/sensor/dashboard-heartbeat",
                json={"client_id": "tab-123", "closed": True},
            )
            with patch.dict(os.environ, {"DASHBOARD_CONTROL_TOKEN": ""}):
                remote = client.post(
                    "/api/sensor/dashboard-heartbeat",
                    json={"client_id": "tab-123"},
                    environ_base={"REMOTE_ADDR": "192.0.2.10"},
                )
            invalid = client.post(
                "/api/sensor/dashboard-heartbeat",
                json={"client_id": "__sensor_startup__"},
            )

        self.assertEqual(active.status_code, 200)
        self.assertEqual(closed.status_code, 200)
        self.assertEqual(remote.status_code, 503)
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(controller.dashboard_heartbeat.call_count, 2)

    def test_sensor_controller_auto_stops_after_last_dashboard_tab_closes(self):
        controller = ZeekSensorController()
        controller._zeek_process = Mock()
        controller._zeek_process.poll.return_value = None
        controller._dashboard_clients = {"tab-123": 100.0}
        with patch.object(controller, "stop") as stop:
            self.assertTrue(controller._check_dashboard_presence(now=120.0))

        self.assertEqual(controller._error, "All dashboard tabs were closed; the built-in sensor stopped automatically.")
        stop.assert_called_once_with()

    def test_sensor_controller_keeps_running_while_dashboard_heartbeat_is_fresh(self):
        controller = ZeekSensorController()
        controller._zeek_process = Mock()
        controller._zeek_process.poll.return_value = None
        controller._dashboard_clients = {"tab-123": 100.0}
        with patch.object(controller, "stop") as stop:
            self.assertFalse(controller._check_dashboard_presence(now=119.0))

        stop.assert_not_called()

    def test_sensor_controller_allows_a_dashboard_reload_before_auto_stop(self):
        controller = ZeekSensorController()
        controller._zeek_process = Mock()
        controller._zeek_process.poll.return_value = None
        controller._dashboard_last_departure = 100.0
        with patch.object(controller, "stop") as stop:
            self.assertFalse(controller._check_dashboard_presence(now=104.0))
            self.assertTrue(controller._check_dashboard_presence(now=105.0))

        stop.assert_called_once_with()

    def test_sensor_controller_rejects_unsafe_interface_names(self):
        controller = ZeekSensorController()
        with patch.dict(os.environ, {"ZEEK_INGEST_TOKEN": "unit-test-secret"}), patch(
            "core.zeek_sensor_controller.os.name", "nt"
        ), patch.object(controller, "_wsl_executable", return_value="wsl.exe"):
            with self.assertRaisesRegex(ValueError, "interface name"):
                controller.start("eth0;id", 5000)

    def test_sensor_controller_accepts_only_secure_remote_backend_urls(self):
        self.assertEqual(
            ZeekSensorController._validated_backend_url("https://collector.example/"),
            "https://collector.example",
        )
        self.assertEqual(
            ZeekSensorController._validated_backend_url("http://127.0.0.1:5000"),
            "http://127.0.0.1:5000",
        )
        for endpoint in (
            "http://collector.example",
            "https://user:password@collector.example",
            "https://collector.example/path",
            "https://collector.example:99999",
        ):
            with self.subTest(endpoint=endpoint):
                with self.assertRaisesRegex(ValueError, "Backend URL"):
                    ZeekSensorController._validated_backend_url(endpoint)

    def test_sensor_controller_forwards_to_the_configured_https_backend(self):
        controller = ZeekSensorController()
        zeek_process = Mock()
        zeek_process.poll.return_value = None
        forwarder_process = Mock()
        forwarder_process.poll.return_value = None
        route = "default via 172.29.224.1 dev eth0 proto kernel onlink\n"
        probe = subprocess.CompletedProcess(args=[], returncode=0, stdout=route, stderr="")

        with (
            patch("core.zeek_sensor_controller.os.name", "nt"),
            patch.object(controller, "_wsl_executable", return_value="wsl.exe"),
            patch("core.zeek_sensor_controller.get_configured_ingest_secret", return_value="ingest-token"),
            patch.object(controller, "_run_wsl", return_value=probe),
            patch("core.zeek_sensor_controller.subprocess.Popen", side_effect=[zeek_process, forwarder_process]) as popen,
            patch("core.zeek_sensor_controller.time.sleep"),
        ):
            controller.start("eth0", sensor_id="laptop", backend_url="https://collector.example")
            forwarder_command = popen.call_args_list[1].args[0][-1]
            controller.stop()

        self.assertIn("--endpoint https://collector.example", forwarder_command)

    def test_sensor_controller_extracts_gateway_from_default_route(self):
        routes = (
            "default via 172.29.224.1 dev eth0 proto kernel onlink\n"
            "10.0.0.0/8 dev eth0 proto kernel scope link\n"
        )

        self.assertEqual(ZeekSensorController._default_gateway(routes), "172.29.224.1")


class ExplainableRuleTests(unittest.TestCase):
    def test_high_outbound_rule_produces_needs_review_reason(self):
        detector = ExplainableAnomalyDetector(
            DetectorRuleConfig(
                high_outbound_bytes=100,
                asymmetric_min_outbound_bytes=10_000,
                long_duration_seconds=10_000,
                burst_connection_threshold=100,
                failed_conn_burst_threshold=100,
                baseline_min_samples=100,
            )
        )
        flow = normalize_zeek_record(sample_record(orig_bytes=150, resp_bytes=20))

        result = detector.evaluate_dataset([flow])[0]

        self.assertTrue(result["is_anomaly"])
        self.assertEqual(result["review_label"], "Needs Review")
        self.assertIn("HIGH_OUTBOUND_BYTES", result["flags"])
        self.assertTrue(
            any(
                "150 B" in reason and "100 B" in reason
                for reason in result["explanations"]
            )
        )
        self.assertTrue(all("needs review" in reason.lower() for reason in result["explanations"]))

    def test_missing_optional_metadata_does_not_raise_alert(self):
        flow = normalize_zeek_record(
            sample_record(duration="-", orig_bytes="-", resp_bytes="-", service="-")
        )
        result = ExplainableAnomalyDetector().evaluate_dataset([flow])[0]

        self.assertFalse(result["is_anomaly"])
        self.assertEqual(result["review_label"], "Normal")
        self.assertTrue(result["explanations"])


if __name__ == "__main__":
    unittest.main()
