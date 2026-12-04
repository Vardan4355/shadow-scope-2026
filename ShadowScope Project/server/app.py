"""
REST API Backend Server for Encrypted-Traffic Metadata Anomaly Lab.

Provides endpoints for:
- Authenticated Zeek connection metadata ingestion (`POST /api/ingest/zeek`)
- Sensor heartbeat & live connection status (`POST /api/ingest/heartbeat`, `GET /api/sensor/status`)
- Strictly separated Live (Zeek) and Sample (Synthetic) flow & stats queries
- Configurable explainable anomaly rule inspection (`GET /api/rules/config`)
- Sample dataset generation, ML model evaluation, and JA3 lookup
"""

import os
import sys
import ipaddress
import re
import hmac
import secrets
import base64
import socket
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit
from flask import Flask, jsonify, request, send_from_directory
import qrcode
from qrcode.image.svg import SvgPathImage
from werkzeug.middleware.proxy_fix import ProxyFix

# Ensure parent directory is in python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.capture_history import CaptureHistory
from core.ja3_database import lookup_ja3
from core.sensor_agent_relay import SensorAgentRelay, SensorAgentUnavailable
from core.telemetry_store import TelemetryStore, verify_ingest_request
from core.zeek_sensor_controller import ZeekSensorController

MAX_INGEST_BYTES = int(os.environ.get("MAX_INGEST_BYTES", str(2 * 1024 * 1024)))

app = Flask(__name__, static_folder="../static", static_url_path="")
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1)
STORE = TelemetryStore()
SENSOR_CONTROLLER = ZeekSensorController()
SENSOR_AGENT_RELAY = SensorAgentRelay()
PROJECT_ROOT = Path(__file__).resolve().parent.parent
CAPTURE_HISTORY = CaptureHistory(
    os.environ.get(
        "CAPTURE_HISTORY_PATH",
        str(PROJECT_ROOT / "data" / "capture_history.sqlite3"),
    )
)


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/api/ingest/zeek", methods=["POST"])
def api_ingest_zeek():
    """
    Authenticated ingestion endpoint for real Zeek `conn.log` JSON metadata.
    Accepts a single JSON object, JSON array, `{records: [...]}`, or NDJSON lines.
    """
    ok, auth_code, auth_err = verify_ingest_request(request.headers)
    if not ok:
        return jsonify({"status": "error", "message": auth_err}), auth_code

    content_len = request.content_length
    if content_len is not None and content_len > MAX_INGEST_BYTES:
        return (
            jsonify({
                "status": "error",
                "message": f"Payload exceeds maximum allowed size of {MAX_INGEST_BYTES} bytes.",
            }),
            413,
        )

    raw_bytes = request.get_data(cache=False)
    if len(raw_bytes) > MAX_INGEST_BYTES:
        return (
            jsonify({
                "status": "error",
                "message": f"Payload exceeds maximum allowed size of {MAX_INGEST_BYTES} bytes.",
            }),
            413,
        )

    default_sensor = request.headers.get("X-Sensor-Id", "zeek-local")
    parsed_json = request.get_json(silent=True)
    raw_body = parsed_json if parsed_json is not None else raw_bytes

    status_code, payload = STORE.ingest_zeek(
        raw_body,
        default_sensor_id=default_sensor,
        accepted_records_callback=CAPTURE_HISTORY.record_flows,
    )
    return jsonify(payload), status_code


@app.route("/api/ingest/heartbeat", methods=["POST"])
def api_ingest_heartbeat():
    """Authenticated sensor heartbeat endpoint so quiet networks stay marked Connected."""
    ok, auth_code, auth_err = verify_ingest_request(request.headers)
    if not ok:
        return jsonify({"status": "error", "message": auth_err}), auth_code

    data = request.get_json(silent=True) or {}
    sensor_id = (
        data.get("sensor_id")
        if isinstance(data, dict) and isinstance(data.get("sensor_id"), str)
        else request.headers.get("X-Sensor-Id", "zeek-local")
    )
    sensor = STORE.record_heartbeat(sensor_id=sensor_id)
    return jsonify({"status": "success", "sensor": sensor}), 200


@app.route("/api/ingest/clear", methods=["POST"])
def api_ingest_clear():
    """Authenticated endpoint to reset the live Zeek telemetry buffer."""
    ok, auth_code, auth_err = verify_ingest_request(request.headers)
    if not ok:
        return jsonify({"status": "error", "message": auth_err}), auth_code

    sensor = STORE.clear_live()
    return jsonify({"status": "success", "message": "Live telemetry buffer cleared.", "sensor": sensor}), 200


@app.route("/api/live/reset", methods=["POST"])
def api_live_reset():
    """Allow an authorized dashboard to reset live records."""
    error = _sensor_control_authorization_error()
    if error:
        message, status = error
        return jsonify({"status": "error", "message": message}), status

    sensor = STORE.clear_live()
    return jsonify({"status": "success", "message": "Live records and report totals reset.", "sensor": sensor}), 200


@app.route("/api/sensor/status", methods=["GET"])
def api_sensor_status():
    """Return current Zeek sensor connection health and ingestion counters."""
    return jsonify(STORE.get_sensor_status())


def _sensor_control_authorization_error():
    origin = request.headers.get("Origin")
    if origin and origin.rstrip("/").lower() != request.host_url.rstrip("/").lower():
        return "Control requests must come from this dashboard.", 403

    if _is_loopback_dashboard_request():
        return None

    configured_token = os.environ.get("DASHBOARD_CONTROL_TOKEN", "").strip()
    if not configured_token:
        return "Remote controls are disabled. Configure DASHBOARD_CONTROL_TOKEN and restart the backend.", 503

    provided_token = request.headers.get("X-Dashboard-Control-Token", "")
    if not hmac.compare_digest(provided_token, configured_token):
        return "A valid dashboard control key is required.", 401
    return None


def _sensor_agent_authorization_error():
    configured_token = os.environ.get("DASHBOARD_CONTROL_TOKEN", "").strip()
    if not configured_token:
        return "Remote controls are disabled. Configure DASHBOARD_CONTROL_TOKEN and restart the backend.", 503

    authorization = request.headers.get("Authorization", "")
    provided_token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    if not provided_token or not hmac.compare_digest(provided_token, configured_token):
        return "A valid sensor-agent token is required.", 401
    return None


def _current_sensor_controller_status():
    if _is_loopback_dashboard_request():
        return SENSOR_CONTROLLER.status()
    state = SENSOR_AGENT_RELAY.status()
    state["auth_configured"] = bool(os.environ.get("ZEEK_INGEST_TOKEN", "").strip())
    return state


def _is_loopback_dashboard_request() -> bool:
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        return False


def _dashboard_lan_ip() -> str:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
        address = probe.getsockname()[0]
        if not ipaddress.ip_address(address).is_private:
            raise RuntimeError("The selected network route did not resolve to a private LAN address.")
        return address
    finally:
        probe.close()


@app.route("/api/sensor/control-key", methods=["POST"])
def api_sensor_control_key():
    if not _is_loopback_dashboard_request():
        return jsonify({"status": "error", "message": "Generate phone control keys from the host computer only."}), 403

    origin = request.headers.get("Origin")
    if origin and origin.rstrip("/").lower() != request.host_url.rstrip("/").lower():
        return jsonify({"status": "error", "message": "Control requests must come from this dashboard."}), 403

    control_key = secrets.token_urlsafe(24)
    os.environ["DASHBOARD_CONTROL_TOKEN"] = control_key
    response = jsonify({"status": "success", "control_key": control_key})
    response.headers["Cache-Control"] = "no-store"
    return response, 200


@app.route("/api/sensor/control-key/qr", methods=["POST"])
def api_sensor_control_key_qr():
    if not _is_loopback_dashboard_request():
        return jsonify({"status": "error", "message": "Generate phone pairing QR codes from the host computer only."}), 403

    origin = request.headers.get("Origin")
    if origin and origin.rstrip("/").lower() != request.host_url.rstrip("/").lower():
        return jsonify({"status": "error", "message": "Control requests must come from this dashboard."}), 403

    data = request.get_json(silent=True)
    control_key = data.get("control_key") if isinstance(data, dict) else None
    configured_key = os.environ.get("DASHBOARD_CONTROL_TOKEN", "").strip()
    if (
        not isinstance(control_key, str)
        or not configured_key
        or not hmac.compare_digest(control_key, configured_key)
    ):
        return jsonify({"status": "error", "message": "Generate a current phone control key before creating its QR code."}), 401

    qr_type = data.get("qr_type", "link") if isinstance(data, dict) else "link"
    if not isinstance(qr_type, str) or qr_type not in {"link", "key"}:
        return jsonify({"status": "error", "message": "QR type must be 'link' or 'key'."}), 400

    pairing_url = None
    if qr_type == "link":
        try:
            lan_ip = _dashboard_lan_ip()
        except (OSError, RuntimeError, ValueError):
            return jsonify({"status": "error", "message": "Could not determine the host computer's LAN address."}), 503

        host_parts = urlsplit(request.host_url)
        port = host_parts.port or 80
        base_url = urlunsplit((request.scheme, f"{lan_ip}:{port}", "/", "", ""))
        pairing_url = f"{base_url}#control_key={quote(control_key, safe='')}"
        qr_payload = pairing_url
    else:
        qr_payload = control_key

    qr_image = qrcode.make(qr_payload, image_factory=SvgPathImage)
    svg_bytes = qr_image.to_string(encoding="utf-8")
    encoded_svg = base64.b64encode(svg_bytes).decode("ascii")
    response_data = {
        "status": "success",
        "qr_data_url": f"data:image/svg+xml;base64,{encoded_svg}",
        "qr_type": qr_type,
    }
    if pairing_url:
        response_data["dashboard_url"] = base_url
    response = jsonify(response_data)
    response.headers["Cache-Control"] = "no-store"
    return response, 200


@app.route("/api/sensor/controller", methods=["GET"])
def api_sensor_controller_status():
    error = _sensor_control_authorization_error()
    if error:
        message, status = error
        return jsonify({"status": "error", "message": message}), status
    state = _current_sensor_controller_status()
    CAPTURE_HISTORY.sync_sensor_state(bool(state.get("running")))
    return jsonify(state)


@app.route("/api/sensor/agent/poll", methods=["POST"])
def api_sensor_agent_poll():
    error = _sensor_agent_authorization_error()
    if error:
        message, status = error
        return jsonify({"status": "error", "message": message}), status

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("status"), dict):
        return jsonify({"status": "error", "message": "Agent status must be a JSON object."}), 400

    try:
        command, dashboard_clients = SENSOR_AGENT_RELAY.agent_poll(data["status"])
    except ValueError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400
    return jsonify({
        "status": "success",
        "command": command,
        "dashboard_clients": dashboard_clients,
    }), 200


@app.route("/api/sensor/agent/result", methods=["POST"])
def api_sensor_agent_result():
    error = _sensor_agent_authorization_error()
    if error:
        message, status = error
        return jsonify({"status": "error", "message": message}), status

    data = request.get_json(silent=True)
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("command_id"), str)
        or not re.fullmatch(r"[a-f0-9]{32}", data["command_id"])
        or not isinstance(data.get("success"), bool)
        or not isinstance(data.get("sensor_controller"), dict)
    ):
        return jsonify({"status": "error", "message": "A valid command result is required."}), 400

    sensor_status = data["sensor_controller"]
    message = data.get("message", "")
    if isinstance(message, str) and message:
        sensor_status["message"] = message[:1000]
    command = SENSOR_AGENT_RELAY.complete_command(data["command_id"], sensor_status)
    if command is None:
        return jsonify({"status": "error", "message": "This command is no longer active."}), 409

    if data["success"] and command["action"] in ("start", "scan") and sensor_status.get("running"):
        CAPTURE_HISTORY.start_capture(
            action=command["action"],
            interface=sensor_status.get("interface"),
            sensor_id=sensor_status.get("sensor_id"),
        )
    elif data["success"] and command["action"] == "stop":
        CAPTURE_HISTORY.finish_capture()

    return jsonify({"status": "success", "sensor_controller": _current_sensor_controller_status()}), 200


@app.route("/api/sensor/dashboard-heartbeat", methods=["POST"])
def api_sensor_dashboard_heartbeat():
    error = _sensor_control_authorization_error()
    if error:
        message, status = error
        return jsonify({"status": "error", "message": message}), status
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"status": "error", "message": "Request must be a JSON object."}), 400

    client_id = data.get("client_id")
    closed = data.get("closed", False)
    if (
        not isinstance(client_id, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", client_id)
        or client_id == "__sensor_startup__"
        or not isinstance(closed, bool)
    ):
        return jsonify({"status": "error", "message": "A valid dashboard client ID and boolean closed value are required."}), 400

    if _is_loopback_dashboard_request():
        SENSOR_CONTROLLER.dashboard_heartbeat(client_id, closed=closed)
    else:
        SENSOR_AGENT_RELAY.dashboard_heartbeat(client_id, closed=closed)
    return jsonify({"status": "success"}), 200


@app.route("/api/sensor/control", methods=["POST"])
def api_sensor_control():
    error = _sensor_control_authorization_error()
    if error:
        message, status = error
        return jsonify({"status": "error", "message": message}), status
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"status": "error", "message": "Request must be a JSON object."}), 400

    action = data.get("action")
    if action not in ("start", "scan", "stop"):
        return jsonify({"status": "error", "message": "Action must be 'start', 'scan', or 'stop'."}), 400

    if not _is_loopback_dashboard_request():
        try:
            command = SENSOR_AGENT_RELAY.queue_command(
                action=action,
                interface=data.get("interface", os.environ.get("ZEEK_INTERFACE", "eth0")),
                sensor_id=data.get("sensor_id", os.environ.get("ZEEK_SENSOR_ID", "wsl-zeek")),
                auto_stop_seconds=120 if action == "scan" else None,
            )
        except ValueError as exc:
            return jsonify({"status": "error", "message": str(exc)}), 400
        except SensorAgentUnavailable as exc:
            return jsonify({"status": "error", "message": str(exc)}), 503
        return jsonify({
            "status": "success",
            "queued": True,
            "message": f"{action.capitalize()} request sent to the laptop sensor agent.",
            "command_id": command["id"],
            "sensor_controller": SENSOR_AGENT_RELAY.status(),
        }), 202

    try:
        if action in ("start", "scan"):
            state = SENSOR_CONTROLLER.start(
                interface=data.get("interface", os.environ.get("ZEEK_INTERFACE", "eth0")),
                backend_port=request.environ.get("SERVER_PORT", str(request.host.split(":")[-1])),
                sensor_id=data.get("sensor_id", os.environ.get("ZEEK_SENSOR_ID", "wsl-zeek")),
                auto_stop_seconds=120 if action == "scan" else None,
            )
        else:
            state = SENSOR_CONTROLLER.stop()
            CAPTURE_HISTORY.finish_capture()
    except ValueError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400
    except RuntimeError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 503

    if action in ("start", "scan") and state.get("running"):
        CAPTURE_HISTORY.start_capture(
            action=action,
            interface=state.get("interface"),
            sensor_id=state.get("sensor_id"),
        )
    return jsonify({"status": "success", "sensor_controller": state}), 200


@app.route("/api/captures", methods=["GET"])
def api_list_captures():
    state = _current_sensor_controller_status()
    CAPTURE_HISTORY.sync_sensor_state(bool(state.get("running")))
    return jsonify({"status": "success", "captures": CAPTURE_HISTORY.list_captures()})


@app.route("/api/captures/<capture_id>/report", methods=["GET"])
def api_capture_report(capture_id):
    if not re.fullmatch(r"[a-f0-9]{32}", capture_id):
        return jsonify({"status": "error", "message": "Capture was not found."}), 404

    capture = CAPTURE_HISTORY.get_capture(capture_id)
    if capture is None:
        return jsonify({"status": "error", "message": "Capture was not found."}), 404

    evaluated = STORE.live_detector.evaluate_dataset(capture["flows"])
    for flow in evaluated:
        flow["network_scope"] = (
            "external unicast"
            if STORE._is_external_flow(flow)
            else "local/private or network-control"
        )

    anomalies = [flow for flow in evaluated if flow.get("is_anomaly")]
    attack_breakdown = {}
    for flow in anomalies:
        for flag in flow.get("flags", []):
            attack_breakdown[flag] = attack_breakdown.get(flag, 0) + 1

    ja3_distribution = {}
    total_bytes = 0
    for flow in capture["flows"]:
        total_bytes += flow.get("total_bytes") or 0
        name = lookup_ja3(flow.get("ja3_hash") or "").get("name", "Unknown")
        ja3_distribution[name] = ja3_distribution.get(name, 0) + 1

    last_record = max(
        (flow.get("ingested_at") for flow in capture["flows"] if flow.get("ingested_at") is not None),
        default=None,
    )
    sensor = {
        "sensor_id": capture.get("sensor_id"),
        "status": capture["status"],
        "label": f"Capture {capture['status'].lower()}",
        "last_record_received_at": last_record,
        "last_record_received_iso": (
            datetime.fromtimestamp(last_record, tz=timezone.utc).isoformat().replace("+00:00", "Z")
            if last_record is not None
            else None
        ),
    }
    stats = {
        "data_source": "live",
        "scope": "all",
        "total_flows": len(evaluated),
        "anomaly_count": len(anomalies),
        "needs_review_count": len(anomalies),
        "anomaly_rate": round(len(anomalies) / (len(evaluated) or 1) * 100, 1),
        "critical_threats": sum(1 for flow in evaluated if flow.get("risk_level") == "CRITICAL"),
        "high_threats": sum(1 for flow in evaluated if flow.get("risk_level") == "HIGH"),
        "total_bytes_mb": round(total_bytes / (1024 * 1024), 2),
        "attack_breakdown": attack_breakdown,
        "ja3_distribution": ja3_distribution,
        "sensor": sensor,
        "rules_config": STORE.live_detector.config.to_dict(),
    }
    return jsonify({
        "status": "success",
        "capture": {key: value for key, value in capture.items() if key != "flows"},
        "flow_data": {
            "status": "success",
            "data_source": "live",
            "scope": "all",
            "count": min(1000, len(evaluated)),
            "total_in_session": capture["records_seen"],
            "flows": evaluated[-1000:],
            "sensor": sensor,
        },
        "stats": stats,
    })


@app.route("/api/rules/config", methods=["GET"])
def api_get_rules_config():
    """Return active configurable anomaly rule thresholds."""
    return jsonify({"status": "success", "config": STORE.get_rule_config()})


@app.route("/api/flows", methods=["GET"])
def get_flows():
    source = request.args.get("source", default="live", type=str)
    limit = request.args.get("limit", default=100, type=int)
    anomaly_only = request.args.get("anomaly_only", default="false").lower() == "true"
    scope = request.args.get("scope", default="all", type=str)

    payload = STORE.get_flows(source=source, limit=limit, anomaly_only=anomaly_only, scope=scope)
    return jsonify(payload)


@app.route("/api/generate", methods=["POST"])
def api_generate():
    """Regenerate synthetic sample dataset (strictly isolated from live Zeek flows)."""
    data = request.get_json(silent=True) or {}
    num_flows = data.get("num_flows", 80)
    anomaly_ratio = data.get("anomaly_ratio", 0.25)

    results = STORE.regenerate_sample(num_flows=num_flows, anomaly_ratio=anomaly_ratio)
    return jsonify({
        "status": "success",
        "data_source": "sample",
        "message": f"Generated {len(results)} new synthetic sample flows.",
        "count": len(results),
        "flows": results,
    })


@app.route("/api/detect", methods=["POST"])
def api_detect():
    """Run ML detection on the synthetic sample dataset."""
    data = request.get_json(silent=True) or {}
    model_type = data.get("model_type", "isolation_forest")
    contamination = data.get("contamination", 0.15)

    results = STORE.detect_sample(model_type=model_type, contamination=contamination)
    return jsonify({
        "status": "success",
        "data_source": "sample",
        "model_type": model_type,
        "results": results,
    })


@app.route("/api/stats", methods=["GET"])
def api_stats():
    source = request.args.get("source", default="live", type=str)
    scope = request.args.get("scope", default="all", type=str)
    return jsonify(STORE.get_stats(source=source, scope=scope))


@app.route("/api/ja3/lookup/<ja3_hash>", methods=["GET"])
def api_ja3_lookup(ja3_hash):
    info = lookup_ja3(ja3_hash)
    return jsonify({
        "ja3_hash": ja3_hash,
        "info": info,
    })


@app.route("/api/simulate_stream", methods=["POST"])
def api_simulate_stream():
    """Generates 1 synthetic incoming flow in the Sample store for demo simulation."""
    data = request.get_json(silent=True) or {}
    t_type = data.get("traffic_type", "c2_beaconing")
    result = STORE.simulate_sample_stream(traffic_type=t_type)
    return jsonify({
        "status": "success",
        "data_source": "sample",
        "flow": result,
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"[*] Starting Encrypted-Traffic Metadata Anomaly Lab Web Server on http://0.0.0.0:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)
