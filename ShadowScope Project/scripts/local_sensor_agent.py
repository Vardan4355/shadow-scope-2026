#!/usr/bin/env python3
"""Poll a hosted dashboard for authenticated, allowlisted laptop sensor commands."""

from __future__ import annotations

import argparse
import atexit
import getpass
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from core.zeek_sensor_controller import ZeekSensorController


def _request_json(
    url: str,
    token: str,
    payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST" if payload is not None else "GET",
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        decoded = json.loads(response.read().decode("utf-8"))
    if not isinstance(decoded, dict):
        raise ValueError("The dashboard returned an invalid response.")
    return decoded


def _read_secret(environment_name: str, prompt: str) -> str:
    value = os.environ.get(environment_name, "").strip()
    if not value:
        value = getpass.getpass(prompt).strip()
    if not value:
        raise ValueError(f"{environment_name} is required.")
    os.environ[environment_name] = value
    return value


def _execute_command(
    controller: ZeekSensorController,
    command: Dict[str, Any],
    endpoint: str,
) -> Dict[str, Any]:
    action = command.get("action")
    interface = command.get("interface")
    sensor_id = command.get("sensor_id")
    auto_stop_seconds = command.get("auto_stop_seconds")
    if action in {"start", "scan"}:
        state = controller.start(
            interface=interface,
            sensor_id=sensor_id,
            auto_stop_seconds=auto_stop_seconds,
            backend_url=endpoint,
        )
        controller.dashboard_heartbeat("__sensor_startup__", closed=True)
    elif action == "stop":
        state = controller.stop()
    else:
        raise ValueError("The dashboard sent an unsupported sensor command.")
    return state


def run_agent(endpoint: str, poll_interval: float = 2.0) -> int:
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("The hosted dashboard endpoint must be a plain HTTPS base URL.")

    dashboard_token = _read_secret(
        "DASHBOARD_CONTROL_TOKEN",
        "Render DASHBOARD_CONTROL_TOKEN: ",
    )
    _read_secret("ZEEK_INGEST_TOKEN", "Render ZEEK_INGEST_TOKEN: ")
    controller = ZeekSensorController()
    atexit.register(controller.stop)
    base_url = endpoint.rstrip("/")
    poll_url = f"{base_url}/api/sensor/agent/poll"
    result_url = f"{base_url}/api/sensor/agent/result"
    known_clients = set()
    last_connection_message = None

    print(f"[*] Local sensor agent connected to {parsed.hostname}. Keep this process running.")
    print("[*] Use Start/Stop on the hosted dashboard to control the laptop sensor.")

    while True:
        try:
            response = _request_json(
                poll_url,
                dashboard_token,
                {"status": controller.status()},
            )
            clients = response.get("dashboard_clients")
            if not isinstance(clients, list) or not all(isinstance(item, str) for item in clients):
                raise ValueError("The dashboard returned invalid client-presence data.")
            current_clients = set(clients)
            for client_id in current_clients:
                if isinstance(client_id, str):
                    controller.dashboard_heartbeat(client_id)
            for client_id in known_clients - current_clients:
                controller.dashboard_heartbeat(client_id, closed=True)
            known_clients = current_clients
            last_connection_message = None

            command = response.get("command")
            if isinstance(command, dict):
                command_id = command.get("id")
                action = command.get("action")
                try:
                    state = _execute_command(controller, command, base_url)
                    result = {
                        "command_id": command_id,
                        "success": True,
                        "sensor_controller": state,
                    }
                    print(f"[*] Completed dashboard sensor command: {action}.")
                except (OSError, RuntimeError, ValueError) as exc:
                    result = {
                        "command_id": command_id,
                        "success": False,
                        "message": str(exc),
                        "sensor_controller": controller.status(),
                    }
                    result["sensor_controller"]["message"] = str(exc)
                    print(f"[!] Sensor command {action} failed: {exc}", file=sys.stderr)
                _request_json(result_url, dashboard_token, result)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            message = f"Dashboard returned HTTP {exc.code}: {detail[:300]}"
            if message != last_connection_message:
                print(f"[!] {message}", file=sys.stderr)
                last_connection_message = message
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            message = f"Could not reach the dashboard: {exc}"
            if message != last_connection_message:
                print(f"[!] {message}", file=sys.stderr)
                last_connection_message = message

        time.sleep(poll_interval)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Allow a hosted dashboard to control this laptop's authorized Zeek sensor."
    )
    parser.add_argument(
        "--endpoint",
        required=True,
        help="HTTPS base URL of the hosted dashboard",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Seconds between command and status polls",
    )
    args = parser.parse_args()
    if not 0.5 <= args.poll_interval <= 30:
        parser.error("--poll-interval must be between 0.5 and 30 seconds.")

    try:
        return run_agent(args.endpoint, poll_interval=args.poll_interval)
    except KeyboardInterrupt:
        print("\n[*] Local sensor agent stopped.")
        return 0
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
