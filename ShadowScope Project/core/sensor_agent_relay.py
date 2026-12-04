"""In-memory command relay between a hosted dashboard and one local sensor agent."""

from __future__ import annotations

import re
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

AGENT_TIMEOUT_SECONDS = 20.0
CLIENT_TIMEOUT_SECONDS = 20.0
COMMAND_TIMEOUT_SECONDS = 45.0


class SensorAgentUnavailable(RuntimeError):
    """Raised when a sensor command cannot be delivered to the laptop agent."""


class SensorAgentRelay:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_seen: Optional[float] = None
        self._status: Dict[str, Any] = {}
        self._pending_command: Optional[Dict[str, Any]] = None
        self._active_command: Optional[Dict[str, Any]] = None
        self._active_command_started: Optional[float] = None
        self._dashboard_clients: Dict[str, float] = {}

    def queue_command(
        self,
        action: str,
        interface: str,
        sensor_id: str,
        auto_stop_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        if action not in {"start", "scan", "stop"}:
            raise ValueError("Action must be 'start', 'scan', or 'stop'.")
        if not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface):
            raise ValueError("Interface must be a valid Linux interface name (up to 15 safe characters).")
        if not isinstance(sensor_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", sensor_id):
            raise ValueError("Sensor ID may contain letters, numbers, dots, underscores, and hyphens.")
        if auto_stop_seconds is not None and (
            isinstance(auto_stop_seconds, bool)
            or not isinstance(auto_stop_seconds, int)
            or not 1 <= auto_stop_seconds <= 120
        ):
            raise ValueError("Timed scans must stop automatically within 120 seconds.")

        with self._lock:
            if not self._is_connected_locked(time.monotonic()):
                raise SensorAgentUnavailable(
                    "The laptop sensor agent is offline. Start it on the laptop, then try again."
                )
            if (
                self._active_command_started is not None
                and time.monotonic() - self._active_command_started >= COMMAND_TIMEOUT_SECONDS
            ):
                self._active_command = None
                self._active_command_started = None
            if self._pending_command is not None or self._active_command is not None:
                raise SensorAgentUnavailable("A sensor command is already being processed.")

            command = {
                "id": uuid.uuid4().hex,
                "action": action,
                "interface": interface,
                "sensor_id": sensor_id,
                "auto_stop_seconds": auto_stop_seconds,
            }
            self._pending_command = command
            return dict(command)

    def dashboard_heartbeat(self, client_id: str, closed: bool = False) -> None:
        now = time.monotonic()
        with self._lock:
            if closed:
                self._dashboard_clients.pop(client_id, None)
            else:
                self._dashboard_clients[client_id] = now

    def agent_poll(self, status: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], List[str]]:
        if not isinstance(status, dict):
            raise ValueError("Agent status must be a JSON object.")

        now = time.monotonic()
        with self._lock:
            self._last_seen = now
            self._status = self._clean_status(status)
            if (
                self._active_command_started is not None
                and now - self._active_command_started >= COMMAND_TIMEOUT_SECONDS
            ):
                self._active_command = None
                self._active_command_started = None
                self._status["message"] = "The previous sensor command timed out without a result."
            self._dashboard_clients = {
                client_id: seen_at
                for client_id, seen_at in self._dashboard_clients.items()
                if now - seen_at < CLIENT_TIMEOUT_SECONDS
            }
            command = self._pending_command
            self._pending_command = None
            if command is not None:
                self._active_command = command
                self._active_command_started = now
            return (dict(command) if command else None), list(self._dashboard_clients)

    def complete_command(self, command_id: str, status: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(status, dict):
            raise ValueError("Agent status must be a JSON object.")

        with self._lock:
            if not self._active_command or self._active_command.get("id") != command_id:
                return None
            command = self._active_command
            self._active_command = None
            self._active_command_started = None
            self._status = self._clean_status(status)
            self._last_seen = time.monotonic()
            return dict(command)

    def status(self) -> Dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            connected = self._is_connected_locked(now)
            if not connected:
                return {
                    "supported": False,
                    "auth_configured": True,
                    "running": False,
                    "healthy": False,
                    "zeek_running": False,
                    "forwarder_running": False,
                    "interface": None,
                    "sensor_id": None,
                    "agent_connected": False,
                    "command_pending": False,
                    "message": "Laptop sensor agent is offline. Start it on the laptop, then refresh.",
                }

            result = dict(self._status)
            result["agent_connected"] = True
            result["command_pending"] = (
                self._pending_command is not None or self._active_command is not None
            )
            if self._active_command is not None:
                result["message"] = f"Waiting for laptop agent to complete {self._active_command['action']}."
            elif self._pending_command is not None:
                result["message"] = f"Waiting for laptop agent to start {self._pending_command['action']}."
            return result

    def _is_connected_locked(self, now: float) -> bool:
        return self._last_seen is not None and now - self._last_seen < AGENT_TIMEOUT_SECONDS

    @staticmethod
    def _clean_status(status: Dict[str, Any]) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for field in ("supported", "auth_configured", "running", "healthy", "zeek_running", "forwarder_running"):
            result[field] = status.get(field) is True
        for field in ("interface", "sensor_id"):
            value = status.get(field)
            result[field] = value[:80] if isinstance(value, str) else None
        result["auto_stop_remaining_seconds"] = (
            status.get("auto_stop_remaining_seconds")
            if isinstance(status.get("auto_stop_remaining_seconds"), int)
            and not isinstance(status.get("auto_stop_remaining_seconds"), bool)
            else None
        )
        message = status.get("message", "")
        result["message"] = message[:1000] if isinstance(message, str) else ""
        return result
