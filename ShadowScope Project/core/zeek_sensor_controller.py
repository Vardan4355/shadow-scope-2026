"""Manage a local Zeek sensor and metadata forwarder in WSL on Windows."""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

from core.telemetry_store import get_configured_ingest_secret

DASHBOARD_HEARTBEAT_TIMEOUT_SECONDS = 20.0
DASHBOARD_CLOSE_GRACE_SECONDS = 5.0
_STARTUP_PRESENCE_ID = "__sensor_startup__"


class ZeekSensorController:
    """Starts and stops this app's dedicated WSL Zeek and forwarder processes."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._zeek_process: Optional[subprocess.Popen] = None
        self._forwarder_process: Optional[subprocess.Popen] = None
        self._interface: Optional[str] = None
        self._sensor_id: Optional[str] = None
        self._auto_stop_timer: Optional[threading.Timer] = None
        self._auto_stop_deadline: Optional[float] = None
        self._error: Optional[str] = None
        self._dashboard_clients: Dict[str, float] = {}
        self._dashboard_last_departure: Optional[float] = None
        self._presence_watchdog_stop = threading.Event()
        self._presence_watchdog: Optional[threading.Thread] = None
        self._zeek_log = Path(tempfile.gettempdir()) / "metadata-anomaly-zeek.log"
        self._forwarder_log = Path(tempfile.gettempdir()) / "metadata-anomaly-forwarder.log"

    @staticmethod
    def _creation_flags() -> int:
        return getattr(subprocess, "CREATE_NO_WINDOW", 0)

    @staticmethod
    def _wsl_executable() -> Optional[str]:
        return shutil.which("wsl.exe") if os.name == "nt" else None

    @staticmethod
    def _to_wsl_path(path: Path) -> str:
        resolved = str(path.resolve())
        match = re.match(r"^([A-Za-z]):\\(.*)$", resolved)
        if not match:
            raise RuntimeError("The project path cannot be mapped into WSL.")
        return f"/mnt/{match.group(1).lower()}/{match.group(2).replace(chr(92), '/')}"

    @staticmethod
    def _validated_backend_url(backend_url: str) -> str:
        if not isinstance(backend_url, str):
            raise ValueError("Backend URL must be HTTPS, or HTTP on localhost.")
        try:
            parsed_url = urlsplit(backend_url)
            parsed_url.port
        except ValueError as exc:
            raise ValueError("Backend URL must be HTTPS, or HTTP on localhost.") from exc
        if (
            parsed_url.scheme not in {"https", "http"}
            or not parsed_url.hostname
            or parsed_url.username is not None
            or parsed_url.password is not None
            or parsed_url.path not in {"", "/"}
            or parsed_url.query
            or parsed_url.fragment
            or (
                parsed_url.scheme != "https"
                and parsed_url.hostname not in {"localhost", "127.0.0.1", "::1"}
            )
        ):
            raise ValueError("Backend URL must be HTTPS, or HTTP on localhost.")
        return backend_url.rstrip("/")

    @staticmethod
    def _default_gateway(route_output: str) -> str:
        for line in route_output.splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[0] == "default" and fields[1] == "via":
                try:
                    return str(ipaddress.ip_address(fields[2]))
                except ValueError:
                    continue
        return ""

    def _run_wsl(self, command: str, timeout: float = 10.0) -> subprocess.CompletedProcess:
        executable = self._wsl_executable()
        if not executable:
            raise RuntimeError("In-app sensor control is available when the backend runs on Windows with WSL installed.")
        distro = os.environ.get("ZEEK_WSL_DISTRO", "Ubuntu")
        try:
            return subprocess.run(
                [executable, "-d", distro, "--", "bash", "-lc", command],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                creationflags=self._creation_flags(),
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("Timed out while communicating with the WSL Zeek sensor.") from exc

    @staticmethod
    def _tail_log(path: Path) -> str:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as log:
                log.seek(max(0, path.stat().st_size - 3000))
                return log.read().strip()[-1500:]
        except OSError:
            return ""

    @staticmethod
    def _process_running(process: Optional[subprocess.Popen]) -> bool:
        return process is not None and process.poll() is None

    def status(self) -> Dict[str, Any]:
        with self._lock:
            zeek_running = self._process_running(self._zeek_process)
            forwarder_running = self._process_running(self._forwarder_process)
            return {
                "supported": self._wsl_executable() is not None,
                "auth_configured": bool(get_configured_ingest_secret()),
                "running": zeek_running or forwarder_running,
                "healthy": zeek_running and forwarder_running,
                "zeek_running": zeek_running,
                "forwarder_running": forwarder_running,
                "interface": self._interface,
                "sensor_id": self._sensor_id,
                "message": self._error or "",
                "auto_stop_on_dashboard_close": True,
                "auto_stop_remaining_seconds": (
                    max(0, int(self._auto_stop_deadline - time.monotonic() + 0.999))
                    if self._auto_stop_deadline is not None
                    else None
                ),
            }

    def dashboard_heartbeat(self, client_id: str, closed: bool = False) -> None:
        with self._lock:
            if closed:
                self._dashboard_clients.pop(client_id, None)
                if not any(key != _STARTUP_PRESENCE_ID for key in self._dashboard_clients):
                    self._dashboard_last_departure = time.monotonic()
            else:
                self._dashboard_clients.pop(_STARTUP_PRESENCE_ID, None)
                self._dashboard_clients[client_id] = time.monotonic()
                self._dashboard_last_departure = None

    def _check_dashboard_presence(self, now: Optional[float] = None) -> bool:
        current_time = time.monotonic() if now is None else now
        with self._lock:
            if not (self._process_running(self._zeek_process) or self._process_running(self._forwarder_process)):
                return False

            stale_clients = [
                client_id
                for client_id, last_seen in self._dashboard_clients.items()
                if current_time - last_seen >= DASHBOARD_HEARTBEAT_TIMEOUT_SECONDS
            ]
            for client_id in stale_clients:
                self._dashboard_clients.pop(client_id, None)
            if self._dashboard_clients:
                return False
            if (
                self._dashboard_last_departure is not None
                and current_time - self._dashboard_last_departure < DASHBOARD_CLOSE_GRACE_SECONDS
            ):
                return False

            self._error = "All dashboard tabs were closed; the built-in sensor stopped automatically."

        self.stop()
        return True

    def _watch_dashboard_presence(self) -> None:
        while not self._presence_watchdog_stop.wait(1.0):
            try:
                if self._check_dashboard_presence():
                    return
            except RuntimeError as exc:
                with self._lock:
                    self._error = f"Automatic sensor stop failed: {exc}"
                return

    def start(
        self,
        interface: str,
        backend_port: Optional[int] = None,
        sensor_id: str = "wsl-zeek",
        auto_stop_seconds: Optional[int] = None,
        backend_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        if os.name != "nt":
            raise RuntimeError("In-app WSL sensor control requires the Flask backend to run on Windows.")
        if not self._wsl_executable():
            raise RuntimeError("WSL is unavailable. Install WSL and the Ubuntu Zeek package first.")
        if not get_configured_ingest_secret():
            raise RuntimeError("Set ZEEK_INGEST_TOKEN before starting the in-app sensor.")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface or ""):
            raise ValueError("Interface must be a valid Linux interface name (up to 15 safe characters).")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", sensor_id or ""):
            raise ValueError("Sensor ID may contain letters, numbers, dots, underscores, and hyphens.")
        if auto_stop_seconds is not None and (
            isinstance(auto_stop_seconds, bool)
            or not isinstance(auto_stop_seconds, int)
            or not 1 <= auto_stop_seconds <= 120
        ):
            raise ValueError("Timed scans must stop automatically within 120 seconds.")
        if backend_url:
            endpoint = self._validated_backend_url(backend_url)
        else:
            try:
                local_backend_port = int(backend_port)
            except (TypeError, ValueError):
                local_backend_port = 0
            if (
                isinstance(backend_port, bool)
                or not 1 <= local_backend_port <= 65535
            ):
                raise ValueError("A valid backend port or HTTPS backend URL is required.")

        with self._lock:
            zeek_running = self._process_running(self._zeek_process)
            forwarder_running = self._process_running(self._forwarder_process)
            if zeek_running or forwarder_running:
                if auto_stop_seconds is not None and zeek_running and forwarder_running:
                    if self._auto_stop_timer is not None:
                        raise RuntimeError("A timed scan is already running.")
                    self._error = None
                    self._auto_stop_deadline = time.monotonic() + auto_stop_seconds
                    self._auto_stop_timer = threading.Timer(
                        auto_stop_seconds,
                        self._stop_after_timed_scan,
                    )
                    self._auto_stop_timer.daemon = True
                    self._auto_stop_timer.start()
                    return self.status()
                raise RuntimeError("The in-app Zeek sensor is already running. Stop it before changing settings.")

            probe = self._run_wsl(
                "test -x /opt/zeek/bin/zeek && command -v python3 >/dev/null "
                "&& ip route show default"
            )
            gateway = self._default_gateway(probe.stdout)
            if probe.returncode != 0 or not gateway:
                detail = probe.stderr.strip() or probe.stdout.strip()
                raise RuntimeError(
                    "Could not verify Zeek, Python, or the WSL network gateway."
                    + (f" WSL reported: {detail[-500:]}" if detail else "")
                )

            project_path = self._to_wsl_path(Path(__file__).resolve().parent.parent / "scripts" / "zeek_forwarder.py")
            zeek_args = " ".join(
                shlex.quote(value)
                for value in (
                    "/opt/zeek/bin/zeek",
                    "-i",
                    interface,
                    "-e",
                    "redef LogAscii::use_json = T;",
                )
            )
            pid_file = '"$HOME/zeek-logs/.metadata-lab-zeek.pid"'
            zeek_command = (
                'mkdir -p "$HOME/zeek-logs/metadata-lab" '
                '&& cd "$HOME/zeek-logs/metadata-lab" && '
                "if sudo -n true 2>/dev/null; then "
                f"sudo -n sh -c 'echo $$ > \"$1\"; shift; exec \"$@\"' sh {pid_file} {zeek_args}; "
                "else "
                f"echo $$ > {pid_file}; exec {zeek_args}; "
                "fi"
            )

            self._error = None
            with self._zeek_log.open("w", encoding="utf-8") as log:
                self._zeek_process = subprocess.Popen(
                    [
                        self._wsl_executable(),
                        "-d",
                        os.environ.get("ZEEK_WSL_DISTRO", "Ubuntu"),
                        "--",
                        "bash",
                        "-lc",
                        zeek_command,
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    creationflags=self._creation_flags(),
                )

            time.sleep(1.0)
            if not self._process_running(self._zeek_process):
                self._error = self._tail_log(self._zeek_log) or (
                    "Zeek did not start. Configure the one-time Zeek capture capability in "
                    "Ubuntu, or authenticate sudo there before trying again."
                )
                raise RuntimeError(self._error)

            forwarder_script = shlex.quote(project_path)
            token_line = get_configured_ingest_secret()
            if not backend_url:
                endpoint = f"http://{gateway}:{local_backend_port}"
            forwarder_command = (
                "mkdir -p \"$HOME/zeek-logs\"; "
                "pidfile=\"$HOME/zeek-logs/.metadata-lab-forwarder.pid\"; "
                "echo $$ > \"$pidfile\"; "
                "IFS= read -r ZEEK_INGEST_TOKEN; export ZEEK_INGEST_TOKEN; "
                f"exec python3 {forwarder_script} "
                '--log-file "$HOME/zeek-logs/metadata-lab/conn.log" '
                '--ssl-log "$HOME/zeek-logs/metadata-lab/ssl.log" '
                '--http-log "$HOME/zeek-logs/metadata-lab/http.log" '
                '--dns-log "$HOME/zeek-logs/metadata-lab/dns.log" '
                f"--endpoint {shlex.quote(endpoint)} "
                f"--sensor-id {shlex.quote(sensor_id)}"
            )
            try:
                with self._forwarder_log.open("w", encoding="utf-8") as log:
                    self._forwarder_process = subprocess.Popen(
                        [
                            self._wsl_executable(),
                            "-d",
                            os.environ.get("ZEEK_WSL_DISTRO", "Ubuntu"),
                            "--",
                            "bash",
                            "-lc",
                            forwarder_command,
                        ],
                        stdin=subprocess.PIPE,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        creationflags=self._creation_flags(),
                    )
                    assert self._forwarder_process.stdin is not None
                    self._forwarder_process.stdin.write((token_line + "\n").encode("utf-8"))
                    self._forwarder_process.stdin.close()
            except Exception:
                self._stop_zeek_locked()
                raise

            time.sleep(0.5)
            if not self._process_running(self._forwarder_process):
                self._error = self._tail_log(self._forwarder_log) or "The Zeek log forwarder exited during startup."
                self._stop_zeek_locked()
                raise RuntimeError(self._error)

            self._interface = interface
            self._sensor_id = sensor_id
            now = time.monotonic()
            self._dashboard_clients = {
                client_id: last_seen
                for client_id, last_seen in self._dashboard_clients.items()
                if client_id != _STARTUP_PRESENCE_ID
                and now - last_seen < DASHBOARD_HEARTBEAT_TIMEOUT_SECONDS
            }
            if not self._dashboard_clients:
                self._dashboard_clients[_STARTUP_PRESENCE_ID] = now
            self._dashboard_last_departure = None
            self._presence_watchdog_stop = threading.Event()
            self._presence_watchdog = threading.Thread(
                target=self._watch_dashboard_presence,
                name="zeek-dashboard-presence",
                daemon=True,
            )
            self._presence_watchdog.start()
            if auto_stop_seconds is not None:
                self._auto_stop_deadline = time.monotonic() + auto_stop_seconds
                self._auto_stop_timer = threading.Timer(auto_stop_seconds, self._stop_after_timed_scan)
                self._auto_stop_timer.daemon = True
                self._auto_stop_timer.start()
            return self.status()

    def _stop_after_timed_scan(self) -> None:
        with self._lock:
            if self._auto_stop_timer is None:
                return
            self._auto_stop_timer = None
            self._auto_stop_deadline = None
            self.stop()
            self._error = "Timed Live scan completed after 2 minutes."

    def _stop_zeek_locked(self) -> None:
        stop_command = (
            'pidfile="$HOME/zeek-logs/.metadata-lab-zeek.pid"; '
            '[ -r "$pidfile" ] || exit 0; pid=$(cat "$pidfile"); '
            'case "$pid" in ""|*[!0-9]*) exit 1;; esac; '
            'if sudo -n true 2>/dev/null; then '
            'sudo -n sh -c \'cmd=$(tr "\\000" " " < "/proc/$1/cmdline"); '
            'case "$cmd" in *"/opt/zeek/bin/zeek"*) kill -TERM "$1"; rm -f "$2";; '
            '*) exit 1;; esac\' sh "$pid" "$pidfile"; '
            'else '
            'cmd=$(tr "\\000" " " < "/proc/$pid/cmdline"); '
            'case "$cmd" in *"/opt/zeek/bin/zeek"*) kill -TERM "$pid"; rm -f "$pidfile";; '
            '*) exit 1;; esac; fi'
        )
        result = self._run_wsl(stop_command)
        if result.returncode != 0:
            self._error = result.stderr.strip() or "Could not stop the managed Zeek process."
        if self._zeek_process is not None and self._zeek_process.poll() is None:
            self._zeek_process.terminate()
        self._zeek_process = None

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            timer = self._auto_stop_timer
            self._auto_stop_timer = None
            self._auto_stop_deadline = None
            if timer is not None and timer is not threading.current_thread():
                timer.cancel()
            self._presence_watchdog_stop.set()
            self._dashboard_clients.clear()
            self._dashboard_last_departure = None
            if self._forwarder_process is not None and self._forwarder_process.poll() is None:
                script_path = self._to_wsl_path(
                    Path(__file__).resolve().parent.parent / "scripts" / "zeek_forwarder.py"
                )
                stop_forwarder = (
                    'pidfile="$HOME/zeek-logs/.metadata-lab-forwarder.pid"; '
                    '[ -r "$pidfile" ] || exit 0; pid=$(cat "$pidfile"); '
                    'case "$pid" in ""|*[!0-9]*) exit 1;; esac; '
                    'cmd=$(tr "\\000" " " < "/proc/$pid/cmdline"); '
                    f'case "$cmd" in *{shlex.quote(script_path)}*) kill -TERM "$pid"; rm -f "$pidfile";; '
                    '*) exit 1;; esac'
                )
                result = self._run_wsl(stop_forwarder)
                if result.returncode != 0:
                    self._error = result.stderr.strip() or "Could not stop the managed forwarder process."
                self._forwarder_process.terminate()
            self._forwarder_process = None
            self._stop_zeek_locked()
            self._interface = None
            self._sensor_id = None
            return self.status()
