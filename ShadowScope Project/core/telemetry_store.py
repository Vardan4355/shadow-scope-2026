"""
Thread-safe Telemetry Store & Ingestion Controller.

Separates real Zeek live connection metadata from generated synthetic sample data,
enforces shared-secret authentication, deduplicates records, tracks sensor health,
and runs explainable rule/baseline anomaly detection on live flows.
"""

from __future__ import annotations

import hmac
import ipaddress
import os
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from core.anomaly_detector import MetadataAnomalyEngine
from core.generator import generate_dataset, generate_flow
from core.ja3_database import lookup_ja3
from core.rules_detector import DetectorRuleConfig, ExplainableAnomalyDetector
from core.zeek_ingestor import ZeekValidationError, parse_zeek_payload


def _utc_iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return max(1.0, float(raw))
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return max(10, int(raw))
    except ValueError:
        return default


def get_configured_ingest_secret() -> str:
    """Read the ingestion shared secret from environment variables."""
    token = os.environ.get("ZEEK_INGEST_TOKEN", "").strip()
    if token:
        return token
    return os.environ.get("INGEST_SHARED_SECRET", "").strip()


def extract_bearer_or_api_key(headers: Mapping[str, str]) -> str:
    """Extract an authentication token from standard HTTP headers."""
    # Case-insensitive lookup across Flask EnvironHeaders or plain dicts
    lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}

    auth = lower_headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()

    api_key = lower_headers.get("x-api-key", "").strip()
    if api_key:
        return api_key

    ingest_token = lower_headers.get("x-ingest-token", "").strip()
    if ingest_token:
        return ingest_token

    return ""


def verify_ingest_request(headers: Mapping[str, str]) -> Tuple[bool, int, Optional[str]]:
    """
    Validate shared-secret authentication for ingestion requests.
    Fails closed when ZEEK_INGEST_TOKEN is unconfigured, uses constant-time comparison,
    and never reveals or logs secret material.
    """
    expected = get_configured_ingest_secret()
    if not expected:
        return (
            False,
            503,
            "Ingestion endpoint disabled: ZEEK_INGEST_TOKEN environment variable is not configured.",
        )

    provided = extract_bearer_or_api_key(headers)
    if not provided or not hmac.compare_digest(provided, expected):
        return False, 401, "Unauthorized: missing or invalid ingestion token."

    return True, 200, None


class TelemetryStore:
    """Holds separated live Zeek flows and sample synthetic flows."""

    def __init__(
        self,
        max_live_flows: Optional[int] = None,
        max_dedup_keys: int = 10_000,
        online_timeout_seconds: Optional[float] = None,
        disconnect_timeout_seconds: Optional[float] = None,
        rule_config: Optional[DetectorRuleConfig] = None,
        init_sample_count: int = 60,
    ):
        self._lock = threading.Lock()
        self.max_live_flows = max_live_flows or _env_int("MAX_LIVE_FLOWS", 1000)
        self.max_dedup_keys = max(100, max_dedup_keys)
        self.online_timeout_seconds = (
            online_timeout_seconds
            if online_timeout_seconds is not None
            else _env_float("SENSOR_ONLINE_TIMEOUT_SECONDS", 30.0)
        )
        self.disconnect_timeout_seconds = (
            disconnect_timeout_seconds
            if disconnect_timeout_seconds is not None
            else _env_float("SENSOR_DISCONNECT_TIMEOUT_SECONDS", 120.0)
        )

        # Live Zeek store (starts empty; never pre-filled with sample flows)
        self.live_flows: deque[Dict[str, Any]] = deque(maxlen=self.max_live_flows)
        self._seen_dedup_keys: OrderedDict[str, float] = OrderedDict()

        # Sensor state tracking
        self.last_record_received_at: Optional[float] = None
        self.last_heartbeat_at: Optional[float] = None
        self.last_sensor_id: Optional[str] = None
        self.total_ingested: int = 0
        self.total_duplicates_skipped: int = 0
        self.total_rejected: int = 0

        # Explainable live detector
        self.live_detector = ExplainableAnomalyDetector(config=rule_config)

        # Sample synthetic store (kept strictly isolated from live data)
        self.sample_flows: List[Dict[str, Any]] = self._tag_sample_flows(
            generate_dataset(num_flows=init_sample_count, anomaly_ratio=0.25)
        )
        self.sample_engine = MetadataAnomalyEngine(model_type="isolation_forest", contamination=0.15)
        self.sample_engine.train(self.sample_flows)

    @staticmethod
    def _tag_sample_flows(flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        for f in flows:
            f["data_source"] = "sample"
        return flows

    def _record_dedup_key(self, key: str, ts: float) -> bool:
        """Return True if key is new (and record it); False if duplicate."""
        if key in self._seen_dedup_keys:
            self._seen_dedup_keys.move_to_end(key)
            return False
        self._seen_dedup_keys[key] = ts
        while len(self._seen_dedup_keys) > self.max_dedup_keys:
            self._seen_dedup_keys.popitem(last=False)
        return True

    @staticmethod
    def _is_external_flow(flow: Dict[str, Any]) -> bool:
        """Return True when either endpoint is a globally routable unicast IP."""
        for field in ("src_ip", "dst_ip"):
            address = flow.get(field)
            if not isinstance(address, str):
                continue
            try:
                parsed_address = ipaddress.ip_address(address)
                if (
                    parsed_address.is_global
                    and not parsed_address.is_multicast
                    and not parsed_address.is_link_local
                    and not parsed_address.is_loopback
                    and not parsed_address.is_unspecified
                ):
                    return True
            except ValueError:
                continue
        return False

    def ingest_zeek(
        self,
        raw_body: Any,
        default_sensor_id: str = "zeek-local",
        now: Optional[float] = None,
        accepted_records_callback: Optional[Callable[[List[Dict[str, Any]]], None]] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        """
        Parse, validate, deduplicate, and store Zeek JSON connection records.
        Returns (http_status_code, response_dict).
        """
        current_time = now if now is not None else time.time()

        try:
            valid_records, errors = parse_zeek_payload(raw_body, default_sensor_id=default_sensor_id)
        except ZeekValidationError as exc:
            with self._lock:
                self.total_rejected += 1
            return 400, {
                "status": "error",
                "message": str(exc),
                "accepted": 0,
                "duplicates_skipped": 0,
                "rejected": 1,
            }

        if not valid_records and errors:
            with self._lock:
                self.total_rejected += len(errors)
            return 400, {
                "status": "error",
                "message": "All submitted records failed validation.",
                "accepted": 0,
                "duplicates_skipped": 0,
                "rejected": len(errors),
                "errors": errors[:25],
            }

        accepted_records: List[Dict[str, Any]] = []
        duplicates_skipped = 0

        with self._lock:
            for rec in valid_records:
                dedup_key = rec["dedup_key"]
                if not self._record_dedup_key(dedup_key, current_time):
                    duplicates_skipped += 1
                    continue
                rec["ingested_at"] = current_time
                self.live_flows.appendleft(rec)
                accepted_records.append(rec)

            self.total_ingested += len(accepted_records)
            self.total_duplicates_skipped += duplicates_skipped
            self.total_rejected += len(errors)

            if valid_records:
                self.last_record_received_at = current_time
                self.last_sensor_id = valid_records[-1].get("sensor_id") or default_sensor_id

            live_snapshot = list(self.live_flows)

        evaluated_all = self.live_detector.evaluate_dataset(live_snapshot)
        accepted_ids = {r["flow_id"] for r in accepted_records}
        evaluated_new = [r for r in evaluated_all if r["flow_id"] in accepted_ids]
        flagged_new = sum(1 for r in evaluated_new if r["is_anomaly"])
        if accepted_records_callback is not None and accepted_records:
            accepted_records_callback(accepted_records)

        return 200, {
            "status": "success",
            "data_source": "live",
            "accepted": len(accepted_records),
            "duplicates_skipped": duplicates_skipped,
            "rejected": len(errors),
            "flagged_needs_review": flagged_new,
            "errors": errors[:25],
            "sensor": self.get_sensor_status(now=current_time),
        }

    def record_heartbeat(
        self,
        sensor_id: str = "zeek-local",
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        current_time = now if now is not None else time.time()
        clean_sensor = (sensor_id or "zeek-local").strip()[:64] or "zeek-local"
        with self._lock:
            self.last_heartbeat_at = current_time
            self.last_sensor_id = clean_sensor
        return self.get_sensor_status(now=current_time)

    def clear_live(self) -> Dict[str, Any]:
        with self._lock:
            self.live_flows.clear()
            self._seen_dedup_keys.clear()
            self.total_ingested = 0
            self.total_duplicates_skipped = 0
            self.total_rejected = 0
            self.last_record_received_at = None
        return self.get_sensor_status()

    def get_sensor_status(self, now: Optional[float] = None) -> Dict[str, Any]:
        current_time = now if now is not None else time.time()
        with self._lock:
            last_rec = self.last_record_received_at
            last_hb = self.last_heartbeat_at
            sensor_id = self.last_sensor_id
            total_ingested = self.total_ingested
            total_dups = self.total_duplicates_skipped
            total_rejected = self.total_rejected
            live_count = len(self.live_flows)

        candidates = [t for t in (last_rec, last_hb) if t is not None]
        last_seen = max(candidates) if candidates else None

        if last_seen is None:
            status = "WAITING"
            label = "Waiting for Zeek Sensor"
            connected = False
            age_seconds = None
        else:
            age_seconds = round(max(0.0, current_time - last_seen), 1)
            if age_seconds <= self.online_timeout_seconds:
                status = "CONNECTED"
                label = "Sensor Connected"
                connected = True
            elif age_seconds <= self.disconnect_timeout_seconds:
                status = "STALE"
                label = "Sensor Idle / Stale"
                connected = False
            else:
                status = "DISCONNECTED"
                label = "Sensor Disconnected"
                connected = False

        rec_age = round(max(0.0, current_time - last_rec), 1) if last_rec is not None else None

        return {
            "status": status,
            "label": label,
            "connected": connected,
            "sensor_id": sensor_id or "zeek-local",
            "last_record_received_at": last_rec,
            "last_record_received_iso": _utc_iso(last_rec),
            "seconds_since_last_record": rec_age,
            "last_heartbeat_at": last_hb,
            "last_heartbeat_iso": _utc_iso(last_hb),
            "seconds_since_last_activity": age_seconds,
            "online_timeout_seconds": self.online_timeout_seconds,
            "disconnect_timeout_seconds": self.disconnect_timeout_seconds,
            "total_ingested": total_ingested,
            "total_duplicates_skipped": total_dups,
            "total_rejected": total_rejected,
            "live_buffer_count": live_count,
            "auth_configured": bool(get_configured_ingest_secret()),
        }

    def get_flows(
        self,
        source: str = "live",
        limit: int = 100,
        anomaly_only: bool = False,
        scope: str = "all",
    ) -> Dict[str, Any]:
        norm_source = "sample" if str(source).lower() == "sample" else "live"
        norm_scope = "external" if norm_source == "live" and str(scope).lower() == "external" else "all"
        bounded_limit = max(1, min(1000, int(limit)))

        if norm_source == "live":
            with self._lock:
                snapshot = list(self.live_flows)
            raw_total_in_session = len(snapshot)
            non_external_count = sum(1 for flow in snapshot if not self._is_external_flow(flow))
            if norm_scope == "external":
                snapshot = [flow for flow in snapshot if self._is_external_flow(flow)]
            evaluated = self.live_detector.evaluate_dataset(snapshot)
            for flow in evaluated:
                flow["network_scope"] = (
                    "external unicast"
                    if self._is_external_flow(flow)
                    else "local/private or network-control"
                )
            total_in_session = len(snapshot)
        else:
            with self._lock:
                snapshot = list(self.sample_flows)
                engine = self.sample_engine
            evaluated = engine.predict_dataset(snapshot)
            for item in evaluated:
                item["data_source"] = "sample"
                if item.get("is_anomaly"):
                    item["review_status"] = "NEEDS_REVIEW"
                    item["review_label"] = "Needs Review"
                else:
                    item["review_status"] = "NORMAL"
                    item["review_label"] = "Normal"
            total_in_session = len(snapshot)

        if anomaly_only:
            evaluated = [f for f in evaluated if f.get("is_anomaly")]

        results = evaluated[:bounded_limit]
        return {
            "status": "success",
            "data_source": norm_source,
            "scope": norm_scope,
            "count": len(results),
            "total_in_session": total_in_session,
            "excluded_non_external_count": (
                raw_total_in_session - total_in_session
                if norm_source == "live" and norm_scope == "external"
                else 0
            ),
            "non_external_count": (
                non_external_count if norm_source == "live" else 0
            ),
            "flows": results,
            "sensor": self.get_sensor_status(),
        }

    def get_stats(self, source: str = "live", scope: str = "all") -> Dict[str, Any]:
        norm_source = "sample" if str(source).lower() == "sample" else "live"
        norm_scope = "external" if norm_source == "live" and str(scope).lower() == "external" else "all"
        if norm_source == "live":
            with self._lock:
                snapshot = list(self.live_flows)
            raw_total_in_session = len(snapshot)
            non_external_count = sum(1 for flow in snapshot if not self._is_external_flow(flow))
            if norm_scope == "external":
                snapshot = [flow for flow in snapshot if self._is_external_flow(flow)]
            results = self.live_detector.evaluate_dataset(snapshot)
        else:
            with self._lock:
                snapshot = list(self.sample_flows)
                engine = self.sample_engine
            results = engine.predict_dataset(snapshot)
            raw_total_in_session = len(snapshot)
            non_external_count = 0

        total_flows = len(results)
        anomalies = [r for r in results if r["is_anomaly"]]
        critical_threats = [r for r in results if r["risk_level"] == "CRITICAL"]
        high_threats = [r for r in results if r["risk_level"] == "HIGH"]
        total_bytes = sum((f.get("total_bytes") or 0) for f in snapshot)

        attack_counts: Dict[str, int] = {}
        for r in anomalies:
            for flag in r.get("flags", []):
                attack_counts[flag] = attack_counts.get(flag, 0) + 1

        ja3_counts: Dict[str, int] = {}
        for f in snapshot:
            ja3 = f.get("ja3_hash") or ""
            info = lookup_ja3(ja3)
            name = info.get("name", "Unknown")
            ja3_counts[name] = ja3_counts.get(name, 0) + 1

        return {
            "data_source": norm_source,
            "scope": norm_scope,
            "total_flows": total_flows,
            "excluded_non_external_count": (
                raw_total_in_session - total_flows
                if norm_source == "live" and norm_scope == "external"
                else 0
            ),
            "non_external_count": non_external_count,
            "anomaly_count": len(anomalies),
            "needs_review_count": len(anomalies),
            "anomaly_rate": round(len(anomalies) / (total_flows or 1) * 100, 1),
            "critical_threats": len(critical_threats),
            "high_threats": len(high_threats),
            "total_bytes_mb": round(total_bytes / (1024 * 1024), 2),
            "attack_breakdown": attack_counts,
            "ja3_distribution": ja3_counts,
            "sensor": self.get_sensor_status(),
            "rules_config": self.live_detector.config.to_dict(),
        }

    def regenerate_sample(self, num_flows: int = 80, anomaly_ratio: float = 0.25) -> List[Dict[str, Any]]:
        num_flows = max(10, min(500, int(num_flows)))
        anomaly_ratio = max(0.0, min(0.9, float(anomaly_ratio)))
        new_flows = self._tag_sample_flows(
            generate_dataset(num_flows=num_flows, anomaly_ratio=anomaly_ratio)
        )
        new_engine = MetadataAnomalyEngine(model_type="isolation_forest", contamination=0.15)
        new_engine.train(new_flows)
        with self._lock:
            self.sample_flows = new_flows
            self.sample_engine = new_engine
        return new_engine.predict_dataset(new_flows)

    def simulate_sample_stream(self, traffic_type: str = "c2_beaconing") -> Dict[str, Any]:
        flow = generate_flow(traffic_type=traffic_type)
        flow["data_source"] = "sample"
        with self._lock:
            self.sample_flows.insert(0, flow)
            result = self.sample_engine.predict_single(flow)
        result["data_source"] = "sample"
        return result

    def detect_sample(self, model_type: str = "isolation_forest", contamination: float = 0.15) -> List[Dict[str, Any]]:
        with self._lock:
            snapshot = list(self.sample_flows)
        engine = MetadataAnomalyEngine(model_type=model_type, contamination=contamination)
        engine.train(snapshot)
        return engine.predict_dataset(snapshot)

    def get_rule_config(self) -> Dict[str, Any]:
        return self.live_detector.config.to_dict()

    def update_rule_config(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            updated = self.live_detector.update_config(updates)
        return updated.to_dict()
