"""
Explainable Rule & Rolling-Baseline Anomaly Detector for Connection Metadata.

Designed for real Zeek `conn.log` metadata (and resilient to missing/optional fields).
Every flagged record includes human-readable reasons explaining which threshold or
baseline deviation triggered, and is labeled as "Needs Review" (never a confirmed attack).
"""

from __future__ import annotations

import math
import os
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set

from core.ja3_database import lookup_ja3

DEFAULT_STANDARD_ENCRYPTED_PORTS: Set[int] = {443, 465, 636, 853, 993, 995, 8443}
DEFAULT_SUSPICIOUS_PORTS: Set[int] = {1337, 4444, 5555, 6667, 9001, 9050}
FAILED_CONN_STATES: Set[str] = {"S0", "REJ", "RSTO", "RSTOS0", "SH", "SHR"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


@dataclass
class DetectorRuleConfig:
    """Configurable thresholds for explainable metadata anomaly rules and baseline."""

    high_outbound_bytes: int = field(
        default_factory=lambda: _env_int("RULE_HIGH_OUTBOUND_BYTES", 1_000_000)
    )
    asymmetric_ratio_threshold: float = field(
        default_factory=lambda: _env_float("RULE_ASYMMETRIC_RATIO", 5.0)
    )
    asymmetric_min_outbound_bytes: int = field(
        default_factory=lambda: _env_int("RULE_ASYMMETRIC_MIN_BYTES", 50_000)
    )
    long_duration_seconds: float = field(
        default_factory=lambda: _env_float("RULE_LONG_DURATION_SEC", 300.0)
    )
    burst_window_seconds: float = field(
        default_factory=lambda: _env_float("RULE_BURST_WINDOW_SEC", 60.0)
    )
    burst_connection_threshold: int = field(
        default_factory=lambda: _env_int("RULE_BURST_CONN_COUNT", 15)
    )
    beacon_min_connections: int = field(
        default_factory=lambda: _env_int("RULE_BEACON_MIN_CONNS", 4)
    )
    beacon_max_interval_cv: float = field(
        default_factory=lambda: _env_float("RULE_BEACON_MAX_CV", 0.20)
    )
    failed_conn_burst_threshold: int = field(
        default_factory=lambda: _env_int("RULE_FAILED_CONN_BURST", 5)
    )
    baseline_min_samples: int = field(
        default_factory=lambda: _env_int("RULE_BASELINE_MIN_SAMPLES", 10)
    )
    baseline_zscore_threshold: float = field(
        default_factory=lambda: _env_float("RULE_BASELINE_ZSCORE", 3.0)
    )
    standard_encrypted_ports: List[int] = field(
        default_factory=lambda: sorted(DEFAULT_STANDARD_ENCRYPTED_PORTS)
    )
    suspicious_ports: List[int] = field(
        default_factory=lambda: sorted(DEFAULT_SUSPICIOUS_PORTS)
    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], base: Optional["DetectorRuleConfig"] = None) -> "DetectorRuleConfig":
        current = asdict(base) if base is not None else asdict(cls())
        for key, value in (data or {}).items():
            if key not in current:
                continue
            if key in ("standard_encrypted_ports", "suspicious_ports"):
                if isinstance(value, list):
                    current[key] = [int(p) for p in value if 0 <= int(p) <= 65535]
            elif isinstance(current[key], int):
                current[key] = max(1, int(value))
            elif isinstance(current[key], float):
                current[key] = max(0.01, float(value))
        return cls(**current)


def _compute_mean_std(values: Sequence[float]) -> Optional[tuple[float, float]]:
    if len(values) < 2:
        return None
    mean = sum(values) / len(values)
    variance = sum((x - mean) ** 2 for x in values) / len(values)
    std = math.sqrt(variance)
    return mean, std


def _leave_one_out_mean_std(
    values: Sequence[float],
    current_value: float,
    min_samples: int,
) -> Optional[tuple[float, float]]:
    """
    Compute mean and standard deviation over `values` excluding one occurrence of `current_value`
    so an extreme outlier does not mask itself in small sample windows (e.g. N=10).
    """
    n = len(values)
    if n < min_samples or n < 3:
        return None
    total = sum(values) - current_value
    count = n - 1
    mean = total / count
    # Sum of squared deviations excluding current_value
    sq_sum = sum((x - mean) ** 2 for x in values) - (current_value - mean) ** 2
    variance = max(0.0, sq_sum / count)
    return mean, math.sqrt(variance)


class ExplainableAnomalyDetector:
    """
    Evaluates connection metadata using transparent rules and rolling baseline statistics.
    All alerts are labeled `NEEDS_REVIEW` ("Needs Review") with clear rationale.
    """

    def __init__(self, config: Optional[DetectorRuleConfig] = None):
        self.config = config or DetectorRuleConfig()

    def update_config(self, updates: Dict[str, Any]) -> DetectorRuleConfig:
        self.config = DetectorRuleConfig.from_dict(updates, base=self.config)
        return self.config

    def evaluate_dataset(self, flows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Evaluate all flows together so rolling baseline & frequency context are available."""
        if not flows:
            return []

        cfg = self.config

        # Compute baseline sample arrays over valid numeric observations.
        byte_samples = [
            float(f["total_bytes"])
            for f in flows
            if f.get("total_bytes") is not None and f.get("bytes_observed", True)
        ]
        duration_samples = [
            float(f["duration"])
            for f in flows
            if f.get("duration") is not None and float(f["duration"]) >= 0
        ]

        # Group timestamps by (src_ip, dst_ip, dst_port) for frequency & periodicity checks,
        # and failed states by (src_ip, dst_ip).
        tuple_timestamps: Dict[tuple, List[float]] = {}
        failed_by_src_dst: Dict[tuple, int] = {}

        for f in flows:
            src_ip = f.get("src_ip")
            dst_ip = f.get("dst_ip")
            dst_port = f.get("dst_port")
            ts = f.get("timestamp")
            if src_ip and dst_ip and ts is not None:
                key = (src_ip, dst_ip, dst_port)
                tuple_timestamps.setdefault(key, []).append(float(ts))
            if f.get("conn_state") in FAILED_CONN_STATES and src_ip and dst_ip:
                f_key = (src_ip, dst_ip)
                failed_by_src_dst[f_key] = failed_by_src_dst.get(f_key, 0) + 1

        for key in tuple_timestamps:
            tuple_timestamps[key].sort()

        results: List[Dict[str, Any]] = []
        for f in flows:
            results.append(
                self._evaluate_single(
                    f,
                    byte_samples=byte_samples,
                    duration_samples=duration_samples,
                    tuple_timestamps=tuple_timestamps,
                    failed_by_src_dst=failed_by_src_dst,
                )
            )
        return results

    def evaluate_single(
        self,
        flow: Dict[str, Any],
        context_flows: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Evaluate one flow (optionally against a context window of other flows)."""
        if context_flows:
            # Ensure flow is included once in context for consistent baseline/frequency calculation.
            combined = list(context_flows)
            flow_id = flow.get("flow_id")
            if not any(item.get("flow_id") == flow_id for item in combined):
                combined.append(flow)
            evaluated = self.evaluate_dataset(combined)
            for res in evaluated:
                if res.get("flow_id") == flow_id:
                    return res
        return self.evaluate_dataset([flow])[0]

    def _evaluate_single(
        self,
        flow: Dict[str, Any],
        byte_samples: Sequence[float],
        duration_samples: Sequence[float],
        tuple_timestamps: Dict[tuple, List[float]],
        failed_by_src_dst: Dict[tuple, int],
    ) -> Dict[str, Any]:
        cfg = self.config
        flags: List[str] = []
        explanations: List[str] = []
        score = 0.0

        bytes_sent = int(flow.get("bytes_sent") or 0)
        bytes_recv = int(flow.get("bytes_recv") or 0)
        total_bytes = int(flow.get("total_bytes") if flow.get("total_bytes") is not None else (bytes_sent + bytes_recv))
        bytes_observed = flow.get("bytes_observed", True)
        duration = flow.get("duration")
        dst_port = flow.get("dst_port")
        service = (flow.get("service") or "").lower()
        conn_state = flow.get("conn_state")
        ja3_hash = flow.get("ja3_hash") or ""
        ja3_info = lookup_ja3(ja3_hash)

        # Rule 1: High Outbound Data Transfer
        if bytes_observed and bytes_sent >= cfg.high_outbound_bytes:
            score = max(score, 0.78)
            flags.append("HIGH_OUTBOUND_BYTES")
            explanations.append(
                f"Outbound bytes ({bytes_sent:,} B) exceeded configured threshold ({cfg.high_outbound_bytes:,} B) — needs review."
            )

        # Rule 2: Asymmetric Outbound Upload Ratio
        ratio = bytes_sent / max(bytes_recv, 1)
        if (
            bytes_observed
            and bytes_sent >= cfg.asymmetric_min_outbound_bytes
            and ratio >= cfg.asymmetric_ratio_threshold
        ):
            score = max(score, 0.74)
            flags.append("ASYMMETRIC_OUTBOUND_RATIO")
            explanations.append(
                f"Outbound-to-inbound ratio is {ratio:.1f}:1 ({bytes_sent:,} B sent vs {bytes_recv:,} B recv), "
                f"above threshold {cfg.asymmetric_ratio_threshold:.1f}:1 — needs review."
            )

        # Rule 3: Long-Lived Connection Duration
        if duration is not None and float(duration) >= cfg.long_duration_seconds:
            score = max(score, 0.60)
            flags.append("LONG_DURATION_SESSION")
            explanations.append(
                f"Session duration ({float(duration):.1f}s) exceeded threshold ({cfg.long_duration_seconds:.1f}s) — needs review."
            )

        # Rule 4: Unusual Encrypted Service Port or Known Suspicious Port
        if dst_port is not None:
            port_int = int(dst_port)
            if port_int in cfg.suspicious_ports:
                score = max(score, 0.76)
                flags.append("SUSPICIOUS_DESTINATION_PORT")
                explanations.append(
                    f"Destination port {port_int} is in configured suspicious ports list — needs review."
                )
            elif service in ("ssl", "tls", "quic") and port_int not in cfg.standard_encrypted_ports:
                score = max(score, 0.58)
                flags.append("NON_STANDARD_TLS_PORT")
                explanations.append(
                    f"Encrypted service '{service}' observed on non-standard port {port_int} — needs review."
                )

        # Rule 5: Connection Failure / Scan / Unanswered SYN Patterns
        src_ip = flow.get("src_ip")
        dst_ip = flow.get("dst_ip")
        if conn_state in FAILED_CONN_STATES and src_ip and dst_ip:
            fail_count = failed_by_src_dst.get((src_ip, dst_ip), 1)
            if fail_count >= cfg.failed_conn_burst_threshold:
                score = max(score, 0.66)
                flags.append("REPEATED_FAILED_CONNECTIONS")
                explanations.append(
                    f"Observed {fail_count} failed/unanswered connections ({conn_state}) from {src_ip} to {dst_ip} "
                    f"(threshold {cfg.failed_conn_burst_threshold}) — needs review."
                )

        # Rule 6: High-Frequency Destination Burst & Regular Beacon Interval
        if src_ip and dst_ip and flow.get("timestamp") is not None:
            ts_list = tuple_timestamps.get((src_ip, dst_ip, dst_port), [])
            current_ts = float(flow["timestamp"])
            in_window = [
                t for t in ts_list if (current_ts - cfg.burst_window_seconds) <= t <= current_ts
            ]
            if len(in_window) >= cfg.burst_connection_threshold:
                score = max(score, 0.70)
                flags.append("HIGH_CONNECTION_FREQUENCY")
                explanations.append(
                    f"{len(in_window)} connections to {dst_ip}:{dst_port or '*'} within {cfg.burst_window_seconds:.0f}s "
                    f"(threshold {cfg.burst_connection_threshold}) — needs review."
                )

            if len(ts_list) >= cfg.beacon_min_connections:
                intervals = [
                    ts_list[i] - ts_list[i - 1]
                    for i in range(1, len(ts_list))
                    if (ts_list[i] - ts_list[i - 1]) > 0
                ]
                if len(intervals) >= (cfg.beacon_min_connections - 1):
                    iv_stats = _compute_mean_std(intervals)
                    if iv_stats is not None:
                        iv_mean, iv_std = iv_stats
                        if iv_mean >= 1.0:
                            iv_cv = iv_std / iv_mean
                            if iv_cv <= cfg.beacon_max_interval_cv:
                                score = max(score, 0.82)
                                flags.append("PERIODIC_CONNECTION_CADENCE")
                                explanations.append(
                                    f"Repeated connections ({len(ts_list)}) to {dst_ip}:{dst_port or '*'} show low interval "
                                    f"variance (CV = {iv_cv:.3f} <= {cfg.beacon_max_interval_cv:.2f}, mean {iv_mean:.1f}s) — needs review."
                                )

        # Rule 7: Rolling Baseline Statistical Outliers (Leave-One-Out Z-score)
        if bytes_observed:
            bytes_stats = _leave_one_out_mean_std(
                byte_samples, float(total_bytes), cfg.baseline_min_samples
            )
            if bytes_stats is not None:
                b_mean, b_std = bytes_stats
                if b_std > 0:
                    z_bytes = (total_bytes - b_mean) / b_std
                    if z_bytes >= cfg.baseline_zscore_threshold:
                        score = max(score, 0.68)
                        flags.append("BASELINE_VOLUME_OUTLIER")
                        explanations.append(
                            f"Total bytes ({total_bytes:,} B) is {z_bytes:.1f}σ above session baseline mean "
                            f"({b_mean:,.0f} B) — needs review."
                        )

        if duration is not None:
            duration_stats = _leave_one_out_mean_std(
                duration_samples, float(duration), cfg.baseline_min_samples
            )
            if duration_stats is not None:
                d_mean, d_std = duration_stats
                if d_std > 0:
                    z_dur = (float(duration) - d_mean) / d_std
                    if z_dur >= cfg.baseline_zscore_threshold:
                        score = max(score, 0.56)
                        flags.append("BASELINE_DURATION_OUTLIER")
                        explanations.append(
                            f"Duration ({float(duration):.1f}s) is {z_dur:.1f}σ above session baseline mean "
                            f"({d_mean:.1f}s) — needs review."
                        )

        # Rule 8: Optional JA3 Fingerprint Intel Match (when TLS JA3 is provided)
        if ja3_hash:
            if ja3_info.get("risk") == "CRITICAL":
                score = max(score, 0.88)
                flags.append("JA3_SIGNATURE_MATCH")
                explanations.append(
                    f"TLS JA3 ({ja3_hash[:12]}...) matched watchlist signature '{ja3_info.get('name')}' — needs review."
                )
            elif ja3_info.get("risk") == "HIGH":
                score = max(score, 0.72)
                flags.append("JA3_SIGNATURE_MATCH")
                explanations.append(
                    f"TLS JA3 ({ja3_hash[:12]}...) matched suspicious signature '{ja3_info.get('name')}' — needs review."
                )

        # Rule 9: Packet IAT CV (only if present, e.g. from sample/PCAP enrichment)
        iat_cv = flow.get("iat_cv")
        total_pkts = flow.get("total_packets")
        if (
            iat_cv is not None
            and duration is not None
            and total_pkts is not None
            and float(iat_cv) < 0.12
            and int(total_pkts) >= 10
            and float(duration) > 5.0
        ):
            score = max(score, 0.80)
            flags.append("REGULAR_PACKET_INTERVAL")
            explanations.append(
                f"Low packet inter-arrival CV ({float(iat_cv):.4f}) over {int(total_pkts)} packets — needs review."
            )

        is_flagged = len(flags) > 0
        if not is_flagged:
            flags.append("BASELINE_NORMAL")
            explanations.append("Connection metadata falls within configured rules and baseline thresholds.")

        if score >= 0.80:
            risk = "CRITICAL"
        elif score >= 0.65:
            risk = "HIGH"
        elif score >= 0.45:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        return {
            "flow_id": str(flow.get("flow_id", "unknown")),
            "uid": flow.get("uid"),
            "data_source": flow.get("data_source", "live"),
            "sensor_id": flow.get("sensor_id"),
            "timestamp": flow.get("timestamp"),
            "timestamp_iso": flow.get("timestamp_iso"),
            "src_ip": src_ip,
            "src_port": flow.get("src_port"),
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "proto": flow.get("proto"),
            "service": flow.get("service"),
            "protocol": flow.get("protocol", "UNKNOWN"),
            "duration": duration,
            "bytes_sent": bytes_sent,
            "bytes_recv": bytes_recv,
            "total_bytes": total_bytes,
            "bytes_ratio": round(ratio, 4),
            "bytes_observed": bytes_observed,
            "total_packets": total_pkts,
            "conn_state": conn_state,
            "history": flow.get("history"),
            "sni": flow.get("sni"),
            "ja3_hash": ja3_hash,
            "iat_cv": iat_cv,
            "missing_fields": list(flow.get("missing_fields") or []),
            "anomaly_score": round(float(score), 4),
            "ml_score": None,
            "heuristic_score": round(float(score), 4),
            "risk_level": risk,
            "is_anomaly": is_flagged,
            "review_status": "NEEDS_REVIEW" if is_flagged else "NORMAL",
            "review_label": "Needs Review" if is_flagged else "Normal",
            "flags": flags,
            "explanations": explanations,
            "ja3_info": ja3_info,
        }
