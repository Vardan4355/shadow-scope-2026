"""
Zeek Connection Metadata Ingestor & Validator.

Parses, validates, and normalizes Zeek `conn.log` JSON records (single object,
JSON array, wrapped batch, or NDJSON) into the dashboard's flow metadata schema.

Privacy / Scope Guardrail:
Only connection metadata fields are extracted. Packet payloads, raw packet bytes,
and decrypted message contents are never captured, stored, or forwarded.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

MAX_INGEST_BATCH = 1000

# Keys that must never be stored or surfaced in the dashboard.
FORBIDDEN_PAYLOAD_KEYS = frozenset({
    "payload",
    "raw_payload",
    "packet_payload",
    "raw_packet",
    "raw_bytes",
    "packet_bytes",
    "decrypted_content",
    "decrypted_body",
    "decrypted_payload",
    "message_content",
    "http_body",
    "body",
    "contents",
    "content",
})


class ZeekValidationError(ValueError):
    """Raised when a Zeek connection record fails validation."""


def _is_unset(value: Any) -> bool:
    return value is None or value == "" or value == "-"


def _parse_timestamp(value: Any) -> Tuple[float, bool]:
    """Parse Zeek epoch float/int or ISO-8601 string into UTC epoch seconds."""
    if _is_unset(value):
        return time.time(), True

    if isinstance(value, bool):
        raise ZeekValidationError("Invalid timestamp: boolean value is not allowed.")

    if isinstance(value, (int, float)):
        ts = float(value)
        if not math.isfinite(ts) or ts < 0:
            raise ZeekValidationError(f"Invalid numeric timestamp: {value!r}")
        _validate_timestamp_range(ts)
        return ts, False

    if isinstance(value, str):
        raw = value.strip()
        try:
            ts = float(raw)
            if not math.isfinite(ts) or ts < 0:
                raise ZeekValidationError(f"Invalid numeric timestamp: {value!r}")
            _validate_timestamp_range(ts)
            return ts, False
        except ValueError:
            pass

        try:
            iso = raw.replace("Z", "+00:00")
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            ts = dt.timestamp()
            if ts < 0:
                raise ZeekValidationError(f"Invalid timestamp: {value!r}")
            return ts, False
        except ZeekValidationError:
            raise
        except ValueError as exc:
            raise ZeekValidationError(f"Unparseable timestamp: {value!r}") from exc

    raise ZeekValidationError(f"Unsupported timestamp type: {type(value).__name__}")


def _validate_timestamp_range(timestamp: float) -> None:
    try:
        datetime.fromtimestamp(timestamp, tz=timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise ZeekValidationError("Timestamp is outside the supported range.") from exc


def _parse_ip(value: Any, field_name: str) -> str:
    if _is_unset(value) or not isinstance(value, str):
        raise ZeekValidationError(f"Missing or invalid IP address for '{field_name}'.")
    candidate = value.strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError as exc:
        raise ZeekValidationError(f"Invalid IP address for '{field_name}': {candidate!r}") from exc


def _parse_optional_port(value: Any, field_name: str) -> Optional[int]:
    if _is_unset(value):
        return None
    if isinstance(value, bool):
        raise ZeekValidationError(f"Invalid port for '{field_name}': boolean.")
    if isinstance(value, float) and (not math.isfinite(value) or not value.is_integer()):
        raise ZeekValidationError(f"Invalid port for '{field_name}': {value!r}")
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ZeekValidationError(f"Invalid port for '{field_name}': {value!r}") from exc
    if port < 0 or port > 65535:
        raise ZeekValidationError(f"Port out of range (0-65535) for '{field_name}': {port}")
    return port


def _parse_optional_nonneg_int(value: Any, field_name: str) -> Optional[int]:
    if _is_unset(value):
        return None
    if isinstance(value, bool):
        raise ZeekValidationError(f"Invalid integer for '{field_name}': boolean.")
    if isinstance(value, float) and (not math.isfinite(value) or not value.is_integer()):
        raise ZeekValidationError(f"Invalid integer for '{field_name}': {value!r}")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ZeekValidationError(f"Invalid integer for '{field_name}': {value!r}") from exc
    if parsed < 0:
        raise ZeekValidationError(f"Negative value not allowed for '{field_name}': {parsed}")
    return parsed


def _parse_optional_http_status(value: Any) -> Optional[int]:
    if _is_unset(value):
        return None
    status = _parse_optional_nonneg_int(value, "status_code")
    if status is None:
        return None
    if not 100 <= status <= 599:
        raise ZeekValidationError("HTTP status code must be between 100 and 599.")
    return status


def _parse_optional_nonneg_float(value: Any, field_name: str) -> Optional[float]:
    if _is_unset(value):
        return None
    if isinstance(value, bool):
        raise ZeekValidationError(f"Invalid float for '{field_name}': boolean.")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ZeekValidationError(f"Invalid float for '{field_name}': {value!r}") from exc
    if not math.isfinite(parsed) or parsed < 0:
        raise ZeekValidationError(f"Invalid non-negative float for '{field_name}': {value!r}")
    return parsed


def _parse_optional_str(value: Any, max_len: int = 256) -> Optional[str]:
    if _is_unset(value):
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    return text[:max_len]


def _parse_optional_bool(value: Any) -> Optional[bool]:
    if _is_unset(value):
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "t", "1", "yes"):
            return True
        if low in ("false", "f", "0", "no"):
            return False
    return None


def _format_protocol(proto: Optional[str], service: Optional[str], dst_port: Optional[int]) -> str:
    p = (proto or "unknown").upper()
    if service:
        svc = service.upper()
        if svc in ("SSL", "TLS"):
            return f"TLS/{p}"
        if svc == "QUIC":
            return f"QUIC/{p}"
        return f"{svc}/{p}"
    if dst_port == 443 and p == "TCP":
        return "TLS/TCP"
    if dst_port == 443 and p == "UDP":
        return "QUIC/UDP"
    return p


def _build_dedup_key(
    uid: Optional[str],
    sensor_id: str,
    timestamp: float,
    src_ip: str,
    src_port: Optional[int],
    dst_ip: str,
    dst_port: Optional[int],
    proto: str,
    duration: Optional[float],
    bytes_sent: int,
    bytes_recv: int,
    total_packets: Optional[int],
) -> str:
    if uid:
        return f"zeek:{sensor_id}:{uid}"
    canonical = (
        f"{sensor_id}|{timestamp:.6f}|{src_ip}|{src_port}|{dst_ip}|{dst_port}|"
        f"{proto}|{duration}|{bytes_sent}|{bytes_recv}|{total_packets}"
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return f"hash:{digest}"


def normalize_zeek_record(raw: Any, default_sensor_id: str = "zeek-local") -> Dict[str, Any]:
    """
    Validate and normalize a single Zeek `conn.log` JSON object into a dashboard flow dict.

    Supports both Zeek dotted field names (`id.orig_h`, `id.resp_h`, `id.orig_p`, `id.resp_p`),
    nested `id` dict (`{"id": {"orig_h": ...}}`), and flattened aliases (`orig_h`, `src_ip`, etc.).
    """
    if not isinstance(raw, dict):
        raise ZeekValidationError("Record must be a JSON object.")

    # Reject nothing solely for extra metadata, but never retain forbidden payload fields.
    had_forbidden_payload = any(str(k).lower() in FORBIDDEN_PAYLOAD_KEYS for k in raw.keys())

    nested_id = raw.get("id") if isinstance(raw.get("id"), dict) else {}

    src_ip_raw = raw.get("id.orig_h", nested_id.get("orig_h", raw.get("orig_h", raw.get("src_ip"))))
    dst_ip_raw = raw.get("id.resp_h", nested_id.get("resp_h", raw.get("resp_h", raw.get("dst_ip"))))
    src_port_raw = raw.get("id.orig_p", nested_id.get("orig_p", raw.get("orig_p", raw.get("src_port"))))
    dst_port_raw = raw.get("id.resp_p", nested_id.get("resp_p", raw.get("resp_p", raw.get("dst_port"))))

    src_ip = _parse_ip(src_ip_raw, "id.orig_h")
    dst_ip = _parse_ip(dst_ip_raw, "id.resp_h")
    src_port = _parse_optional_port(src_port_raw, "id.orig_p")
    dst_port = _parse_optional_port(dst_port_raw, "id.resp_p")

    ts, ts_inferred = _parse_timestamp(raw.get("ts", raw.get("timestamp")))
    uid = _parse_optional_str(raw.get("uid"), max_len=128)
    sensor_id = _parse_optional_str(raw.get("sensor_id"), max_len=64) or default_sensor_id

    proto_raw = _parse_optional_str(raw.get("proto", raw.get("protocol")), max_len=32)
    proto = proto_raw.lower() if proto_raw else "unknown"
    service = _parse_optional_str(raw.get("service"), max_len=64)
    if service:
        service = service.lower()

    duration = _parse_optional_nonneg_float(raw.get("duration"), "duration")

    orig_bytes = _parse_optional_nonneg_int(raw.get("orig_bytes", raw.get("bytes_sent")), "orig_bytes")
    resp_bytes = _parse_optional_nonneg_int(raw.get("resp_bytes", raw.get("bytes_recv")), "resp_bytes")
    orig_ip_bytes = _parse_optional_nonneg_int(raw.get("orig_ip_bytes"), "orig_ip_bytes")
    resp_ip_bytes = _parse_optional_nonneg_int(raw.get("resp_ip_bytes"), "resp_ip_bytes")

    # Prefer application payload byte counts if present, otherwise IP-layer byte counts.
    bytes_sent = orig_bytes if orig_bytes is not None else (orig_ip_bytes if orig_ip_bytes is not None else 0)
    bytes_recv = resp_bytes if resp_bytes is not None else (resp_ip_bytes if resp_ip_bytes is not None else 0)
    bytes_observed = any(v is not None for v in (orig_bytes, resp_bytes, orig_ip_bytes, resp_ip_bytes))

    orig_pkts = _parse_optional_nonneg_int(raw.get("orig_pkts"), "orig_pkts")
    resp_pkts = _parse_optional_nonneg_int(raw.get("resp_pkts"), "resp_pkts")
    total_packets_raw = _parse_optional_nonneg_int(raw.get("total_packets"), "total_packets")
    if orig_pkts is not None or resp_pkts is not None:
        total_packets: Optional[int] = (orig_pkts or 0) + (resp_pkts or 0)
    else:
        total_packets = total_packets_raw

    conn_state = _parse_optional_str(raw.get("conn_state"), max_len=32)
    history = _parse_optional_str(raw.get("history"), max_len=64)
    missed_bytes = _parse_optional_nonneg_int(raw.get("missed_bytes"), "missed_bytes")
    local_orig = _parse_optional_bool(raw.get("local_orig"))
    local_resp = _parse_optional_bool(raw.get("local_resp"))

    # Optional application identity metadata (hostname and HTTP headers only).
    sni = _parse_optional_str(raw.get("server_name", raw.get("sni")), max_len=253)
    http_host = _parse_optional_str(raw.get("http_host", raw.get("host")), max_len=253)
    dns_name = _parse_optional_str(raw.get("dns_name"), max_len=253)
    site_hostname = sni or http_host or dns_name
    site_source = (
        "TLS SNI" if sni
        else "HTTP Host" if http_host
        else "DNS answer (approximate)" if dns_name
        else None
    )
    http_method = _parse_optional_str(raw.get("http_method", raw.get("method")), max_len=16)
    http_status_code = _parse_optional_http_status(raw.get("http_status_code", raw.get("status_code")))
    ja3_hash = _parse_optional_str(raw.get("ja3", raw.get("ja3_hash")), max_len=64)
    ja3s_hash = _parse_optional_str(raw.get("ja3s"), max_len=64)
    tls_version = _parse_optional_str(raw.get("version", raw.get("tls_version")), max_len=32)
    tls_cipher = _parse_optional_str(raw.get("cipher"), max_len=128)

    normalized_service = (service or "").lower()
    if normalized_service in ("ssl", "tls") or tls_version or sni or normalized_service == "quic":
        encryption_status = "encrypted"
    elif normalized_service == "ssh":
        encryption_status = "encrypted"
    elif normalized_service == "http" or http_method:
        encryption_status = "cleartext"
    else:
        encryption_status = "unknown"

    if encryption_status == "cleartext":
        action = f"HTTP {http_method}" if http_method else "HTTP connection"
        activity_summary = f"{action} to {site_hostname}" if site_hostname else action
        if http_status_code is not None:
            activity_summary += f" (status {http_status_code})"
    elif encryption_status == "encrypted":
        protocol_name = "TLS" if normalized_service != "ssh" else "SSH"
        activity_summary = (
            f"{protocol_name} encrypted connection to {site_hostname}; site content and actions are not visible"
            if site_hostname
            else f"{protocol_name} encrypted connection; application content is not visible"
        )
    else:
        activity_summary = (
            f"Connection to {site_hostname}; encryption cannot be determined from available metadata"
            if site_hostname
            else "Application activity and encryption cannot be determined from available metadata"
        )

    total_bytes = bytes_sent + bytes_recv
    bytes_ratio = round(bytes_sent / (bytes_recv + 1), 4)

    dedup_key = _build_dedup_key(
        uid=uid,
        sensor_id=sensor_id,
        timestamp=ts,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        proto=proto,
        duration=duration,
        bytes_sent=bytes_sent,
        bytes_recv=bytes_recv,
        total_packets=total_packets,
    )

    flow_id = uid if uid else dedup_key.replace("hash:", "zeek-")[:16]
    ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")

    missing_fields: List[str] = []
    if ts_inferred:
        missing_fields.append("ts")
    if uid is None:
        missing_fields.append("uid")
    if src_port is None:
        missing_fields.append("id.orig_p")
    if dst_port is None:
        missing_fields.append("id.resp_p")
    if proto == "unknown":
        missing_fields.append("proto")
    if service is None:
        missing_fields.append("service")
    if duration is None:
        missing_fields.append("duration")
    if not bytes_observed:
        missing_fields.append("bytes")
    if total_packets is None:
        missing_fields.append("packets")
    if conn_state is None:
        missing_fields.append("conn_state")

    return {
        "flow_id": flow_id,
        "uid": uid,
        "dedup_key": dedup_key,
        "data_source": "live",
        "sensor_id": sensor_id,
        "timestamp": ts,
        "timestamp_iso": ts_iso,
        "timestamp_inferred": ts_inferred,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": proto,
        "service": service,
        "protocol": _format_protocol(proto, service, dst_port),
        "duration": round(duration, 6) if duration is not None else None,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "orig_ip_bytes": orig_ip_bytes,
        "resp_ip_bytes": resp_ip_bytes,
        "bytes_sent": bytes_sent,
        "bytes_recv": bytes_recv,
        "total_bytes": total_bytes,
        "bytes_ratio": bytes_ratio,
        "bytes_observed": bytes_observed,
        "orig_pkts": orig_pkts,
        "resp_pkts": resp_pkts,
        "total_packets": total_packets,
        "conn_state": conn_state,
        "history": history,
        "missed_bytes": missed_bytes,
        "local_orig": local_orig,
        "local_resp": local_resp,
        "sni": sni,
        "http_host": http_host,
        "dns_name": dns_name,
        "site_hostname": site_hostname,
        "site_source": site_source,
        "http_method": http_method,
        "http_status_code": http_status_code,
        "encryption_status": encryption_status,
        "activity_summary": activity_summary,
        "ja3_hash": ja3_hash or "",
        "ja3s_hash": ja3s_hash or "",
        "tls_version": tls_version,
        "tls_cipher": tls_cipher,
        # Real Zeek conn.log records do not include per-packet IAT/SPL unless separately enriched.
        "iat_mean": None,
        "iat_std": None,
        "iat_cv": None,
        "pkt_size_mean": None,
        "pkt_size_std": None,
        "pkt_entropy": None,
        "missing_fields": missing_fields,
        "payload_stripped": had_forbidden_payload,
    }


def extract_zeek_records_from_body(raw_body: Any) -> List[Any]:
    """
    Extract raw record dicts from a parsed JSON value or NDJSON string/bytes.

    Accepted shapes:
    - Single JSON object (Zeek conn.log line)
    - JSON array of objects
    - Wrapper object containing `records`, `connections`, or `flows` list
    - NDJSON string/bytes (one JSON object per non-empty line)
    """
    if isinstance(raw_body, (bytes, bytearray)):
        try:
            raw_body = raw_body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ZeekValidationError("Request body must be valid UTF-8.") from exc

    if isinstance(raw_body, str):
        stripped = raw_body.strip()
        if not stripped:
            raise ZeekValidationError("Empty request body.")
        try:
            parsed = json.loads(stripped)
            return extract_zeek_records_from_body(parsed)
        except json.JSONDecodeError:
            # Attempt NDJSON (one JSON object per line)
            records: List[Any] = []
            for idx, line in enumerate(stripped.splitlines(), start=1):
                line_s = line.strip()
                if not line_s:
                    continue
                try:
                    records.append(json.loads(line_s))
                except json.JSONDecodeError as exc:
                    raise ZeekValidationError(f"Malformed JSON on NDJSON line {idx}: {exc.msg}") from exc
            if not records:
                raise ZeekValidationError("No JSON records found in request body.")
            return records

    if isinstance(raw_body, list):
        if len(raw_body) == 0:
            raise ZeekValidationError("Batch list must contain at least one connection record.")
        if len(raw_body) > MAX_INGEST_BATCH:
            raise ZeekValidationError(f"Batch exceeds maximum limit of {MAX_INGEST_BATCH} records.")
        return raw_body

    if isinstance(raw_body, dict):
        for wrapper_key in ("records", "connections", "flows"):
            if wrapper_key in raw_body:
                inner = raw_body[wrapper_key]
                if not isinstance(inner, list):
                    raise ZeekValidationError(f"Field '{wrapper_key}' must be a JSON array.")
                if len(inner) == 0:
                    raise ZeekValidationError(f"Field '{wrapper_key}' must not be empty.")
                if len(inner) > MAX_INGEST_BATCH:
                    raise ZeekValidationError(f"Batch exceeds maximum limit of {MAX_INGEST_BATCH} records.")
                return inner
        return [raw_body]

    raise ZeekValidationError("Payload must be a JSON object, JSON array, or NDJSON text.")


def parse_zeek_payload(
    raw_body: Any,
    default_sensor_id: str = "zeek-local",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Parse and validate an incoming Zeek ingestion payload.

    Returns (valid_records, errors), where each error has {"index": i, "error": "..."}.
    """
    effective_sensor_id = default_sensor_id
    if isinstance(raw_body, (bytes, bytearray)):
        try:
            raw_text = raw_body.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise ZeekValidationError("Request body must be valid UTF-8.") from exc
        try:
            decoded = json.loads(raw_text)
            if isinstance(decoded, dict) and isinstance(decoded.get("sensor_id"), str) and decoded["sensor_id"].strip():
                effective_sensor_id = decoded["sensor_id"].strip()[:64]
            raw_body = decoded
        except json.JSONDecodeError:
            raw_body = raw_text
    elif isinstance(raw_body, dict) and isinstance(raw_body.get("sensor_id"), str) and raw_body["sensor_id"].strip():
        effective_sensor_id = raw_body["sensor_id"].strip()[:64]

    raw_records = extract_zeek_records_from_body(raw_body)
    valid: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    for idx, item in enumerate(raw_records):
        try:
            valid.append(normalize_zeek_record(item, default_sensor_id=effective_sensor_id))
        except ZeekValidationError as exc:
            errors.append({"index": idx, "error": str(exc)})

    return valid, errors
