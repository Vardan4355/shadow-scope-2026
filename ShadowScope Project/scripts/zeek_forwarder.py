#!/usr/bin/env python3
"""
Lightweight Zeek `conn.log` JSON Forwarder.

Tails a Zeek JSON connection log file on an authorized sensor host and forwards
connection metadata records to the Encrypted-Traffic Metadata Anomaly Lab backend.

Uses only the Python standard library so it can run directly on minimal sensor hosts.
Never captures or forwards packet payloads or decrypted content.
"""

from __future__ import annotations

import argparse
import json
import ipaddress
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

ALLOWED_METADATA_FIELDS = frozenset({
    "ts",
    "uid",
    "id",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "orig_h",
    "orig_p",
    "resp_h",
    "resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_ip_bytes",
    "resp_ip_bytes",
    "orig_pkts",
    "resp_pkts",
    "conn_state",
    "local_orig",
    "local_resp",
    "missed_bytes",
    "history",
    "server_name",
    "sni",
    "http_host",
    "dns_name",
    "http_method",
    "http_status_code",
    "ja3",
    "ja3s",
    "version",
    "cipher",
    "sensor_id",
})

ENRICHMENT_FIELDS = frozenset({
    "server_name",
    "version",
    "cipher",
    "ja3",
    "ja3s",
})
HTTP_METADATA_FIELDS = frozenset({"host", "method", "status_code"})
ENRICHMENT_WAIT_SECONDS = 3.0
DNS_ASSOCIATION_TTL_SECONDS = 300.0


def filter_metadata_only(record: Dict[str, Any], sensor_id: str) -> Dict[str, Any]:
    """Keep only allowlisted connection metadata fields."""
    filtered = {k: v for k, v in record.items() if k in ALLOWED_METADATA_FIELDS}
    filtered.setdefault("sensor_id", sensor_id)
    return filtered


def _read_new_json_records(
    log_file: Optional[str],
    cursors: Dict[str, Tuple[Optional[int], int]],
    start_at_end: bool = False,
) -> List[Dict[str, Any]]:
    if not log_file or not os.path.exists(log_file):
        return []

    stat = os.stat(log_file)
    inode = getattr(stat, "st_ino", None)
    cursor = cursors.get(log_file)
    if cursor is None:
        offset = stat.st_size if start_at_end else 0
    elif cursor[0] != inode or stat.st_size < cursor[1]:
        offset = 0
    else:
        offset = cursor[1]

    records: List[Dict[str, Any]] = []
    with open(log_file, "r", encoding="utf-8", errors="replace") as fh:
        fh.seek(offset)
        for line in fh:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                print(f"[!] Skipped malformed JSON line in {os.path.basename(log_file)}.", file=sys.stderr)
                continue
            if isinstance(record, dict):
                records.append(record)
        cursors[log_file] = (inode, fh.tell())
    return records


def _enrichment_for_record(
    record: Dict[str, Any],
    uid_metadata: Dict[str, Dict[str, Any]],
    dns_names: Dict[str, Tuple[str, float]],
    now: float,
) -> Dict[str, Any]:
    enriched: Dict[str, Any] = {}
    uid = record.get("uid")
    if isinstance(uid, str):
        enriched.update(uid_metadata.get(uid, {}))

    if not enriched.get("server_name") and not enriched.get("http_host"):
        destination = record.get("id.resp_h", record.get("resp_h", record.get("dst_ip")))
        if isinstance(destination, str):
            cached_name = dns_names.get(destination)
            connection_time = record.get("ts")
            try:
                connection_time = float(connection_time)
            except (TypeError, ValueError):
                connection_time = now
            age = connection_time - cached_name[1] if cached_name else None
            if cached_name and age is not None and 0 <= age <= DNS_ASSOCIATION_TTL_SECONDS:
                enriched["dns_name"] = cached_name[0]
    return enriched


def extract_uid_enrichment(record: Dict[str, Any], log_kind: str) -> Tuple[Optional[str], Dict[str, Any]]:
    uid = record.get("uid")
    if not isinstance(uid, str) or not uid:
        return None, {}
    if log_kind == "ssl":
        metadata = {
            key: record[key]
            for key in ENRICHMENT_FIELDS
            if record.get(key) not in (None, "", "-")
        }
    elif log_kind == "http":
        metadata = {
            "http_" + key: record[key]
            for key in HTTP_METADATA_FIELDS
            if record.get(key) not in (None, "", "-")
        }
    else:
        raise ValueError(f"Unsupported Zeek enrichment log type: {log_kind}")
    return uid, metadata


def post_json(url: str, token: str, payload: Any, sensor_id: str, timeout: float = 10.0) -> Dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "X-Sensor-Id": sensor_id,
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def parse_json_line(line: str, sensor_id: str) -> Dict[str, Any] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    obj = json.loads(stripped)
    if not isinstance(obj, dict):
        return None
    return filter_metadata_only(obj, sensor_id=sensor_id)


def send_batch(ingest_url: str, token: str, sensor_id: str, batch: List[Dict[str, Any]]) -> bool:
    if not batch:
        return True
    try:
        res = post_json(
            ingest_url,
            token=token,
            payload={"sensor_id": sensor_id, "records": batch},
            sensor_id=sensor_id,
        )
        print(
            f"[+] Forwarded batch: accepted={res.get('accepted', 0)} "
            f"duplicates_skipped={res.get('duplicates_skipped', 0)} "
            f"needs_review={res.get('flagged_needs_review', 0)}"
        )
        return True
    except urllib.error.HTTPError as exc:
        print(f"[!] Ingestion HTTP error {exc.code}: {exc.reason}", file=sys.stderr)
    except urllib.error.URLError as exc:
        print(f"[!] Ingestion network error: {exc.reason}", file=sys.stderr)
    except Exception as exc:
        print(f"[!] Unexpected forwarder error: {exc}", file=sys.stderr)
    return False


def run_forwarder(
    log_file: str,
    endpoint: str,
    token: str,
    sensor_id: str,
    ssl_log_file: Optional[str] = None,
    http_log_file: Optional[str] = None,
    dns_log_file: Optional[str] = None,
    batch_size: int = 25,
    poll_interval: float = 1.0,
    heartbeat_interval: float = 15.0,
    from_start: bool = False,
    once: bool = False,
) -> int:
    base = endpoint.rstrip("/")
    ingest_url = f"{base}/api/ingest/zeek" if not base.endswith("/api/ingest/zeek") else base
    heartbeat_url = ingest_url.replace("/api/ingest/zeek", "/api/ingest/heartbeat")

    print(f"[*] Zeek metadata forwarder starting (sensor_id={sensor_id}, target={ingest_url})")

    cursors: Dict[str, Tuple[Optional[int], int]] = {}
    if not from_start and not once and os.path.exists(log_file):
        stat = os.stat(log_file)
        cursors[log_file] = (getattr(stat, "st_ino", None), stat.st_size)
    uid_metadata: Dict[str, Dict[str, Any]] = {}
    dns_names: Dict[str, Tuple[str, float]] = {}
    pending_records: List[Tuple[Dict[str, Any], float]] = []
    last_heartbeat = 0.0
    if log_file in cursors:
        print(f"[*] Tailing from end of {log_file} (offset={cursors[log_file][1]})")

    while True:
        now = time.time()
        for auxiliary_log, log_kind in (
            (ssl_log_file, "ssl"),
            (http_log_file, "http"),
        ):
            for record in _read_new_json_records(auxiliary_log, cursors):
                uid, metadata = extract_uid_enrichment(record, log_kind)
                if uid is None:
                    continue
                uid_metadata.setdefault(uid, {}).update(metadata)
                while len(uid_metadata) > 10_000:
                    uid_metadata.pop(next(iter(uid_metadata)))

        for record in _read_new_json_records(dns_log_file, cursors):
            query = record.get("query")
            answers = record.get("answers")
            if not isinstance(query, str) or not query or query == "-":
                continue
            if isinstance(answers, str):
                answers = answers.split(",")
            if not isinstance(answers, list):
                continue
            for answer in answers:
                if not isinstance(answer, str):
                    continue
                try:
                    address = str(ipaddress.ip_address(answer))
                except ValueError:
                    continue
                try:
                    query_time = float(record.get("ts", now))
                except (TypeError, ValueError):
                    query_time = now
                dns_names[address] = (query[:253], query_time)
                while len(dns_names) > 10_000:
                    dns_names.pop(next(iter(dns_names)))

        for raw_record in _read_new_json_records(log_file, cursors):
            record = parse_json_line(json.dumps(raw_record), sensor_id=sensor_id)
            if record is not None:
                pending_records.append((record, time.monotonic()))

        if not os.path.exists(log_file) and once:
            print(f"[!] Log file not found: {log_file}", file=sys.stderr)
            return 1

        ready_records: List[Tuple[Dict[str, Any], float]] = []
        monotonic_now = time.monotonic()
        for record, queued_at in pending_records:
            enrichment = _enrichment_for_record(record, uid_metadata, dns_names, now)
            record.update(enrichment)
            if enrichment or once or monotonic_now - queued_at >= ENRICHMENT_WAIT_SECONDS:
                ready_records.append((record, queued_at))

        ready_ids = {id(record) for record, _ in ready_records}
        pending_records = [item for item in pending_records if id(item[0]) not in ready_ids]
        ready_flows = [record for record, _ in ready_records]
        while ready_flows:
            chunk = ready_flows[:batch_size]
            if send_batch(ingest_url, token=token, sensor_id=sensor_id, batch=chunk):
                ready_flows = ready_flows[batch_size:]
                last_heartbeat = time.time()
            else:
                ready_uid = {record.get("uid") for record in ready_flows}
                pending_records.extend(
                    (record, monotonic_now) for record in ready_flows if record.get("uid") in ready_uid
                )
                break

        if once:
            return 0 if not pending_records else 1

        if now - last_heartbeat >= heartbeat_interval:
            try:
                post_json(heartbeat_url, token=token, payload={"sensor_id": sensor_id}, sensor_id=sensor_id)
                last_heartbeat = now
            except Exception as exc:
                print(f"[!] Heartbeat failed: {exc}", file=sys.stderr)

        time.sleep(poll_interval)


def main() -> int:
    parser = argparse.ArgumentParser(description="Forward Zeek JSON conn.log metadata to Anomaly Lab backend.")
    parser.add_argument("--log-file", required=True, help="Path to Zeek JSON conn.log")
    parser.add_argument("--ssl-log", help="Optional Zeek ssl.log for TLS hostname/version metadata")
    parser.add_argument("--http-log", help="Optional Zeek http.log for host/method/status metadata only")
    parser.add_argument("--dns-log", help="Optional Zeek dns.log for approximate hostname-to-IP association")
    parser.add_argument(
        "--endpoint",
        default=os.environ.get("LAB_BACKEND_URL", "http://127.0.0.1:5000"),
        help="Backend base URL or full /api/ingest/zeek URL",
    )
    parser.add_argument("--sensor-id", default=os.environ.get("ZEEK_SENSOR_ID", "zeek-local"), help="Sensor identifier")
    parser.add_argument("--batch-size", type=int, default=25, help="Max records per POST batch")
    parser.add_argument("--poll-interval", type=float, default=1.0, help="Seconds between file polls")
    parser.add_argument("--heartbeat-interval", type=float, default=15.0, help="Seconds between sensor heartbeats")
    parser.add_argument("--from-start", action="store_true", help="Read existing records from start of file")
    parser.add_argument("--once", action="store_true", help="Forward current file contents once and exit")

    args = parser.parse_args()
    token = os.environ.get("ZEEK_INGEST_TOKEN", "").strip()
    if not token:
        print(
            "[!] ZEEK_INGEST_TOKEN environment variable is required and must match the backend secret.",
            file=sys.stderr,
        )
        return 2

    try:
        return run_forwarder(
            log_file=args.log_file,
            endpoint=args.endpoint,
            token=token,
            sensor_id=args.sensor_id,
            ssl_log_file=args.ssl_log,
            http_log_file=args.http_log,
            dns_log_file=args.dns_log,
            batch_size=max(1, args.batch_size),
            poll_interval=max(0.2, args.poll_interval),
            heartbeat_interval=max(2.0, args.heartbeat_interval),
            from_start=args.from_start,
            once=args.once,
        )
    except KeyboardInterrupt:
        print("\n[*] Zeek forwarder stopped.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
