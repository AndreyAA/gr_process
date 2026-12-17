#!/usr/bin/env python3
"""Local Grafana webhook sink with a small persistent event journal."""
import json
from datetime import datetime
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from simulator import labels as prometheus_labels

EVENTS = Path(os.environ.get("ALERT_EVENTS_FILE", "/data/events.jsonl"))
LOCK = threading.Lock()
ACTIVE = {}
TOTALS = {}
LAST = {}
STARTED = {}


def record_labels(record):
    identity = record.get("labels", {})
    dimensions = {name: record.get(name, "") for name in ("alertname", "guard", "severity")}
    for name in ("agent", "gpu_instance", "alert_instance", "site", "service", "dependency", "quantile", "signal", "panel", "dashboard"):
        if name in identity:
            dimensions[name] = identity[name]
    dimensions.setdefault("dashboard", "guardrails-v1")
    dimensions.setdefault("panel", "17" if "health check" in dimensions["alertname"].lower() else "5")
    if "instance" in identity:
        dimensions["alert_instance"] = identity["instance"]
    return tuple(sorted(dimensions.items()))


def update_state(record):
    key = record_labels(record)
    try:
        start = datetime.fromisoformat(record["startsAt"]).timestamp()
    except (ValueError, KeyError, TypeError):
        start = record["received_at_epoch"]
    TOTALS[key] = TOTALS.get(key, 0) + 1
    # Delayed retries must not close a newer incident or reopen a resolved one.
    if start < STARTED.get(key, 0) or (start == STARTED.get(key) and not ACTIVE[key]):
        return
    STARTED[key] = start
    ACTIVE[key] = record["status"] == "firing"
    LAST[key] = record["received_at_epoch"]


def read_events():
    if not EVENTS.exists():
        return []
    result = []
    for line in EVENTS.read_text().splitlines():
        try:
            record = json.loads(line)
            if isinstance(record, dict) and valid_alert(record, None) and isinstance(record.get("received_at_epoch"), (float, int)):
                result.append(record)
        except json.JSONDecodeError:
            continue
    return result


def valid_alert(alert, default):
    return (isinstance(alert, dict) and alert.get("status", default) in ("firing", "resolved")
            and isinstance(alert.get("labels"), dict) and bool(alert["labels"].get("alertname"))
            and all(isinstance(value, str) for value in alert["labels"].values())
            and all(isinstance(alert.get(field, ""), str) for field in ("guard", "severity", "alertname")))


class Handler(BaseHTTPRequestHandler):
    def send_body(self, code, body, content_type):
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/healthz":
            self.send_body(200, '{"status":"ok"}', "application/json")
        elif self.path == "/events":
            self.send_body(200, json.dumps(read_events(), ensure_ascii=False), "application/json")
        elif self.path == "/metrics":
            lines = ["# TYPE local_alert_events_total counter", "# TYPE local_alert_status gauge", "# TYPE local_alert_last_received_timestamp_seconds gauge"]
            with LOCK:
                for key, count in TOTALS.items():
                    labels = dict(key)
                    active = ACTIVE[key]
                    lines.append(f"local_alert_events_total{prometheus_labels(**labels)} {count}")
                    for status, value in (("firing", active), ("resolved", not active)):
                        series = prometheus_labels(**labels, status=status)
                        lines.append(f"local_alert_status{series} {int(value)}")
                    status = "firing" if active else "resolved"
                    series = prometheus_labels(**labels, status=status)
                    lines.append(f"local_alert_started_timestamp_seconds{series} {STARTED[key]}")
                    lines.append(f"local_alert_last_received_timestamp_seconds{series} {LAST[key]}")
            self.send_body(200, "\n".join(lines) + "\n", "text/plain; version=0.0.4; charset=utf-8")
        else:
            self.send_body(404, "not found\n", "text/plain")

    def do_POST(self):
        if self.path != "/alerts":
            self.send_body(404, "not found\n", "text/plain")
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2097152:
                raise ValueError("invalid body length")
            payload = json.loads(self.rfile.read(size) or b"{}")
        except (ValueError, json.JSONDecodeError):
            self.send_body(400, '{"error":"invalid JSON"}', "application/json")
            return
        if not isinstance(payload, dict) or not isinstance(payload.get("alerts"), list):
            self.send_body(400, '{"error":"expected alerts list"}', "application/json")
            return
        if any(not valid_alert(alert, payload.get("status"))
               for alert in payload["alerts"]):
            self.send_body(400, '{"error":"invalid alert"}', "application/json")
            return
        state = payload.get("status", "unknown")
        received = time.time()
        records = []
        with LOCK:
            for alert in payload.get("alerts", []):
                labels = alert.get("labels", {})
                name, guard, severity = labels.get("alertname", "unknown"), labels.get("guard", ""), labels.get("severity", "unknown")
                records.append({"received_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(received)),
                    "received_at_epoch": received, "status": alert.get("status", state), "alertname": name,
                    "guard": guard, "severity": severity, "startsAt": alert.get("startsAt"),
                    "endsAt": alert.get("endsAt"), "values": alert.get("values"), "labels": labels, "annotations": alert.get("annotations", {})})
            EVENTS.parent.mkdir(parents=True, exist_ok=True)
            with EVENTS.open("a", encoding="utf-8") as f:
                for record in records:
                    f.write(json.dumps(record, ensure_ascii=False) + "\n")
            for record in records:
                update_state(record)
        self.send_body(200, json.dumps({"accepted": len(records)}), "application/json")

    def log_message(self, fmt, *args):
        print(f"{self.address_string()} {fmt % args}", flush=True)


if __name__ == "__main__":
    for existing in read_events():
        update_state(existing)
    print("local Grafana alert receiver on :8081", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()
