#!/usr/bin/env python3
"""Synthetic Prometheus exporter for the local guardrail support demo."""
from __future__ import annotations

import json
from urllib.parse import parse_qs
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

GUARDS = [
    "prompt_injection", "toxic", "prompt_leak", "loop", "sdct",
    "authority_control", "hallucinations",
]
GPU_GUARDS = {"prompt_injection", "toxic", "hallucinations"}
CI = ["CI-ALPHA", "CI-BETA", "unknown"]
SCENARIOS = [
    "normal", "health-fail", "health-timeout", "health-stale", "http-4xx", "http-5xx",
    "latency-high", "qwen-fail", "ci-block-warning", "multiple-warnings", "gpu-high",
    "gpu-missing", "pod-deficit", "rollout", "ready-deficit", "ready-zero", "ready-missing",
    "block-zero", "block-high", "metrics-missing", "no-traffic", "low-traffic", "no-decisions",
    "rps-high", "unavailable", "geo-loss", "capacity-unknown", "forecast-missing",
]
DEFAULTS = {"health-fail": "prompt_leak", "no-traffic": "authority_control"}
JUDGE = {"prompt_injection", "hallucinations"}
BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.125, 0.15, 0.175, 0.2, 0.225, 0.25, 0.5, 1, 2.5, 5]
LENGTHS = [100, 200, 500, 800, 1000, 2000, 5000, 10000]
HEALTH_INTERVAL = 15
selected = GUARDS[0]
lock = threading.Lock()
scenario = "normal"
last_tick = time.time()
counters: dict[tuple, float] = {}
health_last = {guard: last_tick - HEALTH_INTERVAL for guard in GUARDS}


def esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def labels(**kwargs: object) -> str:
    return "{" + ",".join(f'{k}="{esc(str(v))}"' for k, v in kwargs.items()) + "}"


def add(name: str, labs: dict[str, object], value: float) -> None:
    key = (name, tuple(sorted((k, str(v)) for k, v in labs.items())))
    counters[key] = counters.get(key, 0.0) + max(0.0, value)


def observe(metric, dimensions, latency, count, bounds=BUCKETS):
    for bound in bounds:
        le = str(bound)
        add(metric + "_bucket", {**dimensions, "le": le}, count if latency <= bound else 0)
    add(metric + "_bucket", {**dimensions, "le": "+Inf"}, count)
    add(metric + "_count", dimensions, count)
    add(metric + "_sum", dimensions, latency * count)


def profile(guard):
    if scenario == "multiple-warnings":
        return {"prompt_leak": "health-fail", "toxic": "health-timeout",
                "hallucinations": "ready-deficit", "prompt_injection": "ci-block-warning",
                "sdct": "http-5xx"}.get(guard, "normal")
    return scenario if guard == selected else "normal"


def health_outcome(mode):
    if mode in ("health-fail", "unavailable"):
        return "failure"
    return "timeout" if mode == "health-timeout" else "success"


def check_health(guard, mode, now):
    if mode == "health-stale":
        return
    checks = int((now - health_last[guard]) / HEALTH_INTERVAL)
    if checks > 0:
        health_last[guard] += checks * HEALTH_INTERVAL
        for outcome in ("success", "failure", "timeout"):
            add("guard_healthcheck_total", {"guard": guard, "outcome": outcome},
                checks if outcome == health_outcome(mode) else 0)


def emit_flow(guard, agent, rate, mode, dt):
    dims = {"guard": guard, "agent": agent}
    count = rate * dt
    bad = count * 0.06 if mode == "http-4xx" else 0
    failed = count * {"http-5xx": 0.035, "unavailable": 1}.get(mode, 0)
    success = count - bad - failed
    for status, value in (("200", success), ("400", bad), ("500", failed)):
        add("guard_requests_total", {"guard": guard, "status": status}, value)
        add("guard_http_responses_total", {**dims, "status": status}, value)
        add("proxy_requests_total", {"status": status}, value)
        add("service_requests_total", {"service": "GRProxy", "status": status}, value)
        add("upstream_requests_total", {"upstream": guard, "status": status}, value)
    add("guard_client_total", {**dims, "client": "unknown"}, count)
    observe("guard_message_length_chars", {"guard": guard}, 450 + GUARDS.index(guard) * 220, count, LENGTHS)
    decisions = 0 if mode == "no-decisions" else success
    fraction = 0.035 if agent == "unknown" else 0.055
    if mode == "ci-block-warning" and agent == "CI-ALPHA":
        fraction = 0.55
    fraction = {"block-high": 0.40, "block-zero": 0}.get(mode, fraction)
    blocked = decisions * fraction
    calls = decisions * 0.06 if guard in JUDGE else 0
    errors = calls * 0.10 if scenario == "qwen-fail" else 0
    confirmed = min(blocked, (calls - errors) * 0.4)
    reversed_count = calls - errors - confirmed
    outcomes = [("ALLOW", "not_called", "ALLOW", decisions - blocked - reversed_count - errors),
                ("BLOCK", "not_called", "BLOCK", blocked - confirmed)]
    if guard in JUDGE:
        outcomes.extend([("BLOCK", "true", "BLOCK", confirmed), ("BLOCK", "false", "ALLOW", reversed_count),
                         ("BLOCK", "error", "BLOCK", errors)])
    for initial, judge, final, amount in outcomes:
        add("proxy_decisions_total", {**dims, "client": "unknown", "prompt_injection_decision": initial,
                                     "judge_result": judge, "final_decision": final}, amount)
    upstream = 0.028 + GUARDS.index(guard) * 0.004
    observe("upstream_request_duration_seconds", {"upstream": guard}, upstream, count)
    direct = upstream + (0.22 if mode == "latency-high" else 0.015)
    for latency, amount in ((direct, count - calls), (direct + 0.48, calls)):
        observe("proxy_request_duration_seconds", {}, latency, amount)
        observe("service_request_duration_seconds", {"service": "GRProxy"}, latency, amount)
        observe("guard_request_duration_seconds", dims, latency, amount)
    return calls, errors


def tick(now=None):
    global last_tick
    now = time.time() if now is None else now
    dt = max(0, now - last_tick)
    last_tick = now
    calls = errors = 0
    for index, guard in enumerate(GUARDS):
        mode = profile(guard)
        check_health(guard, mode, now)
        # 0.4 RPS gives 120 observations in 5 minutes, but only 6.25% of guard traffic.
        for agent, base in zip(CI, (0.4, 4.8, 1.2)):
            rate = base * (1 + index * 0.08)
            if mode == "low-traffic":
                rate = base / 64
            elif mode == "no-traffic":
                rate = 0
            elif mode == "rps-high":
                rate *= 4
            n, e = emit_flow(guard, agent, rate, mode, dt)
            calls += n
            errors += e
    for status, amount in (("200", calls - errors), ("500", errors)):
        add("upstream_requests_total", {"upstream": "qwen", "status": status}, amount)
        add("service_requests_total", {"service": "QWEN", "status": status}, amount)
    observe("upstream_request_duration_seconds", {"upstream": "qwen"}, 0.48, calls)
    observe("service_request_duration_seconds", {"service": "QWEN"}, 0.48, calls)


def metrics_text() -> str:
    with lock:
        tick()
        out = [
            "# Synthetic demo data. Values are not production measurements.",
            "# TYPE guard_client_total counter",
            "# TYPE guard_message_length_chars histogram",
            "# TYPE guard_requests_total counter",
            "# TYPE proxy_requests_total counter",
            "# TYPE proxy_decisions_total counter",
            "# TYPE guard_http_responses_total counter",
            "# TYPE proxy_request_duration_seconds histogram",
            "# TYPE guard_request_duration_seconds histogram",
            "# TYPE guard_healthcheck_success gauge",
            "# TYPE guard_healthcheck_last_run_timestamp_seconds gauge",
            "# TYPE guard_healthcheck_total counter",
            "# TYPE guard_pods_desired gauge",
            "# TYPE guard_pods_running gauge",
            "# TYPE guard_pods_ready gauge",
            "# TYPE guard_gpu_utilization_ratio gauge",
            "# TYPE guard_cpu_utilization_ratio gauge",
            "# TYPE guard_memory_utilization_ratio gauge",
            "# TYPE guard_geo_traffic_rps gauge",
            "# TYPE guard_geo_capacity_rps gauge",
            "# TYPE guard_resource_exhaustion_days gauge",
            "# TYPE service_requests_total counter",
            "# TYPE service_request_duration_seconds histogram",
            "# TYPE service_health gauge",
            "# TYPE upstream_requests_total counter",
            "# TYPE upstream_request_duration_seconds histogram",
            "# TYPE guard_rollout_in_progress gauge",
            "# TYPE guard_demo_scenario_info gauge",
        ]
        for (name, pairs), value in sorted(counters.items()):
            labs = dict(pairs)
            out.append(f"{name}{labels(**labs)} {value:.6f}")
        for guard in GUARDS:
            mode = profile(guard)
            out.append(f'guard_demo_ci_warning{labels(guard=guard,agent="CI-ALPHA")} {int(mode == "ci-block-warning")}')
            out.append(f'guard_info{labels(guard=guard)} 1')
            out.append(f'guard_healthcheck_success{labels(guard=guard)} {int(health_outcome(mode) == "success")}')
            out.append(f'guard_healthcheck_last_run_timestamp_seconds{labels(guard=guard)} {health_last[guard]:.3f}')
            running = {"pod-deficit": 1, "rollout": 1, "unavailable": 0}.get(mode, 2)
            ready = {"ready-deficit": 1, "ready-zero": 0}.get(mode, running)
            if mode != "ready-missing":
                out.append(f'guard_pods_ready{labels(guard=guard)} {ready}')
            out.append(f'guard_rollout_in_progress{labels(guard=guard)} {int(mode == "rollout")}')
            out.append(f'guard_pods_desired{labels(guard=guard)} 2')
            out.append(f'guard_pods_running{labels(guard=guard)} {running}')

            out.append(f'guard_cpu_utilization_ratio{labels(guard=guard)} {0.35 + GUARDS.index(guard) * 0.035:.3f}')
            out.append(f'guard_memory_utilization_ratio{labels(guard=guard)} {0.48 + GUARDS.index(guard) * 0.025:.3f}')
            if guard in GPU_GUARDS:
                for replica in range(1, 3):
                    out.append(f'guard_gpu_expected{labels(guard=guard,gpu_instance=f"gpu-{replica}")} 1')
                    if mode == "gpu-missing" and replica == 2:
                        continue
                    gpu = 0.88 if mode == "gpu-high" and replica == 2 else 0.56 + GUARDS.index(guard) * 0.025
                    out.append(f'guard_gpu_utilization_ratio{labels(guard=guard,gpu_instance=f"gpu-{replica}")} {gpu:.3f}')
            for site, traffic, capacity in (("dc-a", 42 + GUARDS.index(guard) * 3, 100), ("dc-b", 38 + GUARDS.index(guard) * 2, 100)):
                out.append(f'guard_geo_traffic_rps{labels(guard=guard,site=site)} {traffic}')
                if mode == "capacity-unknown" and site == "dc-b":
                    continue
                if mode == "geo-loss" and site == "dc-a":
                    capacity = 0
                out.append(f'guard_geo_capacity_rps{labels(guard=guard,site=site)} {capacity}')
            if mode == "forecast-missing":
                continue
            horizon = 24 if guard == "prompt_injection" else (75 + GUARDS.index(guard) * 12)
            out.append(f'guard_resource_exhaustion_days{labels(guard=guard,resource="gpu" if guard in GPU_GUARDS else "cpu")} {horizon}')
        for service in ("GRProxy", "QWEN"):
            unhealthy = scenario == "qwen-fail" and service == "QWEN"
            out.append(f'service_health{labels(service=service)} {0 if unhealthy else 1}')
        out.append(f'guard_demo_scenario_info{labels(scenario=scenario)} 1')
        return "\n".join(out) + "\n"


class Handler(BaseHTTPRequestHandler):
    def respond(self, code: int, body: str, content_type: str = "text/plain; version=0.0.4; charset=utf-8") -> None:
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/":
            options = "".join(f'<option {"selected" if s == scenario else ""}>{s}</option>' for s in SCENARIOS)
            guards = "".join(f'<option {"selected" if g == selected else ""}>{g}</option>' for g in GUARDS)
            page = f'''<!doctype html><html lang="ru"><meta charset="utf-8"><title>Guardrails demo control</title>
            <style>body{{font:16px sans-serif;background:#101827;color:#e5e7eb;max-width:760px;margin:4rem auto}}button,select{{font:inherit;padding:.7rem;margin:.5rem 0}}code{{color:#7dd3fc}}</style>
            <h1>Сценарий тестовых метрик</h1><p>Все данные на этой странице синтетические.</p>
            <label>Сценарий <select id="scenario">{options}</select></label>
            <label>Гардрейл <select id="guard">{guards}</select></label>
            <p>Qwen, потеря сбора и множественные предупреждения затрагивают общий поток. Для GPU выберите prompt_injection, toxic или hallucinations.</p> <button onclick="setScenario()">Применить</button><p id="status"></p>
            <p><a style="color:#7dd3fc" href="http://localhost:3000/d/guardrails-v1/guardrails-v1">Grafana</a> · <a style="color:#7dd3fc" href="http://localhost:8081/events">Журнал</a> · <a href="/metrics" style="color:#7dd3fc">Экспорт Prometheus</a> · <a href="/scenarios" style="color:#7dd3fc">Список сценариев</a></p>
            <script>async function setScenario(){{let n=document.querySelector('#scenario').value;let r=await fetch('/scenario/'+n+'?guard='+document.querySelector('#guard').value,{{method:'POST'}});document.querySelector('#status').textContent=JSON.stringify(await r.json())}}</script></html>'''
            self.respond(200, page, "text/html; charset=utf-8")
        elif path == "/metrics":
            if scenario == "metrics-missing":
                self.respond(503, "synthetic metrics source unavailable\n")
            else:
                self.respond(200, metrics_text())
        elif path == "/healthz":
            self.respond(200, json.dumps({"status": "ok", "scenario": scenario}), "application/json")
        elif path == "/scenarios":
            self.respond(200, json.dumps({"active": scenario, "guard": selected, "available": SCENARIOS}), "application/json")
        else:
            self.respond(404, "Use /metrics, /healthz, /scenarios or POST /scenario/<name>\n")

    def do_POST(self) -> None:  # noqa: N802
        global scenario, selected
        path = urlparse(self.path).path
        name = path.removeprefix("/scenario/")
        if not path.startswith("/scenario/") or name not in SCENARIOS:
            self.respond(400, json.dumps({"error": "unknown scenario", "available": SCENARIOS}), "application/json")
            return
        guard = parse_qs(urlparse(self.path).query).get("guard", [DEFAULTS.get(name, GUARDS[0])])[0]
        if guard not in GUARDS or (name.startswith("gpu-") and guard not in GPU_GUARDS):
            self.respond(400, '{"error":"invalid guard for scenario"}', "application/json")
            return
        with lock:
            tick()
            previous = {g: profile(g) for g in GUARDS}
            scenario, selected = name, guard
            for g in GUARDS:
                if profile(g) != previous[g] and (health_outcome(profile(g)) != health_outcome(previous[g])
                                                 or previous[g] == "health-stale"):
                    health_last[g] = last_tick - HEALTH_INTERVAL
                    check_health(g, profile(g), last_tick)
        self.respond(200, json.dumps({"active": name, "guard": guard}), "application/json")

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{self.address_string()} {fmt % args}", flush=True)


if __name__ == "__main__":
    port = int(os.environ.get("METRICS_PORT", "8000"))
    print(f"guardrail synthetic exporter on :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
