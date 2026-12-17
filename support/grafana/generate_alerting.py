#!/usr/bin/env python3
"""Generate Grafana-managed alert rules and local webhook provisioning JSON."""
import json
from pathlib import Path

OUT = Path(__file__).parent / "provisioning" / "alerting"
OUT.mkdir(parents=True, exist_ok=True)


def prom_query(expr):
    return {"refId": "A", "datasourceUid": "prometheus", "relativeTimeRange": {"from": 1800, "to": 0},
            "model": {"datasource": {"type": "prometheus", "uid": "prometheus"}, "editorMode": "code",
                      "expr": expr, "instant": True, "intervalMs": 1000, "legendFormat": "__auto",
                      "maxDataPoints": 43200, "range": False, "refId": "A"}}


# Only bounded dimensions enter the recording rules. No per-request identifiers.
records = []
rules = []
source = 'up{job="guardrail-demo"} == 1'


def record(name, expression, **labels):
    records.append({"record": "gr:" + name, "expr": expression, "labels": labels})


def signal(key, expression, seconds, title, panel, description, levels=(1, 2), *, guard_source=True, version=1):
    """0 is measured normal, 1 WARNING, 2 CRITICAL. A missing sample breaks both timers."""
    if guard_source:
        expression = f"({expression}) and on () ({source})"
    record("level", expression, signal=key, hold=str(seconds))
    for level in levels:
        severity = "warning" if level == 1 else "critical"
        uid = key + ("-" + severity if len(levels) > 1 else "")
        labels = {"service": "guardrails-demo", "severity": severity, "signal": key,
                  "panel": str(panel), "dashboard": f"guardrails-v{version}"}
        base = f'http://localhost:3000/d/guardrails-v{version}/guardrails-v{version}?viewPanel={panel}'
        url = base + '{{ if $labels.guard }}&var-guard={{ $labels.guard }}{{ end }}'
        if version == 2:
            url += '&var-ci={{ $labels.agent }}'
        # Last confirmed state survives invalid observations and sub-threshold interruptions.
        expr = f'last_over_time(gr:confirmed{{signal="{key}"}}[7d]) == bool {level}'
        rules.append({"uid": uid, "title": title + " " + severity.upper(), "condition": "A",
                      "data": [prom_query(expr)], "noDataState": "KeepLast", "execErrState": "Error",
                      "for": "0s", "isPaused": False, "labels": labels,
                      "annotations": {"summary": title + '{{ if $labels.guard }} · {{ $labels.guard }}{{ end }}{{ if $labels.agent }} · {{ $labels.agent }}{{ end }}',
                                      "description": description, "dashboard_url": url}})


def volume(metric, labels="guard", match="", window="5m", offset=""):
    return f'sum by ({labels}) (increase({metric}{{{match}}}[{window}]{offset}))'


def band(value, warn, crit):
    return f'(({value}) >= bool {warn}) + (({value}) >= bool {crit})'


for code, warn, crit in (("5", 1, 5), ("4", 5, 20)):
    total = volume("guard_requests_total")
    errors = volume("guard_requests_total", match=f'status=~"{code}.."')
    percent = f'100 * ({errors} or 0 * {total}) / {total}'
    signal(f"http-{code}xx", f'({band(percent, warn, crit)}) and ({total} >= 100)', 120,
           f"HTTP {code}xx", 14, f"За 5 минут ≥ {warn}% / ≥ {crit}%, минимум 100 ответов, выдержка 2 минуты.")

calls = volume("upstream_requests_total", "upstream", 'upstream="qwen",status=~"200|500"')
errors = volume("upstream_requests_total", "upstream", 'upstream="qwen",status="500"')
signal("qwen-errors", f'({band(f"100 * ({errors} or 0 * {calls}) / {calls}", 1, 5)}) and ({calls} >= 100)',
       120, "QWEN errors", 19, "HTTP 500 за 5 минут ≥ 1% / ≥ 5%, минимум 100 вызовов, выдержка 2 минуты.")

for name, quantile, warn, crit in (("p50", 0.5, 80, 100), ("p95", 0.95, 160, 200)):
    value = f'1000 * histogram_quantile({quantile}, sum by (le) (rate(proxy_request_duration_seconds_bucket[5m])))'
    signal(f"latency-{name}", f'({band(value, warn, crit)}) and ({value} >= 0)', 120,
           f"GRProxy {name}", 15, f"Полный запрос за 5 минут ≥ {warn} / ≥ {crit} мс, выдержка 2 минуты.")

for key, window, offset in (("current", "5m", ""), ("baseline", "30m", " offset 5m")):
    total = volume("proxy_decisions_total", "guard", 'final_decision=~"ALLOW|BLOCK"', window, offset)
    blocks = volume("proxy_decisions_total", "guard", 'final_decision="BLOCK"', window, offset)
    record("block_" + key, f'100 * ({blocks} or 0 * {total}) / ({total} >= 100)')

ratio = '(gr:block_current / (gr:block_baseline > 0))'
change = f'(({ratio} >= bool 2) + ({ratio} <= bool 0.5) + ({ratio} >= bool 5) + ({ratio} <= bool 0.2))'
history = '(count_over_time(up{job="guardrail-demo"}[35m]) >= 140) and (min_over_time(up{job="guardrail-demo"}[35m]) == 1)'
signal("block-share", f'{change} * (abs(gr:block_current - gr:block_baseline) >= bool 1) and on () ({history})',
       120, "BLOCK share change", 34, "5 минут против предыдущих 30 минут. Изменение в 2 / 5 раз, ≥ 1 п. п., от 100 решений в каждом окне.")

fresh = '(time() - guard_healthcheck_last_run_timestamp_seconds <= 45)'
signal("health-check-failed", f'2 * (guard_healthcheck_success == bool 0) and {fresh}', 30,
       "Guard health check failed", 17, "Проверка завершилась отказом или таймаутом в течение 30 секунд.", (2,))
signal("gpu-over-80", 'guard_gpu_utilization_ratio > bool 0.8', 300,
       "GPU above 80%", 21, "Загрузка отдельного GPU выше 80% в течение 5 минут.", (1,))
signal("ready-replicas-deficit", '(guard_pods_running < bool guard_pods_desired) and (guard_rollout_in_progress == 0)',
       300, "Running replicas below plan", 16, "Факт ниже плана вне раскатки в течение 5 минут.", (1,))
signal("metrics-scrape-missing", '2 * ((max(up{job="guardrail-demo"}) or vector(0)) == bool 0)', 60,
       "Guardrail metrics scrape unavailable", 35, "Нет успешного сбора метрик в течение минуты.", (2,), guard_source=False)
expected = 'guard_info'
available = f'guard_pods_ready and guard_pods_running and guard_pods_desired and guard_healthcheck_success and {fresh}'
signal("guard-data-missing", f'2 * (({expected} unless ({available})) or 0 * {expected})', 60,
       "Guard telemetry missing", 5, "Пропали реплики, результат или свежая отметка health check.", (2,))
signal("gpu-data-missing", '2 * ((guard_gpu_expected unless guard_gpu_utilization_ratio) or 0 * guard_gpu_expected)',
       60, "GPU telemetry missing", 21, "Ожидаемый GPU не отдаёт метрики более минуты.", (2,))

# Explicit demo flag only. No production CI thresholds are assumed.
signal("demo-ci-block", "guard_demo_ci_warning", 30, "DEMO · CI BLOCK", 36,
       "Учебное предупреждение по сценарию роста BLOCK у CI. Пороги рабочего контура не согласованы.", (1,), version=2)

# A 120 s period needs nine observations 15 s apart, including the first one.
# The additional second includes the left endpoint of the PromQL range.
def sustained(selector, seconds):
    series = f'gr:level{selector}[{seconds + 1}s]'
    return (f'(min_over_time({series}) == max_over_time({series})) '
            f'and (count_over_time({series}) == {seconds // 15 + 1})')


confirm = [f'({sustained("", 120)}) == 0']
for duration in (30, 60, 120, 300):
    selector = '{hold="' + str(duration) + '"}'
    confirm.append(f'({sustained(selector, duration)}) > 0')
record("confirmed", " or ".join(confirm))
recording = {"groups": [{"name": "guardrail-observations", "interval": "15s", "rules": records}]}
(Path(__file__).parent.parent / "prometheus" / "observations.yml").write_text(
    json.dumps(recording, ensure_ascii=False, indent=2) + "\n")

payload = {"apiVersion": 1, "groups": [{"orgId": 1, "name": "guardrails-demo", "folder": "Guardrail Alerts", "interval": "30s", "rules": rules}]}
(OUT / "rules.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
(OUT / "contact-points.json").write_text(json.dumps({"apiVersion": 1, "contactPoints": [{"orgId": 1, "name": "Local webhook journal", "receivers": [{"uid": "local-webhook", "type": "webhook", "disableResolveMessage": False, "settings": {"url": "http://alert-receiver:8081/alerts", "httpMethod": "POST", "maxAlerts": "0"}}]}]}, ensure_ascii=False, indent=2) + "\n")
(OUT / "policies.json").write_text(json.dumps({"apiVersion": 1, "policies": [{"orgId": 1, "receiver": "Local webhook journal", "group_by": ["alertname", "guard", "agent", "gpu_instance"], "group_wait": "5s", "group_interval": "15s", "repeat_interval": "1h"}]}, ensure_ascii=False, indent=2) + "\n")
print(f"Generated {len(rules)} Grafana-managed alert rules and local webhook provisioning")
