#!/usr/bin/env python3
"""Generate importable/provisioned Grafana dashboards for increments v1-v3."""
import json
from pathlib import Path

ROOT = Path(__file__).parent / "dashboards"
DS = {"type": "prometheus", "uid": "prometheus"}


def target(expr, ref="A", legend="", instant=False, fmt="time_series"):
    return {"datasource": DS, "editorMode": "code", "expr": expr, "format": fmt, "range": not instant,
            "instant": instant, "legendFormat": legend, "refId": ref}


def panel(pid, title, expr, x, y, w=12, h=8, *, kind="timeseries", legend="", instant=False, fmt="time_series", description=""):
    p = {"id": pid, "title": title, "type": kind,
         "datasource": DS, "gridPos": {"h": h, "w": w, "x": x, "y": y},
         "targets": [target(expr, legend=legend, instant=instant, fmt=fmt)],
         "description": description,
         "fieldConfig": {"defaults": {"unit": "short", "color": {"mode": "palette-classic"},
                                        "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}]}}, "overrides": []},
         "options": {}}
    if kind == "timeseries":
        p["options"] = {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}
        p["fieldConfig"]["defaults"].update({"custom": {"drawStyle": "line", "lineInterpolation": "smooth", "lineWidth": 2,
            "fillOpacity": 10, "showPoints": "never", "spanNulls": False}})
    elif kind == "table":
        p["options"] = {"showHeader": True, "cellHeight": "sm", "sortBy": []}
    elif kind == "stat":
        p["options"] = {"colorMode": "value", "graphMode": "area", "justifyMode": "auto", "orientation": "auto", "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}}
    return p


def row(pid, title, y):
    return {"id": pid, "type": "row", "title": title, "collapsed": False, "gridPos": {"h": 1, "w": 24, "x": 0, "y": y}, "panels": []}


def table_columns(p, rename, exclude=None):
    excluded = {"Time": True, **(exclude or {})}
    p["transformations"] = [{"id": "organize", "options": {"excludeByName": excluded, "indexByName": {}, "renameByName": rename}}]
    return p


def table_matrix(p, column_field, row_field, value_field="Value"):
    p["transformations"] = [{"id": "groupingToMatrix", "options": {
        "columnField": column_field, "rowField": row_field, "valueField": value_field,
    }}]
    return p


def share(metric, group, numerator, window, selector=""):
    denominator = selector
    if metric == "proxy_decisions_total":
        denominator = ",".join(filter(None, (selector, 'final_decision=~"ALLOW|BLOCK"')))
    total = f"sum by ({group}) (increase({metric}{{{denominator}}}[{window}]))"
    match = ",".join(filter(None, (selector, numerator)))
    part = f"sum by ({group}) (increase({metric}{{{match}}}[{window}]))"
    return (f"(100 * ({part} or 0 * {total}) / {total}) and ({total} > 0) "
            'and on () (up{job="guardrail-demo"} == 1)')


def window_ratio(metric, group, numerator, column, window):
    ratio = share(metric, group, numerator, window)
    ratio = f'label_replace({ratio}, "object", "$1", "{group}", "(.+)")'
    return f'label_replace({ratio}, "indicator", "{column} {window}", "object", ".*")'


def pod_values(selector=""):
    return " or ".join(
        f'label_replace(guard_pods_{metric}{{{selector}}}, "replica_type", "{label}", "guard", ".*")'
        for metric, label in (("desired", "план"), ("running", "факт"), ("ready", "Ready"))
    )


UP = 'up{job="guardrail-demo"} == 1'
GUARDS = ("prompt_injection", "toxic", "prompt_leak", "loop", "sdct", "authority_control", "hallucinations")
WINDOWS = ("30m", "10m", "5m")
CELL_COLOR = {"type": "color-text"}


def style(p, name, **options):
    p["fieldConfig"]["overrides"].append({
        "matcher": {"id": "byName", "options": name},
        "properties": [{"id": key, "value": value} for key, value in options.items()],
    })


def mapping(values):
    return [{"type": "value", "options": {str(k): {"text": v, "color": color}
                                           for k, (v, color) in values.items()}}]


def thresholds(*steps):
    return {"mode": "absolute", "steps": [{"value": v, "color": c} for v, c in steps]}


def column(expr, name, source="guard"):
    objects = f'label_replace(({expr}) and on () ({UP}), "object", "$1", "{source}", "(.+)")'
    return f'label_replace({objects}, "indicator", "{name}", "object", ".+")'


def matrix(pid, title, columns, y, height, *, services=False, description=""):
    order = ("GRProxy", "QWEN") + GUARDS if services else GUARDS
    # Keep inventory rows even during a failed scrape or a completely idle interval.
    rank = [f'label_replace(vector({i}), "object", "{name}", "__name__", ".*")'
            for i, name in enumerate(order)]
    index = 'label_replace(' + " or ".join(rank) + ', "indicator", "rank", "object", ".+")'
    p = panel(pid, title, " or ".join([index, *columns]), 0, y, 24, height,
              kind="table", instant=True, fmt="table", description=description)
    table_matrix(p, "indicator", "object")
    p["transformations"].extend([
        {"id": "sortBy", "options": {"sort": [{"field": "rank", "desc": False}]}},
        {"id": "organize", "options": {"excludeByName": {"rank": True}}},
    ])
    p["fieldConfig"]["defaults"].update({"color": {"mode": "thresholds"}, "thresholds": thresholds((None, "text")), "decimals": 1, "noValue": "—", "custom": {"minWidth": 63}})
    style(p, "object\\indicator", displayName="Сервис / гардрейл" if services else "Гардрейл",
          **{"custom.width": 157})
    return p


def event_table(pid, version=None, history=False):
    selector = 'status="resolved"' if history else 'status="firing"'
    selector += ',dashboard!=""'
    if version == 1:
        selector += ',agent=""'
    metric = "local_alert_last_received_timestamp_seconds" if history else "local_alert_started_timestamp_seconds"
    expr = f'1000 * {metric}{{{selector}}} and on () (up{{job="local-alert-receiver"}} == 1)'
    if version:
        expr = f'bottomk(1, ({expr}) and (local_alert_status{{severity="critical"}} == 1)) or (bottomk(1, {expr}) unless on () (local_alert_status{{severity="critical",status="firing"}} == 1))'
    if version:
        empty = 'label_replace(vector(0), "alertname", "Нет активных", "__name__", ".*")'
        expr = f'({expr}) or on () ({empty} and on () (up{{job="local-alert-receiver"}} == 1))'
    title = "Последнее восстановление по каждому сигналу" if history else "Активные оповещения"
    if version:
        title = "Приоритетный сигнал · все события ↗"
    p = panel(pid, title, expr, 12 if version else 0, 1 if version else (11 if history else 0),
              12 if version else 24, 3 if version else 11, kind="table", instant=True, fmt="table")
    columns = {"alertname": "Сигнал", "severity": "Уровень", "guard": "Гардрейл", "agent": "CI",
               "gpu_instance": "GPU", "Value": "Закрыт" if history else "Начало"}
    hidden = ["instance", "job", "status", "__name__", "alert_instance", "service", "dependency", "quantile",
              "signal", "hold", "upstream"]
    table_columns(p, columns, {k: True for k in hidden})
    p["fieldConfig"]["defaults"]["custom"] = {"minWidth": 62}
    for key in ("panel", "dashboard"):
        style(p, key, **{"custom.hidden": True})
    style(p, columns["Value"], unit="dateTimeAsIso", **{"custom.width": 170})
    style(p, "Уровень", mappings=mapping({"warning": ("WARN", "orange"), "critical": ("CRIT", "red")}),
          **{"custom.cellOptions": CELL_COLOR, "custom.width": 80})
    route = '/d/${__data.fields.dashboard}/details?${__url_time_range}&viewPanel=${__data.fields.panel}&var-guard=${__data.fields.Гардрейл}&var-ci=${__data.fields.CI}'
    link = "/d/guardrails-events/guardrails-events?${__url_time_range}" if version else route
    if version:
        style(p, "Гардрейл", **{"custom.width": 146})
        style(p, "Начало", unit="dateTimeAsLocal", mappings=mapping({0: ("—", "text")}), **{"custom.width": 155})
    style(p, "Сигнал", links=[{"title": "События" if version else "Открыть показатель", "url": link}],
          **{"custom.width": 165 if version else 340})
    p["options"]["sortBy"] = [{"displayName": "Закрыт" if history else "Уровень", "desc": history}]
    return p


def overview(version):
    p = [row(1, "L1 · Обзор дежурного", 0)]
    selector = ',agent=""' if version == 1 else ''
    for i, severity in enumerate(("critical", "warning")):
        expr = f'(sum(local_alert_status{{status="firing",severity="{severity}"{selector}}}) or vector(0)) and on () (up{{job="local-alert-receiver"}} == 1)'
        stat = panel(2 + i, severity.upper(), expr, 3*i, 1, 3, 3, kind="stat", instant=True)
        stat["fieldConfig"]["defaults"].update(color={"mode": "thresholds"},
            thresholds=thresholds((None, "green"), (1, "orange" if i else "red")),
            links=[{"title": "Все события", "url": "/d/guardrails-events/guardrails-events?${__url_time_range}"}])
        p.append(stat)
    fresh = 'time() - guard_healthcheck_last_run_timestamp_seconds'
    health = f'guard_healthcheck_success and ({fresh} <= 45)'
    p.append(panel(32, "OK / 7", f'sum({health})', 6, 1, 3, 3, kind="stat", instant=True))
    p[-1]["fieldConfig"]["defaults"].update(color={"mode": "thresholds"},
        thresholds=thresholds((None, "red"), (7, "green")))
    p.append(panel(35, "Сбор", '(time() - timestamp(up{job="guardrail-demo"})) and (up{job="guardrail-demo"} == 1)', 9, 1, 3, 3,
                   kind="stat", instant=True))
    p[-1]["fieldConfig"]["defaults"].update(unit="s", noValue="NO DATA")
    p.append(event_table(4, version))
    items = [column("service_health", "Health", "service"),
             column(f'({health}) or (0 * ({fresh} > 45) - 1)', "Health"),
             column(fresh, "Возраст"),
             column('sum by (service) (rate(service_requests_total[5m]))', "RPS", "service"),
             column('sum by (guard) (rate(guard_requests_total[5m]))', "RPS")]
    for name, q in (("p50", 0.50), ("p95", 0.95)):
        for service, buckets in (("GRProxy", "proxy_request_duration_seconds_bucket"),
                                 ("QWEN", 'upstream_request_duration_seconds_bucket{upstream="qwen"}')):
            quantile = f'1000 * histogram_quantile({q}, sum by (le) (rate({buckets}[5m])))'
            items.append(column(f'label_replace({quantile}, "service", "{service}", "__name__", ".*")', name, "service"))
        items.append(column(f'1000 * histogram_quantile({q}, sum by (upstream,le) (rate(upstream_request_duration_seconds_bucket{{upstream!="qwen"}}[5m])))', name, "upstream"))
    for name, metric in (("Факт", "running"), ("План", "desired"), ("Ready", "ready")):
        items.append(column(f'guard_pods_{metric} or (0 * guard_info - 1)', name))
    gpu = ('(max by (guard) (guard_gpu_utilization_ratio) unless on (guard) '
           '(guard_gpu_expected unless guard_gpu_utilization_ratio)) or on (guard) '
           '(0 * max by (guard) (guard_gpu_expected) - 1) or on (guard) (0 * guard_info - 2)')
    items.append(column(gpu, "GPU max"))
    if version >= 2:
        items.append(column('sum by (guard) (local_alert_status{status="firing",agent!=""})', "CI ⚠"))
    technical = matrix(5, "Техническое состояние · полный запрос GRProxy и отдельные вызовы Qwen и гардрейлов",
                       items, 4, 11, services=True, description="Health показывает доступность. Результат старше 45 с помечается STALE. Возраст в секундах. Перцентили за 5 минут оценены по гистограммам.")
    style(technical, "Health", mappings=mapping({0: ("FAIL", "red"), 1: ("OK", "green"), -1: ("STALE", "orange")}),
          **{"custom.cellOptions": CELL_COLOR})
    for key in ("Ready", "План", "Факт", "GPU max"):
        values = {-1: ("NO DATA", "red"), -2: ("N/A", "text")}
        if key in ("Ready", "Факт"):
            values[0] = ("0", "red")
        style(technical, key, unit="percentunit" if key == "GPU max" else "short", decimals=0,
              thresholds=thresholds((None, "text"), (0.80000001, "orange")) if key == "GPU max" else thresholds((None, "text")),
              mappings=mapping(values), **{"custom.cellOptions": CELL_COLOR})
    for key in ("p50", "p95"):
        style(technical, key, unit="ms", decimals=0)
    if version >= 2:
        style(technical, "CI ⚠", mappings=mapping({1: ("WARN", "orange")}), **{"custom.cellOptions": CELL_COLOR})
    style(technical, "Возраст", unit="s", decimals=0)
    style(technical, "RPS", decimals=2, mappings=mapping({0: ("NO TRAFFIC", "orange")}))
    if version >= 2:
        style(technical, "CI ⚠", links=[{"title": "События по CI", "url": "/d/guardrails-events/guardrails-events?${__url_time_range}"}])
    p.append(technical)
    indicators = []
    for cls in ("5xx", "4xx"):
        for window in WINDOWS:
            for metric, group in (("service_requests_total", "service"), ("guard_requests_total", "guard")):
                indicators.append(window_ratio(metric, group, f'status=~"{cls[0]}.."', cls, window))
    for window in WINDOWS:
        indicators.append(window_ratio("proxy_decisions_total", "guard", 'final_decision="BLOCK"', "BLOCK", window))
        indicators.append(column("0 * service_health - 1", f"BLOCK {window}", "service"))
    ratios = matrix(9, "HTTP и итоговый BLOCK · 30 / 10 / 5 минут", indicators, 15, 11, services=True,
                    description="— нет знаменателя или данных. N/A показатель неприменим. Охват истории показан ниже.")
    ratios["fieldConfig"]["defaults"].update(unit="percent", decimals=2, mappings=mapping({-1: ("N/A", "text")}))
    for key, warn, crit in (("4xx 5m", 5, 20), ("5xx 5m", 1, 5)):
        style(ratios, key, thresholds=thresholds((None, "text"), (warn, "orange"), (crit, "red")),
              color={"mode": "thresholds"}, **{"custom.cellOptions": CELL_COLOR})
    for table in (ratios, technical):
        table["fieldConfig"]["overrides"][0]["properties"].append({
            "id": "links", "value": [{"title": "Детали · HTTP", "url": f"/d/guardrails-v{version}/details?" +
                "${__url_time_range}&var-object=${__value.raw}&viewPanel=49"}]})
    p.append(ratios)
    p.append(panel(46, "Поток · последние 5 минут",
                   'label_replace(sum by (guard) (increase(guard_requests_total[5m])), "category", "Ответы", "guard", ".+") and on () (up{job="guardrail-demo"} == 1)',
                   0, 44, 24, 3, kind="stat", instant=True, legend="{{guard}}"))
    p[-1]["fieldConfig"]["defaults"].update(unit="none", decimals=0, mappings=[
        *mapping({0: ("NO TRAFFIC", "blue")}),
        {"type": "range", "options": {"from": 0.000001, "to": 99.999999, "result": {"text": "LOW TRAFFIC", "color": "orange"}}}
    ], color={"mode": "thresholds"}, thresholds=thresholds((None, "text")))
    p.append(panel(33, "Успешные сборы за окно · доступно минут", "sum_over_time(up{job=\"guardrail-demo\"}[30m])/4",
                   0, 27, 8, 7, kind="stat", instant=True, legend="из 30"))
    for w, ref in ((10, "B"), (5, "C")):
        p[-1]["targets"].append(target(f'sum_over_time(up{{job="guardrail-demo"}}[{w}m])/4', ref, f"из {w}", True))
    p.append(panel(7, "RPS по гардрейлам", 'sum by (guard) (rate(guard_requests_total[5m]))', 8, 27, 8, 7, legend="{{guard}}"))
    p.append(panel(8, "GPU · по инстансу", 'guard_gpu_utilization_ratio', 16, 27, 8, 7, legend="{{guard}} / {{gpu_instance}}"))
    p[-1]["fieldConfig"]["defaults"]["unit"] = "percentunit"
    counts = []
    for window in WINDOWS:
        for metric, name in (("guard_requests_total", "HTTP"), ("proxy_decisions_total", "Реш.")):
            counts.append(column(f'sum by (guard) (increase({metric}[{window}]))', f"{name} {window}"))
    p.append(matrix(6, "Выборка · ответы и итоговые решения", counts, 34, 10))
    p[-1]["fieldConfig"]["defaults"].update(decimals=0, unit="none")
    for name, empty in (("HTTP 5m", "NO TRAFFIC"), ("Реш. 5m", "Нет решений")):
        style(p[-1], name, mappings=mapping({0: (empty, "orange")}), color={"mode": "thresholds"},
              thresholds=thresholds((None, "orange"), (100, "text")), **{"custom.cellOptions": CELL_COLOR})
    return p


def base_panels(version):
    p = overview(version)
    p.append(row(11, "L2 · Детали выбранного гардрейла", 47))
    p.append(panel(12, "HTTP-ответы по статусу", 'sum by (status) (rate(guard_requests_total{guard=~"$guard"}[5m]))', 0, 48, 12, 8, legend="HTTP {{status}}"))
    p.append(panel(13, "Итоговые решения · запросов/с", 'sum by (final_decision) (rate(proxy_decisions_total{guard=~"$guard"}[5m]))', 12, 48, 12, 8, legend="{{final_decision}}"))
    guard_selector = 'guard=~"$guard"'
    p.append(panel(14, "Доля HTTP 4xx и 5xx · гардрейл",
                   share("guard_requests_total", "guard", 'status=~"4.."', "5m", guard_selector),
                   0, 56, 12, 8, legend="{{guard}} · 4xx"))
    p[-1]["targets"].append(target(
        share("guard_requests_total", "guard", 'status=~"5.."', "5m", guard_selector), "B", "{{guard}} · 5xx"))
    p[-1]["fieldConfig"]["defaults"]["unit"] = "percent"
    p.append(panel(15, "Полное время запроса GRProxy · p50 / p95", '1000 * histogram_quantile(0.50, sum by (le) (rate(proxy_request_duration_seconds_bucket[5m])))', 12, 56, 12, 8, legend="p50"))
    p[-1]["targets"].append(target('1000 * histogram_quantile(0.95, sum by (le) (rate(proxy_request_duration_seconds_bucket[5m])))', "B", "p95"))
    p[-1]["fieldConfig"]["defaults"]["unit"] = "ms"
    p.append(panel(16, "Реплики · факт / план / Ready", pod_values('guard=~"$guard"'), 0, 64, 12, 8, kind="table", instant=True, fmt="table"))
    table_matrix(p[-1], "replica_type", "guard")
    p.append(panel(17, "Проверки здоровья · история исходов", 'sum by (outcome) (rate(guard_healthcheck_total{guard=~"$guard"}[5m]))', 12, 64, 12, 8, legend="{{outcome}}"))
    p.append(panel(34, "BLOCK · текущие 5 минут и база 30 минут до окна",
                   'gr:block_current{guard=~"$guard"}', 0, 72, 12, 8, legend="{{guard}} · 5 минут"))
    p[-1]["targets"].append(target('gr:block_baseline{guard=~"$guard"}', "B", "{{guard}} · база"))
    p[-1]["fieldConfig"]["defaults"]["unit"] = "percent"
    p.append(panel(37, "Вызов гардрейла · p50 / p95 / p99", "", 12, 72, 12, 8))
    p[-1]["targets"] = [target(f'1000 * histogram_quantile({q/100}, sum by (le,upstream) (rate(upstream_request_duration_seconds_bucket{{upstream=~"$guard",upstream!="qwen"}}[5m])))',
                               ref, "{{upstream}} · p" + str(q)) for ref, q in zip("ABC", (50, 95, 99))]
    p[-1]["fieldConfig"]["defaults"]["unit"] = "ms"
    p.append(row(18, "L3 · Диагностика причины", 80))
    p.append(panel(19, "Ошибки общей зависимости QWEN", 'sum by (upstream, status) (rate(upstream_requests_total{upstream="qwen",status=~"4..|5..|canceled"}[5m]))', 0, 81, 12, 8, legend="{{upstream}} · {{status}}"))
    p.append(panel(20, "Загрузка CPU / RAM", 'guard_cpu_utilization_ratio{guard=~"$guard"}', 12, 81, 6, 8, legend="{{guard}} CPU"))
    p[-1]["targets"].append(target('guard_memory_utilization_ratio{guard=~"$guard"}', "B", "{{guard}} RAM"))
    p.append(panel(21, "GPU · инстансы гардрейла", 'guard_gpu_utilization_ratio{guard=~"$guard"}', 18, 81, 6, 8, legend="{{guard}} / {{gpu_instance}}"))
    for item in p[-2:]:
        item["fieldConfig"]["defaults"]["unit"] = "percentunit"
    p.append(panel(38, "Judge · исход и итоговое решение", 'sum by (guard,judge_result,final_decision) (increase(proxy_decisions_total{guard=~"$guard",judge_result=~"true|false|error"}[5m]))',
                   0, 89, 12, 8, legend="{{guard}} · {{judge_result}} → {{final_decision}}"))
    p.append(panel(39, "Qwen · общая задержка, мс", "", 12, 89, 12, 8))
    p[-1]["targets"] = [target(f'1000 * histogram_quantile({q/100}, sum by (le) (rate(upstream_request_duration_seconds_bucket{{upstream="qwen"}}[5m])))',
                               ref, f"p{q}") for ref, q in zip("ABC", (50, 95, 99))]
    p[-1]["fieldConfig"]["defaults"]["unit"] = "ms"
    p.append(panel(40, "GPU · средняя и максимальная загрузка", 'avg by (guard) (guard_gpu_utilization_ratio{guard=~"$guard"})',
                   0, 97, 12, 8, legend="{{guard}} · средняя"))
    p[-1]["targets"].append(target('max by (guard) (guard_gpu_utilization_ratio{guard=~"$guard"})', "B", "{{guard}} · максимум"))
    p[-1]["fieldConfig"]["defaults"]["unit"] = "percentunit"
    p.append(panel(41, "Реплики · динамика", "", 12, 97, 12, 8))
    p[-1]["targets"] = [target(f'guard_pods_{metric}{{guard=~"$guard"}}', ref, "{{guard}} " + metric)
                        for ref, metric in zip("ABC", ("running", "desired", "ready"))]
    p.append(panel(47, "Динамика исходных решений · все CI",
                   'sum by (guard,prompt_injection_decision) (rate(proxy_decisions_total{guard=~"$guard"}[5m]))',
                   0, 105, 12, 8, legend="{{guard}} · {{prompt_injection_decision}}"))
    p.append(panel(48, "Доля решений с вызовом Judge · все CI",
                   share("proxy_decisions_total", "guard", 'judge_result=~"true|false|error"', "5m", guard_selector),
                   12, 105, 12, 8, legend="{{guard}}"))
    p[-1]["fieldConfig"]["defaults"]["unit"] = "percent"
    return sorted(p, key=lambda x: (x["gridPos"]["y"], x["gridPos"]["x"]))


def variable(name, label, query, multi=False, include_all=False):
    return {"name": name, "label": label, "type": "query", "datasource": DS, "definition": query,
            "query": {"query": query, "refId": "PrometheusVariableQueryEditor-VariableQuery"},
            "refresh": 2, "sort": 1, "multi": multi, "includeAll": include_all,
            "current": {"selected": False, "text": "All" if include_all else "", "value": "$__all" if include_all else ""}, "hide": 0}


def make_dashboard(version):
    panels = base_panels(version)
    variables = [variable("guard", "Гардрейл", "label_values(guard_requests_total, guard)", True, True)]
    variables.append({"name": "object", "type": "custom", "hide": 2, "query": ",".join(("GRProxy", "QWEN") + GUARDS),
                      "current": {"text": "GRProxy", "value": "GRProxy"}})
    panels.append(panel(49, "HTTP · $object · ответы в секунду",
                        'sum by (status) (rate(guard_requests_total{guard="$object"}[5m])) or sum by (status) (rate(service_requests_total{service="$object"}[5m]))',
                        0, 113, 24, 8, legend="HTTP {{status}}"))
    if version >= 2:
        variables.append(variable("ci", "CI", 'label_values(proxy_decisions_total, agent)', False, False))
        variables[-1]["current"] = {"selected": True, "text": "CI-ALPHA", "value": "CI-ALPHA"}
        y = 121
        panels.append(row(22, "По CI · появляется в v2", y))
        ci_selector = 'agent="$ci"'
        pair_selector = ci_selector + ',guard=~"$guard"'
        columns = [column('sum by (guard) (rate(guard_client_total{agent="$ci"}[5m]))', "RPS"),
                   column('sum by (guard) (local_alert_status{status="firing",agent="$ci"})', "Сигнал")]
        for window in WINDOWS:
            columns.append(column(share("proxy_decisions_total", "guard", 'final_decision="BLOCK"', window, ci_selector), "Доля " + window))
            for match, name in (('final_decision="BLOCK"', "Блок"), ('final_decision=~"ALLOW|BLOCK"', "Всего")):
                columns.append(column(f'sum by (guard) (increase(proxy_decisions_total{{{ci_selector},{match}}}[{window}]))', name + " " + window))
        ci_table = matrix(36, "По CI · $ci · все гардрейлы", columns, y+1, 10)
        ci_table["fieldConfig"]["defaults"].update(decimals=0, unit="none")
        for window in WINDOWS:
            style(ci_table, "Доля " + window, unit="percent", decimals=2)
        style(ci_table, "RPS", decimals=2)
        style(ci_table, "Сигнал", mappings=mapping({1: ("WARN", "orange"), 0: ("—", "text")}),
              **{"custom.cellOptions": CELL_COLOR})
        ci_table["fieldConfig"]["overrides"][0]["properties"].append({"id": "links", "value": [{
            "title": "Диагностика пары", "url": f"/d/guardrails-v{version}/details?viewPanel=28&" +
                "${__url_time_range}&var-ci=${ci:percentencode}&var-guard=${__value.raw}"}]})
        panels.append(ci_table)
        y += 10
        ci_block = share("proxy_decisions_total", "guard", 'final_decision="BLOCK"', "5m", ci_selector)
        panels.append(panel(23, "Доля BLOCK · выбранный CI по всем гардрейлам", ci_block,
                            0, y+1, 12, 8, legend="{{guard}}"))
        panels[-1]["fieldConfig"]["defaults"]["unit"] = "percent"
        panels.append(panel(24, "Трафик выбранного CI по гардрейлам", 'sum by (guard) (rate(guard_client_total{agent="$ci"}[5m]))', 12, y+1, 12, 8, legend="{{guard}}"))
        panels.append(panel(25, "HTTP 4xx / 5xx по CI · синтетический разрез",
                            share("guard_http_responses_total", "guard", 'status=~"4.."', "5m", pair_selector),
                            0, y+9, 12, 8, legend="{{guard}} · 4xx"))
        panels[-1]["targets"].append(target(
            share("guard_http_responses_total", "guard", 'status=~"5.."', "5m", pair_selector), "B", "{{guard}} · 5xx"))
        panels[-1]["fieldConfig"]["defaults"]["unit"] = "percent"
        panels.append(panel(26, "Latency по паре CI × гардрейл · синтетическая", '1000 * histogram_quantile(0.95, sum by (le,guard) (rate(guard_request_duration_seconds_bucket{agent="$ci",guard=~"$guard"}[5m])))', 12, y+9, 12, 8, legend="{{guard}} p95", description="В снимке GRProxy полная latency по CI отсутствует; здесь она синтетическая."))
        panels[-1]["fieldConfig"]["defaults"]["unit"] = "ms"
        panels.append(panel(27, "Детализация выбранной пары · счётчики за 5 минут", 'sum by (guard, final_decision) (increase(proxy_decisions_total{agent="$ci",guard=~"$guard"}[5m]))', 0, y+17, 12, 8, kind="table", instant=True, fmt="table"))
        panels.append(panel(28, "Доля BLOCK · динамика выбранной пары",
                            share("proxy_decisions_total", "guard", 'final_decision="BLOCK"', "5m", pair_selector),
                            12, y+17, 12, 8, legend="{{guard}}"))
        panels[-1]["fieldConfig"]["defaults"]["unit"] = "percent"
        panels.append(panel(42, "Длина сообщений · символы, все CI", "", 0, y+25, 12, 8))
        panels[-1]["targets"] = [target(f'histogram_quantile({q/100}, sum by (le,guard) (rate(guard_message_length_chars_bucket{{guard=~"$guard"}}[5m])))',
                                       ref, "{{guard}} · p" + str(q)) for ref, q in zip("AB", (50, 95))]
        panels.append(panel(43, "RPS на Ready-под · все CI",
                            'sum by (guard) (rate(guard_requests_total{guard=~"$guard"}[5m])) / on (guard) (guard_pods_ready > 0)',
                            12, y+25, 12, 8, legend="{{guard}}"))
    if version >= 3:
        y = 166
        panels.append(row(29, "v3 · Георезерв и прогноз ресурсов", y))
        panels.append(panel(30, "Трафик и проверенная мощность по площадкам", 'guard_geo_traffic_rps{guard=~"$guard"}', 0, y+1, 12, 8, legend="{{guard}} / {{site}}"))
        panels[-1]["targets"].append(target('guard_geo_capacity_rps{guard=~"$guard"}', "B", "{{guard}} · мощность {{site}}"))
        panels.append(panel(31, "Оценка дней до предела · модельные данные", 'guard_resource_exhaustion_days{guard=~"$guard"}', 12, y+1, 12, 8, legend="{{guard}} · {{resource}}", description="Синтетическая оценка для демонстрации; не является прогнозом production."))
        load = 'sum by (guard) (guard_geo_traffic_rps{guard=~"$guard"})'
        capacity = 'guard_geo_capacity_rps{guard=~"$guard"}'
        reserve = f'100 * ({capacity} - on (guard) group_left() {load}) / ({capacity} > 0)'
        zero = f'(({capacity} == 0) and on (guard) ({load} > 0)) - 101'
        missing = f'(guard_geo_traffic_rps{{guard=~"$guard"}} unless {capacity}) * 0 - 102'
        panels.append(panel(44, "Запас после переключения · принимающий ЦОД, модель",
                            f'({reserve}) or ({zero}) or ({missing})', 0, y+9, 12, 14,
                            kind="table", instant=True, fmt="table"))
        table_columns(panels[-1], {"guard": "Гардрейл", "site": "Принимает", "Value": "Запас"}, {"job": True, "instance": True})
        style(panels[-1], "Запас", unit="percent", color={"mode": "thresholds"},
              thresholds=thresholds((None, "red"), (0, "orange"), (20, "green")),
              mappings=mapping({-101: ("Нет мощности", "red"), -102: ("NO DATA", "orange")}),
              **{"custom.cellOptions": CELL_COLOR})
        panels.append(panel(45, "Прогноз · модельный горизонт 90 дней",
                            'guard_resource_exhaustion_days{guard=~"$guard"} or on (guard) (guard_info{guard=~"$guard"} * 0 - 1)',
                            12, y+9, 12, 14, kind="table", instant=True, fmt="table"))
        table_columns(panels[-1], {"guard": "Гардрейл", "resource": "Ресурс", "Value": "Дней"}, {"job": True, "instance": True, "__name__": True})
        style(panels[-1], "Дней", thresholds=thresholds((None, "red"), (31, "orange"), (91, "green")),
              mappings=mapping({-1: ("Нет оценки", "orange")}), color={"mode": "thresholds"}, **{"custom.cellOptions": CELL_COLOR})
        panels.append(panel(50, "Георезерв · критический запас после переключения",
                            f'count(({reserve} < 0) or ({zero})) or ((vector(0) and on () ({UP})) unless on () ({missing}))',
                            0, y+23, 12, 4, kind="stat", instant=True,
                            description="Количество направлений с дефицитом. Отсутствие мощности и отсутствие телеметрии различаются в таблице."))
        panels[-1]["fieldConfig"]["defaults"].update(noValue="Нет данных", color={"mode": "thresholds"},
            thresholds=thresholds((None, "green"), (1, "red")))
    title = f"Guardrails · {version_label(version)}"
    uid = f"guardrails-v{version}"
    return {"annotations": {"list": [{"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"}, "enable": True, "hide": True, "iconColor": "rgba(0, 211, 255, 1)", "name": "Annotations & Alerts", "type": "dashboard"}]},
            "editable": True, "graphTooltip": 1, "id": None, "links": dashboard_links(), "liveNow": False,
            "panels": panels, "refresh": "15s", "schemaVersion": 39, "style": "dark", "tags": ["guardrails", f"v{version}", "synthetic-data"],
            "templating": {"list": variables}, "time": {"from": "now-1h", "to": "now"}, "timepicker": {},
            "timezone": "browser", "title": title, "uid": uid, "version": 1,
            "weekStart": ""}


def make_events_dashboard():
    panels = [event_table(1), event_table(2, history=True),
              {"id": 3, "title": "История доставки", "type": "text",
               "gridPos": {"h": 4, "w": 24, "x": 0, "y": 22},
               "options": {"mode": "markdown", "content": "[Все уведомления, включая повторные срабатывания и восстановления](http://localhost:8081/events)"}}]
    return {"annotations": {"list": []}, "editable": True, "graphTooltip": 0, "id": None, "links": dashboard_links(), "panels": panels,
            "refresh": "15s", "schemaVersion": 39, "style": "dark", "tags": ["guardrails", "events"], "templating": {"list": []},
            "time": {"from": "now-1h", "to": "now"}, "timezone": "browser", "title": "Guardrails · Все события", "uid": "guardrails-events", "version": 1}


def make_comparison_dashboard():
    content = """## Инкременты мониторинга гардрейлов

| Функция | v1 · MUST | v2 · CI | v3 · георезерв и ресурсы |
|---|---|---|---|
| L1 / L2 / L3 | Да | Да | Да |
| Health check, факт / план / Ready | Да | Да | Да |
| HTTP 4xx/5xx и итоговые BLOCK, окна 30/10/5 минут | Да | Да | Да |
| Анализ по CI | — | Да | Да |
| GPU / CPU / RAM | GPU для применимых гардрейлов | Детализация инфраструктуры | В составе прогноза |
| Active-Active, площадки | Один ЦОД | Один ЦОД | Модель двух площадок |
| Прогноз срока до предела | — | — | Модельные значения |

Все значения генератора синтетические. В рабочем GRProxy ещё требуется подтвердить экспорт health check, HTTP-статусов CI и latency по паре CI × гардрейл. Георезерв и прогноз пока демонстрационные."""
    return {"annotations": {"list": []}, "editable": True, "graphTooltip": 0, "id": None, "links": dashboard_links(),
            "panels": [{"id": 1, "title": "Сравнение инкрементов", "type": "text", "gridPos": {"h": 18, "w": 24, "x": 0, "y": 0}, "options": {"mode": "markdown", "content": content}}],
            "refresh": "15s", "schemaVersion": 39, "style": "dark", "tags": ["guardrails", "increments"], "templating": {"list": []},
            "time": {"from": "now-1h", "to": "now"}, "timezone": "browser", "title": "Guardrails · Сравнение v1/v2/v3", "uid": "guardrails-increments", "version": 1}


def dashboard_links():
    items = [("v1", "/d/guardrails-v1/guardrails-v1"), ("v2", "/d/guardrails-v2/guardrails-v2"),
             ("v3", "/d/guardrails-v3/guardrails-v3"), ("Все события", "/d/guardrails-events/guardrails-events"),
             ("Сравнение v1/v2/v3", "/d/guardrails-increments/guardrails-increments")]
    return [{"asDropdown": False, "icon": "external link", "includeVars": label in ("v2", "v3"), "keepTime": True, "tags": [],
             "targetBlank": False, "title": label, "type": "link", "url": path} for label, path in items]


def version_label(version):
    return {1: "v1 · health check", 2: "v2 · мониторинг по CI", 3: "v3 · георезерв и ресурсы"}[version]


ROOT.mkdir(parents=True, exist_ok=True)
for v in (1, 2, 3):
    (ROOT / f"guardrails-v{v}.json").write_text(json.dumps(make_dashboard(v), ensure_ascii=False, indent=2) + "\n")
(ROOT / "guardrails-events.json").write_text(json.dumps(make_events_dashboard(), ensure_ascii=False, indent=2) + "\n")
(ROOT / "guardrails-increments.json").write_text(json.dumps(make_comparison_dashboard(), ensure_ascii=False, indent=2) + "\n")
print(f"Generated v1-v3, events and comparison Grafana dashboards in {ROOT}")
