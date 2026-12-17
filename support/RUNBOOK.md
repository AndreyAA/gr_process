# RUNBOOK локального стенда Guardrails

Краткая инструкция для запуска стенда и проверки дашбордов, метрик и тестовых оповещений. Все метрики синтетические и предназначены для локальной демонстрации.

## Запуск

Откройте терминал в каталоге `support`:

```bash
docker compose up -d --build --wait
docker compose ps -a
```

Сервис `history` при первом запуске заполняет пустой том Prometheus синтетической историей за последние 24 часа, затем завершается с кодом 0. При повторном запуске существующая история сохраняется.

| Сервис | Адрес | Примечание |
|---|---|---|
| Grafana v1 | http://localhost:3000/d/guardrails-v1/guardrails-v1 | `admin / guardrails` |
| Grafana v2 | http://localhost:3000/d/guardrails-v2/guardrails-v2 | Вкладка по CI |
| Grafana v3 | http://localhost:3000/d/guardrails-v3/guardrails-v3 | Георезерв и модельный прогноз |
| Все события | http://localhost:3000/d/guardrails-events/guardrails-events | Активные и завершённые сигналы |
| Prometheus | http://localhost:9090 | Targets, запросы и правила |
| Управление сценариями | http://localhost:8000/ | Выбор сценария и гардрейла |
| Метрики экспортёра | http://localhost:8000/metrics | Синтетический экспорт |
| Журнал webhook | http://localhost:8081/events | История доставок |

## Проверка готовности

```bash
docker compose ps -a
curl -fsS http://localhost:8000/healthz
curl -fsS http://localhost:8000/scenarios
curl -fsS 'http://localhost:9090/api/v1/targets'
curl -fsS http://localhost:8081/healthz
```

Убедитесь, что `metrics-simulator`, `prometheus`, `alert-receiver` и `grafana` работают. Для targets Prometheus ожидается `health: up` у `guardrail-demo` и `local-alert-receiver`. Сервис `history` должен завершиться успешно.

Чтобы проверить правила Prometheus:

```bash
docker compose exec -T prometheus promtool check config /etc/prometheus/prometheus.yml
docker compose exec -T prometheus promtool test rules /etc/prometheus/observations.test.yml
```

## Проверка сценария

Сценарий применяется к выбранному гардрейлу. Например, включите 5xx для `toxic`, проверьте L1 и детали гардрейла, затем верните нормальный режим:

```bash
curl -fsS -X POST 'http://localhost:8000/scenario/http-5xx?guard=toxic'
curl -fsS http://localhost:8000/scenarios
curl -fsS -X POST http://localhost:8000/scenario/normal
```

Счётчики монотонные и при смене сценария не сбрасываются. Поэтому скользящим окнам нужно время, чтобы отразить смену режима. Для проверки оповещений учитывайте порог выборки, длительность нарушения и интервал вычисления правил. Полный каталог из 28 режимов приведён в [README](README.md#проверка-сценариев).

Полезная последовательность для демонстрации:

1. Включить `ci-block-warning` и открыть события, затем таблицу CI на v2.
2. Выбрать сигнал и перейти к конкретной паре CI × гардрейл.
3. Включить `multiple-warnings` и убедиться, что L1 остаётся компактным, а список событий показывает несколько сигналов.
4. Проверить `gpu-high`, `ready-deficit`, `health-fail` и сценарии георезерва.
5. Вернуть `normal`.

Health check в синтетической модели запускается раз в 15 секунд. Возраст свыше 45 секунд считается устаревшим. Эти интервалы описывают поведение стенда.

## Диагностика

Посмотреть логи контейнеров:

```bash
docker compose logs --tail=100 metrics-simulator prometheus alert-receiver grafana
```

Если Prometheus показывает target как `down`, проверьте логи экспортёра и его endpoint:

```bash
curl -fsS http://localhost:8000/metrics
docker compose logs --tail=100 metrics-simulator prometheus
```

Если алерт не появился, проверьте выбранный сценарий, затем в Prometheus откройте Status → Rules. Процентные алерты требуют минимум 100 наблюдений. Подтверждение нарушения может занимать до 2 минут плюс задержку цикла Grafana Alerting. Тестовый флаг предупреждения CI подтверждается за 30 секунд.

Если webhook-доставка не видна в Grafana, проверьте журнал и логи получателя:

```bash
curl -fsS http://localhost:8081/events
docker compose logs --tail=100 alert-receiver grafana
```

## Остановка и сброс

Остановить стенд с сохранением данных:

```bash
docker compose down
```

Удалить историю Prometheus, конфигурацию Grafana и журнал оповещений вместе с томами:

```bash
docker compose down -v
```

Следующий запуск с `--build` заново создаст историю за 24 часа, если том Prometheus пуст.
