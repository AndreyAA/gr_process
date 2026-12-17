FROM prom/prometheus:v3.13.7 AS tools
FROM python:3.12.16-slim AS base
WORKDIR /app
COPY simulator.py alert_receiver.py /app/
RUN mkdir -p /data && chown 10001:10001 /data
FROM base AS seed
RUN mkdir -p /prometheus && chown 65534:65534 /prometheus
COPY --from=tools /bin/promtool /bin/promtool
COPY history.py /app/
USER 65534:65534
CMD ["python", "/app/history.py"]

FROM base AS runtime
EXPOSE 8000
USER 10001:10001
CMD ["python", "/app/simulator.py"]
