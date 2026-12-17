"""Populate a new demo volume once, before Prometheus starts."""
from pathlib import Path
import subprocess
import tempfile
import time

import simulator

STEP = 15
BLOCK = 7200
TARGET = Path("/prometheus")


def template():
    # Normal mode is stationary. One interval gives all increments without
    # simulating millions of individual requests or replaying customer data.
    simulator.last_tick = time.time() - STEP
    simulator.health_last = {guard: simulator.last_tick for guard in simulator.GUARDS}
    raw = simulator.metrics_text()
    elapsed = simulator.last_tick - min(simulator.health_last.values()) + STEP
    for line in raw.splitlines():
        if line.startswith("#"):
            continue
        key, value = line.rsplit(" ", 1)
        name, labels = key.split("{", 1)
        key = name + '{job="guardrail-demo",instance="metrics-simulator:8000"' + ("," if labels != "}" else "") + labels
        if name.endswith("_timestamp_seconds"):
            yield key, 0, "timestamp"
        elif name.endswith(("_total", "_bucket", "_count", "_sum")):
            yield key, float(value) * STEP / elapsed, "counter"
        else:
            yield key, value, "gauge"
    yield 'up{job="guardrail-demo",instance="metrics-simulator:8000"}', "1", "gauge"


def seed(target):
    staging = target / ".demo-seed"
    manifest = staging / "publish"
    if manifest.exists():
        publish(target, manifest)
        return
    if any(item.name not in ("lost+found", ".demo-seed") for item in target.iterdir()):
        print("Existing TSDB, keeping its history")
        return
    series = list(template())
    end = int(time.time()) // STEP * STEP
    start = end - 86400
    staging.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=staging) as work:
        source = Path(work) / "samples.om"
        output = Path(work) / "blocks"
        output.mkdir()
        t = start
        while t < end:
            limit = min((t // BLOCK + 1) * BLOCK, end)
            with source.open("w") as stream:
                for timestamp in range(t, limit, STEP):
                    n = 1 + (timestamp - start) // STEP
                    for key, value, kind in series:
                        if kind == "timestamp":
                            sample = timestamp
                        elif kind == "counter":
                            sample = round(value * n, 6)
                        else:
                            sample = value
                        stream.write(f"{key} {sample} {timestamp}\n")
                stream.write("# EOF\n")
            subprocess.run(["/bin/promtool", "tsdb", "create-blocks-from", "openmetrics",
                            "-q", source, output], check=True)
            t = limit
        names = [block.name for block in output.iterdir() if (block / "meta.json").is_file()]
        if not names:
            raise RuntimeError("Promtool produced no history blocks")
        for name in names:
            (output / name).rename(staging / name)
        pending = staging / "pending"
        pending.write_text("\n".join(names))
        pending.rename(manifest)
        publish(target, manifest)
        print(f"Seeded {len(series)} time series for 24 hours")


def publish(target, manifest):
    # A restart during publication can finish the same set of complete blocks.
    for name in manifest.read_text().splitlines():
        if len(name) != 26 or not name.isalnum():
            raise ValueError("Invalid TSDB block name")
        if not (target / name).exists():
            (manifest.parent / name).rename(target / name)
    manifest.unlink()


if __name__ == "__main__":
    seed(TARGET)
