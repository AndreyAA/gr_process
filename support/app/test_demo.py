"""Offline regression checks for the demo exporter and Grafana webhook."""
import unittest
from collections import defaultdict

import alert_receiver as receiver
import simulator as sim


class ExporterTests(unittest.TestCase):
    def setUp(self):
        sim.counters.clear()
        sim.scenario = "normal"
        sim.selected = "prompt_injection"

    def test_scenario_accounting(self):
        for mode in sim.SCENARIOS:
            for selected in sim.GUARDS:
                if mode.startswith("gpu-") and selected not in sim.GPU_GUARDS:
                    continue
                with self.subTest(mode=mode, guard=selected):
                    sim.counters.clear()
                    sim.scenario, sim.selected = mode, selected
                    sim.tick(sim.last_tick + 300)
                    self.check_flows()

    def check_flows(self):
        by_metric = defaultdict(list)
        for (name, labels), value in sim.counters.items():
            by_metric[name].append((dict(labels), value))

        def total(name, **filters):
            return sum(value for labels, value in by_metric[name] if filters.items() <= labels.items())

        for guard in sim.GUARDS:
            requests = total("guard_requests_total", guard=guard)
            for name in ("guard_client_total", "guard_http_responses_total", "guard_request_duration_seconds_count"):
                self.assertAlmostEqual(requests, total(name, guard=guard))
            self.assertAlmostEqual(requests, total("guard_request_duration_seconds_bucket", guard=guard, le="+Inf"))
            decisions = total("proxy_decisions_total", guard=guard)
            expected = 0 if sim.profile(guard) == "no-decisions" else total("guard_requests_total", guard=guard, status="200")
            self.assertAlmostEqual(decisions, expected)
            if sim.profile(guard) == "ci-block-warning":
                agent = total("proxy_decisions_total", guard=guard, agent="CI-ALPHA")
                self.assertGreaterEqual(agent, 100)
                blocked = total("proxy_decisions_total", guard=guard, agent="CI-ALPHA", final_decision="BLOCK")
                self.assertAlmostEqual(blocked / agent, 0.55)
                self.assertLess(total("proxy_decisions_total", guard=guard, final_decision="BLOCK") / decisions, 0.10)
        judged = sum(total("proxy_decisions_total", judge_result=x) for x in ("true", "false", "error"))
        self.assertAlmostEqual(total("upstream_requests_total", upstream="qwen"), judged)
        self.assertAlmostEqual(total("proxy_request_duration_seconds_count"), total("proxy_requests_total"))
        self.assertGreaterEqual(total("proxy_request_duration_seconds_sum"), total("upstream_request_duration_seconds_sum"))

    def test_latency_boundary(self):
        for latency in (0.199, 0.200, 0.201):
            sim.observe("duration", {}, latency, 1)
        self.assertEqual(sim.counters["duration_bucket", (("le", "0.2"),)], 2)


class ReceiverTests(unittest.TestCase):
    def test_retry_cannot_reopen_or_close_newer_incident(self):
        for store in (receiver.STARTED, receiver.ACTIVE, receiver.TOTALS, receiver.LAST):
            store.clear()

        def deliver(status, start, agent="CI-ALPHA"):
            record = {"labels": {"agent": agent}, "guard": "loop", "alertname": "test",
                      "status": status, "startsAt": f"2026-01-01T00:00:0{start}Z", "received_at_epoch": 10}
            receiver.update_state(record)
            return receiver.record_labels(record)

        key = deliver("firing", 1)
        other = deliver("firing", 1, "CI-BETA")
        deliver("resolved", 1)
        deliver("firing", 1)
        self.assertFalse(receiver.ACTIVE[key])
        self.assertTrue(receiver.ACTIVE[other])
        deliver("firing", 2)
        deliver("resolved", 1)
        self.assertTrue(receiver.ACTIVE[key])


if __name__ == "__main__":
    unittest.main()
