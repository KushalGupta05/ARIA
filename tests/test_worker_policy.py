"""Exercise both worker generation paths without contacting a model provider."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ML_Model" / "RAG_Pipeline"))
import aria_rag_consumer as worker
import triage_policy


class WorkerPolicyTest(unittest.TestCase):
    def test_worker_and_fallback_apply_the_current_settings(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = folder / "aria_config.json"
        self.enterContext(patch.object(triage_policy, "CONFIG_PATH", config))
        row = {"id": 1, "timestamp": "2026-01-01T00:00:00Z", "source_event_id": "fixture",
               "agent_name": "lab", "agent_ip": "192.0.2.10", "prediction_class": 1,
               "feature_snapshot": {"Network_I_ActiveNIC_TCP_APS": 21000, "Process_Thread Count": 6600,
                                    "Process_Working Set": 17 * 1024**3}}
        components = {name: Mock() for name in ("planner", "retriever", "deduplicator", "reranker",
                                                "context_builder", "prompt_builder", "llm_client", "validator")}
        components["context_builder"].build.return_value = {}
        components["llm_client"].generate.return_value = '{"risk_score": 1, "triage_action": "Model suggestion"}'
        for thresholds, expected in [
            (None, "Escalate to Tier-2"),
            ({"monitor_threshold": 80, "escalate_threshold": 95}, "Monitor host"),
            ({"monitor_threshold": 90, "escalate_threshold": 95}, "Low priority"),
        ]:
            with self.subTest(thresholds=thresholds):
                if thresholds:
                    config.write_text(json.dumps(thresholds), encoding="utf-8")
                _, response, _ = worker.process_single_alert(row, components)
                context = components["prompt_builder"].build.call_args.kwargs["context"]
                self.assertEqual((context["computed_risk_score"], context["escalation_recommendation"]), (80, expected))
                for body in (response, worker.synthesize_deterministic_fallback(row)[1]):
                    report = json.loads(body)
                    self.assertEqual((report["risk_score"], report["triage_action"]), (80, expected))
        components["llm_client"].generate.return_value = "invalid response"
        with self.assertRaises(ValueError):
            worker.process_single_alert(row, components)


if __name__ == "__main__":
    unittest.main()
