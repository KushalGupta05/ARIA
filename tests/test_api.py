import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ML_Model"))
import frontend_api
from demo import seed_demo
from frontend_db_setup import init_db


class ConsoleApiTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = folder / "console.db"
        paths = dict(DB_PATH=self.db, QUEUE_DB_PATH=folder / "queue.db",
                     CONFIG_PATH=folder / "settings.json", MITRE_JSON_PATH=ROOT / "examples" / "techniques.json",
                     _CACHED_MITRE_DATA=None, init_db=lambda: init_db(self.db))
        self.enterContext(patch.multiple(frontend_api, **paths))
        self.client = self.enterContext(TestClient(frontend_api.app))

    def test_clean_start_and_repeat_seeding(self):
        self.assertEqual(self.client.get("/api/health").json()["alert_count"], 0)
        self.assertEqual(seed_demo(self.db), 4)
        self.assertEqual(seed_demo(self.db), 0)
        rows = self.client.get("/api/alerts").json()
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(row["rag_analysis"]["demo"] for row in rows))
        self.assertTrue(all(row["feature_snapshot"] for row in rows))

    def test_resolution_survives_restart_and_updates_analytics(self):
        seed_demo(self.db)
        case = self.client.get("/api/alerts").json()[0]["id"]
        payload = {"alert_ids": [case], "closed_by": "Case Reviewer", "disposition": "Benign",
                   "reason": "Release window confirmed"}
        self.assertEqual(self.client.patch("/api/alerts/resolve", json=payload).json()["resolved"], [case])
        init_db(self.db)
        self.assertEqual(seed_demo(self.db), 0)
        alert = self.client.get(f"/api/alerts/{case}").json()
        self.assertEqual((alert["status"], alert["resolve_reason"]), ("RESOLVED", payload["reason"]))
        self.assertEqual(alert["closed_by"], payload["closed_by"])
        self.assertTrue(alert["closed_at"])
        counts = self.client.get("/api/analytics").json()
        self.assertEqual((counts["total_alerts"], counts["closed_by_analyst"], counts["open_alerts"]), (4, 2, 2))

    def test_technique_lookup_and_missing_case(self):
        seed_demo(self.db)
        result = self.client.get("/api/threat-intel", params={"q": "T1057"}).json()
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["techniques"][0]["name"], "Process Discovery")
        self.assertEqual(result["techniques"][0]["observed_count"], 2)
        self.assertEqual(self.client.get("/api/alerts/9999").status_code, 404)

    def test_reference_mentions_are_separate_from_explicit_mappings(self):
        references = [{"source": "T1057", "description": "T1057 and T1071.001"}] * 2
        reports = [
            {"mitre_techniques": [], "rag_threat_intel_context": references},
            {"mitre_validation": {"alert_associated": ["T1057", "T1057", "T1071.001"]},
             "rag_threat_intel_context": references},
        ]
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.executemany("INSERT INTO soc_alerts (rag_analysis) VALUES (?)",
                             [(json.dumps(report),) for report in reports])
        response = self.client.get("/api/threat-intel").json()
        self.assertEqual((response["observed_techniques"], response["mapped_alerts"]), (2, 1))
        for technique in response["techniques"]:
            self.assertEqual((technique["observed_count"], technique["referenced_count"]), (1, 2))
        self.assertEqual(self.client.get("/api/alerts/1").json()["mapped_technique_ids"], [])
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("DELETE FROM soc_alerts WHERE id=2")
        technique = self.client.get("/api/threat-intel?q=T1057").json()["techniques"][0]
        self.assertEqual((technique["observed_count"], technique["referenced_count"]), (0, 1))

    def test_checklist_and_first_view_persist_per_case_and_analyst(self):
        seed_demo(self.db)
        self.client.post("/api/settings", json={"analyst_name": "First reviewer"})
        first = self.client.put("/api/alerts/4/opened", json={}).json()
        self.assertEqual(first["opened_by"], "First reviewer")
        self.assertTrue(first["opened_at"])
        self.client.post("/api/settings", json={"analyst_name": "Second reviewer"})
        self.assertEqual(self.client.put("/api/alerts/4/opened", json={}).json(), first)
        def verify(index):
            return self.client.put(f"/api/alerts/4/steps/{index}", json={"completed": True}).status_code
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(verify, [0, 1])), [200, 200])
        init_db(self.db)
        case = self.client.get("/api/alerts/4").json()
        steps = json.loads(case["steps_state"])
        self.assertEqual(set(steps), {"0", "1"})
        self.assertEqual(steps["0"]["by"], "Second reviewer")
        self.assertTrue(steps["0"]["at"])
        repeated = self.client.put("/api/alerts/4/steps/0", json={"completed": True, "by": "Another reviewer"})
        self.assertEqual(repeated.json()["steps"], steps)
        undo = self.client.put("/api/alerts/4/steps/0", json={"completed": False})
        self.assertEqual(undo.json()["steps"], {"1": steps["1"]})
        other = self.client.get("/api/alerts/3").json()
        self.assertIsNone(other["opened_at"])
        self.assertIsNone(other["steps_state"])
        self.assertEqual(self.client.put("/api/alerts/999/steps/0", json={"completed": True}).status_code, 404)

    def test_policy_reclassifies_existing_cases_and_validates_partial_updates(self):
        seed_demo(self.db)
        path = "/api/alerts/4"
        self.assertEqual(self.client.get(path).json()["recommendation"]["verdict"], "escalate")
        policy = {"monitor_threshold": 90, "escalate_threshold": 95}
        self.assertEqual(self.client.post("/api/settings", json=policy).status_code, 200)
        case = self.client.get(path).json()
        self.assertEqual(case["recommendation"], {"score": 83, "verdict": "resolve", "action": "Low priority"})
        listed = next(row for row in self.client.get("/api/alerts").json() if row["id"] == 4)
        self.assertEqual(listed["recommendation"], case["recommendation"])
        self.assertEqual(listed["status"], "NEW")
        for bad in ({"monitor_threshold": 95}, {"escalate_threshold": 89}, {"monitor_threshold": -1},
                    {"escalate_threshold": 101}, {"monitor_threshold": None}):
            with self.subTest(settings=bad):
                self.assertEqual(self.client.post("/api/settings", json=bad).status_code, 422)
        for key, value in policy.items():
            self.assertEqual(self.client.get("/api/settings").json()[key], value)
        for score, verdict in [(0, "resolve"), (89, "resolve"), (90, "monitor"), (94, "monitor"),
                               (95, "escalate"), (100, "escalate"), (0.90, "monitor")]:
            with self.subTest(score=score), closing(sqlite3.connect(self.db)) as conn:
                conn.execute("UPDATE soc_alerts SET rag_analysis=? WHERE id=4", (json.dumps({"risk_score": score}),))
                conn.commit()
                self.assertEqual(self.client.get(path).json()["recommendation"]["verdict"], verdict)
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("UPDATE soc_alerts SET rag_analysis=? WHERE id=4",
                         ('```json\n{"risk_score": 0.95, "mitre_techniques": ["T1057"]}\n```',))
        legacy = self.client.get(path).json()
        self.assertEqual((legacy["recommendation"]["verdict"], legacy["mapped_technique_ids"]), ("escalate", ["T1057"]))

    def test_partial_settings_update_preserves_saved_fields(self):
        self.client.post("/api/settings", json={"analyst_name": "Reviewer"})
        self.client.post("/api/settings", json={"cooldown_seconds": 90})
        saved = self.client.get("/api/settings").json()
        self.assertEqual((saved["analyst_name"], saved["cooldown_seconds"]), ("Reviewer", 90))

    def test_console_id_takes_precedence_over_another_rows_queue_id(self):
        seed_demo(self.db)
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("UPDATE soc_alerts SET alert_id=4 WHERE id=1")
        result = self.client.put("/api/alerts/4/opened", json={"by": "Case Reviewer"})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(self.client.get("/api/alerts/4").json()["opened_by"], "Case Reviewer")
        self.assertIsNone(self.client.get("/api/alerts/1").json()["opened_by"])


if __name__ == "__main__":
    unittest.main()
