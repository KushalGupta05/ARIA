"""Exercise the built console against a real, temporary SQLite database."""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]


class AnalystWorkflowTest(unittest.TestCase):
    def test_review_and_close_case(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        process = subprocess.Popen([sys.executable, str(ROOT / "ML_Model" / "demo.py"),
                                    "--state-dir", folder, "--port", str(port)])
        try:
            for _ in range(100):
                if process.poll() is not None:
                    self.fail(f"Demo stopped during startup (exit {process.returncode})")
                try:
                    with urlopen(base + "/api/health", timeout=1):
                        break
                except (URLError, TimeoutError):
                    time.sleep(0.1)
            else:
                self.fail("Demo did not become ready")
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(executable_path=os.getenv("ARIA_TEST_CHROME") or None)
                page = browser.new_page(viewport={"width": 1440, "height": 900}, color_scheme="dark")
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(base)
                page.get_by_role("button", name="Open analyst console").click()
                expect(page.get_by_role("button", name="Active Alerts (3)")).to_be_visible()
                page.get_by_role("button", name="Alerts", exact=True).click()
                title = "Build worker thread spike during a release job"
                expect(page.get_by_role("heading", name=title)).to_be_visible()
                expect(page).to_have_url(base + "/triage/ARIA-4")
                expect(page.get_by_text("Synthetic demo case loaded from the casebook")).to_be_visible()
                first_open = page.get_by_role("row").filter(has_text="First opened in SOC Console by Analyst")
                expect(first_open).to_be_visible()
                first_open_time = first_open.get_by_role("cell").first.inner_text()
                expect(page.locator(".verdict-box").last).to_contain_text("Escalate to Tier-2")
                page.evaluate("document.fonts.ready")
                if screenshot := os.getenv("ARIA_TEST_SCREENSHOT"):
                    page.locator(".detail-panel").evaluate("(panel) => { panel.scrollTop = 0; }")
                    page.screenshot(path=screenshot, animations="disabled")
                page.get_by_role("button", name="Settings", exact=True).click()
                page.get_by_label("Escalate Threshold").fill("95")
                page.get_by_label("Monitor Threshold").fill("90")
                page.get_by_label("Active Analyst Handle").fill("Shift Reviewer")
                page.get_by_role("button", name="Save Configuration").click()
                expect(page.get_by_text("Configuration successfully saved", exact=False)).to_be_visible()
                page.goto(base + "/triage/ARIA-4")
                expect(page.locator(".verdict-box").last).to_contain_text("Low priority")
                expect(first_open.get_by_role("cell").first).to_have_text(first_open_time)
                step = page.get_by_role("checkbox").first
                step.click()
                expect(step).to_be_checked()
                verification = page.get_by_text("Step verified by Shift Reviewer", exact=False)
                expect(verification).to_contain_text("UTC")
                page.goto(base + "/triage/ARIA-3")
                expect(page.get_by_role("checkbox").first).not_to_be_checked()
                page.goto(base + "/triage/ARIA-4")
                page.reload()
                expect(step).to_be_checked()
                expect(verification).to_be_visible()
                with page.expect_popup() as report_popup:
                    page.get_by_role("button", name="Print / Export Summary").click()
                report = report_popup.value
                expect(report.get_by_text("LOW PRIORITY", exact=True)).to_be_visible()
                expect(report.get_by_text("Synthetic demo case loaded from the casebook")).to_be_visible()
                expect(report.get_by_text("First opened in SOC Console by Analyst")).to_be_visible()
                expect(report.get_by_text("Verified by Shift Reviewer", exact=False)).to_be_visible()
                report.close()
                step.click()
                expect(step).not_to_be_checked()
                page.reload()
                expect(step).not_to_be_checked()
                page.get_by_role("button", name="View Raw Telemetry JSON").click()
                expect(page.locator("pre")).to_contain_text("LAB-BUILD-07")
                page.get_by_role("button", name="Resolve Alert", exact=True).click()
                page.locator(".modal-content select").select_option("Benign")
                page.get_by_placeholder("1-line justification for audit trail").fill("Approved release window")
                page.get_by_role("button", name="Confirm Resolution").click()
                expect(page.get_by_text("Approved release window", exact=False).first).to_be_visible()
                page.reload()
                expect(page.get_by_text("Approved release window", exact=False).first).to_be_visible()
                page.get_by_role("button", name="Analytics", exact=True).click()
                expect(page.get_by_role("heading", name="Security Operations Analytics")).to_be_visible()

                # Preserve the reference on case 3 and remove its only explicit mapping.
                with closing(sqlite3.connect(Path(folder) / "aria_frontend.db")) as conn, conn:
                    data = json.loads(conn.execute("SELECT rag_analysis FROM soc_alerts WHERE id=3").fetchone()[0])
                    data["mitre_techniques"] = []
                    del data["demo"]
                    conn.execute("UPDATE soc_alerts SET rag_analysis=?, ml_reasoning=? WHERE id=3",
                                 (json.dumps(data), "Random Forest flagged anomaly (Class 1). Occurrence count: 1."))
                page.goto(base + "/triage/ARIA-3")
                expect(page.get_by_text("Host alert flagged by the ARIA Random Forest classifier")).to_be_visible()
                expect(page.get_by_text("Synthetic demo case loaded from the casebook")).to_have_count(0)
                page.get_by_role("button", name="Threat Intel", exact=True).click()
                referenced = page.get_by_role("row").filter(has_text="T1071.001")
                expect(referenced).to_contain_text("0 local alerts")
                expect(referenced).to_contain_text("Referenced in 1 alert")
                expect(referenced.get_by_role("button")).to_have_count(0)
                page.get_by_role("button", name="Filter: Observed in SOC").click()
                expect(referenced).to_have_count(0)
                expect(page.get_by_role("row").filter(has_text="T1057")).to_contain_text("Observed in 2 local alerts")
                self.assertEqual(errors, [])
                browser.close()
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
