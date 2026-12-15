import unittest
from datetime import datetime, timedelta, timezone

from ai_security import MINIMUM_EVENTS, analyze_security_events


class AISecurityTests(unittest.TestCase):
    def test_requires_minimum_history_before_scoring(self):
        records = [
            {"time": datetime.now(timezone.utc).isoformat(), "event": "login_success"}
        ]
        report = analyze_security_events(records)
        self.assertEqual(report["status"], "insufficient_data")
        self.assertEqual(report["event_count"], 1)
        self.assertEqual(report["minimum_events"], MINIMUM_EVENTS)

    def test_runs_local_isolation_forest_analysis(self):
        start = datetime(2026, 1, 1, 9, tzinfo=timezone.utc)
        records = [
            {
                "time": (start + timedelta(days=index)).isoformat(),
                "event": "login_success" if index % 3 else "document_added",
            }
            for index in range(MINIMUM_EVENTS)
        ]
        report = analyze_security_events(records)
        self.assertEqual(report["status"], "analyzed")
        self.assertEqual(report["event_count"], MINIMUM_EVENTS)
        self.assertIn("anomalies", report)
        self.assertIn("disclaimer", report)

    def test_rejects_invalid_record_container(self):
        with self.assertRaises(TypeError):
            analyze_security_events(None)


if __name__ == "__main__":
    unittest.main()
