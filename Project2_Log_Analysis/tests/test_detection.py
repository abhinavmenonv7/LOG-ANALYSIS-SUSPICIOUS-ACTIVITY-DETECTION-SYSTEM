
import unittest

from src.log_parser import load_logs
from src.detection_engine import detect_suspicious_activity


class TestDetectionEngine(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.logs = load_logs("data/raw/test_logs.csv")
        cls.alerts = detect_suspicious_activity(cls.logs)

    def test_logs_are_loaded(self):
        self.assertEqual(len(self.logs), 22)

    def test_all_eight_rules_are_triggered(self):
        expected_rules = {
            "R1", "R2", "R3", "R4",
            "R5", "R6", "R7", "R8"
        }

        detected_rules = set(self.alerts["rule"].unique())

        self.assertEqual(detected_rules, expected_rules)

    def test_alerts_are_generated(self):
        self.assertEqual(len(self.alerts), 16)

    def test_alerts_have_timestamps(self):
        self.assertTrue(self.alerts["timestamp"].notna().all())

    def test_critical_alert_is_generated(self):
        self.assertTrue(
            (self.alerts["severity"] == "Critical").any()
        )

    def test_high_alerts_are_generated(self):
        self.assertTrue(
            (self.alerts["severity"] == "High").any()
        )

    def test_medium_alerts_are_generated(self):
        self.assertTrue(
            (self.alerts["severity"] == "Medium").any()
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
