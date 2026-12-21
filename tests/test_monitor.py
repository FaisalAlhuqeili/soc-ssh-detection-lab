import unittest
import json
import os
import tempfile
from ssh_monitor import detect

class TestSSHDetection(unittest.TestCase):

    def logs(self, count, ip="192.0.2.10"):
        return "\n".join(
            f"Failed password for admin from {ip} port 22 ssh2"
            for _ in range(count)
        )

    def test_normal_activity(self):
        self.assertEqual(detect(self.logs(2)), [])

    def test_medium_severity(self):
        self.assertEqual(
            detect(self.logs(3))[0]["severity"], "MEDIUM"
        )

    def test_high_severity(self):
        self.assertEqual(
            detect(self.logs(5))[0]["severity"], "HIGH"
        )

    def test_invalid_ip(self):
        self.assertEqual(detect(self.logs(5, "invalid")), [])

    def test_ipv6(self):
        self.assertEqual(
            detect(self.logs(5, "2001:db8::1"))[0]["severity"],
            "HIGH"
        )

    def test_separate_sources(self):
        logs = self.logs(3) + "\n" + self.logs(5, "192.0.2.20")
        self.assertEqual(len(detect(logs)), 2)

    def test_dashboard_reads_alerts_and_skips_invalid_records(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as handle:
            json.dump({
                "timestamp": "2026-01-01T00:00:00+00:00",
                "event": "Suspicious SSH activity",
                "source_ip": "203.0.113.10",
                "failed_attempts": 5,
                "severity": "HIGH",
            }, handle)
            handle.write("\nnot-json\n{}\n[]\nnull\n123\n")
            alert_file = handle.name

        previous = os.environ.get("SOC_ALERTS_PATH")
        os.environ["SOC_ALERTS_PATH"] = alert_file
        try:
            from dashboard import app
            response = app.test_client().get("/")
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"203.0.113.10", response.data)
            self.assertIn(b"High Severity", response.data)
        finally:
            if previous is None:
                os.environ.pop("SOC_ALERTS_PATH", None)
            else:
                os.environ["SOC_ALERTS_PATH"] = previous
            os.unlink(alert_file)

if __name__ == "__main__":
    unittest.main()
