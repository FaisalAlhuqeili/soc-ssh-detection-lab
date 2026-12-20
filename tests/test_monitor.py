import unittest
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

if __name__ == "__main__":
    unittest.main()
