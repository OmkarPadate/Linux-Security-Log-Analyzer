
import tempfile
import unittest
from pathlib import Path

from detector import analyze_events
from whitelist import add_trusted_ip, remove_trusted_ip, is_trusted_ip
from report import export_report


def make_event(minute, event_type="failed_login",
               username="admin", ip="192.168.1.100",
               invalid_user=False):
    return {
        "timestamp": f"2026-12-30T10:{minute:02d}:00+00:00",
        "event_type": event_type,
        "username": username,
        "ip_address": ip,
        "auth_method": "password",
        "invalid_user": invalid_user
    }


class AnalyzerTests(unittest.TestCase):

    def test_failed_login_detection(self):
        events = [
            make_event(0),
            make_event(1),
            make_event(2)
        ]

        report = analyze_events(events)

        self.assertEqual(
            report["summary"]["total_failed_attempts"], 3
        )
        self.assertEqual(
            report["failed_by_username"]["admin"], 3
        )

    def test_brute_force_detection(self):
        events = [
            make_event(0),
            make_event(1),
            make_event(2)
        ]

        report = analyze_events(events)

        self.assertTrue(report["brute_force_alerts"])

    def test_ipv6_detection(self):
        events = [
            make_event(0, ip="2001:db8::1")
        ]

        report = analyze_events(events, threshold=1)

        self.assertIn(
            "2001:db8::1", report["failed_by_ip"]
        )

    def test_whitelist(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "trusted.txt"

            add_trusted_ip("192.168.1.0/24", path)

            self.assertTrue(
                is_trusted_ip("192.168.1.100", path)
            )

            self.assertTrue(
                remove_trusted_ip("192.168.1.0/24", path)
            )

            self.assertFalse(
                is_trusted_ip("192.168.1.100", path)
            )

    def test_whitelisted_ip_not_alerted(self):
        events = [
            make_event(0),
            make_event(1),
            make_event(2)
        ]

        report = analyze_events(
            events,
            trusted_ips=["192.168.1.100"]
        )

        self.assertEqual(report["suspicious_ips"], [])
        self.assertEqual(report["brute_force_alerts"], [])

    def test_invalid_event(self):
        events = [
            {"event_type": "failed_login"}
        ]

        report = analyze_events(events)

        self.assertEqual(
            report["summary"]["invalid_log_entries"], 1
        )

    def test_report_export(self):
        report = analyze_events([make_event(0)])

        with tempfile.TemporaryDirectory() as folder:
            for file_format in ("txt", "json", "csv"):
                output = Path(folder) / f"report.{file_format}"

                export_report(report, output, file_format)

                self.assertTrue(output.exists())
                self.assertGreater(output.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()

