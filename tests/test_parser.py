
import tempfile
import unittest
from pathlib import Path

from src.log_parser import parse_log


class ParserTests(unittest.TestCase):

    def test_parse_sample_log(self):
        sample = (
            Path(__file__).resolve().parents[1]
            / "sample_logs"
            / "auth_sample.log"
        )

        events = parse_log(sample)

        self.assertEqual(len(events), 6)
        self.assertEqual(
            sum(e["event_type"] == "failed_login" for e in events),
            4
        )
        self.assertEqual(
            sum(e["event_type"] == "successful_login" for e in events),
            2
        )

    def test_invalid_username(self):
        line = (
            "Dec 30 10:30:00 ubuntu sshd[1001]: "
            "Failed password for invalid user admin "
            "from 192.168.1.100 port 54321 ssh2"
        )

        with tempfile.NamedTemporaryFile(
            mode="w", delete=False, encoding="utf-8"
        ) as file:
            file.write(line + "\n")
            path = file.name

        try:
            events = parse_log(path)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["username"], "admin")
            self.assertTrue(events[0]["invalid_user"])
        finally:
            Path(path).unlink()

    def test_ipv6_address(self):
        line = (
            "Dec 30 10:35:00 ubuntu sshd[1002]: "
            "Accepted publickey for omkar "
            "from 2001:db8::2 port 54326 ssh2"
        )

        with tempfile.NamedTemporaryFile(
            mode="w", delete=False, encoding="utf-8"
        ) as file:
            file.write(line + "\n")
            path = file.name

        try:
            events = parse_log(path)
            self.assertEqual(len(events), 1)
            self.assertEqual(
                events[0]["ip_address"], "2001:db8::2"
            )
        finally:
            Path(path).unlink()


if __name__ == "__main__":
    unittest.main()

