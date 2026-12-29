import unittest
from pathlib import Path

from analyzer import LogAnalyzer
from log_reader import LogReader


class TestLogAnalyzer(unittest.TestCase):
    def test_sample_log(self):
        lines, source = LogReader().read(Path("logs/sample_auth.log"))
        result = LogAnalyzer().analyze(lines, source)
        self.assertEqual(result.statistics["total_entries"], 10)
        self.assertEqual(result.statistics["failed_logins"], 5)
        self.assertEqual(result.statistics["successful_logins"], 2)
        self.assertEqual(result.statistics["errors"], 1)
        self.assertEqual(result.statistics["warnings"], 1)
        self.assertEqual(result.suspicious_ips, {"198.51.100.23": 5})

    def test_empty_line(self):
        self.assertIsNone(LogAnalyzer().parse_line("   "))


if __name__ == "__main__":
    unittest.main()
