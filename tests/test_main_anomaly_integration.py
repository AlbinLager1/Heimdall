import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import main


HEADER = "timestamp,src_ip,dst_ip,protocol,dst_port,dns_query\n"


def run_main_with_csv(csv_content):
    with tempfile.TemporaryDirectory() as temp_dir:
        sample_dir = Path(temp_dir) / "samples"
        sample_dir.mkdir()
        (sample_dir / "network_data.csv").write_text(
            csv_content, encoding="utf-8"
        )
        with patch.object(main, "__file__", str(Path(temp_dir) / "main.py")):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main.main()
    return exit_code, stdout.getvalue(), stderr.getvalue()


class TerminalEscapingTests(unittest.TestCase):
    def test_escape_terminal_text_escapes_control_and_format_characters(self):
        raw = "a\x1b[31m\n\t\x7f\u202e.example.com"
        escaped = main.escape_terminal_text(raw)
        for token in ("\\x1b", "\\x0a", "\\x09", "\\x7f", "\\u202e"):
            self.assertIn(token, escaped)
        for character in ("\x1b", "\n", "\t", "\x7f", "\u202e"):
            self.assertNotIn(character, escaped)
        self.assertEqual(
            main.escape_terminal_text("normal.example.com"),
            "normal.example.com",
        )


class MainAnomalyIntegrationTests(unittest.TestCase):
    def test_main_reports_detected_anomaly_and_explanation(self):
        domain = f"a.{'b' * 30}.example.com"
        csv_content = (
            HEADER
            + f"2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,{domain}\n"
        )
        exit_code, stdout, stderr = run_main_with_csv(csv_content)
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        self.assertIn("[ DNS ANOMALY DETECTION ]", stdout)
        self.assertIn("Flagged domains: 1", stdout)
        self.assertIn("Triggered rules: 1", stdout)
        self.assertIn("long_label", stdout)
        self.assertIn("Longest label length 30", stdout)

    def test_main_reports_no_anomalies_for_normal_domain(self):
        csv_content = (
            HEADER
            + "2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,www.example.org\n"
        )
        exit_code, stdout, stderr = run_main_with_csv(csv_content)
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        self.assertIn("No DNS anomalies detected.", stdout)
        self.assertNotIn("Flagged domains:", stdout)

    def test_main_escapes_control_characters_everywhere_in_stdout(self):
        domain = "a" * 30 + "\x1b[31m.example.com"
        csv_content = (
            HEADER
            + f'2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,"{domain}"\n'
        )
        exit_code, stdout, stderr = run_main_with_csv(csv_content)
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        self.assertNotIn("\x1b", stdout)
        self.assertIn("\\x1b", stdout)
        self.assertGreaterEqual(stdout.count("\\x1b"), 2)


if __name__ == "__main__":
    unittest.main()
