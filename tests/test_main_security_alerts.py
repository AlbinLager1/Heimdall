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


class SecurityAlertReportTests(unittest.TestCase):
    def test_normal_traffic_produces_no_security_alerts(self):
        csv_content = (
            HEADER
            + "2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,"
            "www.example.com\n"
        )
        exit_code, stdout, stderr = run_main_with_csv(csv_content)
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        self.assertIn("[ SECURITY ALERTS ]", stdout)
        self.assertIn("No security alerts generated.", stdout)
        self.assertIn("Security alert summary:", stdout)
        self.assertIn("  LOW: 0", stdout)
        self.assertIn("  MEDIUM: 0", stdout)
        self.assertIn("  HIGH: 0", stdout)

    def test_low_risk_alert_is_displayed_with_summary(self):
        domain = (
            "aaaaaaaaaaaaaaaaaaaa."
            "bbbbbbbbbbbbbbbbbbbb.example.com"
        )
        csv_content = (
            HEADER
            + "2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,"
            + domain
            + "\n"
        )
        exit_code, stdout, stderr = run_main_with_csv(csv_content)
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        self.assertIn("[LOW]", stdout)
        self.assertIn("risk score: 15/100, heuristic", stdout)
        self.assertIn("  LOW: 1", stdout)
        self.assertIn("  MEDIUM: 0", stdout)
        self.assertIn("  HIGH: 0", stdout)

    def test_medium_risk_alert_is_displayed(self):
        domain = f"a.{'b' * 30}.example.com"
        csv_content = (
            HEADER
            + f"2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,{domain}\n"
        )
        exit_code, stdout, stderr = run_main_with_csv(csv_content)
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        self.assertIn("[MEDIUM]", stdout)
        self.assertIn("risk score: 25/100, heuristic", stdout)
        self.assertIn("  MEDIUM: 1", stdout)

    def test_high_risk_multi_rule_alert_is_displayed_with_explanation(self):
        domain = ("abcdefghijklmnop" * 3)[:38] + ".example.com"
        rows = "".join(
            "2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,"
            + domain
            + "\n"
            for _ in range(50)
        )
        exit_code, stdout, stderr = run_main_with_csv(HEADER + rows)
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        self.assertIn("[HIGH]", stdout)
        self.assertIn("risk score: 100/100, heuristic", stdout)
        self.assertIn(
            "Contributing rules: high_entropy_first_label, "
            "long_domain, long_label, high_query_count",
            stdout,
        )
        self.assertIn("Recommendation:", stdout)
        self.assertIn("  HIGH: 1", stdout)

    def test_security_alert_output_escapes_untrusted_domain(self):
        domain = "a" * 30 + "\x1b[31m.example.com"
        csv_content = (
            HEADER
            + f'2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,"{domain}"\n'
        )
        exit_code, stdout, stderr = run_main_with_csv(csv_content)
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        self.assertNotIn("\x1b", stdout)
        alert_section = stdout.split("[ SECURITY ALERTS ]", 1)[1]
        self.assertNotIn("\x1b", alert_section)
        self.assertIn("\\x1b", alert_section)
        self.assertIn("[MEDIUM]", alert_section)

    def test_classifier_validation_failure_reports_safe_error(self):
        csv_content = (
            HEADER
            + "2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,"
            "www.example.com\n"
        )
        cases = (
            (ValueError, "invalid \x1b[31m findings", "\\x1b"),
            (TypeError, "invalid \x07 findings", "\\x07"),
        )
        for error_type, message, escaped_token in cases:
            with self.subTest(error_type=error_type.__name__):
                with patch.object(
                    main,
                    "classify_dns_risk",
                    side_effect=error_type(message),
                ):
                    exit_code, stdout, stderr = run_main_with_csv(
                        csv_content
                    )

                self.assertEqual(exit_code, 1)
                self.assertIn("Security classification failed:", stderr)
                self.assertIn(escaped_token, stderr)
                self.assertNotIn("\x1b", stderr)
                self.assertNotIn("\x07", stderr)
                self.assertNotIn("Traceback", stderr)
                self.assertNotIn("[ SECURITY ALERTS ]", stdout)
                self.assertNotIn("[+] Analysis complete.", stdout)

    def test_security_alert_escapes_control_characters_in_reason_message(self):
        domain = f"a.{'b' * 30}.example.com"
        csv_content = (
            HEADER
            + f"2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,{domain}\n"
        )
        classification = {
            "alerts": [
                {
                    "domain": domain,
                    "risk_score": 25,
                    "severity": "MEDIUM",
                    "contributing_rules": ["long_label"],
                    "reasons": [
                        {
                            "rule": "long_label",
                            "observed": 30,
                            "threshold": 30,
                            "message": (
                                "Unsafe \x1b[31mred\x07 message\n"
                            ),
                        }
                    ],
                    "recommendation": "Review the domain.",
                }
            ],
            "alert_count": 1,
            "severity_counts": {"LOW": 0, "MEDIUM": 1, "HIGH": 0},
        }
        with patch.object(
            main, "classify_dns_risk", return_value=classification
        ):
            exit_code, stdout, stderr = run_main_with_csv(csv_content)

        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        self.assertNotIn("\x1b", stdout)
        self.assertNotIn("\x07", stdout)
        alert_section = stdout.split("[ SECURITY ALERTS ]", 1)[1]
        self.assertIn(
            "Unsafe \\x1b[31mred\\x07 message\\x0a",
            alert_section,
        )


if __name__ == "__main__":
    unittest.main()
