import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import main


class MainInputFileTests(unittest.TestCase):
    def test_missing_input_file_reports_clear_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(main, "__file__", str(Path(temp_dir) / "main.py")):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with (
                    patch.object(main, "analyze_network") as analyze_network,
                    patch.object(main, "analyze_dns") as analyze_dns,
                ):
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        exit_code = main.main()

        self.assertEqual(exit_code, 1)
        self.assertIn(
            "Input file: samples/network_data.csv not found",
            stderr.getvalue(),
        )
        self.assertNotIn("Traceback", stderr.getvalue())
        analyze_network.assert_not_called()
        analyze_dns.assert_not_called()

    def _assert_input_rejected(self, csv_content):
        with tempfile.TemporaryDirectory() as temp_dir:
            sample_dir = Path(temp_dir) / "samples"
            sample_dir.mkdir()
            (sample_dir / "network_data.csv").write_text(
                csv_content,
                encoding="utf-8",
            )

            with patch.object(main, "__file__", str(Path(temp_dir) / "main.py")):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with (
                    patch.object(main, "analyze_network") as analyze_network,
                    patch.object(main, "analyze_dns") as analyze_dns,
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
                    exit_code = main.main()

        self.assertEqual(exit_code, 1)
        self.assertIn(
            "Input file: samples/network_data.csv contains no packet records",
            stderr.getvalue(),
        )
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertNotIn("[+] Analysis complete.", stdout.getvalue())
        analyze_network.assert_not_called()
        analyze_dns.assert_not_called()

    def test_empty_input_file_is_rejected(self):
        self._assert_input_rejected("")

    def test_blank_line_only_input_file_is_rejected(self):
        self._assert_input_rejected("\n\n")

    def test_single_line_whitespace_only_input_file_is_rejected(self):
        self._assert_input_rejected("   \n")

    def test_multiple_space_only_lines_are_rejected(self):
        self._assert_input_rejected("   \n   \n   \n")

    def test_multiple_tab_and_mixed_whitespace_lines_are_rejected(self):
        self._assert_input_rejected("\t\t\r\n \t \r\n\t \n")

    def test_header_only_input_file_is_rejected(self):
        self._assert_input_rejected(
            "timestamp,src_ip,dst_ip,protocol,dst_port,dns_query\n"
        )

    def test_loader_rejects_record_with_missing_fields(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "network_data.csv"
            path.write_text(
                "timestamp,src_ip,dst_ip,protocol,dst_port,dns_query\n"
                "malformed-row\n",
                encoding="utf-8",
                newline="",
            )

            with self.assertRaises(main.CsvValidationError) as context:
                main.load_data(path)

        message = str(context.exception)
        self.assertEqual(
            message,
            "CSV record 1 has too few fields; expected 6",
        )
        self.assertNotIn("malformed-row", message)

    def test_existing_input_file_still_analyzes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            sample_dir = Path(temp_dir) / "samples"
            sample_dir.mkdir()
            (sample_dir / "network_data.csv").write_text(
                "timestamp,src_ip,dst_ip,protocol,dst_port,dns_query\n"
                "2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,example.org\n",
                encoding="utf-8",
            )

            with patch.object(main, "__file__", str(Path(temp_dir) / "main.py")):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    exit_code = main.main()

        self.assertEqual(exit_code, 0)
        self.assertIn("[+] Analysis complete.", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
