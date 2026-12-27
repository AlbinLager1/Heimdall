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
