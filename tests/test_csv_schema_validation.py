import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import main


HEADER = "timestamp,src_ip,dst_ip,protocol,dst_port,dns_query"


def load_text(csv_content):
    with tempfile.TemporaryDirectory() as temp_dir:
        path = Path(temp_dir) / "network_data.csv"
        path.write_text(csv_content, encoding="utf-8", newline="")
        return main.load_data(path)


class CsvSchemaValidationTests(unittest.TestCase):
    def assert_validation_error(self, csv_content, expected_message):
        with self.assertRaises(main.CsvValidationError) as context:
            load_text(csv_content)

        self.assertEqual(str(context.exception), expected_message)
        return context.exception

    def test_each_missing_required_header_is_rejected(self):
        for missing_column in main.REQUIRED_COLUMNS:
            with self.subTest(missing_column=missing_column):
                columns = [
                    column
                    for column in main.REQUIRED_COLUMNS
                    if column != missing_column
                ]
                with self.assertRaises(main.CsvValidationError) as context:
                    load_text(",".join(columns) + "\n")

                self.assertIn(
                    f"missing required columns: {missing_column}",
                    str(context.exception),
                )

    def test_duplicate_headers_are_rejected(self):
        self.assert_validation_error(
            HEADER + ",dns_query\n",
            "CSV header contains duplicate column names",
        )

    def test_unexpected_header_is_rejected_without_echoing_its_name(self):
        error = self.assert_validation_error(
            HEADER + ",UNTRUSTED_HEADER_SENTINEL\n",
            "CSV header contains unexpected columns; expected the six "
            "documented Heimdall columns",
        )
        self.assertNotIn("UNTRUSTED_HEADER_SENTINEL", str(error))

    def test_reordered_headers_are_mapped_by_name(self):
        columns = list(reversed(main.REQUIRED_COLUMNS))
        values = {
            "timestamp": "2026-12-21T12:00:00",
            "src_ip": "192.0.2.1",
            "dst_ip": "192.0.2.53",
            "protocol": "DNS",
            "dst_port": "53",
            "dns_query": "example.org",
        }
        csv_content = (
            ",".join(columns)
            + "\n"
            + ",".join(values[column] for column in columns)
            + "\n"
        )

        packets = load_text(csv_content)

        self.assertEqual(packets, [values])

    def test_short_record_is_rejected(self):
        self.assert_validation_error(
            HEADER
            + "\n"
            + "2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53\n",
            "CSV record 1 has too few fields; expected 6",
        )

    def test_excess_fields_are_rejected(self):
        self.assert_validation_error(
            HEADER
            + "\n"
            + "2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,,extra\n",
            "CSV record 1 has too many fields; expected 6",
        )

    def test_empty_final_dns_field_is_valid_for_non_dns_traffic(self):
        packets = load_text(
            HEADER + "\n" + "2026-12-21T12:00:00,192.0.2.1,192.0.2.2,ICMP,,\n"
        )

        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0]["protocol"], "ICMP")
        self.assertEqual(packets[0]["dns_query"], "")

    def test_extra_trailing_comma_is_rejected_even_with_empty_query(self):
        self.assert_validation_error(
            HEADER
            + "\n"
            + "2026-12-21T12:00:00,192.0.2.1,192.0.2.2,ICMP,,,\n",
            "CSV record 1 has too many fields; expected 6",
        )

    def test_dns_record_with_empty_query_is_rejected(self):
        self.assert_validation_error(
            HEADER
            + "\n"
            + "2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,\n",
            "CSV record 1 has a DNS protocol but no usable DNS query",
        )

    def test_dns_record_with_whitespace_query_is_rejected(self):
        self.assert_validation_error(
            HEADER
            + "\n"
            + "2026-12-21T12:00:00,192.0.2.1,192.0.2.53, dns ,53,   \n",
            "CSV record 1 has a DNS protocol but no usable DNS query",
        )

    def test_empty_required_values_are_rejected(self):
        for field, values in (
            ("protocol", ["", "   "]),
            ("src_ip", ["", "\t"]),
            ("dst_ip", ["", " "]),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    record = {
                        "timestamp": "2026-12-21T12:00:00",
                        "src_ip": "192.0.2.1",
                        "dst_ip": "192.0.2.2",
                        "protocol": "UDP",
                        "dst_port": "53",
                        "dns_query": "",
                    }
                    record[field] = value
                    csv_content = (
                        HEADER
                        + "\n"
                        + ",".join(
                            record[column]
                            for column in main.REQUIRED_COLUMNS
                        )
                        + "\n"
                    )

                    with self.assertRaises(
                        main.CsvValidationError
                    ) as context:
                        load_text(csv_content)

                    self.assertEqual(
                        str(context.exception),
                        f"CSV record 1 has an empty required field: {field}",
                    )

    def test_malformed_header_syntax_is_rejected_without_parser_detail(self):
        error = self.assert_validation_error(
            'timestamp,src_ip,"UNTRUSTED_HEADER_SENTINEL\n',
            "CSV header could not be parsed as valid CSV",
        )
        self.assertNotIn("UNTRUSTED_HEADER_SENTINEL", str(error))
        self.assertIsNone(error.__cause__)

    def test_malformed_csv_syntax_is_rejected_without_parser_detail(self):
        error = self.assert_validation_error(
            HEADER
            + "\n"
            + '2026-12-21T12:00:00,192.0.2.1,"UNTRUSTED_VALUE_SENTINEL\n',
            "CSV record 1 could not be parsed as valid CSV",
        )
        self.assertNotIn("UNTRUSTED_VALUE_SENTINEL", str(error))
        self.assertIsNone(error.__cause__)

    def test_multiline_quoted_record_consumes_one_record_number(self):
        csv_content = (
            HEADER
            + "\n"
            + '2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,'
            + '"first.example\nsecond.example"\n'
            + "\n"
            + "too,few\n"
        )

        self.assert_validation_error(
            csv_content,
            "CSV record 2 has too few fields; expected 6",
        )

    def test_quoted_newlines_are_preserved_with_newline_translation_disabled(
        self,
    ):
        csv_content = (
            HEADER
            + "\r\n"
            + '2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,'
            + '"first.example\r\nsecond.example"\r\n'
        )

        packets = load_text(csv_content)

        self.assertEqual(
            packets[0]["dns_query"],
            "first.example\r\nsecond.example",
        )


class MainCsvValidationTests(unittest.TestCase):
    def assert_main_rejects(self, csv_content, expected_fragment):
        with tempfile.TemporaryDirectory() as temp_dir:
            sample_dir = Path(temp_dir) / "samples"
            sample_dir.mkdir()
            (sample_dir / "network_data.csv").write_text(
                csv_content,
                encoding="utf-8",
                newline="",
            )
            stdout = io.StringIO()
            stderr = io.StringIO()

            with (
                patch.object(
                    main,
                    "__file__",
                    str(Path(temp_dir) / "main.py"),
                ),
                patch.object(main, "analyze_network") as analyze_network,
                patch.object(main, "analyze_dns") as analyze_dns,
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                exit_code = main.main()

            analyze_network.assert_not_called()
            analyze_dns.assert_not_called()

        self.assertEqual(exit_code, 1)
        self.assertIn(expected_fragment, stderr.getvalue())
        self.assertNotIn("UNTRUSTED", stderr.getvalue())
        self.assertEqual(stdout.getvalue(), "")
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_invalid_schema_returns_one_and_does_not_echo_input(self):
        self.assert_main_rejects(
            "timestamp,src_ip,dst_ip,protocol,dst_port,"
            "UNTRUSTED_HEADER_SENTINEL\n",
            "CSV header is missing required columns: dns_query",
        )

    def test_malformed_syntax_returns_one_without_parser_exception_text(self):
        self.assert_main_rejects(
            HEADER
            + "\n"
            + '2026-12-21T12:00:00,192.0.2.1,"UNTRUSTED_VALUE_SENTINEL\n',
            "CSV record 1 could not be parsed as valid CSV",
        )

    def test_valid_non_dns_record_with_empty_query_still_analyzes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            sample_dir = Path(temp_dir) / "samples"
            sample_dir.mkdir()
            (sample_dir / "network_data.csv").write_text(
                HEADER
                + "\n"
                + "2026-12-21T12:00:00,192.0.2.1,192.0.2.2,ICMP,,\n",
                encoding="utf-8",
                newline="",
            )
            stdout = io.StringIO()
            stderr = io.StringIO()

            with (
                patch.object(
                    main,
                    "__file__",
                    str(Path(temp_dir) / "main.py"),
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                exit_code = main.main()

        self.assertEqual(exit_code, 0)
        self.assertIn("[+] Analysis complete.", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
