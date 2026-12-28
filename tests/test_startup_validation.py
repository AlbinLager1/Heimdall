import importlib.util
import io
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import main
from environment_validator import EnvironmentValidationError


HEADER = "timestamp,src_ip,dst_ip,protocol,dst_port,dns_query\n"
VALID_CSV = (
    HEADER
    + "2026-12-21T12:00:00,192.0.2.1,192.0.2.53,DNS,53,www.example.com\n"
)


def make_project(temp_dir):
    project_dir = Path(temp_dir)
    sample_dir = project_dir / "samples"
    sample_dir.mkdir()
    (sample_dir / "network_data.csv").write_text(
        VALID_CSV,
        encoding="utf-8",
    )
    return project_dir


def make_valid_modules():
    return {
        "network_analyzer": SimpleNamespace(
            analyze_network=lambda packets: {},
        ),
        "dns_analyzer": SimpleNamespace(
            analyze_dns=lambda packets: {},
        ),
        "dns_anomaly_detector": SimpleNamespace(
            detect_dns_anomalies=lambda statistics: {},
        ),
        "risk_classifier": SimpleNamespace(
            classify_dns_risk=lambda findings: {},
            SEVERITY_LEVELS=("LOW", "MEDIUM", "HIGH"),
        ),
    }


class StartupValidationIntegrationTests(unittest.TestCase):
    def run_module_without_analysis(self, module, project_dir):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.object(
                module,
                "__file__",
                str(project_dir / "main.py"),
            ),
            patch.object(module, "analyze_network") as analyze_network,
            patch.object(module, "analyze_dns") as analyze_dns,
            patch.object(
                module,
                "detect_dns_anomalies",
            ) as detect_anomalies,
            patch.object(module, "classify_dns_risk") as classify_risk,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            exit_code = module.main()
        return exit_code, stdout.getvalue(), stderr.getvalue(), (
            analyze_network,
            analyze_dns,
            detect_anomalies,
            classify_risk,
        )

    def assert_analysis_blocked(
        self,
        output,
        expected_exit_code,
        expected_message,
    ):
        exit_code, stdout, stderr, analyzers = output
        self.assertEqual(exit_code, expected_exit_code)
        self.assertIn(expected_message, stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(stdout, "")
        for analyzer in analyzers:
            analyzer.assert_not_called()

    def test_mocked_unsupported_python_stops_before_other_checks(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            with (
                patch.object(main.sys, "version_info", (3, 10, 9)),
                patch.object(
                    main,
                    "load_required_modules",
                ) as load_modules,
                patch.object(main, "load_data") as load_data,
            ):
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(
            output,
            2,
            "Startup validation failed: Python 3.11 or newer is required",
        )
        self.assertIn("found Python 3.10.9", output[2])
        load_modules.assert_not_called()
        load_data.assert_not_called()

    def test_missing_project_module_stops_before_input_is_read(self):
        def failing_importer(module_name):
            raise ModuleNotFoundError(
                "No module named 'network_analyzer'",
                name="network_analyzer",
            )

        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            with (
                patch(
                    "environment_validator.importlib.import_module",
                    side_effect=failing_importer,
                ),
                patch.object(main, "load_data") as load_data,
            ):
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(
            output,
            2,
            "Required project module 'network_analyzer'",
        )
        self.assertIn("missing or broken component", output[2])
        self.assertNotIn("[+] Analysis complete.", output[1])
        load_data.assert_not_called()

    def test_invalid_project_module_interface_stops_before_input_is_read(self):
        modules = make_valid_modules()
        modules["network_analyzer"] = SimpleNamespace()

        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            with (
                patch(
                    "environment_validator.importlib.import_module",
                    side_effect=lambda name: modules[name],
                ),
                patch.object(main, "load_data") as load_data,
            ):
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(
            output,
            2,
            "Required interface 'network_analyzer.analyze_network' is missing",
        )
        load_data.assert_not_called()

    def test_invalid_severity_configuration_stops_before_input_is_read(self):
        modules = make_valid_modules()
        modules["risk_classifier"] = SimpleNamespace(
            classify_dns_risk=lambda findings: {},
            SEVERITY_LEVELS=("LOW", "HIGH"),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            with (
                patch(
                    "environment_validator.importlib.import_module",
                    side_effect=lambda name: modules[name],
                ),
                patch.object(main, "load_data") as load_data,
            ):
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(
            output,
            2,
            "Required interface 'risk_classifier.SEVERITY_LEVELS' "
            "is missing or invalid",
        )
        self.assertIn(
            "expected exactly ('LOW', 'MEDIUM', 'HIGH') in that order",
            output[2],
        )
        load_data.assert_not_called()

    def test_missing_environment_validator_reports_controlled_error(self):
        spec = importlib.util.spec_from_file_location(
            "main_without_environment_validator",
            main.__file__,
        )
        isolated_main = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"environment_validator": None}):
            spec.loader.exec_module(isolated_main)

        with tempfile.TemporaryDirectory() as temp_dir:
            output = self.run_module_without_analysis(
                isolated_main,
                Path(temp_dir),
            )

        self.assert_analysis_blocked(
            output,
            2,
            "Startup validation failed: required file "
            "'environment_validator.py' is missing",
        )

    def test_environment_error_escapes_terminal_control_characters(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            with (
                patch.object(
                    main,
                    "load_required_modules",
                    side_effect=EnvironmentValidationError(
                        "bad \x1b[31m\x07 module"
                    ),
                ),
                patch.object(main, "load_data") as load_data,
            ):
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(
            output,
            2,
            "Startup validation failed",
        )
        self.assertIn("\\x1b", output[2])
        self.assertIn("\\x07", output[2])
        self.assertNotIn("\x1b", output[2])
        self.assertNotIn("\x07", output[2])
        load_data.assert_not_called()

    def test_input_error_escapes_terminal_control_characters(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            with patch.object(
                main,
                "INPUT_FILE",
                "bad\x1b[31m.csv",
            ):
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(output, 1, "not found")
        self.assertIn("\\x1b", output[2])
        self.assertNotIn("\x1b", output[2])

    def test_directory_is_rejected_before_open(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = Path(temp_dir)
            sample_path = project_dir / "samples" / "network_data.csv"
            sample_path.mkdir(parents=True)
            with patch.object(
                main,
                "open",
                create=True,
            ) as open_mock:
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(
            output,
            1,
            "is a directory, not a regular file",
        )
        open_mock.assert_not_called()

    def test_unreadable_file_is_reported_without_running_analysis(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            with patch.object(
                main,
                "open",
                side_effect=PermissionError(
                    13,
                    "Permission denied",
                ),
                create=True,
            ):
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(
            output,
            1,
            "Input file: samples/network_data.csv is not readable; "
            "check the file permissions",
        )

    def test_detected_non_regular_path_is_rejected_before_open(self):
        fake_stat = SimpleNamespace(st_mode=stat.S_IFIFO)
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            with (
                patch.object(main.os, "stat", return_value=fake_stat),
                patch.object(main, "open", create=True) as open_mock,
            ):
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(
            output,
            1,
            "is not a regular file; provide a readable regular file",
        )
        open_mock.assert_not_called()

    def test_opened_non_regular_file_is_rejected_by_fstat(self):
        fake_stat = SimpleNamespace(st_mode=stat.S_IFIFO)
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            with (
                patch.object(main.os, "fstat", return_value=fake_stat),
                patch.object(
                    main,
                    "open",
                    wraps=open,
                    create=True,
                ) as open_mock,
            ):
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(
            output,
            1,
            "is not a regular file; provide a readable regular file",
        )
        self.assertEqual(open_mock.call_count, 1)

    def test_os_error_hides_sensitive_text_and_reports_errno(self):
        sensitive_error = OSError(
            5,
            "secret\x1b /home/alice/private.csv",
            "/home/alice/private.csv",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            with patch.object(
                main,
                "open",
                side_effect=sensitive_error,
                create=True,
            ):
                output = self.run_module_without_analysis(
                    main,
                    project_dir,
                )

        self.assert_analysis_blocked(
            output,
            1,
            "could not be read; check that it is a readable regular file "
            "(errno 5)",
        )
        self.assertNotIn("secret", output[2])
        self.assertNotIn("/home/alice", output[2])
        self.assertNotIn("private.csv", output[2])
        self.assertNotIn("\x1b", output[2])

    def test_invalid_utf8_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = Path(temp_dir)
            sample_dir = project_dir / "samples"
            sample_dir.mkdir()
            (sample_dir / "network_data.csv").write_bytes(b"\xff\xfe")
            output = self.run_module_without_analysis(
                main,
                project_dir,
            )

        self.assert_analysis_blocked(
            output,
            1,
            "is not valid UTF-8 text; provide a UTF-8 encoded CSV file",
        )

    def test_valid_input_is_opened_only_once(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                patch.object(
                    main,
                    "open",
                    wraps=open,
                    create=True,
                ) as open_mock,
                patch.object(
                    main,
                    "__file__",
                    str(project_dir / "main.py"),
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                exit_code = main.main()

        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("[+] Analysis complete.", stdout.getvalue())
        self.assertEqual(open_mock.call_count, 1)

    def test_symlink_to_readable_regular_file_is_accepted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = Path(temp_dir)
            sample_dir = project_dir / "samples"
            sample_dir.mkdir()
            target = project_dir / "dataset.csv"
            target.write_text(VALID_CSV, encoding="utf-8")
            os.symlink(
                target,
                sample_dir / "network_data.csv",
            )
            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                patch.object(
                    main,
                    "__file__",
                    str(project_dir / "main.py"),
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                exit_code = main.main()

        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("[+] Analysis complete.", stdout.getvalue())

    def test_analysis_works_from_a_different_working_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = make_project(temp_dir)
            work_dir = project_dir / "elsewhere"
            work_dir.mkdir()
            original_cwd = Path.cwd()
            stdout = io.StringIO()
            stderr = io.StringIO()
            try:
                os.chdir(work_dir)
                with (
                    patch.object(
                        main,
                        "__file__",
                        str(project_dir / "main.py"),
                    ),
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
                    exit_code = main.main()
            finally:
                os.chdir(original_cwd)

        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("[+] Analysis complete.", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
