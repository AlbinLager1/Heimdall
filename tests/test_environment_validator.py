import unittest
from types import SimpleNamespace
from unittest.mock import patch

import environment_validator
from environment_validator import (
    EnvironmentValidationError,
    load_required_modules,
    validate_python_version,
)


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


def make_importer(modules):
    def importer(module_name):
        return modules[module_name]

    return importer


class PythonVersionValidationTests(unittest.TestCase):
    def test_supported_minimum_and_newer_versions_are_accepted(self):
        for version in ((3, 11, 0), (3, 12, 1), (3, 14, 0)):
            with self.subTest(version=version):
                with patch.object(
                    environment_validator.sys,
                    "version_info",
                    version,
                ):
                    validate_python_version()

    def test_older_python_version_is_rejected_with_actionable_error(self):
        with patch.object(
            environment_validator.sys,
            "version_info",
            (3, 10, 9),
        ):
            with self.assertRaises(EnvironmentValidationError) as context:
                validate_python_version()

        message = str(context.exception)
        self.assertIn("Python 3.11 or newer is required", message)
        self.assertIn("found Python 3.10.9", message)
        self.assertIn("supported Python version", message)


class RequiredModuleValidationTests(unittest.TestCase):
    def test_required_modules_and_interfaces_are_validated(self):
        imported = []
        modules = make_valid_modules()

        def importer(module_name):
            imported.append(module_name)
            return modules[module_name]

        result = load_required_modules(importer=importer)

        self.assertEqual(
            imported,
            list(environment_validator.REQUIRED_MODULES),
        )
        self.assertEqual(result, modules)

    def test_missing_module_reports_component_and_preserves_cause(self):
        cause = ModuleNotFoundError(
            "No module named 'normalization'",
            name="normalization",
        )

        def failing_importer(module_name):
            raise cause

        with self.assertRaises(EnvironmentValidationError) as context:
            load_required_modules(importer=failing_importer)

        message = str(context.exception)
        self.assertIn("network_analyzer", message)
        self.assertIn("normalization", message)
        self.assertIn("complete Heimdall project", message)
        self.assertIs(context.exception.__cause__, cause)

    def test_missing_required_function_is_rejected(self):
        modules = make_valid_modules()
        modules["network_analyzer"] = SimpleNamespace()

        with self.assertRaises(EnvironmentValidationError) as context:
            load_required_modules(importer=make_importer(modules))

        message = str(context.exception)
        self.assertIn("network_analyzer.analyze_network", message)
        self.assertIn("missing", message)
        self.assertIn("complete Heimdall project", message)

    def test_non_callable_required_function_is_rejected(self):
        modules = make_valid_modules()
        modules["dns_analyzer"] = SimpleNamespace(
            analyze_dns="not callable",
        )

        with self.assertRaises(EnvironmentValidationError) as context:
            load_required_modules(importer=make_importer(modules))

        message = str(context.exception)
        self.assertIn("dns_analyzer.analyze_dns", message)
        self.assertIn("not callable", message)
        self.assertIn("complete Heimdall project", message)

    def test_invalid_severity_levels_are_rejected(self):
        invalid_values = (
            None,
            ["LOW", "MEDIUM", "HIGH"],
            (),
            ("LOW", "LOW"),
            ("LOW", ""),
            ("LOW", 1),
            ("INVALID",),
            ("LOW", "HIGH"),
            ("HIGH", "MEDIUM", "LOW"),
            ("LOW", "MEDIUM", "HIGH", "CRITICAL"),
            ("LOW", "MEDIUM", " HIGH"),
        )
        for value in invalid_values:
            with self.subTest(value=value):
                modules = make_valid_modules()
                modules["risk_classifier"] = SimpleNamespace(
                    classify_dns_risk=lambda findings: {},
                    SEVERITY_LEVELS=value,
                )
                with self.assertRaises(
                    EnvironmentValidationError
                ) as context:
                    load_required_modules(importer=make_importer(modules))

                message = str(context.exception)
                self.assertIn(
                    "risk_classifier.SEVERITY_LEVELS",
                    message,
                )
                self.assertIn(
                    "expected exactly ('LOW', 'MEDIUM', 'HIGH')",
                    message,
                )
                self.assertIn("in that order", message)
                self.assertIn("complete Heimdall project", message)


if __name__ == "__main__":
    unittest.main()
