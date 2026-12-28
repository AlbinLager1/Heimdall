"""Validate the runtime environment before Heimdall starts."""

import importlib
import sys


MINIMUM_PYTHON_VERSION = (3, 11)
REQUIRED_MODULES = (
    "network_analyzer",
    "dns_analyzer",
    "dns_anomaly_detector",
    "risk_classifier",
)
REQUIRED_FUNCTIONS = (
    ("network_analyzer", "analyze_network"),
    ("dns_analyzer", "analyze_dns"),
    ("dns_anomaly_detector", "detect_dns_anomalies"),
    ("risk_classifier", "classify_dns_risk"),
)
EXPECTED_SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH")


class EnvironmentValidationError(Exception):
    """Report an environment problem that prevents Heimdall from running."""


def validate_python_version():
    current = sys.version_info
    if tuple(current[:2]) < MINIMUM_PYTHON_VERSION:
        required = ".".join(str(part) for part in MINIMUM_PYTHON_VERSION)
        actual = ".".join(str(part) for part in current[:3])
        raise EnvironmentValidationError(
            f"Python {required} or newer is required; found Python {actual}. "
            "Run Heimdall with a supported Python version."
        )


def _validate_severity_levels(modules):
    risk_classifier = modules["risk_classifier"]
    severity_levels = getattr(risk_classifier, "SEVERITY_LEVELS", None)
    valid = (
        isinstance(severity_levels, tuple)
        and severity_levels == EXPECTED_SEVERITY_LEVELS
    )
    if not valid:
        raise EnvironmentValidationError(
            "Required interface 'risk_classifier.SEVERITY_LEVELS' is "
            "missing or invalid; expected exactly ('LOW', 'MEDIUM', 'HIGH') "
            "in that order. Verify that the complete Heimdall project "
            "is present."
        )


def _validate_interfaces(modules):
    for module_name, function_name in REQUIRED_FUNCTIONS:
        interface = f"{module_name}.{function_name}"
        function = getattr(modules[module_name], function_name, None)
        if function is None:
            raise EnvironmentValidationError(
                f"Required interface '{interface}' is missing. "
                "Verify that the complete Heimdall project is present."
            )
        if not callable(function):
            raise EnvironmentValidationError(
                f"Required interface '{interface}' is not callable. "
                "Verify that the complete Heimdall project is present."
            )
    _validate_severity_levels(modules)


def load_required_modules(importer=None):
    if importer is None:
        importer = importlib.import_module

    modules = {}
    for module_name in REQUIRED_MODULES:
        try:
            modules[module_name] = importer(module_name)
        except ImportError as error:
            dependency = getattr(error, "name", None) or module_name
            raise EnvironmentValidationError(
                f"Required project module '{module_name}' could not be "
                f"imported; missing or broken component '{dependency}'. "
                "Verify that the complete Heimdall project is present."
            ) from error

    _validate_interfaces(modules)
    return modules
