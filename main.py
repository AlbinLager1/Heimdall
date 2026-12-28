
import csv
import os
import stat
import sys
import unicodedata
from pathlib import Path
import argparse

try:
    from environment_validator import (
        EnvironmentValidationError,
        load_required_modules,
        validate_python_version,
    )
except ModuleNotFoundError as error:
    if error.name != "environment_validator":
        raise
    _ENVIRONMENT_VALIDATOR_ERROR = (
        "Startup validation failed: required file 'environment_validator.py' "
        "is missing. Verify that the complete Heimdall project is present."
    )
else:
    _ENVIRONMENT_VALIDATOR_ERROR = None


INPUT_FILE = "samples/network_data.csv"


class InputFileError(Exception):
    """Raised when the input path is not a regular file."""


def analyze_network(*args, **kwargs):
    from network_analyzer import analyze_network as implementation
    return implementation(*args, **kwargs)


def analyze_dns(*args, **kwargs):
    from dns_analyzer import analyze_dns as implementation
    return implementation(*args, **kwargs)


def detect_dns_anomalies(*args, **kwargs):
    from dns_anomaly_detector import (
        detect_dns_anomalies as implementation,
    )
    return implementation(*args, **kwargs)


def classify_dns_risk(*args, **kwargs):
    from risk_classifier import classify_dns_risk as implementation
    return implementation(*args, **kwargs)


def escape_terminal_text(value):
    """Escape control and formatting characters for safe terminal display."""
    text = value if isinstance(value, str) else str(value)
    escaped = []

    for character in text:
        if unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
            code_point = ord(character)
            if code_point <= 0xFF:
                escaped.append(f"\\x{code_point:02x}")
            elif code_point <= 0xFFFF:
                escaped.append(f"\\u{code_point:04x}")
            else:
                escaped.append(f"\\U{code_point:08x}")
        else:
            escaped.append(character)

    return "".join(escaped)


def _report_input_error(message):
    text = f"Input file: {INPUT_FILE} {message}"
    print(escape_terminal_text(text), file=sys.stderr)
    return 1


def _ensure_regular_input_path(filename):
    path_mode = os.stat(filename).st_mode
    if stat.S_ISDIR(path_mode):
        raise IsADirectoryError
    if not stat.S_ISREG(path_mode):
        raise InputFileError("Input path is not a regular file")


def load_data(filename):
    _ensure_regular_input_path(filename)

    with open(filename, "r", encoding="utf-8") as file:
        file_mode = os.fstat(file.fileno()).st_mode
        if not stat.S_ISREG(file_mode):
            raise InputFileError("Input is not a regular file")

        if not any(line.strip() for line in file):
            return []

        file.seek(0)
        return list(csv.DictReader(file))

def parse_arguments():
    """ Function to read command-line flags."""
    parser = argparse.ArgumentParser ( 
    description = "Heimdall analyzes network traffic and DNS queries from CSV file."
    )
    parser.add_argument(
    "--version",
    action="version",
    version="Heimdall 0.1.0",
    help="show the version and exit",
    )
    return parser.parse_args()





def main():
    if _ENVIRONMENT_VALIDATOR_ERROR is not None:
        print(
            escape_terminal_text(_ENVIRONMENT_VALIDATOR_ERROR),
            file=sys.stderr,
        )
        return 2

    try:
        validate_python_version()
        required_modules = load_required_modules()
    except EnvironmentValidationError as error:
        message = f"Startup validation failed: {error}"
        print(escape_terminal_text(message), file=sys.stderr)
        return 2

    filename = Path(__file__).parent / INPUT_FILE

    try:
        packets = load_data(filename)
    except FileNotFoundError:
        return _report_input_error("not found")
    except IsADirectoryError:
        return _report_input_error("is a directory, not a regular file")
    except PermissionError:
        return _report_input_error(
            "is not readable; check the file permissions"
        )
    except InputFileError:
        return _report_input_error(
            "is not a regular file; provide a readable regular file"
        )
    except UnicodeDecodeError:
        return _report_input_error(
            "is not valid UTF-8 text; provide a UTF-8 encoded CSV file"
        )
    except OSError as error:
        errno_detail = (
            f" (errno {error.errno})"
            if error.errno is not None
            else ""
        )
        return _report_input_error(
            "could not be read; check that it is a readable regular file"
            f"{errno_detail}"
        )

    if not packets:
        return _report_input_error("contains no packet records")

    print("=" * 45)
    print("HEIMDALL v0.1")
    print("Network Threat Detection System")
    print("=" * 45)

    network = analyze_network(packets)
    dns = analyze_dns(packets)
    anomalies = detect_dns_anomalies(dns["domain_statistics"])

    try:
        security_alerts = classify_dns_risk(anomalies["anomalies"])
    except (TypeError, ValueError) as error:
        print(
            "Security classification failed: "
            f"{escape_terminal_text(error)}",
            file=sys.stderr,
        )
        return 1

    print("\n[ NETWORK ANALYSIS ]")
    print(f"Total packets: {network['total_packets']}")
    print(f"Unique sources: {network['unique_sources']}")
    print(f"Unique destinations: {network['unique_destinations']}")

    print("\nProtocol distribution:")

    for protocol, count in network["protocol_counts"].items():
        print(f"  {protocol}: {count}")

    print("\n[ DNS ANALYSIS ]")
    print(f"Total queries: {dns['total_queries']}")
    print(f"Unique domains: {dns['unique_domains']}")
    print(f"Average domain length: {dns['average_length']:.2f}")
    print(f"Maximum domain length: {dns['max_length']}")


    print("\n[ DNS DOMAIN STATISTICS ]")

    print(f"{'Domain':<30} {'Length':>7} {'Entropy':>9} {'Queries':>9}")
    print("-" * 60)

    for domain in dns["domain_statistics"]:
        display_domain = escape_terminal_text(domain["domain"])
        print(
            f"{display_domain:<30} "
            f"{domain['length']:>7} "
            f"{domain['entropy']:>9.2f} "
            f"{domain['query_count']:>9}"
        )

    print("\n[ DNS ANOMALY DETECTION ]")
    if not anomalies["anomalies"]:
        print("No DNS anomalies detected.")
    else:
        print(f"Flagged domains: {anomalies['flagged_domain_count']}")
        print(f"Triggered rules: {anomalies['total_anomalies']}")
        for finding in anomalies["anomalies"]:
            print(f"  {escape_terminal_text(finding['domain'])}")
            for reason in finding["reasons"]:
                print(
                    f"    - {escape_terminal_text(reason['rule'])}: "
                    f"{escape_terminal_text(reason['message'])}"
                )

    print("\n[ SECURITY ALERTS ]")
    if not security_alerts["alerts"]:
        print("No security alerts generated.")
    else:
        for alert in security_alerts["alerts"]:
            print(
                f"  [{alert['severity']}] "
                f"{escape_terminal_text(alert['domain'])} "
                f"(risk score: {alert['risk_score']}/100, heuristic)"
            )
            rules = ", ".join(
                escape_terminal_text(rule)
                for rule in alert["contributing_rules"]
            )
            print(f"    Contributing rules: {rules}")
            for reason in alert["reasons"]:
                print(
                    f"    - {escape_terminal_text(reason['rule'])}: "
                    f"{escape_terminal_text(reason['message'])}"
                )
            print(
                "    Recommendation: "
                f"{escape_terminal_text(alert['recommendation'])}"
            )

    print("\nSecurity alert summary:")
    for severity in required_modules["risk_classifier"].SEVERITY_LEVELS:
        print(
            f"  {severity}: "
            f"{security_alerts['severity_counts'][severity]}"
        )


    print("\n[+] Analysis complete.")
    return 0


if __name__ == "__main__":
    parse_arguments()
    raise SystemExit(main())




