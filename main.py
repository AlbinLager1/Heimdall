
import csv
import sys
import unicodedata
from pathlib import Path
import argparse

from network_analyzer import analyze_network
from dns_analyzer import analyze_dns
from dns_anomaly_detector import detect_dns_anomalies
from risk_classifier import SEVERITY_LEVELS, classify_dns_risk


INPUT_FILE = "samples/network_data.csv"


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


def load_data(filename):
    with open(filename, "r", encoding="utf-8") as file:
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
    print("=" * 45)
    print("HEIMDALL v0.1")
    print("Network Threat Detection System")
    print("=" * 45)

    filename = Path(__file__).parent / INPUT_FILE

    try:
        packets = load_data(filename)
    except FileNotFoundError:
        print(f"Input file: {INPUT_FILE} not found", file=sys.stderr)
        return 1

    if not packets:
        print(
            f"Input file: {INPUT_FILE} contains no packet records",
            file=sys.stderr,
        )
        return 1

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
    for severity in SEVERITY_LEVELS:
        print(
            f"  {severity}: "
            f"{security_alerts['severity_counts'][severity]}"
        )


    print("\n[+] Analysis complete.")
    return 0


if __name__ == "__main__":
    parse_arguments()
    raise SystemExit(main())




