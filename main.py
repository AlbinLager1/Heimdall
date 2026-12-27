
import csv
import sys
from pathlib import Path

from network_analyzer import analyze_network
from dns_analyzer import analyze_dns


INPUT_FILE = "samples/network_data.csv"


def load_data(filename):
    with open(filename, "r", encoding="utf-8") as file:
        if not any(line.strip() for line in file):
            return []

        file.seek(0)
        return list(csv.DictReader(file))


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
        print(
            f"{domain['domain']:<30} "
            f"{domain['length']:>7} "
            f"{domain['entropy']:>9.2f} "
            f"{domain['query_count']:>9}"
        )


    print("\n[+] Analysis complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
