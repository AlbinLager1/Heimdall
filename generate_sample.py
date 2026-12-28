
import csv
import random

from datetime import datetime, timedelta
from pathlib import Path


random.seed(42)

OUTPUT_FILE = Path(__file__).parent / "samples/network_data.csv"

DOMAINS = [
    "www.example.com",
    "mail.example.com",
    "shop.example.com",
    "api.example.com",
    "login.example.org",
    "files.example.org",
    "updates.example.net",
    "cloud.example.net",
    "test.example.com",
    "internal.example.org"
]


def generate_data():
    packets = []

    protocols = (
        ["TCP"] * 450
        + ["DNS"] * 300
        + ["UDP"] * 200
        + ["ICMP"] * 50
    )

    random.shuffle(protocols)

    start_time = datetime(2026, 12, 21, 12, 0, 0)

    for i, protocol in enumerate(protocols):

        timestamp = start_time + timedelta(seconds=i)

        src_ip = f"192.0.2.{random.randint(10, 30)}"  # nosec B311
        dst_ip = f"198.51.100.{random.randint(10, 20)}"  # nosec B311

        dst_port = ""
        dns_query = ""

        if protocol == "TCP":
            dst_port = random.choice([80, 443, 22, 25])  # nosec B311

        elif protocol == "UDP":
            dst_port = random.choice([123, 161, 500])  # nosec B311

        elif protocol == "DNS":
            dst_port = 53
            dst_ip = "192.0.2.53"
            dns_query = random.choice(DOMAINS)  # nosec B311

        packets.append({
            "timestamp": timestamp.isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "dst_port": dst_port,
            "dns_query": dns_query
        })

    return packets


def main():
    packets = generate_data()

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "timestamp",
                "src_ip",
                "dst_ip",
                "protocol",
                "dst_port",
                "dns_query"
            ]
        )

        writer.writeheader()
        writer.writerows(packets)

    print(f"[+] Generated {len(packets)} network records.")
    print(f"[+] Saved to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
