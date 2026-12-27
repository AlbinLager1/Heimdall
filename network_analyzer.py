
from collections import Counter

from normalization import normalize_protocol


def analyze_network(packets):
    protocol_counts = Counter()
    source_ips = set()
    destination_ips = set()

    for packet in packets:
        protocol = normalize_protocol(packet["protocol"])

        protocol_counts[protocol] += 1
        source_ips.add(packet["src_ip"])
        destination_ips.add(packet["dst_ip"])

    return {
        "total_packets": len(packets),
        "protocol_counts": dict(protocol_counts),
        "unique_sources": len(source_ips),
        "unique_destinations": len(destination_ips)
    }



