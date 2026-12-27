
import math

from collections import Counter
from statistics import mean

from normalization import normalize_domain, normalize_protocol


def calculate_entropy(text):
    if not text:
        return 0.0

    counts = Counter(text)
    entropy = 0.0

    for count in counts.values():
        probability = count / len(text)
        entropy -= probability * math.log2(probability)

    return entropy


def analyze_dns(packets):
    queries = []

    for packet in packets:
        protocol = normalize_protocol(packet["protocol"])

        if protocol == "DNS":
            raw_domain = packet["dns_query"]

            if not isinstance(raw_domain, str):
                continue

            domain = normalize_domain(raw_domain)

            if domain:
                queries.append(domain)

    lengths = [len(domain) for domain in queries]
    domain_counts = Counter(queries)

    domain_statistics = []

    for domain, count in domain_counts.items():
        first_label = domain.split(".")[0]

        domain_statistics.append({
            "domain": domain,
            "length": len(domain),
            "entropy": calculate_entropy(first_label),
            "query_count": count
        })

    return {
        "total_queries": len(queries),
        "unique_domains": len(set(queries)),
        "domain_counts": dict(domain_counts),
        "average_length": mean(lengths) if lengths else 0,
        "max_length": max(lengths) if lengths else 0,
        "domain_statistics": domain_statistics
    }
