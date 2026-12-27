import copy
import unittest

from dns_analyzer import analyze_dns, calculate_entropy
from network_analyzer import analyze_network
from normalization import normalize_domain, normalize_protocol


class NormalizationFunctionTests(unittest.TestCase):
    def test_normalize_protocol_trims_and_uppercases(self):
        self.assertEqual(normalize_protocol(" dns "), "DNS")
        self.assertEqual(normalize_protocol("tCp"), "TCP")

    def test_normalize_protocol_is_idempotent(self):
        normalized = normalize_protocol(" tcp ")

        self.assertEqual(normalize_protocol(normalized), normalized)

    def test_normalize_protocol_preserves_non_string_values(self):
        for value in (None, 123, ["DNS"]):
            self.assertIs(normalize_protocol(value), value)

    def test_normalize_domain_trims_and_lowercases(self):
        self.assertEqual(normalize_domain(" Example.COM "), "example.com")

    def test_normalize_domain_removes_valid_trailing_root_dot(self):
        self.assertEqual(normalize_domain(" Example.COM. "), "example.com")
        self.assertEqual(normalize_domain("example.com."), "example.com")
        self.assertEqual(normalize_domain("sub.example.com."), "sub.example.com")

    def test_normalize_domain_preserves_malformed_label_structures(self):
        malformed_domains = (
            "example.com..",
            "example..com.",
            ".example.com.",
            ".",
            "..",
        )

        for domain in malformed_domains:
            self.assertEqual(normalize_domain(domain), domain)

    def test_normalize_domain_is_idempotent(self):
        domains = (
            " Example.COM ",
            " Example.COM. ",
            "example.com",
            "example.com.",
            "example.com..",
            "example..com.",
            ".example.com.",
            ".",
            "..",
        )

        for domain in domains:
            normalized = normalize_domain(domain)
            self.assertEqual(normalize_domain(normalized), normalized)

    def test_normalize_domain_preserves_non_string_values(self):
        for value in (None, 123, ["example.com"]):
            self.assertIs(normalize_domain(value), value)

    def test_normalize_domain_empty_and_whitespace(self):
        for value in ("", "   ", "\t\n"):
            self.assertEqual(normalize_domain(value), "")


class NetworkAnalyzerNormalizationTests(unittest.TestCase):
    def test_analyze_network_combines_normalized_protocols(self):
        packets = [
            {
                "protocol": " tcp ",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.1",
            },
            {
                "protocol": "TCP",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.2",
            },
            {
                "protocol": " dns ",
                "src_ip": "192.0.2.2",
                "dst_ip": "198.51.100.3",
            },
        ]

        result = analyze_network(packets)

        self.assertEqual(result["total_packets"], 3)
        self.assertEqual(result["protocol_counts"], {"TCP": 2, "DNS": 1})
        self.assertEqual(result["unique_sources"], 2)
        self.assertEqual(result["unique_destinations"], 3)

    def test_analyze_network_does_not_coerce_non_string_protocols(self):
        packets = [
            {"protocol": None, "src_ip": "192.0.2.1", "dst_ip": "198.51.100.1"},
            {"protocol": 123, "src_ip": "192.0.2.2", "dst_ip": "198.51.100.2"},
        ]

        result = analyze_network(packets)

        self.assertEqual(result["protocol_counts"], {None: 1, 123: 1})


class DnsAnalyzerNormalizationTests(unittest.TestCase):
    def test_analyze_dns_normalizes_protocol_and_domain(self):
        packets = [
            {"protocol": " dns ", "dns_query": " Example.COM "},
            {"protocol": "DNS", "dns_query": "example.com"},
        ]

        result = analyze_dns(packets)

        self.assertEqual(result["total_queries"], 2)
        self.assertEqual(result["unique_domains"], 1)
        self.assertEqual(result["domain_counts"], {"example.com": 2})
        self.assertEqual(result["average_length"], len("example.com"))
        self.assertEqual(result["max_length"], len("example.com"))
        self.assertEqual(
            result["domain_statistics"],
            [
                {
                    "domain": "example.com",
                    "length": len("example.com"),
                    "entropy": calculate_entropy("example"),
                    "query_count": 2,
                }
            ],
        )

    def test_analyze_dns_ignores_empty_and_whitespace_only_names(self):
        packets = [
            {"protocol": "DNS", "dns_query": ""},
            {"protocol": "DNS", "dns_query": "   "},
            {"protocol": "DNS", "dns_query": "\t\n"},
        ]

        result = analyze_dns(packets)

        self.assertEqual(result["total_queries"], 0)
        self.assertEqual(result["unique_domains"], 0)
        self.assertEqual(result["domain_counts"], {})
        self.assertEqual(result["average_length"], 0)
        self.assertEqual(result["max_length"], 0)
        self.assertEqual(result["domain_statistics"], [])

    def test_analyze_dns_ignores_non_string_domains_without_crashing(self):
        packets = [
            {"protocol": "DNS", "dns_query": None},
            {"protocol": "DNS", "dns_query": 123},
            {"protocol": "DNS", "dns_query": ["example.com"]},
            {"protocol": "DNS", "dns_query": " Example.org "},
        ]

        result = analyze_dns(packets)

        self.assertEqual(result["total_queries"], 1)
        self.assertEqual(result["domain_counts"], {"example.org": 1})
        self.assertEqual(result["domain_statistics"][0]["domain"], "example.org")

    def test_analyze_dns_aggregates_names_with_and_without_root_dot(self):
        packets = [
            {"protocol": "DNS", "dns_query": " Example.COM. "},
            {"protocol": "DNS", "dns_query": "example.com"},
        ]

        result = analyze_dns(packets)

        self.assertEqual(result["total_queries"], 2)
        self.assertEqual(result["unique_domains"], 1)
        self.assertEqual(result["domain_counts"], {"example.com": 2})
        self.assertEqual(result["domain_statistics"][0]["query_count"], 2)

    def test_analyze_dns_separates_malformed_names_from_canonical_names(self):
        packets = [
            {"protocol": "DNS", "dns_query": "example.com"},
            {"protocol": "DNS", "dns_query": "example.com."},
            {"protocol": "DNS", "dns_query": "example.com.."},
            {"protocol": "DNS", "dns_query": "example..com."},
            {"protocol": "DNS", "dns_query": ".example.com."},
            {"protocol": "DNS", "dns_query": "."},
            {"protocol": "DNS", "dns_query": ".."},
        ]

        result = analyze_dns(packets)

        self.assertEqual(result["total_queries"], 7)
        self.assertEqual(result["unique_domains"], 6)
        self.assertEqual(
            result["domain_counts"],
            {
                "example.com": 2,
                "example.com..": 1,
                "example..com.": 1,
                ".example.com.": 1,
                ".": 1,
                "..": 1,
            },
        )


class PacketMutationRegressionTests(unittest.TestCase):
    def test_analyzers_do_not_modify_packet_dictionaries(self):
        packets = [
            {
                "protocol": " dns ",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.1",
                "dns_query": " Example.COM ",
            },
            {
                "protocol": " tcp ",
                "src_ip": "192.0.2.2",
                "dst_ip": "198.51.100.2",
                "dns_query": "",
            },
        ]
        original_packets = copy.deepcopy(packets)

        analyze_network(packets)
        analyze_dns(packets)

        self.assertEqual(packets, original_packets)


if __name__ == "__main__":
    unittest.main()
