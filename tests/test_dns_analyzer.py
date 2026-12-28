import math
import unittest

from dns_analyzer import analyze_dns, calculate_entropy


class EntropyRegressionTests(unittest.TestCase):
    def test_entropy_of_empty_string_is_zero(self):
        self.assertEqual(calculate_entropy(""), 0.0)

    def test_entropy_of_repeated_character_is_zero(self):
        for text in ("a", "aaaa"):
            with self.subTest(text=text):
                self.assertAlmostEqual(
                    calculate_entropy(text),
                    0.0,
                    places=12,
                )

    def test_entropy_of_uniform_distributions_matches_expected_values(self):
        expected_values = {
            "aabb": 1.0,
            "abcd": 2.0,
        }

        for text, expected in expected_values.items():
            with self.subTest(text=text):
                self.assertAlmostEqual(
                    calculate_entropy(text),
                    expected,
                    places=12,
                )

    def test_entropy_of_non_uniform_distribution_matches_formula(self):
        text = "aaab"
        expected = -(
            (3 / 4) * math.log2(3 / 4)
            + (1 / 4) * math.log2(1 / 4)
        )

        self.assertAlmostEqual(
            calculate_entropy(text),
            expected,
            places=12,
        )


class DnsAnalyzerRegressionTests(unittest.TestCase):
    def test_empty_packet_list_returns_zero_statistics(self):
        result = analyze_dns([])

        self.assertEqual(result["total_queries"], 0)
        self.assertEqual(result["unique_domains"], 0)
        self.assertEqual(result["domain_counts"], {})
        self.assertEqual(result["average_length"], 0)
        self.assertEqual(result["max_length"], 0)
        self.assertEqual(result["domain_statistics"], [])

    def test_non_dns_packets_are_ignored(self):
        packets = [
            {"protocol": "TCP", "dns_query": "ignored.example.com"},
            {"protocol": "UDP", "dns_query": "ignored.example.org"},
            {"protocol": "ICMP", "dns_query": "ignored.example.net"},
            {"protocol": "DNS", "dns_query": "www.example.com"},
            {"protocol": "DNS", "dns_query": "mail.example.org"},
        ]

        result = analyze_dns(packets)

        self.assertEqual(result["total_queries"], 2)
        self.assertEqual(result["unique_domains"], 2)
        self.assertEqual(
            result["domain_counts"],
            {"www.example.com": 1, "mail.example.org": 1},
        )
        expected_average = (
            len("www.example.com") + len("mail.example.org")
        ) / 2
        self.assertAlmostEqual(
            result["average_length"],
            expected_average,
            places=12,
        )
        self.assertEqual(result["max_length"], len("mail.example.org"))

    def test_non_dns_only_packet_list_returns_zero_statistics(self):
        packets = [
            {
                "protocol": "TCP",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.1",
                "dns_query": "ignored.example.com",
            },
            {
                "protocol": "UDP",
                "src_ip": "192.0.2.2",
                "dst_ip": "198.51.100.2",
                "dns_query": "ignored.example.org",
            },
            {
                "protocol": "ICMP",
                "src_ip": "192.0.2.3",
                "dst_ip": "198.51.100.3",
            },
        ]

        result = analyze_dns(packets)

        self.assertEqual(result["total_queries"], 0)
        self.assertEqual(result["unique_domains"], 0)
        self.assertEqual(result["domain_counts"], {})
        self.assertEqual(result["average_length"], 0)
        self.assertEqual(result["max_length"], 0)
        self.assertEqual(result["domain_statistics"], [])

    def test_repeated_queries_are_aggregated(self):
        packets = [
            {"protocol": "DNS", "dns_query": "www.example.com"},
            {"protocol": "DNS", "dns_query": "www.example.com"},
            {"protocol": "DNS", "dns_query": "mail.example.org"},
        ]

        result = analyze_dns(packets)

        self.assertEqual(result["total_queries"], 3)
        self.assertEqual(result["unique_domains"], 2)
        self.assertEqual(
            result["domain_counts"],
            {"www.example.com": 2, "mail.example.org": 1},
        )

        stats_by_domain = {
            entry["domain"]: entry
            for entry in result["domain_statistics"]
        }
        self.assertEqual(len(result["domain_statistics"]), 2)
        self.assertEqual(
            set(stats_by_domain),
            {"www.example.com", "mail.example.org"},
        )
        self.assertEqual(
            stats_by_domain["www.example.com"]["query_count"],
            2,
        )
        self.assertEqual(
            stats_by_domain["mail.example.org"]["query_count"],
            1,
        )

    def test_average_length_is_weighted_by_query_occurrences(self):
        short_domain = "a.example.com"
        long_domain = "small.example.com"
        packets = [
            {"protocol": "DNS", "dns_query": short_domain},
            {"protocol": "DNS", "dns_query": long_domain},
            {"protocol": "DNS", "dns_query": long_domain},
        ]

        result = analyze_dns(packets)

        self.assertEqual(result["total_queries"], 3)
        self.assertEqual(result["unique_domains"], 2)
        self.assertEqual(
            result["domain_counts"],
            {short_domain: 1, long_domain: 2},
        )

        expected_average = (
            len(short_domain) + 2 * len(long_domain)
        ) / 3
        self.assertAlmostEqual(
            result["average_length"],
            expected_average,
            places=12,
        )
        self.assertNotAlmostEqual(
            result["average_length"],
            (len(short_domain) + len(long_domain)) / 2,
            places=12,
        )
        self.assertEqual(result["max_length"], len(long_domain))

        stats_by_domain = {
            entry["domain"]: entry
            for entry in result["domain_statistics"]
        }
        self.assertEqual(len(result["domain_statistics"]), 2)
        self.assertEqual(
            stats_by_domain[short_domain]["length"],
            len(short_domain),
        )
        self.assertEqual(
            stats_by_domain[long_domain]["length"],
            len(long_domain),
        )

    def test_domain_entropy_uses_only_first_label(self):
        expected_entropy = {
            "aab.example.com": -(
                (2 / 3) * math.log2(2 / 3)
                + (1 / 3) * math.log2(1 / 3)
            ),
            "abab.example.com": 1.0,
            "aaaa.example.com": 0.0,
        }
        packets = [
            {"protocol": "DNS", "dns_query": domain}
            for domain in expected_entropy
        ]

        result = analyze_dns(packets)

        self.assertEqual(result["total_queries"], 3)
        self.assertEqual(result["unique_domains"], 3)

        stats_by_domain = {
            entry["domain"]: entry
            for entry in result["domain_statistics"]
        }
        self.assertEqual(len(result["domain_statistics"]), 3)
        self.assertEqual(set(stats_by_domain), set(expected_entropy))

        for domain, expected in expected_entropy.items():
            with self.subTest(domain=domain):
                self.assertEqual(
                    stats_by_domain[domain]["length"],
                    len(domain),
                )
                self.assertAlmostEqual(
                    stats_by_domain[domain]["entropy"],
                    expected,
                    places=12,
                )


if __name__ == "__main__":
    unittest.main()
