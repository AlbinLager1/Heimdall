import unittest

from network_analyzer import analyze_network


class NetworkAnalyzerRegressionTests(unittest.TestCase):
    def test_empty_packet_list_returns_zero_statistics(self):
        result = analyze_network([])

        self.assertEqual(
            result,
            {
                "total_packets": 0,
                "protocol_counts": {},
                "unique_sources": 0,
                "unique_destinations": 0,
            },
        )

    def test_single_packet_returns_expected_statistics(self):
        packets = [
            {
                "protocol": "TCP",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.1",
            },
        ]

        result = analyze_network(packets)

        self.assertEqual(result["total_packets"], 1)
        self.assertEqual(result["protocol_counts"], {"TCP": 1})
        self.assertEqual(result["unique_sources"], 1)
        self.assertEqual(result["unique_destinations"], 1)

    def test_multiple_protocols_are_counted(self):
        packets = [
            {
                "protocol": "TCP",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.10",
            },
            {
                "protocol": "TCP",
                "src_ip": "192.0.2.2",
                "dst_ip": "198.51.100.10",
            },
            {
                "protocol": "UDP",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.11",
            },
            {
                "protocol": "ICMP",
                "src_ip": "192.0.2.3",
                "dst_ip": "198.51.100.11",
            },
            {
                "protocol": "DNS",
                "src_ip": "192.0.2.2",
                "dst_ip": "198.51.100.12",
            },
        ]

        result = analyze_network(packets)

        self.assertEqual(result["total_packets"], 5)
        self.assertEqual(
            result["protocol_counts"],
            {"TCP": 2, "UDP": 1, "ICMP": 1, "DNS": 1},
        )
        self.assertEqual(result["unique_sources"], 3)
        self.assertEqual(result["unique_destinations"], 3)

    def test_repeated_source_ips_are_counted_once(self):
        packets = [
            {
                "protocol": "TCP",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.10",
            },
            {
                "protocol": "UDP",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.11",
            },
            {
                "protocol": "ICMP",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.12",
            },
        ]

        result = analyze_network(packets)

        self.assertEqual(result["total_packets"], 3)
        self.assertEqual(
            result["protocol_counts"],
            {"TCP": 1, "UDP": 1, "ICMP": 1},
        )
        self.assertEqual(result["unique_sources"], 1)
        self.assertEqual(result["unique_destinations"], 3)

    def test_repeated_destination_ips_are_counted_once(self):
        packets = [
            {
                "protocol": "TCP",
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.1",
            },
            {
                "protocol": "TCP",
                "src_ip": "192.0.2.2",
                "dst_ip": "198.51.100.1",
            },
            {
                "protocol": "TCP",
                "src_ip": "192.0.2.3",
                "dst_ip": "198.51.100.1",
            },
        ]

        result = analyze_network(packets)

        self.assertEqual(result["total_packets"], 3)
        self.assertEqual(result["protocol_counts"], {"TCP": 3})
        self.assertEqual(result["unique_sources"], 3)
        self.assertEqual(result["unique_destinations"], 1)

    def test_identical_packets_are_not_deduplicated(self):
        identical_packet = {
            "protocol": "TCP",
            "src_ip": "192.0.2.1",
            "dst_ip": "198.51.100.1",
        }
        packets = [identical_packet.copy() for _ in range(4)]

        result = analyze_network(packets)

        self.assertEqual(result["total_packets"], 4)
        self.assertEqual(result["protocol_counts"], {"TCP": 4})
        self.assertEqual(result["unique_sources"], 1)
        self.assertEqual(result["unique_destinations"], 1)


if __name__ == "__main__":
    unittest.main()
