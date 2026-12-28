import copy
import csv
import unittest
from pathlib import Path

from dns_analyzer import analyze_dns
from dns_anomaly_detector import DEFAULT_THRESHOLDS, detect_dns_anomalies


def make_stat(domain, entropy=0.0, query_count=1, length=None):
    return {
        "domain": domain,
        "length": len(domain) if length is None else length,
        "entropy": entropy,
        "query_count": query_count,
    }


def domain_with_length(total_length):
    suffix = ".example.com"
    first = "a" * 20
    second_length = total_length - len(first) - 1 - len(suffix)
    domain = f"{first}.{'b' * second_length}{suffix}"
    assert len(domain) == total_length
    return domain


def all_rule_domain():
    label = ("abcdefghijklmnop" * 3)[:38]
    return f"{label}.example.com"


class EmptyStatisticsTests(unittest.TestCase):
    def test_empty_statistics_returns_zero_counts_and_default_thresholds(self):
        result = detect_dns_anomalies([])
        self.assertEqual(result["flagged_domain_count"], 0)
        self.assertEqual(result["total_anomalies"], 0)
        self.assertEqual(result["anomalies"], [])
        self.assertEqual(result["thresholds"], dict(DEFAULT_THRESHOLDS))


class EntropyRuleTests(unittest.TestCase):
    def test_supplied_entropy_below_at_and_above_threshold(self):
        # This unit test supplies analyzer statistics. A 16-character first
        # label can mathematically reach entropy 4.0, so 3.49, 3.5, and 3.51
        # are all possible values.
        domain = "abcdefghijklmnop.example.com"
        for entropy, expected in ((3.49, 0), (3.5, 1), (3.51, 1)):
            with self.subTest(entropy=entropy):
                result = detect_dns_anomalies(
                    [make_stat(domain, entropy=entropy)]
                )
                self.assertEqual(result["total_anomalies"], expected)

    def test_minimum_entropy_label_length_is_enforced(self):
        # Supplied entropy 2.0 is possible for both 4- and 8-character labels.
        thresholds = {"entropy_threshold": 2.0}
        short = detect_dns_anomalies(
            [make_stat("abcd.example.com", entropy=2.0)], thresholds
        )
        enough = detect_dns_anomalies(
            [make_stat("abcdefgh.example.com", entropy=2.0)], thresholds
        )
        self.assertEqual(short["total_anomalies"], 0)
        self.assertEqual(enough["total_anomalies"], 1)


class LengthRuleTests(unittest.TestCase):
    def test_domain_length_below_at_and_above_threshold(self):
        for total, expected in ((49, 0), (50, 1), (51, 1)):
            with self.subTest(total=total):
                domain = domain_with_length(total)
                result = detect_dns_anomalies([make_stat(domain)])
                self.assertEqual(result["total_anomalies"], expected)
                if expected:
                    reason = result["anomalies"][0]["reasons"][0]
                    self.assertEqual(reason["rule"], "long_domain")
                    self.assertEqual(reason["observed"], total)

    def test_label_length_below_at_and_above_threshold(self):
        for label_len, expected in ((29, 0), (30, 1), (31, 1)):
            with self.subTest(label_len=label_len):
                domain = f"a.{'b' * label_len}.example.com"
                result = detect_dns_anomalies([make_stat(domain)])
                self.assertEqual(result["total_anomalies"], expected)
                if expected:
                    reason = result["anomalies"][0]["reasons"][0]
                    self.assertEqual(reason["rule"], "long_label")
                    self.assertEqual(reason["observed"], label_len)

    def test_long_later_label_with_short_first_label_is_detected(self):
        domain = f"a.{'b' * 30}.example.com"
        result = detect_dns_anomalies([make_stat(domain)])
        self.assertEqual(result["flagged_domain_count"], 1)
        reasons = result["anomalies"][0]["reasons"]
        self.assertEqual([reason["rule"] for reason in reasons], ["long_label"])
        self.assertEqual(reasons[0]["observed"], 30)


class QueryCountRuleTests(unittest.TestCase):
    def test_query_count_below_at_and_above_threshold(self):
        domain = "count.example.com"
        for count, expected in ((49, 0), (50, 1), (51, 1)):
            with self.subTest(count=count):
                result = detect_dns_anomalies(
                    [make_stat(domain, query_count=count)]
                )
                self.assertEqual(result["total_anomalies"], expected)


class MultipleAnomalyTests(unittest.TestCase):
    def test_all_rules_can_trigger_for_same_domain(self):
        domain = all_rule_domain()
        result = detect_dns_anomalies(
            [make_stat(domain, entropy=4.0, query_count=50)]
        )
        self.assertEqual(result["flagged_domain_count"], 1)
        self.assertEqual(result["total_anomalies"], 4)
        self.assertEqual(
            [reason["rule"] for reason in result["anomalies"][0]["reasons"]],
            [
                "high_entropy_first_label",
                "long_domain",
                "long_label",
                "high_query_count",
            ],
        )

    def test_flagged_domain_count_is_distinct_from_total_anomalies(self):
        all_domain = all_rule_domain()
        repeat_domain = "count.example.com"
        result = detect_dns_anomalies([
            make_stat(repeat_domain, query_count=50),
            make_stat(all_domain, entropy=4.0, query_count=50),
        ])
        self.assertEqual(result["flagged_domain_count"], 2)
        self.assertEqual(result["total_anomalies"], 5)
        self.assertEqual(result["anomalies"][0]["domain"], all_domain)

    def test_reasons_are_in_deterministic_order(self):
        domain = all_rule_domain()
        first = detect_dns_anomalies(
            [make_stat(domain, entropy=4.0, query_count=50)]
        )
        second = detect_dns_anomalies(
            [make_stat(domain, entropy=4.0, query_count=50)]
        )
        self.assertEqual(first, second)


class DeterminismAndMutationTests(unittest.TestCase):
    def test_detector_is_deterministic_and_sorted_by_domain(self):
        stats = [
            make_stat("zeta.example.com", query_count=50),
            make_stat("alpha.example.com", query_count=50),
        ]
        first = detect_dns_anomalies(stats)
        second = detect_dns_anomalies(stats)
        self.assertEqual(first, second)
        self.assertEqual(
            [item["domain"] for item in first["anomalies"]],
            ["alpha.example.com", "zeta.example.com"],
        )

    def test_detector_does_not_mutate_input(self):
        stats = [
            make_stat(all_rule_domain(), entropy=4.0, query_count=50)
        ]
        original = copy.deepcopy(stats)
        detect_dns_anomalies(stats)
        self.assertEqual(stats, original)

    def test_modifying_returned_thresholds_does_not_change_defaults(self):
        result = detect_dns_anomalies([])
        result["thresholds"]["query_count_threshold"] = 1
        next_result = detect_dns_anomalies([])
        self.assertEqual(next_result["thresholds"]["query_count_threshold"], 50)

    def test_default_thresholds_mapping_is_read_only(self):
        with self.assertRaises(TypeError):
            DEFAULT_THRESHOLDS["query_count_threshold"] = 1


class ThresholdValidationTests(unittest.TestCase):
    def test_valid_threshold_overrides_merge_with_defaults(self):
        result = detect_dns_anomalies(
            [], {"query_count_threshold": 10, "entropy_threshold": 4}
        )
        self.assertEqual(result["thresholds"]["query_count_threshold"], 10)
        self.assertEqual(result["thresholds"]["entropy_threshold"], 4)
        self.assertEqual(result["thresholds"]["domain_length_threshold"], 50)

    def test_non_mapping_thresholds_rejected(self):
        for value in ([], "thresholds", 1):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    detect_dns_anomalies([], value)

    def test_unexpected_threshold_key_types_are_rejected(self):
        for bad in ({123: 1}, {("x",): 1}, {True: 1}):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(TypeError, "keys must be strings"):
                    detect_dns_anomalies([], bad)

    def test_unknown_threshold_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unknown threshold keys"):
            detect_dns_anomalies([], {"unknown": 1})

    def test_invalid_threshold_values_are_rejected(self):
        cases = (
            ({"entropy_threshold": True}, TypeError),
            ({"entropy_threshold": "3.5"}, TypeError),
            ({"entropy_threshold": float("nan")}, ValueError),
            ({"entropy_threshold": float("inf")}, ValueError),
            ({"entropy_threshold": -0.1}, ValueError),
            ({"entropy_threshold": 10 ** 1000}, ValueError),
            ({"query_count_threshold": 5.0}, TypeError),
            ({"query_count_threshold": True}, TypeError),
            ({"query_count_threshold": 0}, ValueError),
        )
        for thresholds, error_type in cases:
            with self.subTest(thresholds=thresholds):
                with self.assertRaises(error_type):
                    detect_dns_anomalies([], thresholds)

    def test_extremely_large_integer_entropy_threshold_is_clear_error(self):
        with self.assertRaisesRegex(ValueError, "too large"):
            detect_dns_anomalies([], {"entropy_threshold": 10 ** 1000})


class InputValidationTests(unittest.TestCase):
    def test_missing_or_invalid_domain_statistics_rejected(self):
        for value in (None, 123, "not-a-list"):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    detect_dns_anomalies(value)

    def test_invalid_statistic_entries_rejected(self):
        base = make_stat("example.com")
        cases = (
            ("not-a-mapping", TypeError),
            ({}, ValueError),
            ({**base, "domain": ""}, ValueError),
            ({**base, "domain": 123}, ValueError),
            ({**base, "length": True}, ValueError),
            ({**base, "length": -1}, ValueError),
            ({**base, "query_count": 1.5}, ValueError),
            ({**base, "entropy": "3.5"}, TypeError),
            ({**base, "entropy": float("nan")}, ValueError),
            ({**base, "entropy": -1}, ValueError),
            ({**base, "entropy": 10 ** 1000}, ValueError),
        )
        for entry, error_type in cases:
            with self.subTest(entry=entry):
                with self.assertRaises(error_type):
                    detect_dns_anomalies([entry])

    def test_malformed_domains_are_handled_without_crashing(self):
        malformed = (".", "..", ".example.com.", "example..com.", "example.com..")
        for domain in malformed:
            with self.subTest(domain=domain):
                result = detect_dns_anomalies([make_stat(domain)])
                self.assertEqual(result["flagged_domain_count"], 0)

    def test_structured_results_preserve_original_domain(self):
        domain = "a" * 30 + "\x1b[31m.example.com"
        result = detect_dns_anomalies([make_stat(domain)])
        self.assertEqual(result["anomalies"][0]["domain"], domain)


class AnalyzerIntegrationTests(unittest.TestCase):
    def test_baseline_sample_dataset_triggers_no_anomalies(self):
        sample = (
            Path(__file__).resolve().parent.parent
            / "samples"
            / "network_data.csv"
        )
        with sample.open(encoding="utf-8", newline="") as file:
            packets = list(csv.DictReader(file))
        dns = analyze_dns(packets)
        result = detect_dns_anomalies(dns["domain_statistics"])
        self.assertEqual(result["flagged_domain_count"], 0)
        self.assertEqual(result["total_anomalies"], 0)

    def test_analyzer_high_entropy_domain_triggers_high_entropy_rule(self):
        # 8 single characters + 4 characters repeated twice = entropy 3.5
        domain = "abcdefghiijjkkll.example.com"
        dns = analyze_dns([{"protocol": "DNS", "dns_query": domain}])
        self.assertAlmostEqual(
            dns["domain_statistics"][0]["entropy"], 3.5, places=12
        )
        result = detect_dns_anomalies(dns["domain_statistics"])
        rules = [r["rule"] for r in result["anomalies"][0]["reasons"]]
        self.assertEqual(rules, ["high_entropy_first_label"])


if __name__ == "__main__":
    unittest.main()
