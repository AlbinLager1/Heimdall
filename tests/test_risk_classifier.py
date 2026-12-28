import copy
import unittest

from dns_analyzer import analyze_dns
from dns_anomaly_detector import detect_dns_anomalies
from risk_classifier import (
    MAX_RISK_SCORE,
    RULE_WEIGHTS,
    SEVERITY_BOUNDARIES,
    classify_dns_risk,
    severity_for_score,
)


def make_reason(rule, observed=1, threshold=1):
    return {
        "rule": rule,
        "observed": observed,
        "threshold": threshold,
        "message": f"Explanation for {rule}.",
    }


def make_finding(domain, rules):
    return {
        "domain": domain,
        "reasons": [make_reason(rule) for rule in rules],
    }


EXPECTED_COMBINATIONS = (
    (("high_entropy_first_label",), 35, "MEDIUM"),
    (("long_domain",), 15, "LOW"),
    (("long_label",), 25, "MEDIUM"),
    (("high_query_count",), 25, "MEDIUM"),
    (("high_entropy_first_label", "long_domain"), 50, "HIGH"),
    (("high_entropy_first_label", "long_label"), 60, "HIGH"),
    (("high_entropy_first_label", "high_query_count"), 60, "HIGH"),
    (("long_domain", "long_label"), 40, "MEDIUM"),
    (("long_domain", "high_query_count"), 40, "MEDIUM"),
    (("long_label", "high_query_count"), 50, "HIGH"),
    (
        (
            "high_entropy_first_label",
            "long_domain",
            "long_label",
        ),
        75,
        "HIGH",
    ),
    (
        (
            "high_entropy_first_label",
            "long_domain",
            "high_query_count",
        ),
        75,
        "HIGH",
    ),
    (
        (
            "high_entropy_first_label",
            "long_label",
            "high_query_count",
        ),
        85,
        "HIGH",
    ),
    (("long_domain", "long_label", "high_query_count"), 65, "HIGH"),
    (
        (
            "high_entropy_first_label",
            "long_domain",
            "long_label",
            "high_query_count",
        ),
        100,
        "HIGH",
    ),
)


class RiskScoringTests(unittest.TestCase):
    def test_empty_findings_return_no_alerts_and_zero_counts(self):
        result = classify_dns_risk([])
        self.assertEqual(result["alerts"], [])
        self.assertEqual(result["alert_count"], 0)
        self.assertEqual(
            result["severity_counts"],
            {"LOW": 0, "MEDIUM": 0, "HIGH": 0},
        )

    def test_each_individual_rule_has_expected_score_and_severity(self):
        expected = {
            "high_entropy_first_label": (35, "MEDIUM"),
            "long_domain": (15, "LOW"),
            "long_label": (25, "MEDIUM"),
            "high_query_count": (25, "MEDIUM"),
        }
        for rule, (score, severity) in expected.items():
            with self.subTest(rule=rule):
                result = classify_dns_risk([
                    make_finding("single.example.com", [rule])
                ])
                alert = result["alerts"][0]
                self.assertEqual(alert["risk_score"], score)
                self.assertEqual(alert["severity"], severity)
                self.assertEqual(alert["contributing_rules"], [rule])

    def test_every_combination_of_four_rules_has_expected_result(self):
        for rules, score, severity in EXPECTED_COMBINATIONS:
            with self.subTest(rules=rules):
                result = classify_dns_risk([
                    make_finding("combo.example.com", rules)
                ])
                alert = result["alerts"][0]
                self.assertEqual(alert["risk_score"], score)
                self.assertEqual(alert["severity"], severity)
                self.assertEqual(
                    set(alert["contributing_rules"]), set(rules)
                )

    def test_duplicate_rule_ids_are_scored_once(self):
        finding = {
            "domain": "duplicate.example.com",
            "reasons": [
                make_reason("high_entropy_first_label"),
                make_reason("high_entropy_first_label"),
            ],
        }
        result = classify_dns_risk([finding])
        alert = result["alerts"][0]
        self.assertEqual(alert["risk_score"], 35)
        self.assertEqual(alert["severity"], "MEDIUM")
        self.assertEqual(
            alert["contributing_rules"], ["high_entropy_first_label"]
        )
        self.assertEqual(len(alert["reasons"]), 2)

    def test_duplicate_domain_findings_are_rejected(self):
        findings = [
            make_finding("duplicate.example.com", ["long_domain"]),
            make_finding("duplicate.example.com", ["long_label"]),
        ]
        with self.assertRaisesRegex(ValueError, "Duplicate anomaly domain"):
            classify_dns_risk(findings)

    def test_maximum_risk_score_is_100(self):
        all_rules = (
            "high_entropy_first_label",
            "long_domain",
            "long_label",
            "high_query_count",
        )
        result = classify_dns_risk([
            make_finding("maximum.example.com", all_rules)
        ])
        alert = result["alerts"][0]
        self.assertEqual(alert["risk_score"], MAX_RISK_SCORE)
        self.assertLessEqual(alert["risk_score"], MAX_RISK_SCORE)
        self.assertEqual(alert["severity"], "HIGH")

    def test_unknown_rule_id_is_rejected(self):
        finding = make_finding(
            "unknown.example.com",
            ["high_entropy_first_label", "unknown_rule"],
        )
        with self.assertRaisesRegex(ValueError, "Unknown detection rule"):
            classify_dns_risk([finding])

    def test_severity_boundaries_below_at_and_above(self):
        cases = (
            (0, "NONE"),
            (1, "LOW"),
            (2, "LOW"),
            (24, "LOW"),
            (25, "MEDIUM"),
            (26, "MEDIUM"),
            (49, "MEDIUM"),
            (50, "HIGH"),
            (51, "HIGH"),
            (MAX_RISK_SCORE, "HIGH"),
        )
        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(severity_for_score(score), expected)

    def test_severity_rejects_invalid_scores(self):
        for value in (True, 1.0, "25", None):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    severity_for_score(value)
        for value in (-1, 101):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    severity_for_score(value)

    def test_alerts_sorted_by_score_then_domain_deterministically(self):
        findings = [
            make_finding("zeta.example.com", ["long_domain"]),
            make_finding("middle.example.com", ["long_label"]),
            make_finding("alpha.example.com", ["long_domain"]),
            make_finding(
                "beta.example.com", ["high_entropy_first_label"]
            ),
        ]
        first = classify_dns_risk(findings)
        second = classify_dns_risk(findings)
        self.assertEqual(first, second)
        self.assertEqual(
            [alert["domain"] for alert in first["alerts"]],
            [
                "beta.example.com",
                "middle.example.com",
                "alpha.example.com",
                "zeta.example.com",
            ],
        )

    def test_severity_summary_counts_alerts(self):
        findings = [
            make_finding("low.example.com", ["long_domain"]),
            make_finding("medium.example.com", ["long_label"]),
            make_finding(
                "high.example.com",
                ["high_entropy_first_label", "long_domain"],
            ),
        ]
        result = classify_dns_risk(findings)
        self.assertEqual(result["alert_count"], 3)
        self.assertEqual(
            result["severity_counts"],
            {"LOW": 1, "MEDIUM": 1, "HIGH": 1},
        )
        self.assertEqual(
            [alert["severity"] for alert in result["alerts"]],
            ["HIGH", "MEDIUM", "LOW"],
        )

    def test_alert_structure_and_recommendation(self):
        source = make_finding(
            "structure.example.com", ["high_entropy_first_label"]
        )
        result = classify_dns_risk([source])
        alert = result["alerts"][0]
        self.assertEqual(
            set(alert),
            {
                "domain",
                "risk_score",
                "severity",
                "contributing_rules",
                "reasons",
                "recommendation",
            },
        )
        self.assertEqual(alert["domain"], "structure.example.com")
        self.assertEqual(alert["risk_score"], 35)
        self.assertEqual(alert["severity"], "MEDIUM")
        self.assertEqual(alert["reasons"], source["reasons"])
        self.assertIsInstance(alert["recommendation"], str)
        self.assertTrue(alert["recommendation"])
        self.assertNotIn("%", alert["recommendation"])

    def test_input_is_not_mutated_and_returned_reasons_are_copies(self):
        finding = {
            "domain": "evidence.example.com",
            "reasons": [
                {
                    "rule": "high_entropy_first_label",
                    "observed": 4.25,
                    "threshold": 3.5,
                    "message": "Entropy evidence.",
                },
                {
                    "rule": "high_query_count",
                    "observed": 123,
                    "threshold": 50,
                    "message": "Query count evidence.",
                },
            ],
        }
        findings = [finding]
        original = copy.deepcopy(findings)

        result = classify_dns_risk(findings)

        self.assertEqual(findings, original)
        alert = result["alerts"][0]
        self.assertEqual(alert["reasons"], original[0]["reasons"])
        self.assertIsNot(alert["reasons"], finding["reasons"])
        self.assertIsNot(alert["reasons"][0], finding["reasons"][0])

        alert["reasons"][0]["observed"] = 999
        alert["reasons"][0]["message"] = "changed"
        self.assertEqual(findings, original)

    def test_risk_constants_are_read_only(self):
        with self.assertRaises(TypeError):
            RULE_WEIGHTS["long_domain"] = 99
        with self.assertRaises(TypeError):
            SEVERITY_BOUNDARIES["LOW"] = 0


class ValidationTests(unittest.TestCase):
    def test_invalid_findings_containers_rejected(self):
        for value in (None, 1, "findings", {"domain": "example.com"}):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    classify_dns_risk(value)

    def test_invalid_finding_entries_rejected(self):
        for entry in ("not-a-mapping", 1, ["domain"]):
            with self.subTest(entry=entry):
                with self.assertRaises(TypeError):
                    classify_dns_risk([entry])

    def test_missing_or_invalid_finding_fields_rejected(self):
        reason = make_reason("high_entropy_first_label")
        cases = (
            ({"reasons": [reason]}, ValueError),
            ({"domain": "missing.example.com"}, ValueError),
            ({"domain": "", "reasons": [reason]}, ValueError),
            ({"domain": 123, "reasons": [reason]}, ValueError),
            ({"domain": "empty.example.com", "reasons": []}, ValueError),
            (
                {"domain": "bad.example.com", "reasons": "not-a-list"},
                TypeError,
            ),
        )
        for finding, error_type in cases:
            with self.subTest(finding=finding):
                with self.assertRaises(error_type):
                    classify_dns_risk([finding])

    def test_invalid_reason_entries_and_fields_rejected(self):
        base = make_reason("high_entropy_first_label")
        cases = (
            ("not-a-mapping", TypeError),
            ({}, ValueError),
            ({"observed": 1, "threshold": 1, "message": "m"}, ValueError),
            (
                {"rule": "long_label", "threshold": 1, "message": "m"},
                ValueError,
            ),
            (
                {"rule": "long_label", "observed": 1, "message": "m"},
                ValueError,
            ),
            (
                {"rule": "long_label", "observed": 1, "threshold": 1},
                ValueError,
            ),
            ({**base, "rule": ""}, ValueError),
            ({**base, "rule": 123}, ValueError),
            ({**base, "message": ""}, ValueError),
            ({**base, "observed": True}, TypeError),
            ({**base, "observed": "4.0"}, TypeError),
            ({**base, "observed": float("nan")}, ValueError),
            ({**base, "observed": -1}, ValueError),
            ({**base, "observed": 10 ** 1000}, ValueError),
            ({**base, "threshold": float("inf")}, ValueError),
            ({**base, "threshold": -0.1}, ValueError),
        )
        for reason, error_type in cases:
            with self.subTest(reason=reason):
                finding = {
                    "domain": "reason.example.com",
                    "reasons": [reason],
                }
                with self.assertRaises(error_type):
                    classify_dns_risk([finding])

    def test_whitespace_only_fields_rejected_and_padding_preserved(self):
        for domain in ("   ", "\t\n"):
            with self.subTest(domain=domain):
                finding = {
                    "domain": domain,
                    "reasons": [make_reason("long_domain")],
                }
                with self.assertRaisesRegex(ValueError, "domain"):
                    classify_dns_risk([finding])

        for message in ("   ", "\t\n"):
            with self.subTest(message=message):
                finding = make_finding(
                    "message.example.com", ["long_domain"]
                )
                finding["reasons"][0]["message"] = message
                with self.assertRaisesRegex(ValueError, "message"):
                    classify_dns_risk([finding])

        padded = {
            "domain": " padded.example.com ",
            "reasons": [
                {
                    "rule": "long_domain",
                    "observed": 1,
                    "threshold": 1,
                    "message": " padded message ",
                }
            ],
        }
        result = classify_dns_risk([padded])
        alert = result["alerts"][0]
        self.assertEqual(alert["domain"], " padded.example.com ")
        self.assertEqual(
            alert["reasons"][0]["message"], " padded message "
        )


class DetectorIntegrationTests(unittest.TestCase):
    def test_normal_dns_findings_produce_no_alerts(self):
        dns = analyze_dns([
            {"protocol": "DNS", "dns_query": "www.example.com"}
        ])
        findings = detect_dns_anomalies(dns["domain_statistics"])
        result = classify_dns_risk(findings["anomalies"])
        self.assertEqual(result["alerts"], [])
        self.assertEqual(result["alert_count"], 0)
        self.assertEqual(
            result["severity_counts"],
            {"LOW": 0, "MEDIUM": 0, "HIGH": 0},
        )

    def test_suspicious_dns_findings_produce_alert_with_evidence(self):
        domain = f"a.{'b' * 30}.example.com"
        dns = analyze_dns([
            {"protocol": "DNS", "dns_query": domain}
        ])
        findings = detect_dns_anomalies(dns["domain_statistics"])
        result = classify_dns_risk(findings["anomalies"])

        self.assertEqual(result["alert_count"], 1)
        alert = result["alerts"][0]
        self.assertEqual(alert["domain"], domain)
        self.assertEqual(alert["risk_score"], 25)
        self.assertEqual(alert["severity"], "MEDIUM")
        self.assertEqual(alert["contributing_rules"], ["long_label"])
        self.assertEqual(
            alert["reasons"], findings["anomalies"][0]["reasons"]
        )
        self.assertEqual(alert["reasons"][0]["observed"], 30)
        self.assertEqual(alert["reasons"][0]["threshold"], 30)


if __name__ == "__main__":
    unittest.main()
