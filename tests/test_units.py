"""
Unit tests for the Email Header Analysis Tool.
Covers the testing strategy described in Chapter 3, Section 3.9.2:
  - Header Parsing Engine: field extraction, Received parsing, folded/malformed handling
  - Detection Module: each of the 11 rules triggers correctly on positive/negative cases
"""

import sys
import os
import unittest
import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.header_parser import EmailHeaderParser
from modules.detector import MaliciousPatternDetector


class TestHeaderParsingEngine(unittest.TestCase):

    def test_extracts_standard_fields(self):
        header = (
            "From: alerts@example.com\n"
            "To: victim@example.org\n"
            "Subject: Test\n"
            "Date: Mon, 22 Jun 2026 10:15:25 +0000\n"
            "Message-ID: <abc@example.com>\n"
        )
        result = EmailHeaderParser(header).parse()
        self.assertEqual(result["fields"]["From"], "alerts@example.com")
        self.assertEqual(result["fields"]["Subject"], "Test")

    def test_parses_received_chain_oldest_first(self):
        header = (
            "Received: from a.example.com ([198.51.100.1]) by b.example.com; "
            "Mon, 22 Jun 2026 10:15:32 +0000\n"
            "Received: from c.example.com ([198.51.100.2]) by a.example.com; "
            "Mon, 22 Jun 2026 10:15:28 +0000\n"
            "From: alerts@example.com\n"
        )
        result = EmailHeaderParser(header).parse()
        chain = result["received_chain"]
        self.assertEqual(len(chain), 2)
        # Oldest hop (the one with the earlier timestamp) should be first
        self.assertEqual(chain[0]["ip"], "198.51.100.2")
        self.assertEqual(chain[1]["ip"], "198.51.100.1")

    def test_filters_private_ips_from_all_ips(self):
        header = (
            "Received: from internal ([10.0.0.5]) by mx; "
            "Mon, 22 Jun 2026 10:15:28 +0000\n"
            "Received: from outside ([172.217.0.10]) by internal; "
            "Mon, 22 Jun 2026 10:15:32 +0000\n"
            "From: alerts@example.com\n"
        )
        result = EmailHeaderParser(header).parse()
        self.assertNotIn("10.0.0.5", result["all_ips"])
        self.assertIn("172.217.0.10", result["all_ips"])

    def test_handles_malformed_header_gracefully(self):
        header = "This is not a real header at all, just plain text."
        result = EmailHeaderParser(header).parse()
        self.assertEqual(result["received_chain"], [])
        self.assertIn("No Received fields found — routing path cannot be reconstructed.",
                       result["warnings"])
        self.assertIn("No From field found in submitted header.", result["warnings"])

    def test_extracts_domain_from_from_field(self):
        header = "From: \"Alerts\" <alerts@bank.example.com>\n"
        result = EmailHeaderParser(header).parse()
        self.assertEqual(result["from_domain"], "bank.example.com")

    def test_handles_folded_header_lines(self):
        header = (
            "Subject: This is a very long subject line that has been\n"
            " folded across multiple physical lines per RFC 5322\n"
            "From: alerts@example.com\n"
        )
        result = EmailHeaderParser(header).parse()
        self.assertIn("folded across multiple physical lines", result["fields"]["Subject"])


class TestMaliciousPatternDetector(unittest.TestCase):
    """Each rule is tested with a positive case (triggers) and a negative case (does not)."""

    def _base_parsed(self, **overrides):
        base = {
            "fields": {"Message-ID": "<abc@example.com>"},
            "from_domain": "example.com",
            "return_path_domain": "example.com",
            "reply_to_domain": "example.com",
            "originating_ip": "198.51.100.9",
            "date_utc": datetime.datetime(2026, 6, 22, 10, 0, 0, tzinfo=datetime.timezone.utc),
            "received_chain": [
                {"timestamp_utc": datetime.datetime(2026, 6, 22, 10, 0, 5, tzinfo=datetime.timezone.utc)},
                {"timestamp_utc": datetime.datetime(2026, 6, 22, 10, 0, 10, tzinfo=datetime.timezone.utc)},
            ],
        }
        base.update(overrides)
        return base

    def _base_ip_intel(self, **overrides):
        base = {"198.51.100.9": {
            "blacklist": {"listed": False, "details": {}},
            "geolocation": {"country_code": "US", "country": "United States"},
        }}
        base.update(overrides)
        return base

    def _base_auth(self, **overrides):
        base = {
            "spf": {"result": "pass", "record": "v=spf1 ip4:198.51.100.0/24 -all"},
            "dkim": {"present": True, "public_key_found": True},
            "dmarc": {"present": True, "policy": "quarantine"},
        }
        base.update(overrides)
        return base

    def test_rule1_spf_failure_triggers(self):
        auth = self._base_auth(spf={"result": "fail", "record": "v=spf1 -all"})
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), auth).detect()
        self.assertTrue(any(r["rule_id"] == "R1" for r in result["triggered_rules"]))

    def test_rule1_spf_pass_does_not_trigger(self):
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), self._base_auth()).detect()
        self.assertFalse(any(r["rule_id"] == "R1" for r in result["triggered_rules"]))

    def test_rule2_returnpath_mismatch_triggers(self):
        parsed = self._base_parsed(return_path_domain="attacker.example")
        result = MaliciousPatternDetector(parsed, self._base_ip_intel(), self._base_auth()).detect()
        self.assertTrue(any(r["rule_id"] == "R2" for r in result["triggered_rules"]))

    def test_rule2_matching_domains_does_not_trigger(self):
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), self._base_auth()).detect()
        self.assertFalse(any(r["rule_id"] == "R2" for r in result["triggered_rules"]))

    def test_rule3_blacklisted_ip_triggers(self):
        ip_intel = self._base_ip_intel()
        ip_intel["198.51.100.9"]["blacklist"] = {"listed": True, "details": {"Spamhaus ZEN": {"listed": True}}}
        result = MaliciousPatternDetector(self._base_parsed(), ip_intel, self._base_auth()).detect()
        self.assertTrue(any(r["rule_id"] == "R3" for r in result["triggered_rules"]))

    def test_rule3_clean_ip_does_not_trigger(self):
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), self._base_auth()).detect()
        self.assertFalse(any(r["rule_id"] == "R3" for r in result["triggered_rules"]))

    def test_rule4_replyto_mismatch_triggers(self):
        parsed = self._base_parsed(reply_to_domain="attacker.example")
        result = MaliciousPatternDetector(parsed, self._base_ip_intel(), self._base_auth()).detect()
        self.assertTrue(any(r["rule_id"] == "R4" for r in result["triggered_rules"]))

    def test_rule5_dkim_absent_triggers(self):
        auth = self._base_auth(dkim={"present": False})
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), auth).detect()
        self.assertTrue(any(r["rule_id"] == "R5" for r in result["triggered_rules"]))

    def test_rule5_dkim_unknown_does_not_trigger(self):
        # present=None means the check could not be performed (e.g. no network
        # access) — this must NOT be treated the same as confirmed-absent.
        auth = self._base_auth(dkim={"present": None})
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), auth).detect()
        self.assertFalse(any(r["rule_id"] == "R5" for r in result["triggered_rules"]))

    def test_rule6_timestamp_inconsistency_triggers(self):
        parsed = self._base_parsed(received_chain=[
            {"timestamp_utc": datetime.datetime(2026, 6, 22, 10, 0, 10, tzinfo=datetime.timezone.utc)},
            {"timestamp_utc": datetime.datetime(2026, 6, 22, 10, 0, 5, tzinfo=datetime.timezone.utc)},  # earlier than previous
        ])
        result = MaliciousPatternDetector(parsed, self._base_ip_intel(), self._base_auth()).detect()
        self.assertTrue(any(r["rule_id"] == "R6" for r in result["triggered_rules"]))

    def test_rule6_consistent_timestamps_does_not_trigger(self):
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), self._base_auth()).detect()
        self.assertFalse(any(r["rule_id"] == "R6" for r in result["triggered_rules"]))

    def test_rule7_no_dmarc_triggers(self):
        auth = self._base_auth(dmarc={"present": False})
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), auth).detect()
        self.assertTrue(any(r["rule_id"] == "R7" for r in result["triggered_rules"]))

    def test_rule7_dmarc_unknown_does_not_trigger(self):
        auth = self._base_auth(dmarc={"present": None})
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), auth).detect()
        self.assertFalse(any(r["rule_id"] == "R7" for r in result["triggered_rules"]))

    def test_rule8_ip_in_message_id_triggers(self):
        parsed = self._base_parsed(fields={"Message-ID": "<abc@198.51.100.9>"})
        result = MaliciousPatternDetector(parsed, self._base_ip_intel(), self._base_auth()).detect()
        self.assertTrue(any(r["rule_id"] == "R8" for r in result["triggered_rules"]))


    def test_rule8_domain_message_id_does_not_trigger(self):
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), self._base_auth()).detect()
        self.assertFalse(any(r["rule_id"] == "R8" for r in result["triggered_rules"]))

    def test_rule9_high_risk_geo_triggers(self):
        ip_intel = self._base_ip_intel()
        ip_intel["198.51.100.9"]["geolocation"] = {"country_code": "RU", "country": "Russia"}
        result = MaliciousPatternDetector(self._base_parsed(), ip_intel, self._base_auth()).detect()
        self.assertTrue(any(r["rule_id"] == "R9" for r in result["triggered_rules"]))

    def test_rule10_excessive_hops_triggers(self):
        many_hops = [{"timestamp_utc": None} for _ in range(9)]
        parsed = self._base_parsed(received_chain=many_hops)
        result = MaliciousPatternDetector(parsed, self._base_ip_intel(), self._base_auth()).detect()
        self.assertTrue(any(r["rule_id"] == "R10" for r in result["triggered_rules"]))

    def test_rule10_normal_hop_count_does_not_trigger(self):
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), self._base_auth()).detect()
        self.assertFalse(any(r["rule_id"] == "R10" for r in result["triggered_rules"]))

    def test_rule11_no_spf_record_triggers(self):
        auth = self._base_auth(spf={"result": "none", "record": None})
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), auth).detect()
        self.assertTrue(any(r["rule_id"] == "R11" for r in result["triggered_rules"]))

    def test_clean_email_classifies_as_low_risk(self):
        result = MaliciousPatternDetector(self._base_parsed(), self._base_ip_intel(), self._base_auth()).detect()
        self.assertEqual(result["classification"], "Low Risk")
        self.assertEqual(result["score"], 0)

    def test_score_caps_at_100(self):
        # Stack every possible negative signal to confirm capping behaviour
        parsed = self._base_parsed(
            return_path_domain="attacker.example",
            reply_to_domain="attacker.example",
            fields={"Message-ID": "<abc@198.51.100.9>"},
            received_chain=[{"timestamp_utc": None} for _ in range(9)],
        )
        ip_intel = self._base_ip_intel()
        ip_intel["198.51.100.9"]["blacklist"] = {"listed": True, "details": {"Spamhaus ZEN": {"listed": True}}}
        ip_intel["198.51.100.9"]["geolocation"] = {"country_code": "RU", "country": "Russia"}
        auth = self._base_auth(
            spf={"result": "fail", "record": "v=spf1 -all"},
            dkim={"present": False},
            dmarc={"present": False},
        )
        result = MaliciousPatternDetector(parsed, ip_intel, auth).detect()
        self.assertLessEqual(result["score"], 100)
        self.assertEqual(result["classification"], "High Risk")


if __name__ == "__main__":
    unittest.main(verbosity=2)
