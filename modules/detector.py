"""
Malicious Pattern Detection Module
====================================
Implements the eleven weighted detection rules described in
Chapter 3, Section 3.8.4, aggregating them into an overall risk score
and classification (Low / Medium / High Risk), per FR10/FR11 (Section 3.3.1)
and the score bands defined in Section 3.5.5:
    Low Risk:    0–30
    Medium Risk: 31–65
    High Risk:   66–100
"""

# High-risk-origin country codes used only as a low-weight, supplementary
# signal (Rule 9), cross-referenced loosely against general threat-intel
# patterns. Used cautiously and at low weight to avoid profiling bias,
# per the caveat in Chapter 3, Section 3.8.4.
HIGH_RISK_GEO_COUNTRY_CODES = {"RU", "CN", "KP", "NG", "RO", "UA", "VN", "IR"}

RISK_BANDS = [
    (0, 30, "Low Risk"),
    (31, 65, "Medium Risk"),
    (66, 100, "High Risk"),
]


class MaliciousPatternDetector:
    """
    Applies the eleven weighted detection rules to parsed header data,
    IP intelligence results, and authentication verification results.
    """

    def __init__(self, parsed_header: dict, ip_intelligence: dict, auth_results: dict):
        self.parsed = parsed_header
        self.ip_intel = ip_intelligence or {}
        self.auth = auth_results or {}
        self.triggered_rules = []
        self.score = 0

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------
    def detect(self) -> dict:
        self.triggered_rules = []
        self.score = 0

        self._rule1_spf_failure()
        self._rule2_from_returnpath_mismatch()
        self._rule3_originating_ip_blacklisted()
        self._rule4_from_replyto_mismatch()
        self._rule5_dkim_absent_or_failing()
        self._rule6_timestamp_inconsistency()
        self._rule7_no_dmarc_record()
        self._rule8_suspicious_message_id()
        self._rule9_high_risk_geolocation()
        self._rule10_excessive_relay_hops()
        self._rule11_no_spf_record()

        capped_score = min(self.score, 100)
        classification = self._classify(capped_score)

        return {
            "score": capped_score,
            "classification": classification,
            "triggered_rules": self.triggered_rules,
        }

    @staticmethod
    def _classify(score: int) -> str:
        for low, high, label in RISK_BANDS:
            if low <= score <= high:
                return label
        return "High Risk"  # score > 100 edge case, shouldn't occur after capping

    def _trigger(self, rule_id: str, name: str, weight: int, explanation: str):
        self.triggered_rules.append({
            "rule_id": rule_id,
            "name": name,
            "weight": weight,
            "explanation": explanation,
        })
        self.score += weight

    # ------------------------------------------------------------------
    # Rule 1 — SPF Failure (weight 25)
    # ------------------------------------------------------------------
    def _rule1_spf_failure(self):
        spf = self.auth.get("spf", {})
        if spf.get("result") == "fail":
            self._trigger(
                "R1", "SPF Failure", 25,
                "The originating IP address failed the SPF check for the From "
                "domain, meaning it is not authorised to send mail on behalf of "
                "that domain — a strong technical indicator of spoofing."
            )

    # ------------------------------------------------------------------
    # Rule 2 — From/Return-Path Domain Mismatch (weight 20)
    # ------------------------------------------------------------------
    def _rule2_from_returnpath_mismatch(self):
        from_domain = self.parsed.get("from_domain")
        rp_domain = self.parsed.get("return_path_domain")
        if from_domain and rp_domain and from_domain != rp_domain:
            self._trigger(
                "R2", "From / Return-Path Domain Mismatch", 20,
                f"The From domain ({from_domain}) differs from the Return-Path "
                f"domain ({rp_domain}), indicating the message was accepted by "
                "infrastructure associated with a different domain than claimed."
            )

    # ------------------------------------------------------------------
    # Rule 3 — Originating IP on Blacklist (weight 20)
    # ------------------------------------------------------------------
    def _rule3_originating_ip_blacklisted(self):
        originating_ip = self.parsed.get("originating_ip")
        if not originating_ip:
            return
        ip_data = self.ip_intel.get(originating_ip, {})
        blacklist = ip_data.get("blacklist", {})
        if blacklist.get("listed"):
            listed_on = [
                name for name, details in blacklist.get("details", {}).items()
                if isinstance(details, dict) and details.get("listed")
            ]
            self._trigger(
                "R3", "Originating IP on Blacklist", 20,
                f"The originating IP address ({originating_ip}) is listed on "
                f"{', '.join(listed_on) or 'a known blacklist'}, indicating it is "
                "a known source of spam, phishing, or other malicious activity."
            )

    # ------------------------------------------------------------------
    # Rule 4 — From/Reply-To Domain Mismatch (weight 15)
    # ------------------------------------------------------------------
    def _rule4_from_replyto_mismatch(self):
        from_domain = self.parsed.get("from_domain")
        reply_to_domain = self.parsed.get("reply_to_domain")
        if from_domain and reply_to_domain and from_domain != reply_to_domain:
            self._trigger(
                "R4", "From / Reply-To Domain Mismatch", 15,
                f"The Reply-To domain ({reply_to_domain}) differs from the From "
                f"domain ({from_domain}). This pattern is commonly used in fraud "
                "emails to redirect victim replies to an attacker-controlled address."
            )

    # ------------------------------------------------------------------
    # Rule 5 — DKIM Absent or Failing (weight 10)
    # ------------------------------------------------------------------
    def _rule5_dkim_absent_or_failing(self):
        dkim = self.auth.get("dkim", {})
        present = dkim.get("present")
        if present is False:
            self._trigger(
                "R5", "DKIM Absent", 10,
                "No DKIM-Signature field was found in the header. While many "
                "legitimate senders do not implement DKIM, its absence reduces "
                "confidence in the message's authenticity."
            )
        elif present is True and dkim.get("public_key_found") is False:
            self._trigger(
                "R5", "DKIM Signature Present but Unverifiable", 10,
                "A DKIM-Signature field is present, but no corresponding public "
                "key record could be found, meaning the signature cannot be "
                "verified and may be fraudulent or malformed."
            )
        # present is None means the check could not be performed (e.g. no
        # network access to query DNS) — this rule deliberately does not
        # fire in that case, since "unknown" is not evidence of "absent".

    # ------------------------------------------------------------------
    # Rule 6 — Timestamp Inconsistency (weight 15)
    # ------------------------------------------------------------------
    def _rule6_timestamp_inconsistency(self):
        chain = self.parsed.get("received_chain", [])
        timestamps = [hop.get("timestamp_utc") for hop in chain if hop.get("timestamp_utc")]

        # Check monotonic, non-decreasing order along the chain (oldest -> newest)
        for i in range(1, len(timestamps)):
            if timestamps[i] < timestamps[i - 1]:
                self._trigger(
                    "R6", "Timestamp Inconsistency", 15,
                    "The timestamps in the Received field chain are not "
                    "chronologically consistent — a later hop shows an earlier "
                    "timestamp than a preceding hop, suggesting header manipulation."
                )
                return

        # Check Date field against the first (oldest) Received timestamp
        date_utc = self.parsed.get("date_utc")
        if date_utc and timestamps and date_utc > timestamps[0]:
            self._trigger(
                "R6", "Timestamp Inconsistency", 15,
                "The Date field timestamp is later than the timestamp of the "
                "first Received field, which is inconsistent with a legitimate "
                "transmission sequence."
            )

    # ------------------------------------------------------------------
    # Rule 7 — No DMARC Record (weight 5)
    # ------------------------------------------------------------------
    def _rule7_no_dmarc_record(self):
        dmarc = self.auth.get("dmarc", {})
        if dmarc.get("present") is False:
            self._trigger(
                "R7", "No DMARC Record", 5,
                "No DMARC policy record was found for the From domain. Many "
                "legitimate domains have not yet deployed DMARC, so this is a "
                "low-weight, supplementary indicator only."
            )
        # present is None means the check could not be performed — this rule
        # deliberately does not fire in that case.

    # ------------------------------------------------------------------
    # Rule 8 — Suspicious Message-ID Format (weight 10)
    # ------------------------------------------------------------------
    def _rule8_suspicious_message_id(self):
        message_id = self.parsed.get("fields", {}).get("Message-ID")
        if not message_id:
            return
        import re
        match = re.search(r'@([^>]+)>?$', message_id.strip())
        if not match:
            return
        domain_part = match.group(1)

        # Suspicious if the domain part is actually an IP address
        import ipaddress
        try:
            ipaddress.ip_address(domain_part.strip("[]"))
            self._trigger(
                "R8", "Suspicious Message-ID Format", 10,
                f"The Message-ID field contains an IP address ({domain_part}) "
                "rather than a domain name, suggesting non-standard or "
                "deliberately obfuscated sending infrastructure."
            )
        except ValueError:
            pass  # not an IP — domain resolution check would require a live DNS lookup

    # ------------------------------------------------------------------
    # Rule 9 — High-Risk Geolocation (weight 10)
    # ------------------------------------------------------------------
    def _rule9_high_risk_geolocation(self):
        originating_ip = self.parsed.get("originating_ip")
        if not originating_ip:
            return
        ip_data = self.ip_intel.get(originating_ip, {})
        geo = ip_data.get("geolocation", {})
        country_code = geo.get("country_code")
        if country_code and country_code in HIGH_RISK_GEO_COUNTRY_CODES:
            self._trigger(
                "R9", "High-Risk Geolocation", 10,
                f"The originating IP geolocates to {geo.get('country', country_code)}, "
                "a region cross-referenced against elevated rates of malicious "
                "email origination. This is a supplementary, low-weight indicator "
                "applied cautiously to avoid profiling bias and should not be "
                "treated as conclusive on its own."
            )

    # ------------------------------------------------------------------
    # Rule 10 — Excessive Relay Hops (weight 5)
    # ------------------------------------------------------------------
    def _rule10_excessive_relay_hops(self):
        chain = self.parsed.get("received_chain", [])
        if len(chain) > 8:
            self._trigger(
                "R10", "Excessive Relay Hops", 5,
                f"The header contains {len(chain)} Received fields, exceeding "
                "the threshold of eight, which may indicate deliberate routing "
                "through an unusually large number of relays to obscure origin."
            )

    # ------------------------------------------------------------------
    # Rule 11 — No SPF Record for Sending Domain (weight 5)
    # ------------------------------------------------------------------
    def _rule11_no_spf_record(self):
        spf = self.auth.get("spf", {})
        if spf.get("result") == "none" and spf.get("record") is None:
            self._trigger(
                "R11", "No SPF Record for Sending Domain", 5,
                "The From domain does not publish an SPF record at all. This "
                "may indicate poor security practice rather than malicious "
                "intent, so it is weighted low."
            )
