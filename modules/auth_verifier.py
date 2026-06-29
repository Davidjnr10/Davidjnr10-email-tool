"""
Authentication Verification Module
====================================
Implements SPF, DKIM, and DMARC verification as described in
Chapter 3, Section 3.8.3, using dnspython for all DNS queries.
"""

import re
import ipaddress
import dns.resolver
import dns.exception

DNS_TIMEOUT = 5  # seconds


class AuthenticationVerifier:
    """Performs SPF, DKIM, and DMARC checks for a given From-domain and originating IP."""

    def __init__(self, from_domain: str, originating_ip: str = None,
                 dkim_signature_field: str = None):
        self.from_domain = from_domain
        self.originating_ip = originating_ip
        self.dkim_signature_field = dkim_signature_field
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = DNS_TIMEOUT
        self.resolver.lifetime = DNS_TIMEOUT

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------
    def verify_all(self) -> dict:
        return {
            "spf": self.verify_spf(),
            "dkim": self.verify_dkim(),
            "dmarc": self.verify_dmarc(),
        }

    # ------------------------------------------------------------------
    # SPF (RFC 7208)
    # ------------------------------------------------------------------
    def verify_spf(self) -> dict:
        if not self.from_domain:
            return {"result": "none", "reason": "No From domain available to check."}

        record = self._get_txt_record(self.from_domain, prefix="v=spf1")
        if record is None:
            return {"result": "none", "record": None, "reason": "No SPF record published."}

        if not self.originating_ip:
            return {"result": "neutral", "record": record,
                    "reason": "No originating IP available to evaluate against SPF record."}

        try:
            authorised = self._ip_authorised_by_spf(self.originating_ip, record, self.from_domain)
        except dns.exception.Timeout:
            return {"result": "neutral", "record": record, "reason": "SPF DNS lookup timed out."}

        if authorised is True:
            return {"result": "pass", "record": record}
        elif authorised is False:
            return {"result": "fail", "record": record,
                    "reason": "Originating IP is not authorised by this domain's SPF record."}
        else:
            return {"result": "softfail", "record": record,
                    "reason": "SPF mechanism evaluation was inconclusive (e.g. unsupported "
                              "mechanism such as 'include' chains beyond lookup depth)."}

    def _ip_authorised_by_spf(self, ip: str, spf_record: str, domain: str, depth: int = 0):
        """
        Lightweight SPF mechanism evaluator. Supports ip4, ip6, a, mx, and
        a single level of 'include' recursion. Returns True/False/None
        (None = inconclusive, treated as softfail upstream).
        """
        if depth > 5:  # SPF spec caps recursive lookups at 10; we use a conservative 5
            return None

        ip_obj = ipaddress.ip_address(ip)
        mechanisms = spf_record.split()

        for mech in mechanisms:
            mech = mech.strip()
            if mech.startswith("ip4:") and ip_obj.version == 4:
                try:
                    network = ipaddress.ip_network(mech[4:], strict=False)
                    if ip_obj in network:
                        return True
                except ValueError:
                    continue

            elif mech.startswith("ip6:") and ip_obj.version == 6:
                try:
                    network = ipaddress.ip_network(mech[4:], strict=False)
                    if ip_obj in network:
                        return True
                except ValueError:
                    continue

            elif mech.startswith("a") and (mech == "a" or mech.startswith("a:") or mech.startswith("a/")):
                target_domain = mech[2:] if mech.startswith("a:") else domain
                if self._ip_matches_dns(ip_obj, target_domain, "A" if ip_obj.version == 4 else "AAAA"):
                    return True

            elif mech.startswith("mx"):
                target_domain = mech[3:] if mech.startswith("mx:") else domain
                if self._ip_matches_mx(ip_obj, target_domain):
                    return True

            elif mech.startswith("include:"):
                included_domain = mech[8:]
                included_record = self._get_txt_record(included_domain, prefix="v=spf1")
                if included_record:
                    sub_result = self._ip_authorised_by_spf(ip, included_record, included_domain, depth + 1)
                    if sub_result:
                        return True

            elif mech == "-all":
                return False
            elif mech in ("~all", "?all"):
                return None
            elif mech == "+all":
                return True

        return False  # default deny if no mechanism matched and no 'all' was present

    def _ip_matches_dns(self, ip_obj, domain, record_type):
        try:
            answers = self.resolver.resolve(domain, record_type)
            return any(str(ip_obj) == str(rdata) for rdata in answers)
        except Exception:
            return False

    def _ip_matches_mx(self, ip_obj, domain):
        try:
            mx_answers = self.resolver.resolve(domain, "MX")
            for mx in mx_answers:
                if self._ip_matches_dns(ip_obj, str(mx.exchange).rstrip("."),
                                         "A" if ip_obj.version == 4 else "AAAA"):
                    return True
        except Exception:
            pass
        return False

    # ------------------------------------------------------------------
    # DKIM (RFC 6376)
    # ------------------------------------------------------------------
    def verify_dkim(self) -> dict:
        if not self.dkim_signature_field:
            return {"present": False, "reason": "No DKIM-Signature field found in header."}

        tags = self._parse_dkim_tags(self.dkim_signature_field)
        signing_domain = tags.get("d")
        selector = tags.get("s")

        if not signing_domain or not selector:
            return {"present": True, "reason": "DKIM-Signature field present but missing "
                                                 "domain (d=) or selector (s=) tag."}

        public_key_record = self._get_txt_record(f"{selector}._domainkey.{signing_domain}")

        result = {
            "present": True,
            "signing_domain": signing_domain,
            "selector": selector,
            "public_key_found": public_key_record is not None,
        }

        if public_key_record is None:
            result["reason"] = ("No DKIM public key record found at "
                                 f"{selector}._domainkey.{signing_domain} — signature cannot "
                                 "be verified.")
            result["verified"] = False
        else:
            # Full cryptographic verification (matching the body hash and signature
            # against the message) requires the original message bytes, which are not
            # available from header-only analysis. This is reported transparently,
            # consistent with the limitation noted in Chapter 3, Section 3.8.3.
            result["verified"] = None
            result["reason"] = ("Public key record found; presence and domain/selector "
                                 "verified. Full cryptographic signature verification "
                                 "requires the original message body and is not performed "
                                 "in header-only analysis.")

        return result

    @staticmethod
    def _parse_dkim_tags(dkim_field: str) -> dict:
        tags = {}
        for part in dkim_field.split(";"):
            part = part.strip()
            if "=" in part:
                key, _, value = part.partition("=")
                tags[key.strip()] = value.strip()
        return tags

    # ------------------------------------------------------------------
    # DMARC (RFC 7489)
    # ------------------------------------------------------------------
    def verify_dmarc(self) -> dict:
        if not self.from_domain:
            return {"present": False, "reason": "No From domain available to check."}

        record = self._get_txt_record(f"_dmarc.{self.from_domain}", prefix="v=DMARC1")
        if record is None:
            return {"present": False, "policy": None,
                    "reason": "No DMARC record published for this domain."}

        tags = {}
        for part in record.split(";"):
            part = part.strip()
            if "=" in part:
                key, _, value = part.partition("=")
                tags[key.strip()] = value.strip()

        return {
            "present": True,
            "record": record,
            "policy": tags.get("p", "none"),
            "subdomain_policy": tags.get("sp"),
            "percentage": tags.get("pct", "100"),
        }

    # ------------------------------------------------------------------
    # Shared DNS TXT helper
    # ------------------------------------------------------------------
    def _get_txt_record(self, domain: str, prefix: str = None):
        """Returns the first TXT record string matching an optional prefix, or None."""
        try:
            answers = self.resolver.resolve(domain, "TXT")
            for rdata in answers:
                # dnspython TXT records may be split into multiple byte-strings; join them
                txt_value = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                if prefix is None or txt_value.startswith(prefix):
                    return txt_value
            return None
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return None
        except dns.exception.Timeout:
            return None
        except Exception:
            return None
