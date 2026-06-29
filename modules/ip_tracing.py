"""
IP Tracing Module
==================
Implements the IPIntelligence class described in Chapter 3, Section 3.8.2.

For each IP address, performs three lookups concurrently:
  - Geolocation (ip-api.com)
  - WHOIS registration data (ipwhois)
  - DNSBL blacklist check (Spamhaus ZEN + Barracuda RBL)
"""

import concurrent.futures
import ipaddress
import requests
import dns.resolver
import dns.reversename
from ipwhois import IPWhois
from ipwhois.exceptions import IPDefinedError, ASNRegistryError, WhoisLookupError, HTTPLookupError

GEOLOCATION_API_URL = "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,lat,lon,isp,org,as"

DNSBL_SERVICES = {
    "Spamhaus ZEN": "zen.spamhaus.org",
    "Barracuda RBL": "b.barracudacentral.org",
}

REQUEST_TIMEOUT = 5  # seconds, per NFR2 performance budget (Section 3.3.2)


class IPIntelligence:
    """Enriches a list of IP addresses with geolocation, WHOIS, and blacklist data."""

    def __init__(self, ip_list: list):
        self.ip_list = ip_list or []

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------
    def enrich(self) -> dict:
        """
        Returns a dict keyed by IP address, each containing:
        {geolocation, whois, blacklist}
        Lookups for each IP run concurrently via concurrent.futures, per 3.8.2.
        """
        results = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            future_map = {
                executor.submit(self._enrich_single_ip, ip): ip
                for ip in self.ip_list
            }
            for future in concurrent.futures.as_completed(future_map):
                ip = future_map[future]
                try:
                    results[ip] = future.result()
                except Exception as exc:
                    results[ip] = {
                        "geolocation": {"error": str(exc)},
                        "whois": {"error": str(exc)},
                        "blacklist": {"error": str(exc)},
                    }
        return results

    # ------------------------------------------------------------------
    # Per-IP enrichment (geolocation, WHOIS, blacklist run concurrently too)
    # ------------------------------------------------------------------
    def _enrich_single_ip(self, ip: str) -> dict:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
            geo_future = executor.submit(self._geolocate, ip)
            whois_future = executor.submit(self._whois_lookup, ip)
            bl_future = executor.submit(self._blacklist_check, ip)

            return {
                "geolocation": geo_future.result(),
                "whois": whois_future.result(),
                "blacklist": bl_future.result(),
            }

    # ------------------------------------------------------------------
    # Geolocation (ip-api.com)
    # ------------------------------------------------------------------
    def _geolocate(self, ip: str) -> dict:
        try:
            resp = requests.get(
                GEOLOCATION_API_URL.format(ip=ip), timeout=REQUEST_TIMEOUT
            )
            data = resp.json()
            if data.get("status") != "success":
                return {"error": data.get("message", "Geolocation lookup failed")}
            return {
                "country": data.get("country"),
                "country_code": data.get("countryCode"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "latitude": data.get("lat"),
                "longitude": data.get("lon"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "as": data.get("as"),
            }
        except requests.RequestException as exc:
            return {"error": f"Geolocation request failed: {exc}"}

    # ------------------------------------------------------------------
    # WHOIS (ipwhois)
    # ------------------------------------------------------------------
    def _whois_lookup(self, ip: str) -> dict:
        try:
            obj = IPWhois(ip)
            result = obj.lookup_rdap(depth=1)
            network = result.get("network", {}) or {}
            return {
                "organization": network.get("name"),
                "country": result.get("asn_country_code"),
                "asn": result.get("asn"),
                "asn_description": result.get("asn_description"),
                "abuse_contact": self._extract_abuse_contact(result),
            }
        except IPDefinedError:
            return {"error": "IP address is reserved/private; no WHOIS record."}
        except (ASNRegistryError, WhoisLookupError, HTTPLookupError) as exc:
            return {"error": f"WHOIS lookup failed: {exc}"}
        except Exception as exc:
            return {"error": f"WHOIS lookup failed: {exc}"}

    @staticmethod
    def _extract_abuse_contact(rdap_result: dict):
        objects = rdap_result.get("objects", {}) or {}
        for obj_data in objects.values():
            roles = obj_data.get("roles") or []
            if "abuse" in [r.lower() for r in roles]:
                contact = obj_data.get("contact", {}) or {}
                emails = contact.get("email")
                if emails:
                    # emails is typically a list of {"value": ...} dicts
                    if isinstance(emails, list) and emails:
                        return emails[0].get("value")
                    return emails
        return None

    # ------------------------------------------------------------------
    # Blacklist check (DNSBL queries against Spamhaus ZEN, Barracuda RBL)
    # ------------------------------------------------------------------
    def _blacklist_check(self, ip: str) -> dict:
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            return {"error": "Invalid IP address"}

        if ip_obj.version != 4:
            return {"note": "DNSBL checking implemented for IPv4 only in this version."}

        listings = {}
        for name, zone in DNSBL_SERVICES.items():
            listings[name] = self._query_dnsbl(ip, zone)

        any_listed = any(v.get("listed") for v in listings.values() if isinstance(v, dict))
        return {"listed": any_listed, "details": listings}

    @staticmethod
    def _query_dnsbl(ip: str, zone: str) -> dict:
        """
        Reverses the IP octets and queries <reversed-ip>.<zone>.
        A successful A-record resolution means the IP IS listed.
        NXDOMAIN means it is NOT listed.
        """
        try:
            reversed_octets = ".".join(reversed(ip.split(".")))
            query_name = f"{reversed_octets}.{zone}"
            resolver = dns.resolver.Resolver()
            resolver.timeout = REQUEST_TIMEOUT
            resolver.lifetime = REQUEST_TIMEOUT
            answer = resolver.resolve(query_name, "A")
            return_codes = [str(r) for r in answer]
            return {"listed": True, "return_codes": return_codes}
        except dns.resolver.NXDOMAIN:
            return {"listed": False}
        except dns.resolver.NoAnswer:
            return {"listed": False}
        except dns.exception.Timeout:
            return {"error": "DNSBL query timed out"}
        except Exception as exc:
            return {"error": f"DNSBL query failed: {exc}"}
