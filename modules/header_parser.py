"""
Header Parsing Engine
======================
Implements the EmailHeaderParser class described in Chapter 3, Section 3.8.1.

Responsible for:
  - Initial field extraction (using Python's email.parser.HeaderParser)
  - Received field parsing (custom regex, since stdlib treats Received
    as a flat multi-value field and doesn't break out IP/host/timestamp)
  - Normalisation (UTC timestamps, canonical IP form, lowercase domains)
"""

import re
import ipaddress
from email.parser import HeaderParser
from email.utils import parsedate_to_datetime
from datetime import timezone


class EmailHeaderParser:
    """Parses a raw email header string into a structured, normalised dict."""

    # Matches IPv4 addresses, optionally inside square brackets: e.g. [203.0.113.5]
    IPV4_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

    # Matches IPv6 addresses (simplified but covers the common colon-hex form)
    IPV6_PATTERN = re.compile(r'\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b')

    # Captures "by <hostname>" in a Received field
    RECEIVED_BY_PATTERN = re.compile(r'\bby\s+([a-zA-Z0-9.\-]+)', re.IGNORECASE)

    # Captures "from <hostname>" in a Received field
    RECEIVED_FROM_PATTERN = re.compile(r'\bfrom\s+([a-zA-Z0-9.\-]+)', re.IGNORECASE)

    # Captures the timestamp at the end of a Received field (after the final ';')
    RECEIVED_TIMESTAMP_PATTERN = re.compile(r';\s*(.+)$')

    STANDARD_FIELDS = [
        'From', 'To', 'Reply-To', 'Return-Path', 'Date', 'Message-ID',
        'Subject', 'DKIM-Signature', 'Authentication-Results', 'Received-SPF',
    ]

    def __init__(self, raw_header: str):
        self.raw_header = raw_header or ""

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------
    def parse(self) -> dict:
        """Returns a structured dict of all extracted and normalised header data."""
        msg = HeaderParser().parsestr(self.raw_header)

        result = {
            'fields': {},
            'received_chain': [],
            'all_ips': [],
            'originating_ip': None,
            'warnings': [],
        }

        # --- Stage 1: standard field extraction ---
        for field in self.STANDARD_FIELDS:
            value = msg.get(field)
            result['fields'][field] = value.strip() if value else None

        # --- Stage 2: Received field chain parsing ---
        received_values = msg.get_all('Received') or []
        result['received_chain'] = self._parse_received_chain(received_values)

        # --- Stage 3: normalisation ---
        self._normalise(result)

        # --- Minimum-content validation (mirrors Header Input Module, FR1/3.5.2) ---
        if not result['received_chain']:
            result['warnings'].append(
                "No Received fields found — routing path cannot be reconstructed."
            )
        if not result['fields'].get('From'):
            result['warnings'].append("No From field found in submitted header.")

        return result

    # ------------------------------------------------------------------
    # Received field chain parsing
    # ------------------------------------------------------------------
    def _parse_received_chain(self, received_values: list) -> list:
        """
        Parses each Received header value into a structured hop dict:
        {raw, from_host, by_host, ip, timestamp_raw, timestamp_utc}

        Received fields are stored bottom-to-top in the raw header (the
        oldest hop is added first by the originating MTA, then each
        subsequent MTA prepends its own). email.message.get_all() returns
        them in the order they appear in the header, i.e. NEWEST first.
        We reverse so chain[0] = oldest hop (closest to the sender).
        """
        chain = []
        for raw in received_values:
            hop = {
                'raw': raw,
                'from_host': None,
                'by_host': None,
                'ip': None,
                'timestamp_raw': None,
                'timestamp_utc': None,
            }

            from_match = self.RECEIVED_FROM_PATTERN.search(raw)
            if from_match:
                hop['from_host'] = from_match.group(1)

            by_match = self.RECEIVED_BY_PATTERN.search(raw)
            if by_match:
                hop['by_host'] = by_match.group(1)

            # Prefer an IPv4/IPv6 address found within the "from" clause if possible,
            # otherwise fall back to the first IP found anywhere in the line.
            ip_match = self.IPV4_PATTERN.search(raw) or self.IPV6_PATTERN.search(raw)
            if ip_match:
                hop['ip'] = ip_match.group(0)

            ts_match = self.RECEIVED_TIMESTAMP_PATTERN.search(raw)
            if ts_match:
                hop['timestamp_raw'] = ts_match.group(1).strip()
                hop['timestamp_utc'] = self._to_utc(hop['timestamp_raw'])

            chain.append(hop)

        chain.reverse()  # oldest hop first
        return chain

    # ------------------------------------------------------------------
    # Normalisation
    # ------------------------------------------------------------------
    def _normalise(self, result: dict):
        # Normalise Date field to UTC
        date_val = result['fields'].get('Date')
        result['date_utc'] = self._to_utc(date_val) if date_val else None

        # Collect, validate, and de-duplicate all IPs from the Received chain,
        # filtering out private/loopback addresses (no geolocation value).
        seen = set()
        public_ips = []
        for hop in result['received_chain']:
            ip_str = hop.get('ip')
            if not ip_str:
                continue
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                continue
            canonical = str(ip_obj)
            if canonical not in seen:
                seen.add(canonical)
                public_ips.append(canonical)

        result['all_ips'] = public_ips
        # The originating IP is the public IP from the OLDEST hop (closest to sender)
        for hop in result['received_chain']:
            if hop.get('ip') and hop['ip'] in public_ips:
                result['originating_ip'] = hop['ip']
                break

        # Lowercase domain extraction helper stored for downstream modules
        result['from_domain'] = self._extract_domain(result['fields'].get('From'))
        result['return_path_domain'] = self._extract_domain(result['fields'].get('Return-Path'))
        result['reply_to_domain'] = self._extract_domain(result['fields'].get('Reply-To'))

    @staticmethod
    def _extract_domain(address_field: str):
        if not address_field:
            return None
        match = re.search(r'@([a-zA-Z0-9.\-]+)', address_field)
        return match.group(1).lower().rstrip('>').strip() if match else None

    @staticmethod
    def _to_utc(date_string: str):
        """Converts an RFC 5322 date string to a UTC datetime, or None if unparsable."""
        if not date_string:
            return None
        try:
            dt = parsedate_to_datetime(date_string)
            if dt is None:
                return None
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except (TypeError, ValueError):
            return None
