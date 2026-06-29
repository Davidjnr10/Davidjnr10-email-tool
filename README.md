# Email Header Analysis Tool

Design and Implementation of an Email Header Analysis Tool for Detecting,
Tracing, and Reporting Malicious Emails — final year project implementation.

## Setup

```bash
pip install -r requirements.txt
```

On Termux specifically:
```bash
pkg install python
pip install -r requirements.txt
```

## Running the web app

```bash
python app.py
```

Then open http://127.0.0.1:5000 in a browser. On a phone, open that URL in
the Termux device's own browser app (Termux and the browser share localhost).

## Running the unit tests

```bash
python -m unittest tests.test_units -v
```

All 25 tests should pass. They cover the Header Parsing Engine and all
eleven malicious pattern detection rules described in Chapter 3.

## Project structure

```
app.py                      Flask application — wires all modules together
modules/
  header_parser.py          Header Parsing Engine (Section 3.8.1)
  ip_tracing.py              IP Tracing Module (Section 3.8.2)
  auth_verifier.py            Authentication Verification — SPF/DKIM/DMARC (3.8.3)
  detector.py                Malicious Pattern Detection — 11 weighted rules (3.8.4)
  report_generator.py         Reporting Module — PDF generation (3.8.5)
templates/
  base.html                  Shared layout and styling
  index.html                 Input View
  results.html               Results View
tests/
  test_units.py               Unit test suite (Section 3.9.2)
  test_parser_manual.py       Manual smoke-test script for the parser
reports/                     PDF reports are written here on download
```

## Notes on testing with real headers

Use `example.com`, `example.org`, or `example.net` as placeholder domains
in test headers — these are reserved by IANA specifically for documentation
and will not return surprising live DNS results. Avoid invented domains
like "examplebank.com", which may turn out to be real, registered domains
with their own real SPF/DKIM/DMARC records.

Also note: Python's `ipaddress` module treats 192.0.2.0/24, 198.51.100.0/24,
and 203.0.113.0/24 (the TEST-NET ranges) as private/reserved. If you use
these in test IP addresses, they will be correctly filtered out of
geolocation/blacklist lookups — this is expected, not a bug.

## Known limitations (for Chapter 4 discussion)

- Full DKIM cryptographic signature verification is not performed from
  header-only data (it requires the original message body); the tool
  reports presence, signing domain, and selector, with this limitation
  stated transparently in the output.
- ip-api.com free tier and ipwhois RDAP lookups are rate-limited; for
  production or batch testing, a paid tier or local data source is advised.
- DNSBL blacklist checking currently covers IPv4 only.
- Detection rules operate on header data only, not email body content, so
  phishing sent via a compromised but properly authenticated account will
  not be reliably caught by this version of the tool.
