"""
Email Header Analysis Tool — Flask Application
=================================================
Ties together the five backend modules into the web application
described in Chapter 3, Sections 3.5 and 3.7.2:

  Header Input Module -> Header Parsing Engine -> IP Tracing Module
      -> Authentication Verification -> Malicious Pattern Detection
      -> Reporting Module

Stateless session model per Section 3.10: submitted header data is
processed in memory and discarded at the end of the request; nothing
is written to persistent storage.
"""

import os
import uuid
from flask import Flask, render_template, request, send_file, flash, redirect, url_for

from modules.header_parser import EmailHeaderParser
from modules.ip_tracing import IPIntelligence
from modules.auth_verifier import AuthenticationVerifier
from modules.detector import MaliciousPatternDetector
from modules.report_generator import ReportGenerator

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(24))  # CSRF/session signing

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# In-memory store of the most recent analysis per browser session, keyed by
# a short-lived token. Cleared at process restart; nothing touches disk
# except the final PDF, which is written on-demand at download time.
_ANALYSIS_CACHE = {}


# ----------------------------------------------------------------------
# Header Input Module (FR1, Section 3.5.2)
# ----------------------------------------------------------------------
def validate_input(raw_header: str):
    """Minimum-content validation: at least one Received field and a From field."""
    if not raw_header or not raw_header.strip():
        return False, "Please paste an email header before submitting."
    if "Received:" not in raw_header:
        return False, "No Received field was found. Please paste the full raw email header."
    if "From:" not in raw_header:
        return False, "No From field was found. Please paste the full raw email header."
    return True, None


# ----------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------
@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/analyse", methods=["POST"])
def analyse():
    raw_header = request.form.get("header_text", "")

    is_valid, error_message = validate_input(raw_header)
    if not is_valid:
        flash(error_message)
        return redirect(url_for("index"))

    # --- Header Parsing Engine ---
    parsed = EmailHeaderParser(raw_header).parse()

    # --- IP Tracing Module ---
    ip_intel = IPIntelligence(parsed.get("all_ips", [])).enrich() if parsed.get("all_ips") else {}

    # --- Authentication Verification Module ---
    auth_verifier = AuthenticationVerifier(
        from_domain=parsed.get("from_domain"),
        originating_ip=parsed.get("originating_ip"),
        dkim_signature_field=parsed.get("fields", {}).get("DKIM-Signature"),
    )
    auth_results = auth_verifier.verify_all()

    # --- Malicious Pattern Detection Module ---
    detection_results = MaliciousPatternDetector(parsed, ip_intel, auth_results).detect()

    # Cache full results in memory only, keyed by a one-time token, so the
    # Results View and the PDF download can both reference them without
    # re-running the analysis or persisting anything to disk.
    token = uuid.uuid4().hex
    _ANALYSIS_CACHE[token] = {
        "parsed": parsed,
        "ip_intel": ip_intel,
        "auth_results": auth_results,
        "detection_results": detection_results,
    }

    return render_template(
        "results.html",
        token=token,
        parsed=parsed,
        ip_intel=ip_intel,
        auth=auth_results,
        detection=detection_results,
    )


@app.route("/download/<token>", methods=["GET"])
def download_report(token):
    data = _ANALYSIS_CACHE.get(token)
    if not data:
        flash("This analysis session has expired. Please submit the header again.")
        return redirect(url_for("index"))

    output_path = os.path.join(REPORTS_DIR, f"{token}.pdf")
    generator = ReportGenerator(
        data["parsed"], data["ip_intel"], data["auth_results"], data["detection_results"]
    )
    generator.generate_pdf(output_path)

    return send_file(
        output_path,
        as_attachment=True,
        download_name=f"email_header_analysis_{generator.reference_number}.pdf",
        mimetype="application/pdf",
    )


if __name__ == "__main__":
    import os as _os
    # Local development only. In production, gunicorn imports `app` directly
    # and this block never executes, so debug mode can never leak into a
    # real deployment by accident.
    port = int(_os.environ.get("PORT", 5000))
    app.run(debug=True, host="127.0.0.1", port=port)
