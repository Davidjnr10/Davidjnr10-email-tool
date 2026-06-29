"""
Reporting Module
==================
Implements the PDF report generator described in Chapter 3, Section 3.8.5.

Produces a multi-page PDF organised into six sections:
  1. Cover page (analysis date/time, reference number)
  2. Executive summary (risk classification, plain-language summary)
  3. Header field summary (all extracted fields)
  4. IP intelligence (geolocation, WHOIS, blacklist per IP)
  5. Authentication results (SPF, DKIM, DMARC)
  6. Detected indicators (triggered rules, weights, explanations)
"""

import uuid
from datetime import datetime, timezone
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib.pagesizes import LETTER
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)

RISK_COLORS = {
    "Low Risk": colors.HexColor("#2E7D32"),
    "Medium Risk": colors.HexColor("#F9A825"),
    "High Risk": colors.HexColor("#C62828"),
}


class ReportGenerator:
    """Builds a formal investigative PDF report from full analysis results."""

    def __init__(self, parsed_header: dict, ip_intelligence: dict,
                 auth_results: dict, detection_results: dict):
        self.parsed = parsed_header
        self.ip_intel = ip_intelligence or {}
        self.auth = auth_results or {}
        self.detection = detection_results or {}
        self.reference_number = f"EHA-{uuid.uuid4().hex[:8].upper()}"
        self.generated_at = datetime.now(timezone.utc)
        self.styles = getSampleStyleSheet()
        self._register_custom_styles()

    def _register_custom_styles(self):
        self.styles.add(ParagraphStyle(
            name="ReportTitle", fontSize=20, leading=24, alignment=1,
            spaceAfter=12, fontName="Helvetica-Bold"
        ))
        self.styles.add(ParagraphStyle(
            name="SectionHeading", fontSize=14, leading=18, spaceBefore=16,
            spaceAfter=8, fontName="Helvetica-Bold", textColor=colors.HexColor("#1A1A1A")
        ))
        self.styles.add(ParagraphStyle(
            name="BodySmall", fontSize=10, leading=14
        ))

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------
    def generate_pdf(self, output_path: str):
        doc = SimpleDocTemplate(
            output_path, pagesize=LETTER,
            topMargin=0.75 * inch, bottomMargin=0.75 * inch,
            leftMargin=0.75 * inch, rightMargin=0.75 * inch,
        )
        story = []
        story += self._build_cover_page()
        story.append(PageBreak())
        story += self._build_executive_summary()
        story += self._build_header_field_summary()
        story += self._build_ip_intelligence_section()
        story += self._build_authentication_section()
        story += self._build_detected_indicators_section()
        doc.build(story)
        return output_path

    # ------------------------------------------------------------------
    # Section 1: Cover page
    # ------------------------------------------------------------------
    def _build_cover_page(self):
        s = self.styles
        elements = [
            Spacer(1, 2 * inch),
            Paragraph("Email Header Analysis Report", s["ReportTitle"]),
            Spacer(1, 0.3 * inch),
            Paragraph(f"Analysis Reference: {self.reference_number}", s["BodyText"]),
            Paragraph(
                f"Generated: {self.generated_at.strftime('%Y-%m-%d %H:%M:%S')} UTC",
                s["BodyText"]
            ),
            Spacer(1, 0.5 * inch),
            Paragraph(
                "This report presents the findings of an automated email header "
                "analysis conducted using the Email Header Analysis Tool. It is "
                "intended to support investigative, organisational, or academic "
                "review of the submitted message's technical authenticity and "
                "origin.",
                s["BodyText"]
            ),
        ]
        return elements

    # ------------------------------------------------------------------
    # Section 2: Executive summary
    # ------------------------------------------------------------------
    def _build_executive_summary(self):
        s = self.styles
        score = self.detection.get("score", 0)
        classification = self.detection.get("classification", "Unknown")
        color = RISK_COLORS.get(classification, colors.black)

        summary_style = ParagraphStyle(
            name="ClassificationStyle", parent=s["BodyText"],
            fontSize=16, textColor=color, fontName="Helvetica-Bold"
        )

        rule_count = len(self.detection.get("triggered_rules", []))
        plain_summary = self._plain_language_summary(classification, rule_count)

        return [
            Paragraph("Executive Summary", s["SectionHeading"]),
            Paragraph(f"Overall Risk Classification: {classification} (Score: {score}/100)",
                       summary_style),
            Spacer(1, 0.15 * inch),
            Paragraph(plain_summary, s["BodyText"]),
            Spacer(1, 0.2 * inch),
        ]

    @staticmethod
    def _plain_language_summary(classification: str, rule_count: int) -> str:
        if classification == "Low Risk":
            return ("No significant indicators of spoofing, manipulation, or malicious "
                    "origin were detected in this email header. The available "
                    "authentication and routing data are consistent with a legitimate "
                    "message.")
        elif classification == "Medium Risk":
            return (f"{rule_count} indicator(s) of possible spoofing or manipulation were "
                    "detected in this email header. While not conclusive on their own, "
                    "these findings warrant further review before the message is trusted.")
        else:
            return (f"{rule_count} indicator(s) of likely spoofing or malicious origin were "
                    "detected in this email header. The convergence of multiple independent "
                    "indicators strongly suggests that this message is not legitimate.")

    # ------------------------------------------------------------------
    # Section 3: Header field summary
    # ------------------------------------------------------------------
    def _build_header_field_summary(self):
        s = self.styles
        cell_style = s["BodySmall"]
        fields = self.parsed.get("fields", {})
        rows = [["Field", "Value"]]
        for key, value in fields.items():
            safe_value = xml_escape(value) if value else "(not present)"
            rows.append([key, Paragraph(safe_value, cell_style)])
        rows.append(["Originating IP", self.parsed.get("originating_ip") or "(not determined)"])
        rows.append(["Number of Relay Hops", str(len(self.parsed.get("received_chain", [])))])

        table = Table(rows, colWidths=[1.8 * inch, 4.7 * inch])
        table.setStyle(self._default_table_style())

        return [
            Paragraph("Header Field Summary", s["SectionHeading"]),
            table,
            Spacer(1, 0.2 * inch),
        ]

    # ------------------------------------------------------------------
    # Section 4: IP intelligence
    # ------------------------------------------------------------------
    def _build_ip_intelligence_section(self):
        s = self.styles
        elements = [Paragraph("IP Intelligence", s["SectionHeading"])]

        if not self.ip_intel:
            elements.append(Paragraph("No IP addresses were available for intelligence lookup.",
                                        s["BodyText"]))
            return elements

        for ip, data in self.ip_intel.items():
            geo = data.get("geolocation", {}) or {}
            whois = data.get("whois", {}) or {}
            blacklist = data.get("blacklist", {}) or {}
            cell_style = s["BodySmall"]

            rows = [
                ["IP Address", ip],
                ["Country", Paragraph(xml_escape(str(geo.get("country", geo.get("error", "Unknown")))), cell_style)],
                ["City / Region", f"{geo.get('city', '?')}, {geo.get('region', '?')}"],
                ["ISP / Organisation", Paragraph(xml_escape(str(geo.get("isp", geo.get("error", "Unknown")))), cell_style)],
                ["WHOIS Organisation", Paragraph(xml_escape(str(whois.get("organization", whois.get("error", "Unknown")))), cell_style)],
                ["Blacklist Status", "LISTED" if blacklist.get("listed") else "Not listed"],
            ]
            table = Table(rows, colWidths=[1.8 * inch, 4.7 * inch])
            table.setStyle(self._default_table_style())
            elements.append(table)
            elements.append(Spacer(1, 0.15 * inch))

        return elements

    # ------------------------------------------------------------------
    # Section 5: Authentication results
    # ------------------------------------------------------------------
    def _build_authentication_section(self):
        s = self.styles
        spf = self.auth.get("spf", {})
        dkim = self.auth.get("dkim", {})
        dmarc = self.auth.get("dmarc", {})

        rows = [
            ["Mechanism", "Result"],
            ["SPF", spf.get("result", "Unknown")],
            ["DKIM", "Present" if dkim.get("present") else "Absent"],
            ["DMARC", f"{dmarc.get('policy', 'none')}" if dmarc.get("present") else "Not published"],
        ]
        table = Table(rows, colWidths=[1.8 * inch, 4.7 * inch])
        table.setStyle(self._default_table_style())

        return [
            Paragraph("Authentication Results", s["SectionHeading"]),
            table,
            Spacer(1, 0.2 * inch),
        ]

    # ------------------------------------------------------------------
    # Section 6: Detected indicators
    # ------------------------------------------------------------------
    def _build_detected_indicators_section(self):
        s = self.styles
        elements = [Paragraph("Detected Indicators", s["SectionHeading"])]

        triggered = self.detection.get("triggered_rules", [])
        if not triggered:
            elements.append(Paragraph("No malicious indicators were detected.", s["BodyText"]))
            return elements

        cell_style = s["BodySmall"]
        rows = [["Indicator", "Weight", "Explanation"]]
        for rule in triggered:
            rows.append([
                Paragraph(xml_escape(rule["name"]), cell_style),
                rule["weight"],
                Paragraph(xml_escape(rule["explanation"]), cell_style),
            ])

        table = Table(rows, colWidths=[1.5 * inch, 0.6 * inch, 4.4 * inch])
        table.setStyle(self._default_table_style())
        elements.append(table)
        return elements

    # ------------------------------------------------------------------
    # Shared table style
    # ------------------------------------------------------------------
    @staticmethod
    def _default_table_style():
        return TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D9D9D9")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#999999")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ])
