"""Executive and forensic PDF report generator using ReportLab."""

from __future__ import annotations

import io
import json
import platform
from datetime import UTC, datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.flowables import Flowable

from app.core.plans import get_plan_spec
from app.models.case import Case
from app.models.custody_log import CustodyLog
from app.models.evidence import EvidenceFile
from app.models.finding import Finding
from app.models.organization import Organization
from app.services.custody import CustodyVerificationResult
from app.services.legal import get_relevant_legal_provisions
from app.services.privacy import mask_email, mask_text_pii
from app.services.timeline import TimelineEntry

MANDATORY_DISCLAIMER = (
    "Evidence-grade incident triage in minutes. ForenSight is an automated incident triage "
    "and reporting aid, NOT a replacement for a certified forensic examiner or qualified legal counsel."
)

_SEV_COLORS = {
    "critical": colors.HexColor("#991B1B"),
    "high": colors.HexColor("#C2410C"),
    "medium": colors.HexColor("#B45309"),
    "low": colors.HexColor("#1D4ED8"),
    "info": colors.HexColor("#475569"),
}


def _safe_para(text: str, style: ParagraphStyle) -> Paragraph:
    escaped = (
        (text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return Paragraph(escaped, style)


def _maybe_mask(text: str, mask_pii: bool) -> str:
    return mask_text_pii(text) if mask_pii else text


def generate_incident_pdf(
    *,
    org: Organization,
    case: Case,
    generated_by_email: str,
    evidences: list[EvidenceFile],
    findings: list[Finding],
    timeline: list[TimelineEntry],
    custody_verification: CustodyVerificationResult,
    custody_entries: list[CustodyLog],
    analytics: dict[str, object],
    mask_pii: bool = True,
) -> bytes:
    """Render a complete multi-section forensic incident triage PDF into bytes."""
    plan = get_plan_spec(org.plan_tier)
    buf = io.BytesIO()

    brand_name = (
        org.white_label_name.strip()
        if plan.white_label and org.white_label_name
        else org.name
    )
    brand_tagline = (
        org.white_label_tagline.strip()
        if plan.white_label and org.white_label_tagline
        else "Prepared via ForenSight Local Incident Triage Engine"
    )
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    actor_display = mask_email(generated_by_email) if mask_pii else generated_by_email

    def _draw_page_chrome(canvas: object, doc: object) -> None:
        c = canvas  # type: ignore[assignment]
        c.saveState()
        width, height = A4

        if plan.pdf_watermark:
            c.saveState()
            c.setFillColor(colors.Color(0.75, 0.78, 0.82, alpha=0.22))
            c.setFont("Helvetica-Bold", 34)
            c.translate(width / 2, height / 2)
            c.rotate(38)
            c.drawCentredString(0, 0, "FORENSIGHT FREE TIER - TRIAGE DRAFT")
            c.restoreState()

        # Header
        c.setFont("Helvetica-Bold", 8)
        c.setFillColor(colors.HexColor("#334155"))
        c.drawString(18 * mm, height - 12 * mm, f"{brand_name} | Incident Triage Report")
        c.setFont("Helvetica", 8)
        c.drawRightString(width - 18 * mm, height - 12 * mm, f"Case: {case.id[:8]}...")
        c.setStrokeColor(colors.HexColor("#CBD5E1"))
        c.line(18 * mm, height - 14 * mm, width - 18 * mm, height - 14 * mm)

        # Footer + mandatory disclaimer
        c.line(18 * mm, 16 * mm, width - 18 * mm, 16 * mm)
        c.setFont("Helvetica", 7)
        c.setFillColor(colors.HexColor("#64748B"))
        c.drawString(
            18 * mm,
            11 * mm,
            "Triage aid only - NOT a replacement for a certified forensic examiner. Local-only processing.",
        )
        c.drawRightString(width - 18 * mm, 11 * mm, f"Page {doc.page}")  # type: ignore[attr-defined]
        c.restoreState()

    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=22 * mm,
        title=f"ForenSight Report - {case.title}",
        author=brand_name,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "FsTitle",
        parent=styles["Title"],
        fontSize=22,
        leading=26,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    h1 = ParagraphStyle(
        "FsH1",
        parent=styles["Heading1"],
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    h2 = ParagraphStyle(
        "FsH2",
        parent=styles["Heading2"],
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=8,
        spaceAfter=4,
    )
    body = ParagraphStyle(
        "FsBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )
    small = ParagraphStyle(
        "FsSmall",
        parent=styles["Normal"],
        fontSize=7.8,
        leading=10.5,
        textColor=colors.HexColor("#334155"),
    )
    mono = ParagraphStyle(
        "FsMono",
        parent=styles["Code"],
        fontSize=7.3,
        leading=9.5,
        textColor=colors.HexColor("#0F172A"),
    )

    story: list[Flowable] = []

    # --- COVER PAGE ---
    story.append(Spacer(1, 14 * mm))
    story.append(_safe_para(brand_name.upper(), h2))
    story.append(_safe_para("Cyber Incident Triage & Forensic Evidence Report", title_style))
    story.append(_safe_para(_maybe_mask(case.title, mask_pii), h1))
    story.append(_safe_para(brand_tagline, body))
    story.append(Spacer(1, 6 * mm))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1")))
    story.append(Spacer(1, 6 * mm))

    meta_rows = [
        ["Case ID", case.id],
        ["Organization", _maybe_mask(org.name, mask_pii)],
        ["Client Workspace", _maybe_mask(case.client_workspace or "Primary Organization", mask_pii)],
        ["Generated At", generated_at],
        ["Prepared By", actor_display],
        ["PII Masking", "ENABLED (IPs & emails masked)" if mask_pii else "DISABLED (Raw identifiers shown)"],
        [
            "Custody Chain Status",
            (
                f"VERIFIED ({custody_verification.total_entries} entries)"
                if custody_verification.verified
                else f"BROKEN AT ENTRY #{custody_verification.broken_at_seq}"
            ),
        ],
        ["Plan Tier", plan.display_name],
    ]
    meta_tbl = Table(meta_rows, colWidths=[45 * mm, 129 * mm])
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(meta_tbl)
    story.append(Spacer(1, 8 * mm))

    # Mandatory disclaimer box
    disc_tbl = Table(
        [[_safe_para(f"MANDATORY DISCLAIMER: {MANDATORY_DISCLAIMER}", body)]],
        colWidths=[174 * mm],
    )
    disc_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FEF3C7")),
                ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#D97706")),
                ("PADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(disc_tbl)
    story.append(PageBreak())

    # --- 1. EXECUTIVE SUMMARY ---
    story.append(_safe_para("1. Executive Summary", h1))
    sev_counts: dict[str, int] = analytics.get("severity_counts", {})  # type: ignore[assignment]
    total_events = int(analytics.get("total_events", 0))  # type: ignore[arg-type]
    total_findings = len(findings)
    rule_findings = [f for f in findings if not f.is_ml_anomaly]
    ml_findings = [f for f in findings if f.is_ml_anomaly]

    summary_text = (
        f"This automated triage analyzed {total_events:,} normalized log events across "
        f"{len(evidences)} encrypted evidence file(s) for case '{_maybe_mask(case.title, mask_pii)}'. "
        f"The detection engine surfaced {total_findings} finding(s): {len(rule_findings)} deterministic "
        f"rule-based indicator(s) and {len(ml_findings)} statistical ML anomaly signal(s). "
        f"Severity breakdown: {sev_counts.get('critical', 0)} Critical, {sev_counts.get('high', 0)} High, "
        f"{sev_counts.get('medium', 0)} Medium, {sev_counts.get('low', 0)} Low, and "
        f"{sev_counts.get('info', 0)} Informational."
    )
    story.append(_safe_para(summary_text, body))
    if case.description:
        story.append(Spacer(1, 2 * mm))
        story.append(_safe_para(f"Case Notes: {_maybe_mask(case.description, mask_pii)}", body))

    # --- 2. SCOPE & EVIDENCE INVENTORY ---
    story.append(_safe_para("2. Scope & Evidence Inventory (SHA-256)", h1))
    ev_rows = [["Filename", "Size", "Parsed / Skipped", "Integrity", "SHA-256 Digest"]]
    for ev in evidences:
        ev_rows.append(
            [
                _safe_para(ev.original_filename, small),
                _safe_para(f"{ev.size_bytes:,} B", small),
                _safe_para(f"{ev.parsed_count} / {ev.skipped_count}", small),
                _safe_para(ev.integrity_status.upper(), small),
                _safe_para(ev.sha256_hex, mono),
            ]
        )
    if len(ev_rows) == 1:
        ev_rows.append(["No evidence files attached", "-", "-", "-", "-"])

    ev_tbl = Table(ev_rows, colWidths=[38 * mm, 20 * mm, 26 * mm, 22 * mm, 68 * mm])
    ev_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(ev_tbl)

    # --- 3. METHODOLOGY ---
    story.append(_safe_para("3. Forensic Triage Methodology", h1))
    story.append(
        _safe_para(
            "All evidence intake, parsing, detection, and PDF rendering execute strictly locally with "
            "zero external API or LLM calls. Upon upload, raw evidence is hashed (SHA-256) and encrypted "
            "at rest using AES-256-GCM with a unique per-case Data Encryption Key wrapped by the "
            "deployment master key. All investigative actions are recorded in an append-only, "
            "SHA-256 hash-chained custody log.",
            body,
        )
    )

    # --- 4. CUSTODY CHAIN VERIFICATION ---
    story.append(_safe_para("4. Chain-of-Custody Verification", h1))
    cust_status = (
        f"VERIFIED — {custody_verification.total_entries} ledger entry/entries validated. "
        f"Chain Head SHA-256: {custody_verification.head_hash}"
        if custody_verification.verified
        else f"TAMPER DETECTED AT ENTRY #{custody_verification.broken_at_seq}: {custody_verification.reason}"
    )
    story.append(_safe_para(cust_status, body))
    story.append(Spacer(1, 2 * mm))

    cust_rows = [["Seq", "UTC Timestamp", "Actor", "Action", "Entry Hash (prefix)"]]
    for entry in custody_entries[:15]:
        actor_e = mask_email(entry.actor_email) if mask_pii else entry.actor_email
        cust_rows.append(
            [
                _safe_para(str(entry.seq), small),
                _safe_para(entry.timestamp_iso[:19] + "Z", small),
                _safe_para(actor_e, small),
                _safe_para(entry.action, small),
                _safe_para(entry.entry_hash[:24] + "...", mono),
            ]
        )
    if len(cust_rows) > 1:
        cust_tbl = Table(cust_rows, colWidths=[12 * mm, 36 * mm, 44 * mm, 32 * mm, 50 * mm])
        cust_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 3.5),
                ]
            )
        )
        story.append(cust_tbl)

    # --- 5. ATTACK TIMELINE ---
    story.append(_safe_para("5. Chronological Attack Timeline (Collapsed)", h1))
    tl_rows = [["UTC Window", "Source", "ATT&CK", "Summary"]]
    for item in timeline[:35]:
        t_win = item.start_time.strftime("%m-%d %H:%M:%S")
        if item.end_time != item.start_time:
            t_win += f" -> {item.end_time.strftime('%H:%M:%S')}"
        tl_rows.append(
            [
                _safe_para(t_win, small),
                _safe_para(item.source, small),
                _safe_para(item.attack_technique_id, small),
                _safe_para(_maybe_mask(item.summary, mask_pii), small),
            ]
        )
    if len(tl_rows) == 1:
        tl_rows.append(["-", "-", "-", "No notable timeline events recorded."])

    tl_tbl = Table(tl_rows, colWidths=[34 * mm, 26 * mm, 22 * mm, 92 * mm])
    tl_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(tl_tbl)

    # --- 6. FINDINGS & MITRE ATT&CK MAPPING ---
    story.append(_safe_para("6. Findings & MITRE ATT&CK Mapping", h1))
    if not findings:
        story.append(_safe_para("No suspicious findings detected in uploaded logs.", body))
    else:
        for idx, f in enumerate(findings, start=1):
            sev_hex = _SEV_COLORS.get(f.severity, colors.HexColor("#334155"))
            f_title = _maybe_mask(f.title, mask_pii)
            f_exp = _maybe_mask(f.plain_english_explanation, mask_pii)
            f_rec = _maybe_mask(f.recommendation, mask_pii)
            ev_ids = json.loads(f.evidence_event_ids_json or "[]")

            badge_label = f"[{f.severity.upper()}] {f.attack_technique_id} ({f.attack_tactic})"
            if f.is_ml_anomaly:
                badge_label += " — STATISTICAL ANOMALY SIGNAL (NOT PROOF)"

            story.append(
                _safe_para(
                    f"6.{idx} {f_title} — {badge_label} (Confidence: {int(f.confidence * 100)}%, Events: {len(ev_ids)})",
                    ParagraphStyle("FHead", parent=h2, textColor=sev_hex),
                )
            )
            story.append(_safe_para(f"Explanation: {f_exp}", body))
            if f_rec:
                story.append(_safe_para(f"Recommended Action: {f_rec}", small))

    # --- 7. PRIORITIZED RECOMMENDATIONS ---
    story.append(_safe_para("7. Prioritized Incident Response Recommendations", h1))
    recs = [
        "1. Immediate Containment (0-2 hrs): Isolate affected hosts/accounts, revoke active sessions, rotate compromised credentials, and block malicious source IPs.",
        "2. Evidence Preservation: Do not reboot compromised hosts before acquiring volatile memory/disk images if legal escalation is anticipated; preserve 180-day logs per CERT-In.",
        "3. Regulatory Notification Assessment (within 6 hrs): Evaluate CERT-In reporting obligations and DPDP Act 2023 breach notification criteria.",
        "4. Hardening: Enforce MFA, disable password-based SSH where possible, patch SQLi/XSS routes with parameterized queries, and centralize immutable syslog forwarding.",
    ]
    for r in recs:
        story.append(_safe_para(r, body))

    # --- 8. CERT-IN & DPDP CHECKLIST ---
    story.append(_safe_para("8. CERT-In (6-Hour) & DPDP Act 2023 Notification Checklist", h1))
    chk_rows = [
        ["Framework", "Action Item", "Timeline / Requirement", "Status"],
        [
            _safe_para("CERT-In Directions 2022", small),
            _safe_para("Assess if incident falls under mandatory reportable categories (brute-force/unauthorized access/web attack/phishing/log tampering)", small),
            _safe_para("Within 6 hours of noticing", small),
            _safe_para("[ ] Pending Review", small),
        ],
        [
            _safe_para("CERT-In Directions 2022", small),
            _safe_para("Submit incident report via incident@cert-in.org.in / CERT-In portal with IOCs & SHA-256 hashes", small),
            _safe_para("6 hours", small),
            _safe_para("[ ] Pending", small),
        ],
        [
            _safe_para("CERT-In Directions 2022", small),
            _safe_para("Preserve ICT system logs securely within Indian jurisdiction (NTP synchronized)", small),
            _safe_para("Rolling 180 days", small),
            _safe_para("[ ] Verify Retention", small),
        ],
        [
            _safe_para("DPDP Act 2023 s.8(6)", small),
            _safe_para("Determine whether personal data of Data Principals was breached; prepare intimation to Data Protection Board & affected individuals", small),
            _safe_para("Without delay / as prescribed", small),
            _safe_para("[ ] Legal Review", small),
        ],
    ]
    chk_tbl = Table(chk_rows, colWidths=[34 * mm, 82 * mm, 32 * mm, 26 * mm])
    chk_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(chk_tbl)

    # --- 9. LEGAL REFERENCES ---
    story.append(_safe_para("9. Potentially Relevant Indian Legal Provisions", h1))
    tech_ids = [f.attack_technique_id for f in findings]
    legal_info = get_relevant_legal_provisions(tech_ids)
    story.append(_safe_para(str(legal_info["disclaimer"]), h2))

    for prov in legal_info["provisions"]:  # type: ignore[attr-defined]
        story.append(
            _safe_para(
                f"• {prov['statute']} — {prov['section']} ({prov['title']}): {prov['summary']}",
                small,
            )
        )

    # --- APPENDIX A: DRAFT BSA 2023 SECTION 63 CERTIFICATE ---
    story.append(PageBreak())
    story.append(
        _safe_para(
            "Appendix A: DRAFT Electronic Evidence Certificate (Section 63, Bharatiya Sakshya Adhiniyam, 2023)",
            h1,
        )
    )
    story.append(
        _safe_para(
            "DRAFT FOR LAWYER REVIEW — Replaces Section 65B of the Indian Evidence Act, 1872. "
            "Must be reviewed, completed, and physically/digitally signed by both the custodian (Part A) "
            "and a technical expert (Part B) per the Schedule to BSA 2023 before submission.",
            ParagraphStyle("DraftWarn", parent=body, textColor=colors.HexColor("#991B1B")),
        )
    )
    story.append(Spacer(1, 3 * mm))

    sys_info = f"{platform.system()} {platform.release()} ({platform.machine()}) / Python {platform.python_version()}"
    hashes_text = (
        "; ".join(f"{e.original_filename}: {e.sha256_hex}" for e in evidences)
        or "No evidence files attached"
    )

    bsa_rows = [
        ["Field", "Pre-populated Triage Record (Verify Before Signing)"],
        ["Case Reference / Organization", f"{case.id} / {_maybe_mask(org.name, mask_pii)}"],
        ["Processing System Details", sys_info],
        ["Custody Ledger Status & Head Hash", f"{'VERIFIED' if custody_verification.verified else 'BROKEN'} / {custody_verification.head_hash}"],
        ["Algorithm Used for Integrity", "SHA-256 (FIPS 180-4) + AES-256-GCM at rest"],
        ["Electronic Record Hash Value(s)", hashes_text],
        [
            "Part A — Custodian Declaration (s.63(4)(a)-(c))",
            "I, [NAME / DESIGNATION], state that the electronic log outputs listed above were produced by a computer system operated regularly during the relevant period over which I had lawful control, and the hash values match the preserved evidence.",
        ],
        [
            "Part B — Expert Certification (BSA Schedule)",
            "I, [EXPERT NAME / QUALIFICATION], certify that the SHA-256 hash value(s) recorded above were independently verified against the decrypted electronic records without alteration. Signature: __________________ Date: __________",
        ],
    ]
    bsa_tbl = Table(bsa_rows, colWidths=[52 * mm, 122 * mm])
    bsa_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#F8FAFC")),
                ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(bsa_tbl)

    doc.build(story, onFirstPage=_draw_page_chrome, onLaterPages=_draw_page_chrome)
    return buf.getvalue()
