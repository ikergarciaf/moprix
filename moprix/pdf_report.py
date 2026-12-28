"""Professional PDF assessment report generation."""
from __future__ import annotations

import io
import unicodedata
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    KeepTogether, HRFlowable,
)
from xml.sax.saxutils import escape
from moprix import __version__
from moprix.localization import translate_report_text


NAVY = colors.HexColor("#101B2D")
TEAL = colors.HexColor("#087E8B")
PALE = colors.HexColor("#EAF1F7")
MUTED = colors.HexColor("#526174")
SEVERITY = {
    "critical": colors.HexColor("#991B1B"),
    "high": colors.HexColor("#B91C1C"),
    "medium": colors.HexColor("#B45309"),
    "low": colors.HexColor("#2563EB"),
    "info": colors.HexColor("#475569"),
}


def _plain(value) -> str:
    """Return safe text supported by the built-in PDF fonts."""
    value = unicodedata.normalize("NFC", str(value if value is not None else ""))
    return value.encode("latin-1", "replace").decode("latin-1")


def _p(value, style):
    return Paragraph(escape(_plain(value)), style)

def _translate_flowable(item, language: str):
    """Rebuild ReportLab flowables after translating their source text.

    Paragraph parses markup into internal fragments at construction time;
    changing only its text attribute leaves the rendered PDF unchanged.
    Rebuild paragraphs and recursively translate table and KeepTogether content.
    """
    if isinstance(item, Paragraph):
        return Paragraph(translate_report_text(item.text, language), item.style)
    if isinstance(item, Table):
        item._cellvalues = [
            [_translate_flowable(cell, language) for cell in row]
            for row in item._cellvalues
        ]
        return item
    if isinstance(item, (list, tuple)):
        translated = [_translate_flowable(child, language) for child in item]
        return tuple(translated) if isinstance(item, tuple) else translated
    nested = getattr(item, "_content", None)
    if nested is not None:
        item._content = [_translate_flowable(child, language) for child in nested]
    return item




def _finding_impact(section: str, item: dict) -> str:
    """Explain the practical meaning of a finding without claiming exploitation."""
    if section == "headers":
        header = item.get("header", "")
        return {
            "Strict-Transport-Security": "Browsers are not being told to prefer HTTPS on future visits. This can weaken protection against downgrade attacks when users revisit the site through an insecure link.",
            "Content-Security-Policy": "The browser is not given a policy that restricts where scripts and other resources may load from. If an injection weakness exists elsewhere, the impact may be greater.",
            "X-Frame-Options": "The page may be embeddable by another website. If sensitive actions are available, this can increase exposure to clickjacking.",
            "X-Content-Type-Options": "Some browsers may try to guess a response's content type instead of consistently respecting the declared type.",
            "Referrer-Policy": "When users follow external links, the browser may disclose more information about the previous URL than the site intends.",
            "Permissions-Policy": "Browser capabilities such as camera, microphone or location may not be explicitly restricted for this site.",
            "Server": "The response reveals server software details that may help an attacker tailor reconnaissance. This is generally an informational exposure, not proof of a vulnerability.",
            "X-Powered-By": "The response reveals framework or runtime details that may help an attacker tailor reconnaissance. This is generally an informational exposure, not proof of a vulnerability.",
            "X-AspNet-Version": "The response reveals an ASP.NET version detail that may help an attacker tailor reconnaissance. This is generally an informational exposure, not proof of a vulnerability.",
        }.get(header, "The observed header configuration differs from the check's expected setting. Review it against the application's actual security requirements.")
    if section == "web":
        title = str(item.get("title", "")).lower()
        detail = str(item.get("detail", "")).lower()
        if "cookie" in title:
            return "A cookie is missing one or more browser security attributes. The practical risk depends on whether it stores a session or other sensitive state and how the application uses it."
        if "cors" in title and ("arbitrary" in title or "reflects" in title):
            return "A response accepted moprix's test origin. If arbitrary origins are also trusted in real use, an untrusted site may be able to read data cross-origin; authentication and response contents determine the impact."
        if "cors" in title and "wildcard" in title:
            return "The resource allows browser reads from any origin. This may be correct for public content; it matters when the response contains information that should not be public."
        if "trace" in title:
            return "The server advertises the TRACE method. Its practical impact depends on whether the method is enabled and what request data the server returns."
        return "This is an observed web configuration condition. Its security impact depends on the application's data, authentication model and intended behaviour."
    if section == "tls":
        issue = str(item.get("issue", "")).lower()
        if "expired" in issue:
            return "Clients may warn users or reject the connection because the certificate is no longer valid. Users who bypass warnings may be exposed to impersonation risks."
        if "expires" in issue:
            return "The certificate is close to expiry. If it is not renewed in time, users may see browser warnings or fail to connect."
        if "self-signed" in issue or "not trusted" in issue:
            return "A normal client cannot establish trust in the certificate chain. Users may see warnings or reject the connection."
        if "protocol" in issue:
            return "The connection negotiated a legacy protocol version with weaker security properties than currently recommended."
        if "cipher" in issue:
            return "The connection negotiated a cipher suite marked as weak by moprix. Review server compatibility requirements before disabling it."
        return "The TLS observation indicates a configuration condition that should be reviewed against current deployment requirements."
    return "Review this observation in the context of the application and its authorised assessment scope."

def _collect(data: dict):
    findings, passed, observations = [], [], []
    headers = data.get("headers") or {}
    if headers.get("error"):
        observations.append(("HTTP audit unavailable", headers["error"]))
    else:
        for item in headers.get("findings", []):
            findings.append({
                "id": item.get("id", "MOP-UNKNOWN"),
                "severity": item.get("severity", "info"),
                "title": "{} ({})".format(item.get("header", "HTTP header"), item.get("status", "finding")),
                "detail": item.get("detail", ""),
                "impact": _finding_impact("headers", item),
                "recommendation": _header_recommendation(item),
                "evidence": "URL: {}; HTTP status: {}".format(headers.get("url", "unknown"), headers.get("status", "unknown")),
                "confidence": item.get("confidence", "medium"),
                "validation_status": item.get("validation_status", "requires_manual_validation"),
            })
        passed.extend(headers.get("passed", []))
        if headers.get("grade") is not None:
            observations.append(("HTTP header score", "{}/100 (grade {}). Indicative score, not a complete security rating.".format(headers.get("score"), headers.get("grade"))))

    web = data.get("web") or {}
    if web.get("error"):
        observations.append(("Web configuration checks unavailable", web["error"]))
    elif web:
        for item in web.get("findings", []):
            findings.append({
                "id": item.get("id", "MOP-UNKNOWN"),
                "severity": item.get("severity", "info"),
                "title": item.get("title", "Web configuration finding"),
                "detail": item.get("detail", ""),
                "impact": _finding_impact("web", item),
                "recommendation": item.get("recommendation", "Review the observed web configuration."),
                "evidence": item.get("evidence", "URL: {}".format(web.get("url", "unknown"))),
                "confidence": item.get("confidence", "medium"),
                "validation_status": item.get("validation_status", "requires_manual_validation"),
            })
        passed.extend(web.get("passed", []))
        observations.append(("Web configuration checks", "{} cookies inspected; GET status {}; OPTIONS status {}; redirects followed: {}.".format(
            web.get("cookies_checked", 0), web.get("status", "unknown"),
            web.get("options_status", "unavailable"), web.get("redirects_followed", 0))))
        observations.extend(("HTTP methods", item) for item in web.get("observations", []))

    crawl = data.get("crawl") or {}
    if crawl:
        observations.append(("Web surface discovery", "{} pages visited; {} forms found; {} parameter names; {} linked resources. Requests were sequential with a {} second minimum delay. Forms submitted: 0; redirects followed: 0.".format(
            crawl.get("pages_visited", 0), len(crawl.get("forms", [])),
            len(crawl.get("parameter_names", [])), len(crawl.get("resources", [])),
            crawl.get("limits", {}).get("delay_seconds", "unknown"))))
        observations.append(("Crawler scope", "Same-origin only; robots.txt HTTP {}; {} URLs excluded by robots.txt. HTTP requests: {}; request budget exhausted: {}.".format(
            crawl.get("robots", {}).get("status", "unknown"), len(crawl.get("robots_blocked", [])),
            crawl.get("requests_made", 0), "yes" if crawl.get("request_budget_exhausted") else "no")))
        for sitemap in crawl.get("sitemaps", []):
            observations.append(("Sitemap", "{} — HTTP {}; {} URLs discovered.".format(
                sitemap.get("url", ""), sitemap.get("status", "unknown"), sitemap.get("urls_found", 0))))
        for page in crawl.get("pages", []):
            observations.append(("Discovered page", "HTTP {}; depth {}; title: {}; type: {}; bytes read: {}; truncated: {}. URL: {}".format(
                page.get("status", "unknown"), page.get("depth", 0), page.get("title") or "not detected",
                page.get("content_type") or "unknown", page.get("bytes_read", 0),
                "yes" if page.get("truncated") else "no", page.get("url", ""))))
        for form in crawl.get("forms", []):
            fields = ", ".join("{} ({})".format(field.get("name", ""), field.get("type", "unknown"))
                               for field in form.get("fields", [])) or "no eligible field names detected"
            observations.append(("Discovered form", "{} {}; fields: {}; submitted: no. Page: {}".format(
                form.get("method", "GET"), form.get("action", ""), fields, form.get("page", ""))))
        if crawl.get("parameter_names"):
            observations.append(("Parameter names", ", ".join(crawl.get("parameter_names", []))))
        if crawl.get("resources"):
            observations.append(("Linked same-origin resources", "{}".format(", ".join(crawl.get("resources", [])))))
        for item in crawl.get("robots_blocked", []):
            observations.append(("Excluded by robots.txt", item))
        for item in crawl.get("potentially_sensitive_paths", []):
            observations.append(("Path naming hint", "{} — {}".format(item.get("url", ""), item.get("note", ""))))
        for item in crawl.get("redirects", []):
            observations.append(("Redirect observed", "{} -> {} (HTTP {}; not followed).".format(
                item.get("from", ""), item.get("to", ""), item.get("status", ""))))
        for item in crawl.get("errors", []):
            observations.append(("Crawler request error", "{}: {}".format(item.get("url", ""), item.get("error", ""))))
    tls = data.get("tls") or {}
    if tls:
        if tls.get("error"):
            observations.append(("TLS inspection unavailable", tls["error"]))
        else:
            for item in tls.get("findings", []):
                issue = item.get("issue", "TLS finding")
                findings.append({
                    "id": item.get("id", "MOP-UNKNOWN"),
                    "severity": item.get("severity", "info"),
                    "title": issue,
                    "detail": issue,
                    "impact": _finding_impact("tls", item),
                    "recommendation": _tls_recommendation(issue),
                    "evidence": "Endpoint: {}:{}; protocol: {}; cipher: {}".format(
                        tls.get("host", data.get("target", "unknown")), tls.get("port", 443),
                        tls.get("protocol", "unknown"), tls.get("cipher", "unknown")),
                    "confidence": item.get("confidence", "medium"),
                    "validation_status": item.get("validation_status", "requires_manual_validation"),
                })
            if tls.get("trusted") is True:
                passed.append("TLS certificate validated by the system trust store.")
            if tls.get("days_left") is not None and tls.get("days_left") >= 15:
                passed.append("TLS certificate is not expired and has at least 15 days remaining.")
            if tls.get("protocol") and tls.get("protocol") not in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                passed.append("The negotiated TLS protocol is not one of the legacy protocols flagged by moprix.")
            observations.append(("Negotiated TLS", "{} / {}".format(tls.get("protocol", "unknown"), tls.get("cipher", "unknown"))))

    ports = data.get("ports") or {}
    if ports.get("error"):
        observations.append(("TCP scan incomplete", ports["error"]))
    elif ports:
        opened = ports.get("open_ports", [])
        addresses = ports.get("addresses") or ([ports.get("ip")] if ports.get("ip") else [])
        if addresses:
            observations.append(("Resolved addresses", ", ".join(addresses)))
        observations.append(("TCP ports", "{} open out of {} TCP connection attempts across {} resolved address(es). UDP was not scanned.".format(len(opened), ports.get("scanned", 0), len(addresses))))
        for item in opened:
            address = item.get("ip") or ports.get("ip") or "unknown"
            observations.append(("Open port {}".format(item.get("port")), "IP {}; {}; {}".format(address, item.get("service", "unknown"), item.get("version") or "no version identified")))
    fp = data.get("fingerprint") or {}
    if fp.get("error"):
        observations.append(("Technology fingerprinting unavailable", fp["error"]))
    elif fp:
        tech = fp.get("technologies", [])
        observations.append(("Technology clues", ", ".join(x.get("name", "") for x in tech) if tech else "No signatures detected; this does not prove that no technologies are present."))
    subs = data.get("subdomains") or {}
    if subs:
        if subs.get("wildcard_dns"):
            observations.append(("Wildcard DNS", "Detected; subdomain results may include false positives."))
        observations.append(("Subdomain discovery", "{} names tested; {} resolved.".format(subs.get("tested", 0), len(subs.get("found", [])))))
    comparison = data.get("comparison") or {}
    if comparison:
        counts = comparison.get("counts", {})
        observations.append(("Scan comparison", "Added: {}; removed: {}; changed: {}.".format(
            counts.get("added", 0), counts.get("removed", 0), counts.get("changed", 0))))
        for item in comparison.get("changes", []):
            observations.append(("{} {}".format(item.get("status", "changed").title(), item.get("category", "inventory")),
                                 "{}; before: {}; after: {}".format(item.get("key", ""),
                                 item.get("before"), item.get("after"))))
        if comparison.get("scope_warnings"):
            observations.extend(("Comparison scope warning", warning) for warning in comparison.get("scope_warnings", []))
        if comparison.get("unavailable_sections"):
            observations.append(("Comparison limitations", "Sections unavailable on one or both reports: {}.".format(
                ", ".join(comparison.get("unavailable_sections", [])))))
        observations.append(("Comparison interpretation", comparison.get("interpretation", "")))
    for skipped in data.get("skipped", []):
        observations.append(("Module not run", skipped))
    return findings, passed, observations


def _header_recommendation(item: dict) -> str:
    name = item.get("header", "")
    mapping = {
        "Strict-Transport-Security": "Serve the site over HTTPS and configure HSTS with an appropriate max-age. Consider includeSubDomains only after validating every subdomain.",
        "Content-Security-Policy": "Define a restrictive Content-Security-Policy based on the resources the application actually needs. Avoid unsafe-inline and unsafe-eval where possible.",
        "X-Frame-Options": "Set DENY or SAMEORIGIN, or use the CSP frame-ancestors directive with an explicit policy.",
        "X-Content-Type-Options": "Set X-Content-Type-Options: nosniff.",
        "Referrer-Policy": "Set a policy such as strict-origin-when-cross-origin or no-referrer according to application requirements.",
        "Permissions-Policy": "Explicitly disable browser features the application does not use.",
        "Server": "If operationally appropriate, minimise unnecessary server banner details; hiding them is defence-in-depth, not a substitute for patching.",
        "X-Powered-By": "Remove unnecessary framework/runtime disclosure where practical and keep the underlying stack patched.",
        "X-AspNet-Version": "Remove unnecessary framework version disclosure and keep the runtime supported and updated.",
    }
    return mapping.get(name, "Review the observed configuration and apply the vendor-recommended secure setting.")
    

def _tls_recommendation(issue: str) -> str:
    low = issue.lower()
    if "expired" in low or "expires" in low:
        return "Renew the certificate before expiry and automate renewal monitoring."
    if "self-signed" in low or "not trusted" in low:
        return "Deploy a certificate issued by a trusted CA and verify the full certificate chain and hostname."
    if "protocol" in low:
        return "Disable legacy SSL/TLS protocol versions and retain currently supported TLS versions."
    if "cipher" in low:
        return "Disable weak cipher suites and prefer modern authenticated encryption suites."
    return "Review the TLS configuration against current vendor and industry guidance."


def render_pdf(data: dict, mode: str = "full", language: str = "en") -> bytes:
    """Build an executive, technical or combined PDF report."""
    if mode not in ("executive", "technical", "full"):
        raise ValueError("PDF report mode must be executive, technical or full.")
    findings, passed, observations = _collect(data)
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm,
        topMargin=22*mm, bottomMargin=20*mm,
        title="moprix security assessment - {}".format(_plain(data.get("target", "target"))),
        author="moprix",
    )
    base = getSampleStyleSheet()
    styles = {
        "cover": ParagraphStyle("moprixCover", parent=base["Title"], fontName="Helvetica-Bold", fontSize=25, leading=30, textColor=NAVY, alignment=TA_LEFT, spaceAfter=5*mm),
        "subtitle": ParagraphStyle("moprixSubtitle", parent=base["Normal"], fontSize=11, leading=16, textColor=MUTED, spaceAfter=3*mm),
        "h1": ParagraphStyle("moprixH1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=15, leading=19, textColor=NAVY, spaceBefore=5*mm, spaceAfter=3*mm),
        "h2": ParagraphStyle("moprixH2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=10, leading=13, textColor=NAVY, spaceBefore=2*mm, spaceAfter=1*mm),
        "body": ParagraphStyle("moprixBody", parent=base["BodyText"], fontSize=8.5, leading=12, textColor=colors.HexColor("#243247"), spaceAfter=1.5*mm),
        "small": ParagraphStyle("moprixSmall", parent=base["BodyText"], fontSize=7.5, leading=10, textColor=MUTED),
        "white": ParagraphStyle("moprixWhite", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=8, textColor=colors.white, leading=10),
        "center": ParagraphStyle("moprixCenter", parent=base["BodyText"], alignment=TA_CENTER, fontSize=8, leading=10, textColor=NAVY),
    }
    generated = data.get("generated") or datetime.utcnow().isoformat(timespec="seconds") + "Z"
    story = [
        Paragraph("moprix", styles["cover"]),
        Paragraph(("EXECUTIVE SECURITY REPORT" if mode == "executive" else "TECHNICAL SECURITY REPORT" if mode == "technical" else "SECURITY ASSESSMENT REPORT"), styles["subtitle"]),
        HRFlowable(width="100%", thickness=2, color=TEAL, spaceAfter=5*mm),
        Paragraph("Assessment target", styles["h2"]),
        Paragraph(escape(_plain(data.get("target", "Unknown target"))), styles["h1"]),
        Paragraph("Generated: {} &nbsp;&nbsp; | &nbsp;&nbsp; Scan data version: {} &nbsp;&nbsp; | &nbsp;&nbsp; Report renderer version: {}".format(escape(_plain(generated)), escape(_plain(data.get("version", "unknown"))), escape(_plain(__version__))), styles["small"]),
        Spacer(1, 5*mm),
    ]

    counts = {level: sum(1 for item in findings if item["severity"] == level) for level in ("critical", "high", "medium", "low")}
    info_count = sum(1 for item in findings if item["severity"] not in counts)
    summary = [
        [Paragraph("CRITICAL", styles["white"]), Paragraph("HIGH", styles["white"]), Paragraph("MEDIUM", styles["white"]), Paragraph("LOW", styles["white"]), Paragraph("PASSED", styles["white"])],
        [Paragraph(str(counts["critical"]), styles["center"]), Paragraph(str(counts["high"]), styles["center"]), Paragraph(str(counts["medium"]), styles["center"]), Paragraph(str(counts["low"]), styles["center"]), Paragraph(str(len(passed)), styles["center"])],
    ]
    table = Table(summary, colWidths=[33*mm]*5, rowHeights=[8*mm, 11*mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), NAVY), ("BACKGROUND", (0,1), (-1,1), PALE),
        ("BOX", (0,0), (-1,-1), .5, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0,0), (-1,-1), .35, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("ALIGN", (0,0), (-1,-1), "CENTER"),
    ]))
    story += [table, Spacer(1, 2*mm), Paragraph("{} findings ({} informational/other) and {} successful checks recorded.".format(len(findings), info_count, len(passed)), styles["small"])]

    if mode in ("executive", "full"):
        story += [Paragraph("1. Executive summary", styles["h1"])]
        if findings:
            highest = max(findings, key=lambda x: {"critical":4,"high":3,"medium":2,"low":1}.get(x["severity"],0))
            story.append(_p("The highest recorded finding severity is {}. Prioritise the findings below and validate each item before making remediation decisions.".format(highest["severity"].upper()), styles["body"]))
        else:
            story.append(_p("No findings were generated by the checks that ran. This is not proof that the target is secure; the assessment is limited to the modules and evidence listed in this report.", styles["body"]))
        story.append(_p("This report documents externally observable reconnaissance results. It is not a penetration test certification, exhaustive vulnerability assessment, or guarantee of security.", styles["body"]))

    if mode == "executive":
        story.append(Paragraph("2. Priority findings", styles["h1"]))
        if not findings:
            story.append(_p("No findings were recorded by the executed checks.", styles["body"]))
        for index, item in enumerate(findings, 1):
            sev = item["severity"].upper()
            color = SEVERITY.get(item["severity"], SEVERITY["info"])
            story.append(KeepTogether([
                Paragraph("{} · {} · {}".format(index, escape(_plain(item.get("id", "MOP-UNKNOWN"))), escape(_plain(item["title"]))), styles["h2"]),
                Paragraph("<font color='{}'><b>{}</b></font>".format(color.hexval(), escape(sev)), styles["body"]),
                Paragraph("<b>Evidence confidence:</b> {} · <b>Validation:</b> Requires manual validation".format(escape(item.get("confidence", "medium").upper())), styles["small"]),
                _p(item["detail"], styles["body"]),
                Paragraph("<b>What this means:</b> " + escape(_plain(item["impact"])), styles["body"]),
                Paragraph("<b>Recommended action:</b> " + escape(_plain(item["recommendation"])), styles["body"]),
                HRFlowable(width="100%", thickness=.4, color=colors.HexColor("#D7E0EA"), spaceBefore=1*mm, spaceAfter=2*mm),
            ]))

    if mode in ("technical", "full"):
        story.append(Paragraph("2. Findings and remediation" if mode == "full" else "1. Technical findings and remediation", styles["h1"]))
        if not findings:
            story.append(_p("No findings were recorded by the executed checks.", styles["body"]))
        for index, item in enumerate(findings, 1):
            sev = item["severity"].upper()
            color = SEVERITY.get(item["severity"], SEVERITY["info"])
            block = [
                Paragraph("{} · {} · {}".format(index, escape(_plain(item.get("id", "MOP-UNKNOWN"))), escape(_plain(item["title"]))), styles["h2"]),
                Paragraph("<font color='{}'><b>{}</b></font>".format(color.hexval(), escape(sev)), styles["body"]),
                Paragraph("<b>Evidence confidence:</b> {} · <b>Validation:</b> Requires manual validation".format(escape(item.get("confidence", "medium").upper())), styles["small"]),
                _p(item["detail"], styles["body"]),
                Paragraph("<b>What this means:</b> " + escape(_plain(item["impact"])), styles["body"]),
                Paragraph("<b>Evidence:</b> " + escape(_plain(item["evidence"])), styles["body"]),
                Paragraph("<b>Recommended action:</b> " + escape(_plain(item["recommendation"])), styles["body"]),
                HRFlowable(width="100%", thickness=.4, color=colors.HexColor("#D7E0EA"), spaceBefore=1*mm, spaceAfter=2*mm),
            ]
            story.append(KeepTogether(block))

        story.append(Paragraph("3. Successful checks" if mode == "full" else "2. Successful checks", styles["h1"]))
        if passed:
            story.extend([_p("PASS - " + item, styles["body"]) for item in passed])
        else:
            story.append(_p("No explicit positive checks were recorded by the executed modules.", styles["body"]))

        story.append(Paragraph("4. Technical observations" if mode == "full" else "3. Technical observations", styles["h1"]))
        if observations:
            rows = [[Paragraph("Area", styles["white"]), Paragraph("Observation", styles["white"])]]
            rows.extend([[_p(name, styles["body"]), _p(value, styles["body"])] for name, value in observations])
            obs_table = Table(rows, colWidths=[42*mm, 123*mm], repeatRows=1, hAlign="LEFT")
            obs_table.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,0), NAVY), ("BACKGROUND", (0,1), (-1,-1), colors.white),
                ("GRID", (0,0), (-1,-1), .35, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0,0), (-1,-1), "TOP"), ("LEFTPADDING", (0,0), (-1,-1), 6),
                ("RIGHTPADDING", (0,0), (-1,-1), 6), ("TOPPADDING", (0,0), (-1,-1), 5),
                ("BOTTOMPADDING", (0,0), (-1,-1), 5),
            ]))
            story.append(obs_table)
        else:
            story.append(_p("No additional technical observations were recorded.", styles["body"]))

    story += [
        Paragraph(("3. Scope, limitations and interpretation" if mode == "executive" else "4. Scope, limitations and interpretation" if mode == "technical" else "5. Scope, limitations and interpretation"), styles["h1"]),
        _p("Only the modules shown in this report were executed. Modules marked as not run or unavailable were not assessed. Open ports are exposure observations, not vulnerabilities by themselves. Service banners and technology fingerprints are clues and may be incomplete or inaccurate. HTTP header grades are indicative. TLS inspection reports the negotiated protocol and does not enumerate every protocol version supported by the endpoint.", styles["body"]),
        _p("Severity labels are prioritisation guidance, not confirmation that a vulnerability is exploitable. Evidence confidence describes how directly the observed condition was measured, not whether it can be exploited. Every finding requires manual validation. Actual risk depends on exposure, application context, data sensitivity and compensating controls.", styles["body"]),
        _p("moprix does not exploit vulnerabilities, perform credential attacks, validate CVEs, or execute intrusive application tests. Findings should be manually verified and prioritised in the context of the application, business impact and authorised scope.", styles["body"]),
    ]

    def page(canvas, document):
        canvas.saveState()
        width, height = A4
        # Draw the footer on the page canvas instead of adding a trailing
        # flowable. Long Spanish reports could otherwise push the footer alone
        # onto an extra, almost-empty page.
        canvas.setStrokeColor(TEAL)
        canvas.line(18*mm, 16*mm, width-18*mm, 16*mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        footer = translate_report_text(
            "Generated by moprix · Authorized security reconnaissance", language
        )
        canvas.drawString(18*mm, 11*mm, _plain(footer))
        if document.page > 1:
            canvas.setStrokeColor(colors.HexColor("#D7E0EA"))
            canvas.line(18*mm, height-14*mm, width-18*mm, height-14*mm)
            canvas.setFont("Helvetica-Bold", 8)
            canvas.setFillColor(NAVY)
            canvas.drawString(18*mm, height-11*mm, "moprix | SECURITY ASSESSMENT")
            canvas.setFont("Helvetica", 7)
            canvas.setFillColor(MUTED)
            canvas.drawRightString(width-18*mm, 11*mm, "Page {}".format(document.page))
        canvas.restoreState()

    if language not in ("es", "en"):
        raise ValueError("Report language must be 'es' or 'en'.")
    if language == "es":
        story = [_translate_flowable(item, language) for item in story]

    doc.build(story, onFirstPage=page, onLaterPages=page)
    return buffer.getvalue()
