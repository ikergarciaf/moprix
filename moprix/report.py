"""Report generation with a standalone, semantic HTML assessment."""
from __future__ import annotations
import copy, hashlib, html, json, re
from datetime import datetime, timezone
from moprix import __version__, ui, localization

def _stable_finding_id(section: str, item: dict) -> str:
    if section == "headers":
        identity = str(item.get("header", "http finding")).lower()
    elif section == "tls":
        issue = str(item.get("issue", "tls finding")).lower()
        if "certificate expired" in issue:
            identity = "certificate-expired"
        elif "certificate expires" in issue:
            identity = "certificate-expiring"
        elif "weak protocol negotiated" in issue:
            identity = "weak-protocol:" + issue.split(":")[-1].strip().rstrip(".")
        elif "self-signed" in issue:
            identity = "self-signed-certificate"
        elif "certificate not trusted" in issue:
            identity = "untrusted-certificate"
        elif "weak cipher suite" in issue:
            identity = "weak-cipher:" + issue.split(":")[-1].strip().rstrip(".")
        else:
            identity = issue
    else:
        title = str(item.get("title", "web finding")).lower()
        detail = str(item.get("detail", "")).lower()
        cookie = re.search(r"cookie '([^']+)'", detail)
        identity = title + (":cookie:" + cookie.group(1) if cookie else ":" + detail)
    digest = hashlib.sha256((section + ":" + identity).encode("utf-8")).hexdigest()[:10].upper()
    return "MOP-" + digest


def _finding_confidence(section: str, item: dict) -> str:
    """Rate confidence in the observed condition, not in its exploitability."""
    explicit = str(item.get("confidence", "")).lower()
    if explicit in {"high", "medium", "low"}:
        return explicit
    if section in {"headers", "tls"}:
        return "high"
    if section == "web":
        title = str(item.get("title", "")).casefold()
        if "cookie" in title:
            return "high"
        if "cors" in title:
            detail = str(item.get("detail", "")).casefold()
            if "every origin" in title or "wildcard" in title or "*" in detail:
                return "high"
            return "medium"
        if "trace" in title:
            return "medium"
    return "medium"


def build(target: str, **sections) -> dict:
    data={"tool":"moprix","version":__import__("moprix").__version__,"target":target,
          "generated":datetime.now(timezone.utc).isoformat(timespec="seconds")}
    data.update({k:copy.deepcopy(v) for k,v in sections.items() if v is not None})
    for section in ("headers", "web", "tls"):
        result = data.get(section)
        if isinstance(result, dict):
            for item in result.get("findings", []):
                if isinstance(item, dict):
                    item.setdefault("id", _stable_finding_id(section, item))
                    item["confidence"] = _finding_confidence(section, item)
                    item.setdefault("validation_status", "requires_manual_validation")
    return data

def to_json(data: dict) -> str:
    return json.dumps(data,indent=2,ensure_ascii=False)

def _port_info(p: dict) -> str:
    return p.get("version") or (p.get("banner","").splitlines()[0][:70] if p.get("banner") else "")

def _collect_report_data(data: dict):
    """Reuse the PDF report's canonical finding and observation aggregation."""
    from moprix.pdf_report import _collect
    return _collect(data)


def to_markdown(data: dict, language: str = "en") -> str:
    # Imported unconditionally because web-only reports also render finding impact.
    from moprix.pdf_report import _finding_impact
    findings, passed, observations = _collect_report_data(data)
    counts = {level: sum(1 for item in findings if item.get("severity") == level)
              for level in ("critical", "high", "medium", "low")}
    lines=[f"# moprix report: {data.get('target','')}","",f"_Generated: {data.get('generated','')}_",f"_Scan data version: {data.get('version','unknown')} · Report renderer version: {__version__}_",""]
    lines += ["", "## Executive summary", "",
              f"- Findings: {len(findings)} (critical: {counts['critical']}, high: {counts['high']}, medium: {counts['medium']}, low: {counts['low']})",
              f"- Successful checks: {len(passed)}",
              "_Externally observable reconnaissance only; not a penetration test certification or guarantee of security._", ""]
    p=data.get("ports")
    if p:
        lines += ["## Open TCP ports", "", f"- Resolved addresses: {', '.join(p.get('addresses', [p.get('ip', 'unknown')]))}", f"- TCP connection attempts: {p.get('scanned', 0)}; UDP scan: not performed.", ""]
        if p.get("error"): lines.append(f"Error: {p['error']}")
        elif p.get("open_ports"):
            lines += ["| Port | IP address | Service | Info |","|---|---|---|---|"]
            lines += [f"| {x['port']} | {x.get('ip', p.get('ip') or 'unknown')} | {x['service']} | `{_port_info(x).replace('|','/')}` |" for x in p["open_ports"]]
        else: lines.append(f"No open ports found ({p.get('scanned',0)} TCP connection attempts).")
        lines.append("")
    h=data.get("headers")
    if h:
        lines += ["## HTTP security headers",""]
        if h.get("error"): lines.append(f"Error: {h['error']}")
        else:
            lines += [f"Grade {h['grade']} (score {h['score']}/100) for {h['url']}",""]
            from moprix.pdf_report import _header_recommendation, _finding_impact
            for x in h.get("findings", []):
                lines.append(f"- {x.get('id', 'MOP-UNKNOWN')} {x['severity'].upper()} {x['header']} {x['status']}: {x['detail']}")
                lines.append(f"  - Evidence: {h.get('url', 'unknown')} (HTTP {h.get('status', 'unknown')})")
                lines.append(f"  - Evidence confidence: {x.get('confidence', 'medium').upper()}")
                lines.append("  - Validation: Requires manual validation")
                lines.append(f"  - What this means: {_finding_impact('headers', x)}")
                lines.append(f"  - Recommended action: {_header_recommendation(x)}")
        lines.append("")
    w=data.get("web")
    if w:
        lines += ["## Web configuration assessment",""]
        if w.get("error"): lines.append(f"Error: {w['error']}")
        else:
            lines += [f"- URL: {w.get('url')} (GET {w.get('status')}, OPTIONS {w.get('options_status')})",
                      f"- Cookies inspected: {w.get('cookies_checked',0)}"]
            for x in w.get("findings", []):
                lines.append(f"- {x.get('id', 'MOP-UNKNOWN')} {x['severity'].upper()} {x['title']}: {x['detail']}")
                lines.append(f"  - Evidence: {x.get('evidence', 'Observed during the web configuration check.')}")
                lines.append(f"  - Evidence confidence: {x.get('confidence', 'medium').upper()}")
                lines.append("  - Validation: Requires manual validation")
                lines.append(f"  - What this means: {_finding_impact('web', x)}")
                lines.append(f"  - Recommended action: {x.get('recommendation', 'Review the observed configuration.')}")
            lines += [f"- Note: {x}" for x in w.get("observations",[])]
        lines.append("")
    cr=data.get("crawl")
    if cr:
        lines += ["## Web surface discovery",""]
        lines += [f"- Pages visited: {cr.get('pages_visited',0)}; forms found: {len(cr.get('forms',[]))}; parameter names: {len(cr.get('parameter_names',[]))}",
                  f"- Limits: {cr.get('limits',{})}",
                  f"- robots.txt: HTTP {cr.get('robots',{}).get('status')}; blocked URLs: {len(cr.get('robots_blocked',[]))}",
                  f"- Forms submitted: {cr.get('forms_submitted',0)}; redirects followed: {cr.get('redirects_followed',0)}"]
        lines += [f"- Page: {p.get('status')} {p.get('url')} — {p.get('title','')}" for p in cr.get('pages',[])]
        lines += [f"- Redirect: {x.get('status')} {x.get('from')} -> {x.get('to')} (not followed)" for x in cr.get('redirects',[])]
        lines += [f"- Form: {x.get('method')} {x.get('action')} on {x.get('page')} (not submitted)" for x in cr.get('forms',[])]
        lines += [f"- Resource: {x}" for x in cr.get('resources',[])]
        lines += [f"- robots.txt blocked: {x}" for x in cr.get('robots_blocked',[])]
        lines += [f"- Potentially sensitive path hint: {x.get('url')}" for x in cr.get('potentially_sensitive_paths',[])]
        lines += [f"- Error: {x.get('url')}: {x.get('error')}" for x in cr.get('errors',[])]
        lines.append("")
    s=data.get("subdomains")
    if s:
        lines += ["## Subdomains",""]
        lines += [f"- {x['subdomain']}: {', '.join(x['ips'])}" for x in s["found"]] or [f"None found ({s['tested']} tested)."]
        lines.append("")
    t=data.get("tls")
    if t:
        lines += ["## TLS",""]
        if t.get("error"): lines.append(f"Error: {t['error']}")
        else:
            lines += [f"- Negotiated protocol: {t['protocol']}",f"- Cipher: {t.get('cipher')}",
                      f"- Certificate expires: {t.get('not_after')} ({t.get('days_left')} days)",
                      f"- Trusted by default CA store: {'yes' if t.get('trusted') else 'no'}"]
            from moprix.pdf_report import _tls_recommendation, _finding_impact
            for x in t.get("findings", []):
                lines.append(f"- {x.get('id', 'MOP-UNKNOWN')} {x['severity'].upper()}: {x['issue']}")
                lines.append(f"  - Evidence: {t.get('host', data.get('target', 'unknown'))}:{t.get('port', 443)}; negotiated {t.get('protocol', 'unknown')} / {t.get('cipher', 'unknown')}")
                lines.append(f"  - Evidence confidence: {x.get('confidence', 'medium').upper()}")
                lines.append("  - Validation: Requires manual validation")
                lines.append(f"  - What this means: {_finding_impact('tls', x)}")
                lines.append(f"  - Recommended action: {_tls_recommendation(x['issue'])}")
        lines.append("")
    fp=data.get("fingerprint")
    if fp:
        lines += ["## Web technology fingerprinting",""]
        if fp.get("error"): lines.append(f"Error: {fp['error']}")
        else:
            lines.append(f"Page title: {fp.get('title') or 'not detected'}")
            lines += [f"- {x['name']} — {x['source']}: {x['evidence']}" for x in fp.get("technologies",[])] or ["No technology signatures detected."]
            lines.append(f"_{fp.get('note','')}_")
        lines.append("")
    comparison=data.get("comparison")
    if comparison:
        lines += ["## Scan comparison", "",
                  f"- Added: {comparison.get('counts',{}).get('added',0)}; removed: {comparison.get('counts',{}).get('removed',0)}; changed: {comparison.get('counts',{}).get('changed',0)}",
                  f"- Compared sections: {', '.join(comparison.get('compared_sections',[])) or 'none'}"]
        if comparison.get("scope_warnings"):
            lines += ["", "### Comparison scope warnings", ""]
            lines += [f"- WARNING: {warning}" for warning in comparison["scope_warnings"]]
        for item in comparison.get("changes",[]):
            lines.append(f"- {item.get('status','changed').upper()} {item.get('category')}: {item.get('key')} (before: {item.get('before')}; after: {item.get('after')})")
        lines.append(comparison.get("interpretation",""))
        lines.append("")
    if data.get("skipped"): lines += ["## Skipped",""]+[f"- {x}" for x in data["skipped"]]
    if passed:
        lines += ["", "## Successful checks", ""] + [f"- PASS: {item}" for item in passed]
    if observations:
        lines += ["", "## Technical observations", ""]
        lines += [f"- **{area}:** {detail}" for area, detail in observations]
    lines += ["", "## Scope, limitations and interpretation", "",
              "Only the modules and checks shown in this report were executed. Open ports and technology banners are exposure observations, not vulnerabilities by themselves. Fingerprints may be incomplete or inaccurate. Findings require manual validation in the context of the application and authorised scope.",
              "",
              "Severity labels are prioritisation guidance, not confirmation that a vulnerability is exploitable. Evidence confidence describes how directly the observed condition was measured, not whether it can be exploited. Every finding requires manual validation. Actual risk depends on exposure, application context, data sensitivity and compensating controls.",
              "moprix does not exploit vulnerabilities, perform credential attacks, validate CVEs, or execute intrusive application tests."]
    return localization.translate_report_text("\n".join(lines), language)

def to_html(data: dict, language: str = "en") -> str:
    esc=html.escape
    def tr(value):
        """Translate dynamic report text before HTML escaping it."""
        return esc(localization.translate_report_text(str(value if value is not None else ""), language))
    findings_summary, passed_summary, observations_summary = _collect_report_data(data)
    from moprix.pdf_report import _header_recommendation, _finding_impact
    title=esc(str(data.get("target","Unknown target")))
    cards=[]
    levels = ("critical", "high", "medium", "low")
    counts = {level: sum(1 for item in findings_summary if item.get("severity") == level)
              for level in levels}
    counts["info"] = sum(1 for item in findings_summary if item.get("severity") not in (*levels,))
    priority = {name: index for index, name in enumerate(("critical", "high", "medium", "low", "info"))}
    ordered_findings = sorted(findings_summary, key=lambda item: (
        priority.get(item.get("severity", "info"), 4),
        str(item.get("title", "")).casefold()))
    priority_rows = "".join(
        "<tr><td><code>" + esc(str(item.get("id", "MOP-UNKNOWN"))) + "</code></td><td>" +
        esc(str(item.get("severity", "info")).upper()) + "</td><td>" +
        esc(str(item.get("title", "Finding"))) + "</td></tr>"
        for item in ordered_findings[:10])
    summary = (
        "<section><h2>Executive summary</h2>"
        "<p><strong>" + str(len(findings_summary)) + " findings</strong> · " +
        "Critical " + str(counts["critical"]) + " · High " + str(counts["high"]) +
        " · Medium " + str(counts["medium"]) + " · Low " + str(counts["low"]) +
        " · Informational " + str(counts["info"]) + "</p>" +
        "<p>" + str(len(passed_summary)) + " successful checks recorded. " +
        "A check not listed as successful is not necessarily a failure; some modules may not have run.</p>" +
        "<table><tr><th>Finding ID</th><th>Severity</th><th>Finding</th></tr>" +
        (priority_rows or "<tr><td colspan='3'>No findings were recorded by the checks that ran.</td></tr>") +
        "</table>" +
        ("<p class='muted'>Showing the first 10 findings by priority; consult the detailed sections for the full list.</p>"
         if len(ordered_findings) > 10 else "") +
        "<p class='muted'>Findings are observations to validate, not proof of exploitability or a complete security rating.</p></section>"
    )
    cards.append(summary)
    p=data.get("ports")
    if p:
        rows="".join(f"<tr><td>{x['port']}</td><td>{esc(x.get('ip', p.get('ip') or 'unknown'))}</td><td>{esc(x['service'])}</td><td>{esc(_port_info(x))}</td></tr>" for x in p.get("open_ports",[]))
        if p.get("error"): rows=f"<tr><td colspan='4'>{esc(p['error'])}</td></tr>"
        if not rows: rows="<tr><td colspan='4'>No open ports detected.</td></tr>"
        cards.append("<section><h2>TCP port scan</h2><p>Resolved addresses: "+esc(", ".join(p.get("addresses", [p.get("ip") or "unresolved"])))+" · TCP connection attempts: "+str(p.get("scanned",0))+" · UDP: not scanned</p><table><tr><th>Port</th><th>IP address</th><th>Service</th><th>Banner / version</th></tr>"+rows+"</table></section>")
    h=data.get("headers")
    if h:
        if h.get("error"): content="<p class='error'>"+esc(h["error"])+"</p>"
        else:
            rows="".join("<tr><td>"+esc(x.get("id","MOP-UNKNOWN"))+"</td><td>"+esc(x["severity"].upper())+"</td><td>"+esc(x["header"])+"</td><td>"+esc(x["status"])+"</td><td>"+tr(x["detail"])+"</td><td>"+esc(x.get("confidence","medium").upper())+"</td><td>Requires manual validation</td><td>"+tr(_finding_impact("headers", x))+"</td></tr>" for x in h.get("findings",[]))
            content=f"<p><strong>Grade {esc(h['grade'])}</strong> · {h['score']}/100 · HTTP {h.get('status','?')} · <code>{esc(h.get('url',''))}</code></p><table><tr><th>Finding ID</th><th>Severity</th><th>Header</th><th>Status</th><th>Observed detail</th><th>Evidence confidence</th><th>Validation</th><th>What this means</th></tr>{rows or '<tr><td colspan=8>No findings.</td></tr>'}</table>"
        if not h.get("error"):
            recommendations = "".join("<li><strong>"+esc(x.get("header", "HTTP header"))+":</strong> "+tr(_header_recommendation(x))+"</li>" for x in h.get("findings", []))
            if recommendations:
                content += "<h3>Recommended actions</h3><ul>"+recommendations+"</ul>"
        cards.append("<section><h2>HTTP security headers</h2>"+content+"</section>")
    w=data.get("web")
    if w:
        if w.get("error"): content="<p class='error'>"+esc(w["error"])+"</p>"
        else:
            rows="".join("<tr><td>"+esc(x.get("id","MOP-UNKNOWN"))+"</td><td>"+esc(x.get("severity","info").upper())+"</td><td>"+esc(x.get("title",""))+"</td><td>"+tr(x.get("detail",""))+"</td><td>"+esc(x.get("confidence","medium").upper())+"</td><td>"+esc(x.get("evidence","Observed during the web configuration check."))+"</td><td>Requires manual validation</td><td>"+tr(_finding_impact("web", x))+"</td><td>"+tr(x.get("recommendation",""))+"</td></tr>" for x in w.get("findings",[]))
            notes="".join("<li>"+esc(x)+"</li>" for x in w.get("observations",[]))
            content=f"<p><code>{esc(w.get('url',''))}</code> · GET {w.get('status','?')} · OPTIONS {w.get('options_status','?')} · Cookies inspected: {w.get('cookies_checked',0)}</p><table><tr><th>Finding ID</th><th>Severity</th><th>Check</th><th>Observed detail</th><th>Evidence confidence</th><th>Evidence</th><th>Validation</th><th>What this means</th><th>Recommendation</th></tr>{rows or '<tr><td colspan=9>No findings recorded.</td></tr>'}</table><ul>{notes}</ul>"
        cards.append("<section><h2>Web configuration assessment</h2>"+content+"</section>")
    cr=data.get("crawl")
    if cr:
        page_rows="".join("<tr><td>"+esc(str(p.get("status")))+"</td><td><code>"+esc(p.get("url",""))+"</code></td><td>"+esc(p.get("title",""))+"</td><td>"+esc(str(p.get("depth",0)))+"</td></tr>" for p in cr.get("pages",[]))
        form_rows="".join("<tr><td>"+esc(x.get("method",""))+"</td><td><code>"+esc(x.get("action",""))+"</code></td><td>"+esc(", ".join(f.get("name","") for f in x.get("fields",[])))+"</td></tr>" for x in cr.get("forms",[]))
        redirects="".join("<li>"+esc(str(x.get("status")))+" "+esc(x.get("from",""))+" → "+esc(x.get("to",""))+" (not followed)</li>" for x in cr.get("redirects",[]))
        resources="".join("<li><code>"+esc(x)+"</code></li>" for x in cr.get("resources",[]))
        content=f"<p>{cr.get('pages_visited',0)} pages visited · {len(cr.get('forms',[]))} forms found · {len(cr.get('parameter_names',[]))} parameter names · delay {cr.get('limits',{}).get('delay_seconds')}s · forms submitted: 0</p><table><tr><th>Status</th><th>Page</th><th>Title</th><th>Depth</th></tr>{page_rows or '<tr><td colspan=4>No pages visited.</td></tr>'}</table><h3>Forms (not submitted)</h3><table><tr><th>Method</th><th>Action</th><th>Field names</th></tr>{form_rows or '<tr><td colspan=3>No forms found.</td></tr>'}</table><h3>Redirects (not followed)</h3><ul>{redirects}</ul><h3>Linked resources</h3><ul>{resources}</ul><p>robots.txt HTTP {esc(str(cr.get('robots',{}).get('status')))} · URLs blocked by robots.txt: {len(cr.get('robots_blocked',[]))}</p>"
        cards.append("<section><h2>Web surface discovery</h2>"+content+"</section>")
    s=data.get("subdomains")
    if s:
        rows="".join(f"<tr><td>{esc(x['subdomain'])}</td><td>{esc(', '.join(x['ips']))}</td></tr>" for x in s.get("found",[]))
        cards.append(f"<section><h2>Subdomain discovery</h2><p>{s.get('tested',0)} names tested · Wildcard DNS: {'detected' if s.get('wildcard_dns') else 'not detected'}</p><table><tr><th>Hostname</th><th>Addresses</th></tr>{rows or '<tr><td colspan=2>No results.</td></tr>'}</table></section>")
    t=data.get("tls")
    if t:
        if t.get("error"): content="<p class='error'>"+esc(t["error"])+"</p>"
        else:
            items=[("Negotiated protocol",t.get("protocol")),("Cipher",t.get("cipher")),("Subject",t.get("subject")),("Issuer",t.get("issuer")),("Certificate expiry",t.get("not_after")),("Days remaining",t.get("days_left")),("Trusted by system CA store",t.get("trusted"))]
            dl="".join(f"<dt>{esc(k)}</dt><dd>{esc(str(v))}</dd>" for k,v in items)
            from moprix.pdf_report import _tls_recommendation, _finding_impact
            findings="".join(f"<li><code>{esc(x.get('id','MOP-UNKNOWN'))}</code> <b>{esc(x['severity'].upper())}</b> — {tr(x['issue'])}<p><strong>Evidence confidence:</strong> {esc(x.get('confidence','medium').upper())} · <strong>Validation:</strong> Requires manual validation</p><p><strong>Evidence:</strong> {esc(t.get('host', data.get('target','unknown')))}:{t.get('port',443)} · {esc(str(t.get('protocol','unknown')))} / {esc(str(t.get('cipher','unknown')))}</p><p><strong>What this means:</strong> {tr(_finding_impact('tls', x))}</p><p><strong>Recommended action:</strong> {tr(_tls_recommendation(x['issue']))}</p></li>" for x in t.get("findings",[]))
            content=f"<dl>{dl}</dl><h3>Findings</h3><ul>{findings or '<li>No findings based on collected data.</li>'}</ul><p class='muted'>Only the negotiated protocol is reported; supported legacy versions are not exhaustively tested.</p>"
        cards.append("<section><h2>TLS inspection</h2>"+content+"</section>")
    fp=data.get("fingerprint")
    if fp:
        if fp.get("error"): content="<p class='error'>"+esc(fp["error"])+"</p>"
        else:
            items="".join("<li><b>"+esc(x["name"])+"</b> — "+esc(x["source"])+": "+esc(x["evidence"])+"</li>" for x in fp.get("technologies",[]))
            content="<p>Page title: "+esc(str(fp.get("title") or "not detected"))+"</p><ul>"+(items or "<li>No technology signatures detected.</li>")+"</ul><p class='muted'>"+esc(fp.get("note",""))+"</p>"
        cards.append("<section><h2>Web technology fingerprinting</h2>"+content+"</section>")
    comparison=data.get("comparison")
    if comparison:
        changes="".join("<tr><td>"+esc(str(x.get("status","")).upper())+"</td><td>"+esc(str(x.get("category","")))+"</td><td><code>"+esc(str(x.get("key","")))+"</code></td><td>"+esc(str(x.get("before")))+"</td><td>"+esc(str(x.get("after")))+"</td></tr>" for x in comparison.get("changes",[]))
        warnings = "".join("<li>" + esc(item) + "</li>" for item in comparison.get("scope_warnings", []))
        warning_block = "<div class='warning'><strong>Scope limitations</strong><ul>" + warnings + "</ul></div>" if warnings else ""
        cards.append("<section><h2>Scan comparison</h2><p>Added: "+str(comparison.get("counts",{}).get("added",0))+" · Removed: "+str(comparison.get("counts",{}).get("removed",0))+" · Changed: "+str(comparison.get("counts",{}).get("changed",0))+"</p>"+warning_block+"<table><tr><th>Status</th><th>Category</th><th>Item</th><th>Before</th><th>After</th></tr>"+(changes or "<tr><td colspan='5'>No differences in comparable inventory.</td></tr>")+"</table><p class='muted'>"+esc(comparison.get("interpretation",""))+"</p></section>")
    if data.get("skipped"):
        cards.append("<section><h2>Modules not run</h2><ul>"+"".join("<li>"+esc(x)+"</li>" for x in data["skipped"])+"</ul></section>")
    if passed_summary:
        cards.append("<section><h2>Successful checks</h2><ul>"+"".join("<li>PASS — "+esc(item)+"</li>" for item in passed_summary)+"</ul></section>")
    if observations_summary:
        cards.append("<section><h2>Technical observations</h2><table><tr><th>Area</th><th>Observation</th></tr>"+
                     "".join("<tr><td>"+esc(area)+"</td><td>"+esc(detail)+"</td></tr>" for area, detail in observations_summary)+
                     "</table></section>")
    cards.append("<section><h2>Scope, limitations and interpretation</h2><p>Only the modules and checks shown in this report were executed. Open ports and technology banners are exposure observations, not vulnerabilities by themselves. Fingerprints may be incomplete or inaccurate. Findings require manual validation in the context of the application and authorised scope.</p><p>Severity labels are prioritisation guidance, not confirmation that a vulnerability is exploitable. Evidence confidence describes how directly the observed condition was measured, not whether it can be exploited. Every finding requires manual validation. Actual risk depends on exposure, application context, data sensitivity and compensating controls.</p><p>moprix does not exploit vulnerabilities, perform credential attacks, validate CVEs, or execute intrusive application tests.</p></section>")
    html_doc = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>moprix assessment — """+title+"""</title><style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#0b1020;color:#e7edf7;font:15px/1.6 Inter,system-ui,sans-serif}
main{max-width:1080px;margin:48px auto;padding:0 24px}header{padding:30px 0 24px;border-bottom:1px solid #26334a}
.brand{color:#65d5c4;font-weight:700;letter-spacing:.14em;text-transform:uppercase;font-size:12px}h1{font-size:clamp(28px,5vw,42px);margin:8px 0}
.meta,.muted{color:#9aabc4}section{background:#121a2b;border:1px solid #26334a;border-radius:14px;padding:24px;margin:22px 0}
code{color:#65d5c4;overflow-wrap:anywhere}table{width:100%;border-collapse:collapse;display:block;overflow-x:auto}th,td{padding:11px 13px;text-align:left;border-bottom:1px solid #26334a;vertical-align:top}th{color:#9aabc4;font-size:12px;text-transform:uppercase}.error{color:#ff8585}.warning{border-left:3px solid #d69e36;background:#2b2417;padding:12px 16px;margin:12px 0;color:#f4d28a}.warning ul{margin:6px 0}footer{color:#9aabc4;font-size:12px;padding:24px 0 50px}</style></head>
<body><main><header><div class="brand">moprix · Security assessment</div><h1>"""+title+"""</h1><div class="meta">Generated """+esc(str(data.get("generated","")))+""" · Scan data version """+esc(str(data.get("version","unknown")))+""" · Report renderer version """+esc(__version__)+"""</div></header>"""+ "".join(cards)+"""<footer>moprix provides reconnaissance observations, not a guarantee of security. Validate findings manually and only assess systems with explicit authorization.</footer></main></body></html>"""
    return localization.translate_report_text(html_doc, language)

def _terminal_summary(data: dict) -> list[str]:
    """Build a concise, prioritised summary shared by all terminal report views."""
    findings, passed, _observations = _collect_report_data(data)
    levels = ("critical", "high", "medium", "low")
    counts = {level: sum(1 for item in findings if item.get("severity") == level)
              for level in levels}
    counts["info"] = sum(1 for item in findings if item.get("severity") not in (*levels,))
    lines = [ui.bold(ui.blue("== Assessment summary =="))]
    lines.append(
        "  Findings: {}  |  Critical: {}  High: {}  Medium: {}  Low: {}  Info: {}".format(
            len(findings), counts["critical"], counts["high"], counts["medium"],
            counts["low"], counts["info"])
    )
    lines.append("  Successful checks: {}".format(len(passed)))
    if findings:
        priority = {name: index for index, name in enumerate(("critical", "high", "medium", "low", "info"))}
        ordered = sorted(findings, key=lambda item: (
            priority.get(item.get("severity", "info"), 4),
            str(item.get("title", "")).casefold()))
        lines.append("  Priority findings:")
        for item in ordered[:5]:
            level = item.get("severity", "info")
            lines.append("    {} {} — {}".format(
                ui.severity(level, 8), item.get("id", "MOP-UNKNOWN"),
                item.get("title", "Finding")))
        if len(ordered) > 5:
            lines.append("    ... and {} more; see the detailed sections/report.".format(len(ordered) - 5))
    else:
        lines.append("  No findings were recorded by the checks that ran.")
    lines.append(ui.dim("  Findings are observations to validate, not proof of exploitability."))
    lines.append("")
    return lines


def to_terminal(data: dict) -> str:
    out=[ui.bold(f"Target: {data.get('target','')}"),ui.dim(f"Generated {data.get('generated','')}"),""]
    out += _terminal_summary(data)
    p=data.get("ports")
    if p:
        out.append(ui.bold(ui.blue("== Open ports ==")))
        addresses = p.get("addresses") or ([p.get("ip")] if p.get("ip") else [])
        if addresses: out.append(ui.dim("  Resolved addresses: " + ", ".join(addresses)))
        out.append(ui.dim(f"  TCP connection attempts: {p.get('scanned', 0)} · UDP: not scanned"))
        if p.get("error"): out.append(ui.red(f"  {p['error']}"))
        elif p["open_ports"]:
            out.append(ui.dim(f"  {'PORT':<8}{'IP ADDRESS':<40}{'SERVICE':<15}INFO"))
            for x in p["open_ports"]: out.append(f"  {ui.green(str(x['port']).ljust(8))}{str(x.get('ip', p.get('ip') or 'unknown')):<40}{x['service']:<15}{_port_info(x)}")
        else: out.append(f"  No open ports found ({p.get('scanned',0)} TCP connection attempts).")
        out.append("")
    h=data.get("headers")
    if h:
        out.append(ui.bold(ui.blue("== HTTP security headers ==")))
        if h.get("error"): out.append(ui.red(f"  {h['error']}"))
        else:
            color=ui.green if h["grade"] in "AB" else ui.yellow if h["grade"]=="C" else ui.red
            out.append(f"  {h['url']} -> grade {color(h['grade'])} ({h['score']}/100)")
            for x in h["findings"]: out.append(f"  {x.get('id', 'MOP-UNKNOWN')} {ui.severity(x['severity'],8)} [{x.get('confidence', 'medium').upper()} confidence] {x['header']} {x['status']}: {x['detail']}")
        out.append("")
    w=data.get("web")
    if w:
        out.append(ui.bold(ui.blue("== Web configuration assessment ==")))
        if w.get("error"): out.append(ui.red("  "+w["error"]))
        else:
            out.append(f"  {w.get('url')} · GET {w.get('status')} · OPTIONS {w.get('options_status')}")
            out += [f"  {x.get('id', 'MOP-UNKNOWN')} {ui.severity(x['severity'],8)} {x['title']}: {x['detail']}" for x in w.get("findings",[])]
            out += [f"  {ui.green('PASS')} {x}" for x in w.get("passed",[])]
            out += [f"  {ui.dim('NOTE')} {x}" for x in w.get("observations",[])]
        out.append("")
    cr=data.get("crawl")
    if cr:
        out.append(ui.bold(ui.blue("== Web surface discovery ==")))
        out.append(f"  {cr.get('pages_visited',0)} pages · {len(cr.get('forms',[]))} forms · {len(cr.get('parameter_names',[]))} parameter names · {cr.get('limits',{}).get('delay_seconds')}s delay")
        out.append(f"  robots.txt HTTP {cr.get('robots',{}).get('status')} · blocked: {len(cr.get('robots_blocked',[]))} · forms submitted: 0")
        out += [f"  [{p.get('status')}] {p.get('url')} — {p.get('title','')}" for p in cr.get('pages',[])]
        out += [f"  REDIRECT (not followed) {x.get('from')} -> {x.get('to')}" for x in cr.get('redirects',[])]
        out += [f"  FORM (not submitted) {x.get('method')} {x.get('action')}" for x in cr.get('forms',[])]
        out += [f"  RESOURCE {x}" for x in cr.get('resources',[])]
        out += [f"  robots.txt blocked {x}" for x in cr.get('robots_blocked',[])]
        out += [f"  ERROR {x.get('url')}: {x.get('error')}" for x in cr.get('errors',[])]
        out.append("")
    s=data.get("subdomains")
    if s:
        out.append(ui.bold(ui.blue("== Subdomains ==")))
        out += [f"  {ui.green(x['subdomain'])}  {', '.join(x['ips'])}" for x in s["found"]] or [f"  None found ({s['tested']} tested)."]
        if s.get("wildcard_dns"): out.append(ui.yellow("  Wildcard DNS detected; results may be incomplete."))
        out.append("")
    t=data.get("tls")
    if t:
        out.append(ui.bold(ui.blue("== TLS ==")))
        if t.get("error"): out.append(ui.red(f"  {t['error']}"))
        else:
            out += [f"  {t.get('protocol')}  {t.get('cipher')}",f"  expires {t.get('not_after')} ({t.get('days_left')} days) · trusted={'yes' if t.get('trusted') else 'no'}"]
            out += [f"  {x.get('id', 'MOP-UNKNOWN')} {ui.severity(x['severity'],8)} {x['issue']}" for x in t["findings"]]
        out.append("")
    fp=data.get("fingerprint")
    if fp:
        out.append(ui.bold(ui.blue("== Web technology fingerprinting ==")))
        if fp.get("error"): out.append(ui.red(f"  {fp['error']}"))
        else:
            out.append(f"  Title: {fp.get('title') or 'not detected'}")
            out += [f"  {x['name']} ({x['source']}: {x['evidence']})" for x in fp.get("technologies",[])] or ["  No technology signatures detected."]
        out.append("")
    comparison=data.get("comparison")
    if comparison:
        out.append(ui.bold(ui.blue("== Scan comparison ==")))
        counts=comparison.get("counts",{})
        out.append("  +{} added · -{} removed · ~{} changed".format(counts.get("added",0),counts.get("removed",0),counts.get("changed",0)))
        out += ["  {} {}: {}".format(x.get("status","").upper(),x.get("category",""),x.get("key","")) for x in comparison.get("changes",[])]
        out += ["  SCOPE WARNING: " + warning for warning in comparison.get("scope_warnings", [])]
        out.append("  "+comparison.get("interpretation",""))
        out.append("")
    out += [ui.dim(f"  skipped: {x}") for x in data.get("skipped",[])]
    return "\n".join(out)
