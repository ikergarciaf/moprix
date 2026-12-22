"""HTTP security header audit."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request

from moprix import USER_AGENT



class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not let an HTTP check leave the URL explicitly supplied by the operator."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_response(request, timeout: float, context):
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context), _NoRedirect()
    )
    return opener.open(request, timeout=timeout)

# header -> (severity, why it matters)
CHECKS = {
    "Strict-Transport-Security": ("high", "Forces HTTPS and mitigates SSL-stripping attacks."),
    "Content-Security-Policy": ("high", "Mitigates XSS and data injection."),
    "X-Frame-Options": ("medium", "Prevents clickjacking (or use CSP frame-ancestors)."),
    "X-Content-Type-Options": ("medium", "Stops MIME sniffing (should be 'nosniff')."),
    "Referrer-Policy": ("low", "Limits referrer information leaked to other sites."),
    "Permissions-Policy": ("low", "Restricts access to browser features (camera, geolocation...)."),
}

# Headers that leak technology details.
LEAKY = ("Server", "X-Powered-By", "X-AspNet-Version")

PENALTY = {"high": 25, "medium": 15, "low": 5}


def analyze_headers(headers: dict[str, str], is_https: bool = True) -> dict:
    """Pure function: score a header dict. Easy to unit test."""
    lower = {k.lower(): v for k, v in headers.items()}
    findings = []
    passed = []
    score = 100

    for name, (severity, why) in CHECKS.items():
        if name == "Strict-Transport-Security" and not is_https:
            continue
        value = lower.get(name.lower())
        if value is None:
            # frame-ancestors in CSP replaces X-Frame-Options
            if name == "X-Frame-Options" and "frame-ancestors" in lower.get("content-security-policy", ""):
                continue
            findings.append({"header": name, "status": "missing", "severity": severity, "detail": why})
            score -= PENALTY[severity]
        elif name == "X-Content-Type-Options" and value.strip().lower() != "nosniff":
            findings.append({"header": name, "status": "weak", "severity": severity,
                             "detail": f"Value is '{value}', expected 'nosniff'."})
            score -= PENALTY[severity] // 2
        elif name == "Strict-Transport-Security":
            directives = {part.strip().lower() for part in value.split(";")}
            max_age = next((part.split("=", 1)[1] for part in directives if part.startswith("max-age=")), "")
            try:
                if int(max_age) < 15552000:
                    raise ValueError
            except ValueError:
                findings.append({"header": name, "status": "weak", "severity": severity,
                                 "detail": "HSTS max-age is missing or shorter than 180 days."})
                score -= PENALTY[severity] // 2
        elif name == "Content-Security-Policy":
            directives = value.lower()
            risky = [token for token in ("'unsafe-inline'", "'unsafe-eval'") if token in directives]
            if risky:
                findings.append({"header": name, "status": "weak", "severity": severity,
                                 "detail": "CSP contains risky source expressions: " + ", ".join(risky)})
                score -= PENALTY[severity] // 2
        elif name == "X-Frame-Options" and value.strip().lower() not in ("deny", "sameorigin"):
            findings.append({"header": name, "status": "weak", "severity": severity,
                             "detail": f"Unrecognized or weak X-Frame-Options value: '{value}'."})
            score -= PENALTY[severity] // 2
        if value is not None and not any(item["header"] == name for item in findings):
            passed.append("{} is present and passed the implemented check.".format(name))

    for name in LEAKY:
        value = lower.get(name.lower())
        if value:
            findings.append({"header": name, "status": "info-leak", "severity": "low",
                             "detail": f"Reveals technology: '{value}'."})
            score -= 3

    score = max(score, 0)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {"score": score, "grade": grade, "findings": findings, "passed": passed}


def audit(url: str, timeout: float = 5.0, verify_tls: bool = True) -> dict:
    """Fetch `url` and audit its response headers."""
    if "://" not in url:
        url = "https://" + url
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT})
    try:
        with _open_response(req, timeout, ctx) as resp:
            headers, status, final = dict(resp.headers), resp.status, resp.geturl()
    except urllib.error.HTTPError as exc:  # 4xx/5xx still carry headers
        headers, status, final = dict(exc.headers), exc.code, url
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"url": url, "error": str(exc)}

    result = analyze_headers(headers, is_https=final.startswith("https://"))
    result.update({"url": final, "status": status})
    return result
