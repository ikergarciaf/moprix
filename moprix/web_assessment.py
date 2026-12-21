"""Low-impact web configuration checks for authorized assessments."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from http.cookies import SimpleCookie
from urllib.parse import urlsplit, urlunsplit


TEST_ORIGIN = "https://moprix-cors-check.invalid"
USER_AGENT = "moprix/0.9.0 (+https://github.com/ikergarciaf/moprix)"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep probes on the exact URL supplied by the operator."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _normalise_url(raw: str) -> str:
    value = raw.strip()
    if "://" not in value:
        value = "https://" + value
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Target must be an HTTP or HTTPS URL/domain.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not supported.")
    if parsed.fragment:
        parsed = parsed._replace(fragment="")
    if not parsed.path:
        parsed = parsed._replace(path="/")
    return urlunsplit(parsed)


def _request(url: str, method: str = "GET", headers: dict | None = None,
             timeout: float = 5.0, verify_tls: bool = True):
    context = ssl.create_default_context()
    if not verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    request = urllib.request.Request(
        url, method=method,
        headers={"User-Agent": USER_AGENT, **(headers or {})},
    )
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context), _NoRedirect()
    )
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        # HTTP errors and redirects still provide useful response headers.
        response = exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"error": str(exc)}
    try:
        return {
            "status": getattr(response, "status", None) or getattr(response, "code", None),
            "headers": response.headers,
            "url": response.geturl(),
        }
    finally:
        response.close()


def _cookie_findings(headers, is_https: bool) -> list[dict]:
    findings = []
    raw_cookies = headers.get_all("Set-Cookie", []) or []
    for raw in raw_cookies:
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            continue
        for name, morsel in cookie.items():
            missing = []
            if not morsel["httponly"]:
                missing.append("HttpOnly")
            if is_https and not morsel["secure"]:
                missing.append("Secure")
            if not morsel["samesite"]:
                missing.append("SameSite")
            if missing:
                # A JavaScript-readable CSRF token is a common framework pattern;
                # HttpOnly should be assessed against the application's CSRF design.
                csrf_cookie = any(token in name.lower() for token in ("xsrf", "csrf", "anti_forgery", "antiforgery"))
                severity = "medium" if "Secure" in missing else "low"
                if "HttpOnly" in missing and not csrf_cookie:
                    severity = max((severity, "low"), key=lambda level: {"low": 1, "medium": 2}.get(level, 0))
                detail = "Cookie '{}' is missing: {}.".format(name, ", ".join(missing))
                if csrf_cookie and "HttpOnly" in missing:
                    detail += " Client-side readability may be intentional for CSRF-token patterns; validate the framework's token flow before treating this as a weakness."
                findings.append({
                    "severity": severity,
                    "title": "Cookie missing security attributes",
                    "detail": detail,
                    "evidence": "Set-Cookie attributes were inspected; cookie values are not collected.",
                    "recommendation": "Set Secure on HTTPS cookies. Use HttpOnly for session/authentication cookies that do not need JavaScript access; assess CSRF-token cookies against the framework's documented design. Set an appropriate SameSite value (Lax or Strict where compatible).",
                })
    return findings


def _cors_findings(headers) -> tuple[list[dict], list[str]]:
    findings, passed = [], []
    allow_origin = headers.get("Access-Control-Allow-Origin")
    allow_credentials = (headers.get("Access-Control-Allow-Credentials") or "").strip().lower()
    vary = (headers.get("Vary") or "").lower()
    if allow_origin == "*":
        if allow_credentials == "true":
            findings.append({
                "severity": "medium", "title": "CORS wildcard with credentials",
                "detail": "The response combines Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true. Browsers reject this combination for credentialed access, but it indicates an inconsistent CORS policy.",
                "evidence": "Observed Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true.",
                "recommendation": "Use an explicit allowlist of trusted origins and return Access-Control-Allow-Credentials only when required.",
            })
        else:
            findings.append({
                "severity": "low", "title": "CORS allows every origin",
                "detail": "The response allows cross-origin reads from any origin. This may be intentional for public resources; review whether the resource contains non-public data.",
                "evidence": "Access-Control-Allow-Origin: *.",
                "recommendation": "Restrict allowed origins when the resource is not intended to be publicly readable.",
            })
    elif allow_origin == TEST_ORIGIN:
        findings.append({
            "severity": "high" if allow_credentials == "true" else "medium",
            "title": "CORS reflects an arbitrary origin",
            "detail": "The response allowed moprix's unique test origin. This suggests that the server may reflect arbitrary Origin values; verify with the application's intended origin allowlist.",
            "evidence": "A request with Origin: {} received Access-Control-Allow-Origin: {}.".format(TEST_ORIGIN, allow_origin),
            "recommendation": "Validate Origin against a strict allowlist. Never reflect arbitrary origins, especially when credentialed requests are enabled.",
        })
    elif allow_origin:
        passed.append("CORS returned an explicit origin rather than a wildcard or the moprix test origin.")
        if allow_origin != TEST_ORIGIN and "origin" in vary:
            passed.append("CORS response varies by Origin.")
    return findings, passed


def _method_findings(headers) -> tuple[list[dict], list[str], list[str]]:
    findings, passed, observations = [], [], []
    allow = headers.get("Allow")
    if not allow:
        observations.append("The server did not advertise an Allow header in its OPTIONS response.")
        return findings, passed, observations
    methods = sorted({item.strip().upper() for item in allow.split(",") if item.strip()})
    observations.append("Methods advertised by OPTIONS: {}.".format(", ".join(methods)))
    if "TRACE" in methods:
        findings.append({
            "severity": "medium", "title": "HTTP TRACE method advertised",
            "detail": "The OPTIONS response advertises TRACE. TRACE can expose request data in some configurations and is rarely required by production applications.",
            "evidence": "Allow: {}.".format(", ".join(methods)),
            "recommendation": "Disable TRACE unless there is a documented operational requirement, and verify the effective behaviour with the server administrator.",
        })
    else:
        passed.append("TRACE was not advertised in the OPTIONS Allow header.")
    return findings, passed, observations


def audit(url: str, timeout: float = 5.0, verify_tls: bool = True) -> dict:
    """Inspect cookies, CORS response behaviour and advertised HTTP methods.

    Sends one GET with a harmless test Origin and one OPTIONS request. It does
    not submit forms, mutate application data, or follow redirects.
    """
    target = _normalise_url(url)
    get_result = _request(
        target, headers={"Origin": TEST_ORIGIN},
        timeout=timeout, verify_tls=verify_tls,
    )
    if get_result.get("error"):
        return {"url": target, "error": get_result["error"]}
    options_result = _request(
        target, method="OPTIONS", timeout=timeout, verify_tls=verify_tls,
    )
    response_headers = get_result["headers"]
    findings = _cookie_findings(response_headers, target.startswith("https://"))
    cors, cors_passed = _cors_findings(response_headers)
    findings.extend(cors)
    passed = list(cors_passed)
    observations = []
    if options_result.get("error"):
        observations.append("OPTIONS check unavailable: {}.".format(options_result["error"]))
    else:
        method_findings, method_passed, method_observations = _method_findings(options_result["headers"])
        findings.extend(method_findings)
        passed.extend(method_passed)
        observations.extend(method_observations)
    return {
        "url": target,
        "status": get_result["status"],
        "options_status": options_result.get("status"),
        "findings": findings,
        "passed": passed,
        "observations": observations,
        "cookies_checked": len(response_headers.get_all("Set-Cookie", []) or []),
        "redirects_followed": 0,
    }
