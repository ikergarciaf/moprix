"""Bounded, same-origin web surface discovery.

The crawler follows only links discovered in HTML, respects robots.txt, uses
a single worker and a configurable delay, and never submits forms.
"""
from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import deque
from html.parser import HTMLParser
from urllib.robotparser import RobotFileParser


USER_AGENT = "moprix/0.11.0 (+https://github.com/ikergarciaf/moprix)"
SENSITIVE_HINTS = (".env", ".git", "backup", "dump", "config", "secret", "private", "debug")
TRACKING_PARAMS = {"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "gclid", "fbclid"}


def _origin(url: str) -> tuple[str, str, int]:
    p = urllib.parse.urlsplit(url)
    scheme = p.scheme.lower()
    if scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Crawler target must be an HTTP or HTTPS URL.")
    return scheme, p.hostname.lower().rstrip("."), p.port or (443 if scheme == "https" else 80)


def _normalise(url: str, base: str | None = None) -> str | None:
    """Return a canonical HTTP(S) URL, ignoring malformed links safely.

    URLs are frequently supplied by remote HTML, robots.txt and sitemap files.
    A malformed authority (for example, an invalid port or IPv6 literal) must
    not abort the entire crawl.
    """
    try:
        absolute = urllib.parse.urljoin(base or "", url.strip())
        p = urllib.parse.urlsplit(absolute)
        scheme = p.scheme.lower()
        host_value = p.hostname
        port = p.port
        if scheme not in ("http", "https") or not host_value:
            return None
        if p.username or p.password:
            return None
        if port is not None and not 1 <= port <= 65535:
            return None
        host = host_value.lower().rstrip(".")
        netloc = f"[{host}]" if ":" in host else host
        if port is not None and port != (443 if scheme == "https" else 80):
            netloc += f":{port}"
        path = urllib.parse.quote(
            urllib.parse.unquote(p.path or "/"),
            safe="/%:@!def _normalise(url: str, base: str | None = None) -> str | None:
    absolute = urllib.parse.urljoin(base or "", url.strip())
    p = urllib.parse.urlsplit(absolute)
    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        return None
    if p.username or p.password:
        return None
    host = p.hostname.lower().rstrip(".")
    netloc = f"[{host}]" if ":" in host else host
    port = p.port
    if port and port != (443 if p.scheme.lower() == "https" else 80):
        netloc += f":{port}"
    path = urllib.parse.quote(urllib.parse.unquote(p.path or "/"), safe="/%:@!$&'()*+,;=-._~")
    pairs = [(k, v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)
             if k.lower() not in TRACKING_PARAMS]
    query = urllib.parse.urlencode(pairs, doseq=True)
    return urllib.parse.urlunsplit((p.scheme.lower(), netloc, path, query, ""))'()*+,;=-._~",
        )
        pairs = [
            (key, value)
            for key, value in urllib.parse.parse_qsl(p.query, keep_blank_values=True)
            if key.lower() not in TRACKING_PARAMS
        ]
        query = urllib.parse.urlencode(pairs, doseq=True)
        return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))
    except (ValueError, UnicodeError):
        return None


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.current_form: dict | None = None
        self.title_parts: list[str] = []
        self.in_title = False
        self.technologies: set[str] = set()
        self.parameters: set[str] = set()
        self.resources: set[str] = set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        tag = tag.lower()
        if tag == "title":
            self.in_title = True
        if tag == "form":
            self.current_form = {"method": (a.get("method") or "GET").upper(),
                                 "action": a.get("action") or "", "fields": []}
            self.forms.append(self.current_form)
        if tag in ("a", "area") and a.get("href"):
            self.links.append(a["href"])
        if tag in ("script", "img", "iframe", "source", "link") and a.get("src") or (tag == "link" and a.get("href")):
            value = a.get("src") or a.get("href")
            if value: self.resources.add(value)
        if tag == "meta":
            name = (a.get("name") or "").lower()
            generator = a.get("content") or ""
            if name == "generator" and generator:
                self.technologies.add("Generator: " + generator[:100])
        if tag == "input" and self.current_form is not None:
            typ = (a.get("type") or "text").lower()
            name = a.get("name")
            if name and typ not in ("password", "hidden", "file", "submit", "button", "image"):
                self.current_form["fields"].append({"name": name[:100], "type": typ[:30]})
                self.parameters.add(name[:100])
        if tag == "textarea" and self.current_form is not None and a.get("name"):
            self.current_form["fields"].append({"name": a["name"][:100], "type": "textarea"})
            self.parameters.add(a["name"][:100])
        if tag == "button" and self.current_form is not None and a.get("name"):
            self.current_form["fields"].append({"name": a["name"][:100], "type": "button"})

    def handle_endtag(self, tag):
        if tag.lower() == "title": self.in_title = False
        if tag.lower() == "form": self.current_form = None

    def handle_data(self, data):
        if self.in_title and len("".join(self.title_parts)) < 300:
            self.title_parts.append(data)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(verify_tls: bool):
    context = ssl.create_default_context()
    if not verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect())


def _fetch(opener, url: str, timeout: float, max_bytes: int):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,application/xml,text/plain;q=0.8,*/*;q=0.2"})
    try:
        response = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"error": str(exc), "status": None, "headers": {}, "body": b"", "url": url}
    try:
        body = response.read(max_bytes + 1)
        return {"status": getattr(response, "status", None) or getattr(response, "code", None),
                "headers": response.headers, "body": body[:max_bytes],
                "truncated": len(body) > max_bytes, "url": response.geturl(),
                "location": response.headers.get("Location")}
    finally:
        response.close()


def _same_origin(url: str, origin: tuple[str, str, int]) -> bool:
    try: return _origin(url) == origin
    except ValueError: return False


def _robots(fetcher, base: str, origin: tuple[str, str, int]):
    robots_url = urllib.parse.urljoin(base, "/robots.txt")
    result = fetcher(robots_url)
    parser = RobotFileParser()
    parser.set_url(robots_url)
    sitemaps = []
    text_body = result.get("body", b"").decode("utf-8", "replace")
    if result.get("status") == 200:
        parser.parse(text_body.splitlines())
        for line in text_body.splitlines():
            if line.lower().startswith("sitemap:"):
                value = _normalise(line.split(":", 1)[1].strip(), robots_url)
                if value and _same_origin(value, origin): sitemaps.append(value)
    else:
        # If robots.txt cannot be retrieved, do not invent restrictions.
        parser.parse([])
    return parser, {"url": robots_url, "status": result.get("status"),
                    "sitemaps": sitemaps, "available": result.get("status") == 200}


def _sitemap_urls(fetcher, sitemap_url: str, origin):
    result = fetcher(sitemap_url)
    found = []
    if result.get("status") != 200: return found, result.get("status")
    try:
        root = ET.fromstring(result["body"])
        for node in root.iter():
            if node.tag.rsplit("}", 1)[-1] == "loc" and node.text:
                url = _normalise(node.text.strip())
                if url and _same_origin(url, origin): found.append(url)
    except ET.ParseError:
        pass
    return found, result.get("status")


def crawl(url: str, *, max_pages: int = 30, max_depth: int = 2,
          max_requests: int = 40, delay: float = 1.0, timeout: float = 5.0,
          max_bytes: int = 1_000_000, verify_tls: bool = True) -> dict:
    """Discover same-origin links and metadata without submitting forms."""
    start_url = _normalise(url)
    if not start_url: raise ValueError("Invalid crawler URL.")
    origin = _origin(start_url)
    if not 1 <= max_pages <= 500: raise ValueError("max_pages must be between 1 and 500.")
    if not 0 <= max_depth <= 10: raise ValueError("max_depth must be between 0 and 10.")
    if not 1 <= max_requests <= 1000: raise ValueError("max_requests must be between 1 and 1000.")
    if not 0.5 <= delay <= 60: raise ValueError("delay must be between 0.5 and 60 seconds.")
    if timeout <= 0 or max_bytes < 1024: raise ValueError("timeout must be positive and max_bytes at least 1024.")

    opener = _opener(verify_tls)
    last_request = 0.0
    request_count = 0

    def paced_fetch(request_url):
        nonlocal last_request, request_count
        if request_count >= max_requests:
            return {"error": "Maximum HTTP request budget reached.", "status": None,
                    "headers": {}, "body": b"", "url": request_url}
        wait = delay - (time.monotonic() - last_request)
        if last_request and wait > 0:
            time.sleep(wait)
        response = _fetch(opener, request_url, timeout, max_bytes)
        last_request = time.monotonic()
        request_count += 1
        return response

    robots, robots_info = _robots(paced_fetch, start_url, origin)
    sitemap_seeds, sitemap_results = [], []
    for sitemap in robots_info["sitemaps"][:5]:
        if request_count >= max_requests: break
        urls, status = _sitemap_urls(paced_fetch, sitemap, origin)
        sitemap_seeds.extend(urls)
        sitemap_results.append({"url": sitemap, "status": status, "urls_found": len(urls)})

    queue = deque([(start_url, 0)])
    seen = set()
    pages, forms, parameters, resources, redirects, errors = [], [], set(), set(), [], []
    sensitive_hints, robots_blocked = [], []

    def enqueue(candidate, depth, base=None):
        normal = _normalise(candidate, base)
        if normal and _same_origin(normal, origin):
            parameters.update(k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(normal).query, keep_blank_values=True))
            if normal not in seen:
                queue.append((normal, depth))

    if max_depth > 0:
        for item in sitemap_seeds:
            enqueue(item, 1)

    while queue and len(pages) < max_pages and request_count < max_requests:
        current, depth = queue.popleft()
        if current in seen: continue
        seen.add(current)
        # robots.txt User-agent matching uses the product token, not the full HTTP header.
        if not robots.can_fetch("moprix", current):
            robots_blocked.append(current)
            continue
        result = paced_fetch(current)
        if result.get("error"):
            errors.append({"url": current, "error": result["error"]})
            continue
        status = result.get("status") or 0
        if 300 <= status < 400:
            location = result.get("location") or ""
            destination = _normalise(location, current) if location else None
            redirects.append({"from": current, "to": destination or location or "unknown",
                              "status": status, "followed": False,
                              "same_origin": bool(destination and _same_origin(destination, origin))})
            continue

        content_type = (result["headers"].get("Content-Type") or "").lower()
        page = {"url": current, "status": status, "content_type": content_type,
                "depth": depth, "bytes_read": len(result.get("body", b"")),
                "truncated": result.get("truncated", False)}
        pages.append(page)
        if any(hint in urllib.parse.urlsplit(current).path.lower() for hint in SENSITIVE_HINTS):
            sensitive_hints.append({"url": current, "note": "URL contains a potentially sensitive naming hint; content was not inspected for secrets."})
        if "html" not in content_type and "xhtml" not in content_type: continue

        parser = _PageParser()
        try: parser.feed(result["body"].decode("utf-8", "replace"))
        except Exception: continue
        page["title"] = " ".join("".join(parser.title_parts).split())[:200]
        page["links_found"] = len(parser.links)
        page["forms_found"] = len(parser.forms)
        html_lower = result["body"].decode("utf-8", "replace").lower()
        technology_hints = set(parser.technologies)
        signatures = {
            "WordPress": ("wp-content/", "wp-includes/"),
            "Drupal": ("drupal.settings", "drupal.js"),
            "Joomla": ('content="joomla!', "com_content"),
            "React": ("react-dom", "__react"),
            "Next.js": ("__next_data__", "/_next/"),
            "Vue.js": ("__vue__", "data-v-"),
            "Angular": ("ng-version=", "ng-app"),
            "jQuery": ("jquery",),
            "Shopify": ("cdn.shopify.com", "shopify.theme"),
            "Laravel": ("laravel_session",),
        }
        for name, markers in signatures.items():
            if any(marker in html_lower for marker in markers):
                technology_hints.add(name)
        server = result["headers"].get("Server")
        powered = result["headers"].get("X-Powered-By")
        if server: technology_hints.add("Server header: " + server[:100])
        if powered: technology_hints.add("X-Powered-By: " + powered[:100])
        page["technology_hints"] = sorted(technology_hints)
        for form in parser.forms:
            action = _normalise(form["action"], current) if form["action"] else current
            forms.append({"page": current, "method": form["method"],
                          "action": action if action and _same_origin(action, origin) else "external-or-invalid",
                          "fields": form["fields"], "submitted": False})
        parameters.update(parser.parameters)
        for resource in parser.resources:
            absolute = _normalise(resource, current)
            if absolute and _same_origin(absolute, origin):
                resources.add(absolute)
        if depth < max_depth:
            for link in parser.links: enqueue(link, depth + 1, current)

    return {
        "url": start_url, "origin": "{}://{}:{}".format(*origin),
        "limits": {"max_pages": max_pages, "max_depth": max_depth, "max_requests": max_requests,
                   "delay_seconds": delay, "timeout_seconds": timeout, "max_bytes_per_response": max_bytes},
        "robots": robots_info, "sitemaps": sitemap_results,
        "pages": pages, "pages_visited": len(pages), "requests_made": request_count,
        "request_budget_exhausted": request_count >= max_requests, "forms": forms,
        "parameter_names": sorted(parameters), "resources": sorted(resources),
        "redirects": redirects, "robots_blocked": robots_blocked,
        "potentially_sensitive_paths": sensitive_hints, "errors": errors,
        "requests_are_sequential": True, "forms_submitted": 0, "redirects_followed": 0,
    }
