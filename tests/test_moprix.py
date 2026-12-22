import http.server
import json
import shutil
import socket
import ssl
import subprocess
import threading
import urllib.request
from pathlib import Path

import pytest

from moprix import completions, headers, ports, report, subdomains, tls, ui
from moprix.cli import is_ip, main, normalize_target, pick_web_url


# ---------- fixtures ----------

@pytest.fixture
def tcp_server():
    """A TCP server that speaks first (like SSH), on a random free port."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    yield port
    srv.close()


@pytest.fixture
def http_server():
    class Handler(http.server.BaseHTTPRequestHandler):
        def version_string(self):
            return "TestSrv/1.0"

        def do_GET(self):
            self.send_response(200)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b"ok")

        do_HEAD = do_GET

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture
def tls_server(tmp_path):
    """A real TLS server with a freshly generated self-signed certificate."""
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(crt), "-days", "30", "-subj", "/CN=localhost/O=TestOrg"],
                   check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                ctx.wrap_socket(conn, server_side=True).close()
            except (ssl.SSLError, OSError):
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[1]
    srv.close()


# ---------- ports ----------

def test_parse_ports():
    assert ports.parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert ports.parse_ports("80,80") == [80]


@pytest.mark.parametrize("bad", ["0", "70000", "10-5", "", "1-999999999"])
def test_parse_ports_invalid(bad):
    with pytest.raises(ValueError):
        ports.parse_ports(bad)


def test_scan_banner_and_version(tcp_server):
    result = ports.scan("127.0.0.1", [tcp_server], timeout=1)
    p = result["open_ports"][0]
    assert p["port"] == tcp_server
    assert p["service"] == "ssh"          # refined from "unknown" using the banner
    assert p["version"] == "OpenSSH_9.6"
    assert result["requested_ports"] == [tcp_server]
    assert result["timeout_seconds"] == 1


def test_scan_records_deduplicated_requested_scope(monkeypatch):
    monkeypatch.setattr(
        ports.socket, "getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("192.0.2.10", 0))],
    )
    monkeypatch.setattr(ports, "scan_port", lambda *args, **kwargs: None)

    result = ports.scan("example.test", [443, 80, 443], timeout=2)

    assert result["requested_ports"] == [80, 443]
    assert result["ports_per_address"] == 2
    assert result["scanned"] == 2
    assert result["timeout_seconds"] == 2


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_scan_rejects_non_positive_or_non_finite_timeout(timeout):
    with pytest.raises(ValueError, match="finite positive"):
        ports.scan("127.0.0.1", [80], timeout=timeout)


def test_scan_does_not_probe_unknown_port_with_http():
    """Unknown services must not receive an unsolicited HTTP request."""
    assert 65534 not in ports.HTTP_PROBE_PORTS
    assert 443 not in ports.HTTP_PROBE_PORTS
    assert 8443 not in ports.HTTP_PROBE_PORTS
    assert 5001 not in ports.HTTP_PROBE_PORTS
    assert 7001 not in ports.HTTP_PROBE_PORTS
    assert 9000 not in ports.HTTP_PROBE_PORTS


def test_http_probe_is_explicit():
    client, server = socket.socketpair()
    def respond():
        try:
            request = server.recv(1024)
            assert request.startswith(b"HEAD / HTTP/1.0")
            server.sendall(b"HTTP/1.0 200 OK\r\nServer: TestSrv/1.0\r\n\r\n")
        finally:
            server.close()
    worker = threading.Thread(target=respond)
    worker.start()
    try:
        banner = ports.grab_banner(client, "localhost", 1, probe_http=True)
    finally:
        client.close()
        worker.join(timeout=2)
    assert banner.startswith("HTTP/1.0 200 OK")
    assert ports.identify(banner) == ("http", "TestSrv/1.0")




def test_http_banner_does_not_export_cookies_credentials_or_body():
    client, server = socket.socketpair()
    def respond():
        try:
            server.recv(1024)
            server.sendall(
                b"HTTP/1.0 200 OK\r\n"
                b"Server: TestSrv/1.0\r\n"
                b"Set-Cookie: session=secret-session-token; HttpOnly\r\n"
                b"Authorization: Bearer secret-bearer-token\r\n"
                b"\r\nprivate response body"
            )
        finally:
            server.close()
    worker = threading.Thread(target=respond)
    worker.start()
    try:
        banner = ports.grab_banner(client, "localhost", 1, probe_http=True)
    finally:
        client.close()
        worker.join(timeout=2)
    assert "HTTP/1.0 200 OK" in banner
    assert "Server: TestSrv/1.0" in banner
    for secret in ("Set-Cookie", "session=", "secret-session-token",
                   "Authorization", "secret-bearer-token", "private response body"):
        assert secret not in banner


def test_scan_ipv6_loopback():
    try:
        server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        server.bind(("::1", 0))
        server.listen(1)
    except OSError:
        pytest.skip("IPv6 loopback is not available")
    port = server.getsockname()[1]
    def serve():
        try:
            conn, _ = server.accept()
            with conn:
                conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        finally:
            server.close()
    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    result = ports.scan("::1", [port], timeout=1)
    worker.join(timeout=2)
    assert result["ip"] == "::1"
    assert result["open_ports"][0]["service"] == "ssh"


def test_scan_closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    free = s.getsockname()[1]
    s.close()
    assert ports.scan("127.0.0.1", [free], timeout=0.5)["open_ports"] == []


def test_scan_dns_failure():
    assert "error" in ports.scan("nonexistent.invalid", [80])


def test_scan_progress_callback(tcp_server):
    calls = []
    ports.scan("127.0.0.1", [tcp_server, 1], timeout=0.3, progress=lambda d, t: calls.append((d, t)))
    assert calls[-1] == (2, 2)


@pytest.mark.parametrize("banner,expected", [
    ("SSH-2.0-OpenSSH_8.9p1 Ubuntu", ("ssh", "OpenSSH_8.9p1")),
    ("HTTP/1.1 200 OK\nServer: nginx/1.24", ("http", "nginx/1.24")),
    ("220 mail.example.com ESMTP Postfix", ("smtp", "mail.example.com ESMTP Postfix")),
    ("220 (vsFTPd 3.0.5)", ("ftp", "(vsFTPd 3.0.5)")),
    ("", (None, "")),
    ("random", (None, "")),
])
def test_identify(banner, expected):
    assert ports.identify(banner) == expected


def test_binary_banner_discarded():
    assert ports._clean(bytes(range(0, 30))) == ""


# ---------- headers ----------

def test_analyze_headers_all_missing():
    r = headers.analyze_headers({})
    assert r["grade"] in ("D", "F")
    assert {f["header"] for f in r["findings"]} >= {"Strict-Transport-Security", "Content-Security-Policy"}


def test_analyze_headers_good():
    good = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }
    r = headers.analyze_headers(good)
    assert r["grade"] == "A" and r["score"] == 100



def test_analyze_headers_flags_weak_directives():
    result = headers.analyze_headers({
        "Strict-Transport-Security": "max-age=300",
        "Content-Security-Policy": "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
        "X-Frame-Options": "ALLOWALL",
        "X-Content-Type-Options": "nosniff",
    })
    weak = {(item["header"], item["status"]) for item in result["findings"]}
    assert ("Strict-Transport-Security", "weak") in weak
    assert ("Content-Security-Policy", "weak") in weak
    assert ("X-Frame-Options", "weak") in weak

def test_analyze_headers_leaks_and_http_skips_hsts():
    r = headers.analyze_headers({"Server": "Apache/2.4.1"}, is_https=False)
    assert any(f["status"] == "info-leak" for f in r["findings"])
    assert all(f["header"] != "Strict-Transport-Security" for f in r["findings"])


def test_audit_live_local_server(http_server):
    r = headers.audit(f"http://127.0.0.1:{http_server}")
    assert r["status"] == 200
    assert any(f["header"] == "Content-Security-Policy" for f in r["findings"])


def test_audit_unreachable():
    assert "error" in headers.audit("http://127.0.0.1:1", timeout=1)


# ---------- subdomains ----------

def test_enumerate_basic(monkeypatch):
    table = {"a.example.test": ["1.1.1.1"], "b.example.test": ["9.9.9.9"]}
    monkeypatch.setattr(subdomains, "resolve", lambda n: table.get(n, []))
    r = subdomains.enumerate_subdomains("example.test", ["a", "b", "c"])
    assert [s["subdomain"] for s in r["found"]] == ["a.example.test", "b.example.test"]
    assert r["wildcard_dns"] is False


def test_enumerate_wildcard_dns(monkeypatch):
    monkeypatch.setattr(subdomains, "resolve", lambda n: ["6.6.6.6"] if "real" in n else ["5.5.5.5"])
    r = subdomains.enumerate_subdomains("example.test", ["real", "fake"])
    assert r["wildcard_dns"] is True
    assert [s["subdomain"] for s in r["found"]] == ["real.example.test"]


def test_wordlist_bundled_inside_package():
    assert subdomains.DEFAULT_WORDLIST.is_file()
    assert "www" in subdomains.load_wordlist()
    assert subdomains.DEFAULT_WORDLIST.parent == Path(subdomains.__file__).parent / "data"


def test_custom_wordlist_missing_is_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        subdomains.load_wordlist(tmp_path / "nope.txt")


def test_custom_wordlist_dedup_and_comments(tmp_path):
    f = tmp_path / "w.txt"
    f.write_text("# c\nwww\nwww\n\napi\n")
    assert subdomains.load_wordlist(f) == ["www", "api"]


# ---------- tls ----------

def test_tls_evaluate():
    f = tls.evaluate({"days_left": -3, "protocol": "TLSv1", "self_signed": True, "cipher": "RC4-SHA"})
    issues = " ".join(x["issue"] for x in f)
    assert "expired" in issues and "Weak protocol" in issues
    assert "self-signed" in issues and "Weak cipher" in issues


def test_tls_evaluate_untrusted_not_self_signed():
    f = tls.evaluate({"trusted": False, "trust_error": "hostname mismatch", "protocol": "TLSv1.3"})
    assert any("not trusted" in x["issue"] for x in f)


def test_tls_evaluate_clean():
    assert tls.evaluate({"days_left": 200, "protocol": "TLSv1.3", "trusted": True,
                         "cipher": "TLS_AES_256_GCM_SHA384"}) == []


def test_tls_unreachable():
    assert "error" in tls.inspect("127.0.0.1", 1, timeout=1)


def test_tls_inspect_real_self_signed_server(tls_server):
    info = tls.inspect("127.0.0.1", tls_server)
    assert "error" not in info
    assert info["protocol"].startswith("TLSv1")
    assert info["subject"] == "localhost" and info["issuer"] == "TestOrg"
    assert info["self_signed"] is True and info["trusted"] is False
    assert 28 <= info["days_left"] <= 30
    assert any("self-signed" in f["issue"] for f in info["findings"])


# ---------- ui / report ----------

def test_ui_color_toggle():
    ui.setup(True)
    assert "\033[" in ui.red("x")
    ui.setup(False)
    assert ui.red("x") == "x"


def test_report_formats():
    ui.setup(False)
    data = report.build("t", ports={"open_ports": [{"port": 22, "service": "ssh", "version": "OpenSSH_9", "banner": "SSH"}]},
                        skipped=["tls: no TLS port open"])
    assert json.loads(report.to_json(data))["target"] == "t"
    assert "| 22 | unknown | ssh | `OpenSSH_9` |" in report.to_markdown(data)
    assert "<html" in report.to_html(data)
    term = report.to_terminal(data)
    assert "OpenSSH_9" in term and "skipped: tls" in term


def test_html_report_escapes_content():
    data = report.build("<script>alert(1)</script>")
    assert "<script>alert" not in report.to_html(data)



def test_fingerprint_detects_common_signatures(monkeypatch):
    class Response:
        status = 200
        headers = {"Server": "nginx/1.24", "X-Powered-By": "PHP/8.2"}
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def geturl(self): return "https://example.test/"
        def read(self, size): return b"<html><head><title>Demo</title></head><body>/wp-content/themes/x</body></html>"
    monkeypatch.setattr("moprix.fingerprint._open_response", lambda *a, **k: Response())
    from moprix import fingerprint
    result = fingerprint.analyze("https://example.test")
    names = {x["name"] for x in result["technologies"]}
    assert result["title"] == "Demo"
    assert {"Nginx", "PHP", "WordPress"} <= names


def test_http_assessment_redirect_handlers_do_not_follow(monkeypatch):
    from moprix import headers, fingerprint
    request = urllib.request.Request("https://example.test")
    assert headers._NoRedirect().redirect_request(request, None, 302, "Found", {}, "https://outside.test") is None
    assert fingerprint._NoRedirect().redirect_request(request, None, 302, "Found", {}, "https://outside.test") is None


def test_fingerprint_html_is_bounded():
    from moprix.fingerprint import _TitleParser
    parser = _TitleParser()
    parser.feed("<title>moprix</title>")
    assert "".join(parser.parts) == "moprix"

# ---------- cli helpers ----------

@pytest.mark.parametrize("raw,host", [
    ("example.com", "example.com"),
    ("https://Example.com/path?q=1", "example.com"),
    ("example.com:8080", "example.com"),
    ("http://user@10.0.0.1:8000/", "10.0.0.1"),
    ("[::1]:80", "::1"),
])
def test_normalize_target(raw, host):
    assert normalize_target(raw) == host


def test_normalize_target_invalid():
    with pytest.raises(ValueError):
        normalize_target("   ")


def test_is_ip():
    assert is_ip("10.0.0.1") and is_ip("::1") and not is_ip("example.com")


def _op(*nums, http=()):
    return [{"port": n, "service": "http" if n in http else "x"} for n in nums]


def test_pick_web_url():
    assert pick_web_url("::1", _op(443)) == "https://[::1]"
    assert pick_web_url("h", _op(80, 443)) == "https://h"
    assert pick_web_url("h", _op(80)) == "http://h"
    assert pick_web_url("h", _op(8080)) == "http://h:8080"
    assert pick_web_url("h", _op(22)) is None


def test_pick_web_url_uses_detected_http_on_odd_port():
    assert pick_web_url("h", _op(22, 9000, http=(9000,))) == "http://h:9000"


def test_cli_all_audits_http_on_nonstandard_port(http_server, capsys, monkeypatch):
    monkeypatch.setattr(ports, "HTTP_PROBE_PORTS", ports.HTTP_PROBE_PORTS | {http_server})
    rc = main(["all", "127.0.0.1", "-p", str(http_server), "--json", "-q", ])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["headers"]["url"].endswith(f":{http_server}/") or str(http_server) in data["headers"]["url"]


# ---------- cli end-to-end ----------


def test_bare_target_uses_quick_profile_without_confirmation(capsys):
    rc = main(["127.0.0.1", "-p", "1", "-q"])
    assert rc == 0
    assert "authorized" not in capsys.readouterr().err.lower()


def test_quick_profile_does_not_run_subdomain_enumeration(capsys):
    rc = main(["quick", "127.0.0.1", "-p", "1", "--json", "-q", ])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert "subdomains" not in data

def test_cli_ports_runs_without_permission_flag():
    assert main(["ports", "127.0.0.1", "-p", "1", "-q"]) == 0


def test_cli_rejects_bad_output_extension():
    assert main(["ports", "127.0.0.1", "-q", "-o", "x.txt"]) == 2


def test_cli_ports_json_stdout(tcp_server, capsys):
    rc = main(["ports", "127.0.0.1", "-p", str(tcp_server), "--json", "-q", ])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ports"]["open_ports"][0]["version"] == "OpenSSH_9.6"


def test_cli_writes_report_in_new_dir(tcp_server, tmp_path):
    out = tmp_path / "sub" / "r.json"
    rc = main(["ports", "127.0.0.1", "-p", str(tcp_server), "-q", "--no-color",
               "-o", str(out)])
    assert rc == 0
    assert json.loads(out.read_text())["ports"]["open_ports"][0]["port"] == tcp_server


def test_cli_accepts_url_target(tcp_server):
    assert main(["ports", f"http://127.0.0.1:{tcp_server}/x", "-p", str(tcp_server), "-q",
                 ]) == 0


def test_cli_subdomains_rejects_ip():
    assert main(["subdomains", "127.0.0.1", "-q", ]) == 2


def test_cli_missing_wordlist():
    assert main(["subdomains", "example.test", "-w", "/no/such/file", "-q", ]) == 2


def test_cli_dns_failure_exit_code():
    assert main(["ports", "nonexistent.invalid", "-p", "80", "-q", ]) == 1


def test_cli_all_on_ip_skips_modules(tcp_server, capsys):
    rc = main(["all", "127.0.0.1", "-p", str(tcp_server), "--json", "-q", ])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    skipped = " ".join(data["skipped"])
    assert "subdomains" in skipped and "tls" in skipped and "headers" in skipped


def test_cli_tls_command(tls_server, capsys):
    rc = main(["tls", "127.0.0.1", "--port", str(tls_server), "--json", "-q", ])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["tls"]["self_signed"] is True


def test_cli_completion(capsys):
    for shell in ("bash", "zsh"):
        assert main(["completion", shell]) == 0
        assert capsys.readouterr().out == completions.SCRIPTS[shell]


def test_severity_padding_is_unaffected_by_color():
    ui.setup(True)
    colored = ui.severity("low", 8)
    ui.setup(False)
    plain = ui.severity("low", 8)
    assert plain == "LOW     "
    assert colored.replace("\033[36m", "").replace("\033[0m", "") == plain



def test_pdf_report_contains_pdf_header_and_sections():
    from moprix.pdf_report import render_pdf
    data = report.build(
        "example.test",
        headers={
            "url": "https://example.test", "status": 200, "grade": "B", "score": 80,
            "findings": [{"header": "Content-Security-Policy", "status": "missing", "severity": "high", "detail": "CSP is missing."}],
            "passed": ["X-Content-Type-Options is present and passed the implemented check."],
        },
        ports={"scanned": 30, "open_ports": [{"port": 443, "service": "https", "version": "TLS"}]},
        skipped=["subdomains: not requested"],
    )
    content = render_pdf(data)
    assert content.startswith(b"%PDF-")
    assert len(content) > 1000


def test_cli_writes_pdf_report(tmp_path):
    from moprix.cli import write_output
    data = report.build("example.test", headers={"grade": "A", "score": 100, "findings": [], "passed": ["CSP present"]})
    out = tmp_path / "audit.pdf"
    write_output(data, str(out))
    assert out.read_bytes().startswith(b"%PDF-")


# ---------- web configuration assessment ----------

def test_web_assessment_cookie_attributes_are_checked_without_values():
    from moprix import web_assessment
    class Headers:
        def get_all(self, name, default=None):
            return ["session=secret; Path=/; SameSite=None"] if name == "Set-Cookie" else default
    findings = web_assessment._cookie_findings(Headers(), True)
    assert len(findings) == 1
    assert "HttpOnly" in findings[0]["detail"]
    assert "Secure" in findings[0]["detail"]
    assert "secret" not in str(findings)


def test_csrf_cookie_without_httponly_is_contextualised_as_low_severity():
    from moprix import web_assessment
    class Headers:
        def get_all(self, name, default=None):
            return ["XSRF-TOKEN=token; Path=/; Secure; SameSite=Lax"] if name == "Set-Cookie" else default
    findings = web_assessment._cookie_findings(Headers(), True)
    assert len(findings) == 1
    assert findings[0]["severity"] == "low"
    assert "may be intentional" in findings[0]["detail"]
    assert "=token" not in str(findings)


def test_session_cookie_without_secure_remains_medium_severity():
    from moprix import web_assessment
    class Headers:
        def get_all(self, name, default=None):
            return ["sessionid=secret; Path=/; HttpOnly; SameSite=Lax"] if name == "Set-Cookie" else default
    findings = web_assessment._cookie_findings(Headers(), True)
    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert "Secure" in findings[0]["detail"]
    assert "secret" not in str(findings)


def test_session_cookie_without_httponly_remains_medium_severity():
    from moprix import web_assessment
    class Headers:
        def get_all(self, name, default=None):
            return ["sessionid=secret; Path=/; Secure; SameSite=Lax"] if name == "Set-Cookie" else default
    findings = web_assessment._cookie_findings(Headers(), True)
    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert "HttpOnly" in findings[0]["detail"]
    assert "secret" not in str(findings)


def test_web_assessment_cors_detects_reflected_origin():
    from moprix import web_assessment
    findings, passed = web_assessment._cors_findings({
        "Access-Control-Allow-Origin": web_assessment.TEST_ORIGIN,
        "Access-Control-Allow-Credentials": "true",
    })
    assert findings[0]["severity"] == "high"
    assert "arbitrary origin" in findings[0]["title"].lower()
    assert "moprix's test origin" in findings[0]["detail"].lower()
    assert "unique" not in findings[0]["detail"].lower()
    assert passed == []


def test_web_assessment_methods_flags_trace_only():
    from moprix import web_assessment
    findings, passed, notes = web_assessment._method_findings({"Allow": "GET, POST, TRACE"})
    assert len(findings) == 1 and findings[0]["severity"] == "medium"
    assert "TRACE" in notes[0]
    assert passed == []


def test_web_assessment_rejects_non_http_targets_and_credentials():
    from moprix import web_assessment
    with pytest.raises(ValueError):
        web_assessment._normalise_url("ftp://example.test")
    with pytest.raises(ValueError):
        web_assessment._normalise_url("https://user:pass@example.test")


def test_web_assessment_audit_uses_get_and_options_without_following_redirects(monkeypatch):
    from moprix import web_assessment
    calls = []
    class Headers(dict):
        def get_all(self, name, default=None):
            return default
    def fake_request(url, method="GET", headers=None, **kwargs):
        calls.append((method, headers))
        return {"status": 200 if method == "GET" else 204, "headers": Headers({"Allow": "GET, HEAD"}), "url": url}
    monkeypatch.setattr(web_assessment, "_request", fake_request)
    result = web_assessment.audit("https://example.test")
    assert [call[0] for call in calls] == ["GET", "OPTIONS"]
    assert calls[0][1]["Origin"] == web_assessment.TEST_ORIGIN
    assert result["redirects_followed"] == 0
    assert result["options_status"] == 204


def test_cli_web_command_writes_web_section(monkeypatch, capsys):
    from moprix import cli
    monkeypatch.setattr(cli.web_assessment, "audit", lambda *a, **k: {
        "url": "https://example.test/", "status": 200, "options_status": 204,
        "findings": [], "passed": [], "observations": [], "cookies_checked": 0,
        "redirects_followed": 0,
    })
    assert cli.main(["web", "https://example.test", "--json", "-q"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["web"]["options_status"] == 204


def test_pdf_report_includes_web_assessment_findings():
    from moprix.pdf_report import _collect
    data = report.build("example.test", web={
        "url": "https://example.test/", "status": 200, "options_status": 204,
        "cookies_checked": 1, "redirects_followed": 0, "passed": [],
        "observations": [],
        "findings": [{
            "severity": "medium", "title": "HTTP TRACE method advertised",
            "detail": "TRACE is advertised.", "recommendation": "Disable TRACE.",
            "evidence": "Allow: GET, TRACE",
        }],
    })
    findings, passed, observations = _collect(data)
    assert findings[0]["title"] == "HTTP TRACE method advertised"
    assert any(item[0] == "Web configuration checks" for item in observations)


# ---------- bounded web crawler ----------

def test_crawler_discovers_same_origin_pages_forms_and_parameters(monkeypatch):
    from moprix import crawler
    import urllib.parse
    monkeypatch.setattr(crawler.time, "sleep", lambda *_: None)
    calls = []
    def fake_fetch(opener, url, timeout, max_bytes):
        calls.append(url)
        path = urllib.parse.urlsplit(url).path
        if path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /private\nSitemap: https://site.test/sitemap.xml\n"
            return {"status": 200, "headers": {"Content-Type": "text/plain"}, "body": body, "url": url}
        if path == "/sitemap.xml":
            body = b"<urlset><url><loc>https://site.test/from-map</loc></url></urlset>"
            return {"status": 200, "headers": {"Content-Type": "application/xml"}, "body": body, "url": url}
        if path == "/":
            body = b'<html><head><title>Home</title><meta name="generator" content="TestCMS"></head><body><a href="/next?item=1">Next</a><a href="https://external.test/">Outside</a><a href="/private">Private</a><form action="/submit" method="POST"><input name="email"><input name="password" type="password"></form><script src="/app.js"></script></body></html>'
            return {"status": 200, "headers": {"Content-Type": "text/html"}, "body": body, "url": url}
        if path == "/next":
            return {"status": 200, "headers": {"Content-Type": "text/html"}, "body": b"<html><title>Next</title></html>", "url": url}
        if path == "/app.js":
            return {"status": 200, "headers": {"Content-Type": "application/javascript"}, "body": b"/* app */", "url": url}
        if path == "/from-map":
            return {"status": 200, "headers": {"Content-Type": "text/html"}, "body": b"<html>Map</html>", "url": url}
        return {"status": 404, "headers": {"Content-Type": "text/html"}, "body": b"", "url": url}
    monkeypatch.setattr(crawler, "_fetch", fake_fetch)
    result = crawler.crawl("https://site.test", max_pages=10, max_requests=10, delay=0.5)
    assert result["pages_visited"] >= 3
    assert "https://external.test/" not in calls
    assert "https://site.test/private" not in calls
    assert result["forms_submitted"] == 0
    assert result["forms"][0]["submitted"] is False
    assert result["forms"][0]["fields"] == [{"name": "email", "type": "text"}]
    assert "email" in result["parameter_names"]
    assert "https://site.test/app.js" in result["resources"]
    # Linked assets are recorded, not fetched as crawl pages or counted against page depth.
    assert "https://site.test/app.js" not in calls
    assert result["robots_blocked"] == ["https://site.test/private"]
    assert result["requests_are_sequential"] is True


def test_crawler_observes_but_does_not_follow_redirects(monkeypatch):
    from moprix import crawler
    monkeypatch.setattr(crawler.time, "sleep", lambda *_: None)
    def fake_fetch(opener, url, timeout, max_bytes):
        if url.endswith("/robots.txt"):
            return {"status": 404, "headers": {}, "body": b"", "url": url}
        return {"status": 302, "headers": {"Location": "https://outside.test/login"},
                "location": "https://outside.test/login", "body": b"", "url": url}
    monkeypatch.setattr(crawler, "_fetch", fake_fetch)
    result = crawler.crawl("https://site.test", max_pages=5, max_requests=5, delay=0.5)
    assert result["redirects"][0]["followed"] is False
    assert result["redirects"][0]["same_origin"] is False
    assert result["redirects_followed"] == 0


def test_crawler_max_depth_zero_does_not_visit_sitemap_pages(monkeypatch):
    from moprix import crawler
    monkeypatch.setattr(crawler.time, "sleep", lambda *_: None)
    calls = []
    def fake_fetch(opener, url, timeout, max_bytes):
        calls.append(url)
        if url.endswith("/robots.txt"):
            return {"status": 200, "headers": {}, "body": b"Sitemap: https://site.test/map.xml\n", "url": url}
        if url.endswith("/map.xml"):
            return {"status": 200, "headers": {}, "body": b"<urlset><url><loc>https://site.test/deep</loc></url></urlset>", "url": url}
        return {"status": 200, "headers": {"Content-Type": "text/html"}, "body": b"<html><a href='/child'>child</a></html>", "url": url}
    monkeypatch.setattr(crawler, "_fetch", fake_fetch)
    result = crawler.crawl("https://site.test", max_depth=0, max_pages=10, max_requests=10, delay=0.5)
    assert result["pages_visited"] == 1
    assert "https://site.test/deep" not in calls
    assert "https://site.test/child" not in calls


def test_crawler_enforces_limits_and_rejects_invalid_targets():
    from moprix import crawler
    with pytest.raises(ValueError):
        crawler.crawl("ftp://site.test")
    with pytest.raises(ValueError):
        crawler.crawl("https://site.test", max_requests=0)
    with pytest.raises(ValueError):
        crawler.crawl("https://site.test", delay=0.1)


def test_cli_crawl_command_uses_configured_limits(monkeypatch, capsys):
    from moprix import cli
    seen = {}
    def fake_crawl(url, **kwargs):
        seen.update(kwargs)
        return {"url": url, "limits": kwargs, "pages": [], "pages_visited": 0,
                "forms": [], "parameter_names": [], "resources": [], "redirects": [],
                "robots": {"status": 404}, "robots_blocked": [], "errors": [],
                "potentially_sensitive_paths": [], "requests_made": 1,
                "forms_submitted": 0, "redirects_followed": 0}
    monkeypatch.setattr(cli.crawler, "crawl", fake_crawl)
    assert cli.main(["crawl", "site.test", "--max-pages", "12", "--max-depth", "3",
                     "--max-requests", "20", "--delay", "0.5", "--json", "-q"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["crawl"]["url"] == "https://site.test"
    assert seen["max_pages"] == 12 and seen["max_depth"] == 3
    assert seen["max_requests"] == 20 and seen["delay"] == 0.5


def test_crawler_results_appear_in_all_report_formats():
    data = report.build("site.test", crawl={
        "url": "https://site.test", "limits": {"delay_seconds": 1.0},
        "robots": {"status": 200}, "pages": [{"url": "https://site.test", "status": 200, "title": "Home", "depth": 0}],
        "pages_visited": 1, "forms": [], "parameter_names": [], "resources": [],
        "redirects": [], "robots_blocked": [], "errors": [], "forms_submitted": 0,
        "redirects_followed": 0, "potentially_sensitive_paths": [],
    })
    assert "Web surface discovery" in report.to_markdown(data)
    assert "Web surface discovery" in report.to_html(data)
    assert "Web surface discovery" in report.to_terminal(data)


def test_markdown_and_html_reports_include_executive_summary_and_limitations():
    data = report.build(
        "example.test",
        headers={
            "url": "https://example.test", "status": 200, "grade": "F", "score": 10,
            "findings": [{"header": "Strict-Transport-Security", "status": "missing",
                          "severity": "high", "detail": "HSTS is missing."}],
            "passed": ["A sample header check passed."],
        },
        tls={"host": "example.test", "port": 443, "protocol": "TLSv1.3",
             "cipher": "TLS_AES_256_GCM_SHA384", "trusted": True, "days_left": 60,
             "findings": [{"severity": "medium", "issue": "Weak cipher suite: TEST-CIPHER"}]},
    )
    markdown = report.to_markdown(data)
    html_report = report.to_html(data)
    for output in (markdown, html_report):
        assert "Executive summary" in output
        assert "Successful checks" in output
        assert "Scope, limitations and interpretation" in output
        assert "HSTS" in output
    assert "Recommended action" in markdown
    assert "Recommended actions" in html_report
    assert "Disable weak cipher suites" in markdown
    assert "Disable weak cipher suites" in html_report


def test_report_command_renders_saved_json_without_rescanning(tmp_path, monkeypatch):
    from moprix import cli

    source = tmp_path / "assessment.json"
    output = tmp_path / "assessment.html"
    data = report.build("example.test", headers={
        "url": "https://example.test", "status": 200, "grade": "A", "score": 100,
        "findings": [], "passed": ["Content-Security-Policy present"],
    })
    source.write_text(report.to_json(data), encoding="utf-8")
    monkeypatch.setattr(cli, "run", lambda *args, **kwargs: pytest.fail("report export must not run a scan"))

    assert cli.main(["report", str(source), "-o", str(output), "-q"]) == 0
    rendered = output.read_text(encoding="utf-8")
    assert "example.test" in rendered
    assert "Resumen ejecutivo" in rendered


def test_report_command_rejects_unsupported_output_extension(tmp_path, capsys):
    from moprix import cli

    source = tmp_path / "assessment.json"
    source.write_text(report.to_json(report.build("example.test")), encoding="utf-8")
    assert cli.main(["report", str(source), "-o", str(tmp_path / "assessment.csv"), "-q"]) == 2
    assert "must end in" in capsys.readouterr().err



def test_scan_checks_every_unique_dns_address(monkeypatch):
    from moprix import ports
    monkeypatch.setattr(ports.socket, "getaddrinfo", lambda *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.11", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
    ])
    checked = []
    def fake_scan_port(host, port, timeout, banners):
        checked.append((host, port))
        return {"port": port, "state": "open", "service": "ssh", "version": "", "banner": ""}
    monkeypatch.setattr(ports, "scan_port", fake_scan_port)
    progress = []
    result = ports.scan("multi.example.test", [22, 80], progress=lambda done, total: progress.append((done, total)))
    assert result["addresses"] == ["192.0.2.10", "192.0.2.11"]
    assert result["ip"] == "192.0.2.10"
    assert result["protocol"] == "TCP"
    assert result["udp_scanned"] is False
    assert result["scanned"] == 4
    assert set(checked) == {
        ("192.0.2.10", 22), ("192.0.2.10", 80),
        ("192.0.2.11", 22), ("192.0.2.11", 80),
    }
    assert {item["ip"] for item in result["open_ports"]} == {"192.0.2.10", "192.0.2.11"}
    assert progress[-1] == (4, 4)


def test_reports_include_ip_for_each_open_port():
    from moprix import report
    data = report.build("multi.example.test", ports={
        "ip": "192.0.2.10",
        "addresses": ["192.0.2.10", "192.0.2.11"],
        "protocol": "TCP",
        "udp_scanned": False,
        "scanned": 4,
        "open_ports": [{
            "port": 443, "ip": "192.0.2.11", "service": "https",
            "version": "test-server", "banner": "",
        }],
    })
    terminal = report.to_terminal(data)
    markdown = report.to_markdown(data)
    html_report = report.to_html(data)
    from moprix.pdf_report import _collect
    _, _, observations = _collect(data)
    assert "192.0.2.11" in terminal
    assert "192.0.2.11" in markdown
    assert "192.0.2.11" in html_report
    assert any("192.0.2.11" in detail for _, detail in observations)
    assert any(area == "Resolved addresses" and "192.0.2.10" in detail and "192.0.2.11" in detail
               for area, detail in observations)


def test_report_language_localizes_markdown_and_html():
    data = report.build(
        "example.test",
        headers={
            "url": "https://example.test/",
            "status": 200,
            "grade": "B",
            "score": 80,
            "findings": [{
                "id": "MOP-TEST",
                "severity": "medium",
                "header": "X-Frame-Options",
                "status": "missing",
                "detail": "Header is missing.",
            }],
        },
    )
    markdown = report.to_markdown(data, language="es")
    html_report = report.to_html(data, language="es")
    assert "Resumen ejecutivo" in markdown
    assert "Hallazgos" in markdown
    assert "Acción recomendada" in markdown
    assert "Resumen ejecutivo" in html_report
    assert "Cabeceras de seguridad HTTP" in html_report
    assert "Acciones recomendadas" in html_report
    assert "Executive summary" not in markdown
    assert "Executive summary" not in html_report


def test_report_language_rejects_unknown_language():
    data = report.build("example.test")
    with pytest.raises(ValueError, match="Report language"):
        report.to_markdown(data, language="fr")
    with pytest.raises(ValueError, match="Report language"):
        report.to_html(data, language="fr")


def test_report_command_exports_spanish_by_default(tmp_path):
    from moprix import cli
    source = tmp_path / "assessment.json"
    output = tmp_path / "assessment.md"
    source.write_text(report.to_json(report.build("example.test")), encoding="utf-8")
    assert cli.main(["report", str(source), "-o", str(output), "-q"]) == 0
    content = output.read_text(encoding="utf-8")
    assert "Resumen ejecutivo" in content
    assert "Alcance, limitaciones e interpretación" in content


def test_pdf_report_supports_spanish_language():
    from moprix.pdf_report import render_pdf
    data = report.build("example.test", headers={"grade": "A", "score": 100, "findings": [], "passed": []})
    pdf = render_pdf(data, language="es")
    assert pdf.startswith(b"%PDF")
    with pytest.raises(ValueError, match="Report language"):
        render_pdf(data, language="fr")


def test_report_command_can_export_english(tmp_path):
    from moprix import cli
    source = tmp_path / "assessment.json"
    output = tmp_path / "assessment.md"
    source.write_text(report.to_json(report.build("example.test")), encoding="utf-8")
    assert cli.main(["report", str(source), "-o", str(output), "--language", "en", "-q"]) == 0
    content = output.read_text(encoding="utf-8")
    assert "Executive summary" in content
    assert "Scope, limitations and interpretation" in content


def test_pdf_plain_text_preserves_spanish_accents():
    from moprix.pdf_report import _plain
    assert _plain("Evaluación de seguridad") == "Evaluación de seguridad"


def test_findings_include_plain_language_impact_in_all_report_formats():
    from moprix.pdf_report import _collect, render_pdf

    data = report.build(
        "example.test",
        headers={
            "url": "https://example.test/",
            "status": 200,
            "grade": "C",
            "score": 60,
            "findings": [{
                "id": "MOP-HSTS",
                "severity": "high",
                "header": "Strict-Transport-Security",
                "status": "missing",
                "detail": "HSTS max-age is missing or shorter than 180 days.",
            }],
        },
        web={
            "url": "https://example.test/",
            "status": 200,
            "options_status": 204,
            "findings": [{
                "id": "MOP-CORS",
                "severity": "medium",
                "title": "CORS allows every origin",
                "detail": "The response allows cross-origin reads from any origin.",
                "evidence": "Access-Control-Allow-Origin: *.",
                "recommendation": "Restrict allowed origins when the resource is not intended to be publicly readable.",
            }],
        },
        tls={
            "host": "example.test",
            "port": 443,
            "protocol": "TLSv1.2",
            "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
            "findings": [{
                "id": "MOP-TLS",
                "severity": "medium",
                "issue": "Certificate expires in 10 days.",
            }],
        },
    )
    findings, _, _ = _collect(data)
    assert len(findings) == 3
    assert all(item.get("impact") for item in findings)
    assert "prefer HTTPS" in findings[0]["impact"]
    markdown = report.to_markdown(data, language="en")
    html_report = report.to_html(data, language="es")
    assert markdown.count("What this means") == 3
    assert "Severity labels are prioritisation guidance" in markdown
    assert "Qué significa" in html_report
    assert "prioricen HTTPS" in html_report
    assert "Las etiquetas de gravedad sirven para orientar la prioridad" in html_report
    assert render_pdf(data, language="es").startswith(b"%PDF")



def test_http_user_agent_tracks_current_package_version():
    from moprix import USER_AGENT, __version__, crawler, fingerprint, headers, web_assessment

    expected = f"moprix/{__version__} (+https://github.com/ikergarciaf/moprix)"
    assert USER_AGENT == expected
    assert crawler.USER_AGENT == expected
    assert fingerprint.USER_AGENT == expected
    assert headers.USER_AGENT == expected
    assert web_assessment.USER_AGENT == expected
