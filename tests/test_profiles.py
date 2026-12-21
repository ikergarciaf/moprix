"""Tests for named assessment profiles."""
from moprix import cli


def test_all_command_defaults_to_standard_profile():
    args = cli.build_parser().parse_args(["all", "example.test"])
    assert args.profile == "standard"
    assert args.max_pages == 30
    assert args.delay == 1.0


def test_deep_profile_expands_ports_and_runs_bounded_crawler(monkeypatch):
    calls = {}
    monkeypatch.setattr(cli.ports, "scan", lambda host, selected, **kwargs: (
        calls.update({"ports": selected}) or {
            "host": host, "ip": "192.0.2.1", "scanned": len(selected),
            "open_ports": [{"port": 80, "service": "http"}],
        }))
    monkeypatch.setattr(cli.headers, "audit", lambda *a, **k: {"url": "http://example.test", "findings": []})
    monkeypatch.setattr(cli.fingerprint, "analyze", lambda *a, **k: {"technologies": []})
    monkeypatch.setattr(cli.web_assessment, "audit", lambda *a, **k: {"url": "http://example.test", "findings": []})
    monkeypatch.setattr(cli.crawler, "crawl", lambda url, **kwargs: (
        calls.update({"crawl_url": url, "crawl": kwargs}) or {
            "url": url, "pages": [], "pages_visited": 0, "forms": [],
            "parameter_names": [], "resources": [], "robots": {"status": 404},
            "robots_blocked": [], "redirects": [], "errors": [],
            "forms_submitted": 0, "redirects_followed": 0,
        }))
    args = cli.build_parser().parse_args(["all", "example.test", "--profile", "deep", "-q"])
    sections = cli.run(args, "example.test")

    assert len(calls["ports"]) >= 1024
    assert 80 in calls["ports"] and 443 in calls["ports"]
    assert calls["crawl_url"] == "http://example.test"
    assert calls["crawl"]["max_pages"] == 30
    assert calls["crawl"]["timeout"] == 5.0
    assert "crawl" in sections


def test_deep_profile_respects_explicit_port_override(monkeypatch):
    seen = {}
    monkeypatch.setattr(cli.ports, "scan", lambda host, selected, **kwargs: (
        seen.update({"ports": selected}) or {"open_ports": [], "scanned": len(selected)}))
    monkeypatch.setattr(cli.headers, "audit", lambda *a, **k: {})
    monkeypatch.setattr(cli.fingerprint, "analyze", lambda *a, **k: {})
    args = cli.build_parser().parse_args(["all", "example.test", "--profile", "deep", "-p", "80,443", "-q"])
    cli.run(args, "example.test")
    assert seen["ports"] == [80, 443]
