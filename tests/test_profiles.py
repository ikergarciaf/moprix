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



def test_custom_profile_file_loads_and_applies_settings(tmp_path):
    import json
    from moprix import profiles

    source = tmp_path / "external-web.json"
    source.write_text(json.dumps({
        "name": "External web review",
        "profile": "deep",
        "ports": "80,443,8080",
        "timeout": 2.5,
        "threads": 24,
        "max_pages": 45,
        "max_depth": 3,
        "max_requests": 75,
        "delay": 1.5,
        "crawl_timeout": 8.0,
        "include_subdomains": True,
    }), encoding="utf-8")

    settings = profiles.load_profile(str(source))
    args = cli.build_parser().parse_args(["all", "example.test"])

    profiles.apply_profile(args, settings)

    assert args.profile == "deep"
    assert args.ports == "80,443,8080"
    assert args.timeout == 2.5
    assert args.threads == 24
    assert args.max_pages == 45
    assert args.max_depth == 3
    assert args.max_requests == 75
    assert args.delay == 1.5
    assert args.crawl_timeout == 8.0
    assert args.include_subdomains is True
    assert args.profile_name == "External web review"


def test_explicit_cli_options_override_custom_profile(tmp_path):
    import json
    from moprix import profiles

    source = tmp_path / "profile.json"
    source.write_text(json.dumps({
        "profile": "deep",
        "ports": "80,443",
        "timeout": 2.0,
        "max_pages": 60,
    }), encoding="utf-8")

    settings = profiles.load_profile(str(source))
    args = cli.build_parser().parse_args([
        "all", "example.test", "--profile", "standard", "--ports", "22", "--timeout", "3",
    ])

    profiles.apply_profile(
        args, settings,
        explicit_options={"--profile", "--ports", "--timeout"},
    )

    assert args.profile == "standard"
    assert args.ports == "22"
    assert args.timeout == 3.0
    assert args.max_pages == 60


def test_custom_profile_rejects_unknown_keys_and_invalid_values(tmp_path):
    import json
    import pytest
    from moprix import profiles

    source = tmp_path / "invalid.json"
    source.write_text(json.dumps({"profile": "fast"}), encoding="utf-8")
    with pytest.raises(ValueError, match="profile"):
        profiles.load_profile(str(source))

    source.write_text(json.dumps({"unexpected": True}), encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown profile setting"):
        profiles.load_profile(str(source))

    source.write_text(json.dumps({"timeout": float("nan")}), encoding="utf-8")
    with pytest.raises(ValueError, match="timeout"):
        profiles.load_profile(str(source))


def test_custom_profile_file_is_loaded_by_all_command(tmp_path, monkeypatch, capsys):
    import json

    source = tmp_path / "profile.json"
    source.write_text(json.dumps({"profile": "deep", "ports": "80,443"}), encoding="utf-8")
    seen = {}

    def fake_run(args, host):
        seen["profile"] = args.profile
        seen["ports"] = args.ports
        return {}

    monkeypatch.setattr(cli, "run", fake_run)
    monkeypatch.setattr(cli.report, "build", lambda host, **sections: {})
    monkeypatch.setattr(cli.report, "to_terminal", lambda data: "report")

    result = cli.main(["all", "example.test", "--profile-file", str(source), "-q"])

    assert result == 0
    assert seen == {"profile": "deep", "ports": "80,443"}
    capsys.readouterr()



def test_run_uses_custom_profile_settings(monkeypatch):
    from moprix import profiles

    calls = {}
    monkeypatch.setattr(cli.ports, "scan", lambda host, selected, **kwargs: (
        calls.update({"ports": selected, **kwargs}) or {
            "host": host, "ip": "192.0.2.1", "scanned": len(selected),
            "open_ports": [{"port": 80, "service": "http"}],
        }))
    monkeypatch.setattr(cli.headers, "audit", lambda *a, **k: (
        calls.update({"headers_verify_tls": k.get("verify_tls")}) or {
            "url": "http://example.test", "grade": "A", "score": 100, "findings": [],
        }))
    monkeypatch.setattr(cli.fingerprint, "analyze", lambda *a, **k: {"technologies": []})
    monkeypatch.setattr(cli.web_assessment, "audit", lambda *a, **k: (
        calls.update({"web_verify_tls": k.get("verify_tls")}) or {"url": "http://example.test", "findings": []}))
    monkeypatch.setattr(cli.crawler, "crawl", lambda url, **kwargs: (
        calls.update({"crawl": kwargs}) or {
            "url": url, "pages": [], "pages_visited": 0, "forms": [],
            "parameter_names": [], "resources": [], "robots": {"status": 404},
            "robots_blocked": [], "redirects": [], "errors": [],
            "forms_submitted": 0, "redirects_followed": 0,
        }))

    args = cli.build_parser().parse_args(["all", "example.test", "-q"])
    settings = {
        "profile": "deep", "ports": "80,443", "timeout": 2.5,
        "threads": 24, "no_banner": True, "insecure": True,
        "max_pages": 45, "max_depth": 3, "max_requests": 75,
        "delay": 1.5, "crawl_timeout": 8.0,
    }
    profiles.apply_profile(args, settings)
    sections = cli.run(args, "example.test")

    assert calls["ports"] == [80, 443]
    assert calls["timeout"] == 2.5
    assert calls["threads"] == 24
    assert calls["banners"] is False
    assert calls["headers_verify_tls"] is False
    assert calls["web_verify_tls"] is False
    assert calls["crawl"]["max_pages"] == 45
    assert calls["crawl"]["max_depth"] == 3
    assert calls["crawl"]["max_requests"] == 75
    assert calls["crawl"]["delay"] == 1.5
    assert calls["crawl"]["timeout"] == 8.0
    assert calls["crawl"]["verify_tls"] is False
    assert "crawl" in sections


def test_custom_profile_rejects_malformed_and_oversized_files(tmp_path):
    import pytest
    from moprix import profiles

    source = tmp_path / "bad.json"
    source.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError, match="valid JSON"):
        profiles.load_profile(str(source))

    source.write_text(" " * 65537, encoding="utf-8")
    with pytest.raises(ValueError, match="64 KiB"):
        profiles.load_profile(str(source))
