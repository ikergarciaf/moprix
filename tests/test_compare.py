"""Tests for report-to-report inventory comparison."""
import pytest

from moprix.compare import compare_reports


def snapshot(**sections):
    data = {"tool": "moprix", "target": "example.test", "generated": "2026-01-01T00:00:00Z"}
    data.update(sections)
    return data


def test_compare_detects_added_removed_and_changed_ports():
    old = snapshot(ports={"open_ports": [
        {"port": 22, "service": "ssh", "version": "OpenSSH 8"},
        {"port": 80, "service": "http", "version": "Apache 2"},
    ]})
    new = snapshot(ports={"open_ports": [
        {"port": 22, "service": "ssh", "version": "OpenSSH 9"},
        {"port": 443, "service": "https", "version": ""},
    ]})
    result = compare_reports(old, new)
    assert result["counts"] == {"added": 1, "removed": 1, "changed": 1}
    assert result["total_changes"] == 3


def test_compare_tracks_web_inventory_and_tls_changes():
    old = snapshot(
        crawl={"pages": [{"url": "https://example.test/", "status": 200}],
               "forms": [], "parameter_names": ["q"], "resources": ["/app.js"]},
        tls={"protocol": "TLSv1.2", "cipher": "OLD", "trusted": True},
    )
    new = snapshot(
        crawl={"pages": [{"url": "https://example.test/", "status": 200},
                         {"url": "https://example.test/admin", "status": 200}],
               "forms": [], "parameter_names": ["q", "page"], "resources": ["/app.js", "/new.js"]},
        tls={"protocol": "TLSv1.3", "cipher": "NEW", "trusted": True},
    )
    result = compare_reports(old, new)
    assert any(x["category"] == "web page" and x["status"] == "added" for x in result["changes"])
    assert any(x["category"] == "parameter" and x["key"] == "page" for x in result["changes"])
    assert any(x["category"] == "TLS" and x["key"] == "protocol" for x in result["changes"])


def test_compare_rejects_different_targets_and_invalid_reports():
    with pytest.raises(ValueError):
        compare_reports(snapshot(ports={}), snapshot(target="other.test", ports={}))
    with pytest.raises(ValueError):
        compare_reports({"tool": "other", "target": "example.test"}, snapshot())


def test_compare_marks_missing_sections_as_unavailable():
    result = compare_reports(snapshot(ports={"open_ports": []}), snapshot())
    assert result["unavailable_sections"] == ["fingerprint", "headers", "ports", "subdomains", "tls", "crawl"]
    assert result["changes"] == []
