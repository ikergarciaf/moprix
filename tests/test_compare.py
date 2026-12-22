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
    assert result["unavailable_sections"] == ["crawl", "fingerprint", "headers", "ports", "subdomains", "tls", "web"]
    assert result["changes"] == []



def test_comparison_is_rendered_in_all_report_formats():
    from moprix import report
    from moprix.pdf_report import render_pdf

    result = compare_reports(
        snapshot(ports={"open_ports": [{"port": 80, "service": "http"}]}),
        snapshot(ports={"open_ports": [{"port": 80, "service": "http"}, {"port": 443, "service": "https"}]}),
    )
    data = report.build("example.test", comparison=result)
    assert "Scan comparison" in report.to_markdown(data)
    assert "Scan comparison" in report.to_html(data)
    assert "Scan comparison" in report.to_terminal(data)
    assert render_pdf(data).startswith(b"%PDF")


def test_compare_cli_loads_json_and_writes_report(tmp_path, capsys):
    import json
    from moprix import cli

    baseline = snapshot(ports={"open_ports": []})
    current = snapshot(ports={"open_ports": [{"port": 443, "service": "https"}]})
    old_path, new_path = tmp_path / "old.json", tmp_path / "new.json"
    old_path.write_text(json.dumps(baseline), encoding="utf-8")
    new_path.write_text(json.dumps(current), encoding="utf-8")
    output = tmp_path / "diff.json"

    assert cli.main(["compare", str(old_path), str(new_path), "-o", str(output), "--json", "-q"]) == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["comparison"]["counts"]["added"] == 1
    capsys.readouterr()
    assert output.exists()



def test_compare_detects_web_configuration_changes():
    old = snapshot(web={"status": 200, "options_status": 204, "cookies_checked": 1,
                        "findings": [{"title": "CORS wildcard", "detail": "Allows all origins."}]})
    new = snapshot(web={"status": 200, "options_status": 200, "cookies_checked": 2,
                        "findings": [{"title": "CORS wildcard", "detail": "Allows all origins."},
                                     {"title": "TRACE advertised", "detail": "TRACE is enabled."}]})
    result = compare_reports(old, new)
    assert any(x["category"] == "web configuration finding" and x["status"] == "added"
               for x in result["changes"])
    assert any(x["key"] == "options_status" and x["status"] == "changed"
               for x in result["changes"])



def test_compare_ignores_rolling_tls_days_left_but_tracks_certificate_expiry():
    old = snapshot(tls={"protocol": "TLSv1.3", "not_after": "2027-02-06T00:00:00+00:00",
                       "days_left": 46, "trusted": True})
    new = snapshot(tls={"protocol": "TLSv1.3", "not_after": "2027-02-06T00:00:00+00:00",
                       "days_left": 45, "trusted": True})
    result = compare_reports(old, new)
    assert result["changes"] == []

    new["tls"]["not_after"] = "2027-03-06T00:00:00+00:00"
    result = compare_reports(old, new)
    assert any(x["category"] == "TLS" and x["key"] == "not_after" and x["status"] == "changed"
               for x in result["changes"])



def test_compare_warns_when_tcp_scan_scope_changes():
    old = snapshot(ports={
        "requested_ports": [22, 80, 443],
        "timeout_seconds": 1.0,
        "open_ports": [{"port": 80, "service": "http"}],
    })
    new = snapshot(ports={
        "requested_ports": [22, 443, 8080],
        "timeout_seconds": 2.0,
        "open_ports": [{"port": 443, "service": "https"}],
    })

    result = compare_reports(old, new)

    assert any("coverage differs" in warning for warning in result["scope_warnings"])
    assert any("timeout differs" in warning for warning in result["scope_warnings"])
    assert result["counts"]["added"] == 1
    assert result["counts"]["removed"] == 0


def test_compare_warns_when_legacy_reports_do_not_record_scan_scope():
    result = compare_reports(
        snapshot(ports={"open_ports": []}),
        snapshot(ports={"open_ports": [{"port": 443, "service": "https"}]}),
    )

    assert any("metadata is missing" in warning for warning in result["scope_warnings"])


def test_compare_warns_when_crawler_limits_change():
    result = compare_reports(
        snapshot(crawl={"limits": {"max_pages": 10}, "pages": []}),
        snapshot(crawl={"limits": {"max_pages": 30}, "pages": []}),
    )

    assert any("Crawler limits differ" in warning for warning in result["scope_warnings"])


def test_comparison_scope_warnings_appear_in_all_report_formats():
    from moprix import report
    from moprix.pdf_report import render_pdf

    comparison = compare_reports(
        snapshot(ports={"requested_ports": [80], "open_ports": []}),
        snapshot(ports={"requested_ports": [80, 443], "open_ports": []}),
    )
    data = report.build("example.test", comparison=comparison)

    assert "coverage differs" in report.to_markdown(data)
    assert "coverage differs" in report.to_terminal(data)
    assert "coverage differs" in report.to_html(data)
    assert render_pdf(data).startswith(b"%PDF")



def test_compare_uses_only_common_ports_when_scan_scope_differs():
    old = snapshot(ports={
        "requested_ports": [22, 80, 443],
        "open_ports": [
            {"port": 22, "service": "ssh", "version": "OpenSSH 8"},
            {"port": 80, "service": "http"},
        ],
    })
    new = snapshot(ports={
        "requested_ports": [22, 443, 8080],
        "open_ports": [
            {"port": 22, "service": "ssh", "version": "OpenSSH 9"},
            {"port": 443, "service": "https"},
        ],
    })

    result = compare_reports(old, new)

    assert result["counts"] == {"added": 1, "removed": 0, "changed": 1}
    assert {item["key"] for item in result["changes"]} == {"22", "443"}


def test_compare_skips_tcp_inventory_when_scans_have_no_common_ports():
    result = compare_reports(
        snapshot(ports={"requested_ports": [80], "open_ports": [{"port": 80, "service": "http"}]}),
        snapshot(ports={"requested_ports": [443], "open_ports": [{"port": 443, "service": "https"}]}),
    )

    assert result["counts"] == {"added": 0, "removed": 0, "changed": 0}
    assert any("No common TCP ports" in warning for warning in result["scope_warnings"])
