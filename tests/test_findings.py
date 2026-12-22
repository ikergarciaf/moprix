"""Stable finding identifier tests."""
from moprix import report


def test_finding_ids_are_stable_and_input_sections_are_not_mutated():
    original = {
        "url": "https://example.test", "status": 200, "grade": "D", "score": 40,
        "findings": [
            {"header": "Content-Security-Policy", "status": "missing",
             "severity": "high", "detail": "CSP is absent."}
        ]
    }
    first = report.build("example.test", headers=original)
    second = report.build("example.test", headers=original)

    first_id = first["headers"]["findings"][0]["id"]
    assert first_id.startswith("MOP-")
    assert first_id == second["headers"]["findings"][0]["id"]
    assert "id" not in original["findings"][0]
    assert first_id in report.to_markdown(first)
    assert first_id in report.to_html(first)
    assert first_id in report.to_terminal(first)


def test_tls_expiry_finding_id_does_not_change_with_countdown():
    first = report.build("example.test", tls={"findings": [
        {"severity": "medium", "issue": "Certificate expires in 14 days."}
    ]})
    later = report.build("example.test", tls={"findings": [
        {"severity": "medium", "issue": "Certificate expires in 3 days."}
    ]})
    assert first["tls"]["findings"][0]["id"] == later["tls"]["findings"][0]["id"]



def test_pdf_finding_collection_preserves_stable_ids():
    from moprix.pdf_report import _collect

    data = report.build("example.test", headers={
        "url": "https://example.test", "status": 200, "score": 50, "grade": "D",
        "findings": [{"header": "Content-Security-Policy", "status": "missing",
                      "severity": "high", "detail": "CSP is missing."}],
    })
    findings, _, _ = _collect(data)
    assert findings[0]["id"] == data["headers"]["findings"][0]["id"]
    assert findings[0]["confidence"] == "high"
    assert findings[0]["validation_status"] == "requires_manual_validation"



def test_pdf_supports_executive_technical_and_full_modes():
    import pytest
    from moprix.pdf_report import render_pdf

    data = report.build("example.test", headers={
        "url": "https://example.test", "status": 200, "score": 40, "grade": "D",
        "findings": [{"header": "Content-Security-Policy", "status": "missing",
                      "severity": "high", "detail": "CSP is missing."}],
    })
    executive = render_pdf(data, mode="executive")
    technical = render_pdf(data, mode="technical")
    full = render_pdf(data, mode="full")
    assert executive.startswith(b"%PDF")
    assert technical.startswith(b"%PDF")
    assert full.startswith(b"%PDF")
    assert len({executive, technical, full}) == 3
    with pytest.raises(ValueError):
        render_pdf(data, mode="unknown")



def test_cli_exposes_pdf_report_modes_and_passes_mode_to_renderer(tmp_path, monkeypatch):
    from moprix import cli, pdf_report

    args = cli.build_parser().parse_args(["all", "example.test", "--report-mode", "executive"])
    assert args.report_mode == "executive"

    seen = {}
    monkeypatch.setattr(pdf_report, "render_pdf", lambda data, mode="full", language="es": (
        seen.update({"mode": mode}) or b"%PDF-test"))
    output = tmp_path / "executive.pdf"
    cli.write_output({"tool": "moprix"}, str(output), report_mode="technical")
    assert seen["mode"] == "technical"
    assert output.read_bytes() == b"%PDF-test"



def test_findings_include_evidence_confidence_and_manual_validation():
    original = {
        "findings": [{"header": "Content-Security-Policy", "status": "missing",
                      "severity": "high", "detail": "CSP is absent."}]
    }
    data = report.build("example.test", headers=original, web={
        "findings": [
            {"title": "Cookie missing security attributes", "severity": "medium",
             "detail": "Cookie is missing Secure."},
            {"title": "CORS reflects an arbitrary origin", "severity": "medium",
             "detail": "The test origin was accepted."},
        ]
    }, tls={"findings": [{"issue": "Certificate expires soon", "severity": "medium"}]})

    assert data["headers"]["findings"][0]["confidence"] == "high"
    assert data["web"]["findings"][0]["confidence"] == "high"
    assert data["web"]["findings"][1]["confidence"] == "medium"
    assert data["tls"]["findings"][0]["confidence"] == "high"
    for section in ("headers", "web", "tls"):
        for finding in data[section]["findings"]:
            assert finding["validation_status"] == "requires_manual_validation"
    assert "confidence" not in original["findings"][0]


def test_finding_confidence_and_validation_are_visible_in_reports():
    data = report.build("example.test", headers={
        "url": "https://example.test", "status": 200, "grade": "D", "score": 40,
        "findings": [{"header": "Content-Security-Policy", "status": "missing",
                      "severity": "high", "detail": "CSP is absent."}],
    })

    markdown = report.to_markdown(data)
    html = report.to_html(data)
    terminal = report.to_terminal(data)

    assert "Evidence confidence: HIGH" in markdown
    assert "Requires manual validation" in markdown
    assert "Evidence confidence" in html
    assert "[HIGH confidence]" in terminal



def test_wildcard_cors_evidence_is_high_confidence_but_reflection_is_medium():
    wildcard = report.build("example.test", web={"findings": [{
        "title": "CORS allows every origin",
        "detail": "Access-Control-Allow-Origin: *",
        "severity": "medium",
    }]})
    reflected = report.build("example.test", web={"findings": [{
        "title": "CORS reflects an arbitrary origin",
        "detail": "The supplied test Origin was reflected.",
        "severity": "medium",
    }]})

    assert wildcard["web"]["findings"][0]["confidence"] == "high"
    assert reflected["web"]["findings"][0]["confidence"] == "medium"
