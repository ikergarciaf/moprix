from moprix import report


def sample_report():
    return report.build(
        "example.com",
        ports={
            "addresses": ["203.0.113.10"],
            "scanned": 10,
            "open_ports": [],
        },
        headers={
            "url": "https://example.com",
            "status": 200,
            "grade": "F",
            "score": 20,
            "findings": [
                {
                    "id": "MOP-TESTHIGH",
                    "severity": "high",
                    "header": "Content-Security-Policy",
                    "status": "missing",
                    "detail": "Header is absent.",
                },
                {
                    "id": "MOP-TESTINFO",
                    "severity": "info",
                    "header": "Server",
                    "status": "disclosed",
                    "detail": "Server banner is visible.",
                },
            ],
            "passed": ["HTTPS endpoint returned an HTTP response."],
        },
    )


def test_terminal_report_starts_with_prioritised_summary():
    rendered = report.to_terminal(sample_report())

    assert "Assessment summary" in rendered
    assert "Findings: 2" in rendered
    assert "High: 1" in rendered
    assert "Info: 1" in rendered
    assert "MOP-TESTHIGH" in rendered
    assert "MOP-TESTINFO" in rendered
    assert rendered.index("Assessment summary") < rendered.index("Open ports")


def test_html_report_contains_executive_summary_and_priorities():
    rendered = report.to_html(sample_report())

    assert "<h2>Executive summary</h2>" in rendered
    assert "MOP-TESTHIGH" in rendered
    assert "MOP-TESTINFO" in rendered
    assert "successful checks recorded" in rendered



def test_html_report_contains_one_prioritised_executive_summary():
    data = report.build("example.test")
    rendered = report.to_html(data)
    assert rendered.count("<h2>Executive summary</h2>") == 1
    assert "Priority findings" in rendered


def test_pdf_spanish_translation_rebuilds_paragraph_and_table_content():
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, Table
    from moprix.pdf_report import _translate_flowable

    style = getSampleStyleSheet()["BodyText"]
    paragraph = _translate_flowable(Paragraph("Executive summary", style), "es")
    table = Table([[Paragraph("Area", style)]])
    translated_table = _translate_flowable(table, "es")

    assert paragraph.getPlainText() == "Resumen ejecutivo"
    assert translated_table._cellvalues[0][0].getPlainText() == "Área"
