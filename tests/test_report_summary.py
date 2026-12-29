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



def test_markdown_report_handles_web_only_findings():
    data = report.build(
        "example.test",
        web={
            "url": "https://example.test/",
            "status": 200,
            "options_status": 200,
            "cookies_checked": 1,
            "findings": [{
                "severity": "medium",
                "title": "Cookie missing security attributes",
                "detail": "Session cookie is missing Secure.",
                "recommendation": "Set Secure.",
            }],
            "passed": [],
            "observations": [],
        },
    )

    rendered = report.to_markdown(data)

    assert "Cookie missing security attributes" in rendered
    assert "What this means:" in rendered


def test_spanish_report_translation_preserves_words_identifiers_and_html_css():
    from moprix.localization import translate_report_text

    source = (
        "INFORME DE EVALUACIÓN\\n"
        "informational info-leak followed overflow-wrap overflow-x Allow\\n"
        "<style>code{overflow-wrap:anywhere} table{overflow-x:auto}</style>"
    )
    rendered = translate_report_text(source, "es")

    assert "INFORME DE EVALUACIÓN" in rendered
    assert "informational" in rendered
    assert "info-leak" in rendered
    assert "followed" in rendered
    assert "overflow-wrap" in rendered
    assert "overflow-x" in rendered
    assert "Allow" in rendered


def test_spanish_markdown_translates_port_observations_without_corrupting_terms():
    from moprix.localization import translate_report_text

    source = (
        "Open port 22; 4 open out of 1024 TCP connection attempts across "
        "1 resolved address(es). UDP was not scanned.\\n"
        "Referrer-Policy missing: Limits referrer information leaked to other sites."
    )
    rendered = translate_report_text(source, "es")

    assert "Puerto abierto 22" in rendered
    assert "4 puertos abiertos de 1024 intentos de conexión TCP" in rendered
    assert "No se realizó análisis UDP." in rendered
    assert "información" in rendered
    assert "informativarmación" not in rendered

 
def test_spanish_html_translates_dynamic_finding_content_and_versions():
    data = report.build(
        "example.test",
        headers={
            "url": "https://example.test", "status": 200, "grade": "F", "score": 20,
            "findings": [{
                "severity": "medium", "header": "X-Content-Type-Options",
                "status": "missing",
                "detail": "Stops MIME sniffing (should be 'nosniff').",
            }],
        },
        web={
            "url": "https://example.test/", "status": 200, "options_status": 200,
            "cookies_checked": 1,
            "findings": [{
                "severity": "medium", "title": "Cookie missing security attributes",
                "detail": "Cookie 'session' does not include: Secure.",
                "recommendation": "Set Secure on HTTPS cookies. Use HttpOnly for session/authentication cookies that do not need JavaScript access; assess CSRF-token cookies against the framework's documented design. Set an appropriate SameSite value (Lax or Strict where compatible).",
            }],
        },
    )

    rendered = report.to_html(data, language="es")

    assert '<html lang="es">' in rendered
    assert "Evita la interpretación incorrecta del tipo MIME" in rendered
    assert "Algunos navegadores podrían intentar deducir" in rendered
    assert "Configure Secure en las cookies transmitidas por HTTPS" in rendered
    assert "Stops MIME sniffing" not in rendered
    assert "Set Secure on HTTPS cookies" not in rendered
    assert "Versión de los datos del análisis" in rendered
    assert "Versión del generador del informe" in rendered


def test_spanish_markdown_translates_disclaimer_inside_emphasis():
    rendered = report.to_markdown(sample_report(), language="es")
    assert "Reconocimiento basado únicamente en información observable desde el exterior" in rendered
    assert "Externally observable reconnaissance only" not in rendered



def test_spanish_reports_translate_remaining_labels_and_compound_summaries():
    from moprix.localization import translate_report_text

    source = (
        "9 findings (0 informational/other) and 4 successful checks recorded.\\n"
        "Grade F (score 7/100) for https://example.test\\n"
        "2 cookies inspected; GET status 200; OPTIONS status 200; redirects followed: 0.\\n"
        "Forms (not submitted) · Field names · Redirects (not followed) · Linked resources · Depth\\n"
        "No findings based on collected data. · Server (info-leak)"
    )
    rendered = translate_report_text(source, "es")

    assert "9 hallazgos (0 informativo/otros) y 4 comprobaciones correctas registradas." in rendered
    assert "Calificación F (puntuación 7/100) para https://example.test" in rendered
    assert "Cookies inspeccionadas: 2; estado GET: 200; estado OPTIONS: 200; redirecciones seguidas: 0." in rendered
    assert "Formularios (no enviados)" in rendered
    assert "Nombres de campos" in rendered
    assert "Redirecciones (no seguidas)" in rendered
    assert "Recursos enlazados" in rendered
    assert "Profundidad" in rendered
    assert "No se registraron hallazgos según los datos recopilados." in rendered
    assert "Exposición de información del servidor" in rendered
