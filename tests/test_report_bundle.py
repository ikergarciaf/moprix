"""Tests for consolidated report bundles."""
import json
import zipfile

from moprix import cli, pdf_report, report


def test_zip_bundle_contains_one_complete_report_per_format(tmp_path, monkeypatch):
    monkeypatch.setattr(pdf_report, "render_pdf", lambda data, mode, language: b"%PDF-test")
    monkeypatch.setattr(report, "to_html", lambda data, language: "<html>full</html>")
    monkeypatch.setattr(report, "to_json", lambda data: '{"target":"example.test"}')
    monkeypatch.setattr(report, "to_markdown", lambda data, language: "# Full report")

    output = tmp_path / "results" / "assessment.zip"
    cli.write_output({"target": "example.test", "version": "0.15.3", "generated": "2026-12-23T12:00:00Z"}, str(output))

    assert output.is_file()
    with zipfile.ZipFile(output) as archive:
        assert set(archive.namelist()) == {
            "informe.pdf", "informe.html", "informe.json", "informe.md",
            "README.txt", "manifest.json",
        }
        assert archive.read("informe.pdf") == b"%PDF-test"
        assert archive.read("informe.html").decode() == "<html>full</html>"
        assert archive.read("informe.md").decode() == "# Full report"
        manifest = json.loads(archive.read("manifest.json"))
        assert manifest["target"] == "example.test"
        assert manifest["language"] == "es"
        assert manifest["pdf_mode"] == "full"
        assert manifest["assessment_version"] == "0.15.3"
        assert manifest["report_renderer_version"] == cli.__version__
        assert manifest["package_created_at"]


def test_report_cli_accepts_zip_output():
    args = cli.build_parser().parse_args(["report", "saved.json", "-o", "bundle.zip"])
    assert args.output == "bundle.zip"


def test_compare_cli_accepts_zip_output():
    args = cli.build_parser().parse_args(["compare", "old.json", "new.json", "-o", "changes.zip"])
    assert args.output == "changes.zip"
