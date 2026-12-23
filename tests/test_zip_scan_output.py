"""Regression tests for ZIP output from scan commands."""
from moprix import cli


def test_scan_command_accepts_zip_bundle_output(monkeypatch, tmp_path):
    output = tmp_path / "assessment.zip"
    written = {}

    monkeypatch.setattr(cli, "run", lambda args, host: {"ports": {"open_ports": []}})
    monkeypatch.setattr(cli.report, "build", lambda host, **sections: {"target": host, **sections})
    monkeypatch.setattr(cli.report, "to_terminal", lambda data: "assessment")
    monkeypatch.setattr(
        cli, "write_output",
        lambda data, path, report_mode, language: written.update(
            data=data, path=path, report_mode=report_mode, language=language
        ),
    )

    result = cli.main(["quick", "example.com", "-o", str(output), "-q"])

    assert result == 0
    assert written["path"] == str(output)
    assert written["data"]["target"] == "example.com"
