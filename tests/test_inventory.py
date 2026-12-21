"""Tests for normalised host and service inventory exports."""
import csv
import io
import json
import pytest

from moprix.inventory import build_inventory, to_csv, to_json, to_terminal


def sample_report():
    return {
        "tool": "moprix",
        "target": "https://Example.test/login",
        "generated": "2026-12-21T12:00:00+00:00",
        "ports": {
            "host": "example.test", "ip": "192.0.2.10",
            "open_ports": [
                {"port": 443, "service": "https", "version": "nginx"},
                {"port": 22, "service": "ssh", "version": "OpenSSH"},
            ],
        },
        "subdomains": {"found": [
            {"subdomain": "api.example.test", "ips": ["192.0.2.11", "2001:db8::11"]},
            {"subdomain": "www.example.test", "ips": ["192.0.2.10"]},
        ]},
    }


def test_inventory_normalises_target_subdomains_addresses_and_services():
    result = build_inventory(sample_report())
    assert result["schema_version"] == 1
    assert result["summary"] == {"hosts": 3, "addresses": 3, "services": 2}
    root = next(x for x in result["hosts"] if x["role"] == "target")
    assert root["hostname"] == "example.test"
    assert root["addresses"] == ["192.0.2.10"]
    assert [x["port"] for x in root["services"]] == [22, 443]
    api = next(x for x in result["hosts"] if x["hostname"] == "api.example.test")
    assert api["addresses"] == ["192.0.2.11", "2001:db8::11"]
    assert api["services"] == []


def test_inventory_handles_ip_targets_and_missing_optional_sections():
    result = build_inventory({"tool": "moprix", "target": "2001:db8::1"})
    assert result["hosts"][0]["hostname"] == "2001:db8::1"
    assert result["hosts"][0]["addresses"] == ["2001:db8::1"]
    assert result["summary"] == {"hosts": 1, "addresses": 1, "services": 0}


def test_inventory_rejects_non_moprix_or_invalid_targets():
    with pytest.raises(ValueError):
        build_inventory({"tool": "other", "target": "example.test"})
    with pytest.raises(ValueError):
        build_inventory({"tool": "moprix", "target": ""})


def test_inventory_json_csv_and_terminal_exports_are_readable():
    result = build_inventory(sample_report())
    assert json.loads(to_json(result))["summary"]["services"] == 2
    rows = list(csv.DictReader(io.StringIO(to_csv(result))))
    assert len(rows) == 4
    assert rows[0]["hostname"] == "api.example.test"
    assert "TCP services: 2" in to_terminal(result)


def test_inventory_csv_neutralises_spreadsheet_formula_cells():
    data = {"tool": "moprix", "target": "example.test",
            "ports": {"open_ports": [{"port": 443, "service": "https",
                                       "version": "=HYPERLINK(\"https://evil.test\")"}]}}
    result = build_inventory(data)
    rows = list(csv.DictReader(io.StringIO(to_csv(result))))
    assert rows[0]["version"].startswith("'=")



def test_inventory_cli_exports_csv_and_json(tmp_path, capsys):
    from moprix import cli

    report_path = tmp_path / "assessment.json"
    report_path.write_text(json.dumps(sample_report()), encoding="utf-8")
    csv_path = tmp_path / "assets.csv"
    json_path = tmp_path / "assets.json"

    assert cli.main(["inventory", str(report_path), "-o", str(csv_path), "-q"]) == 0
    assert "hostname,role,addresses,port" in csv_path.read_text(encoding="utf-8")
    assert cli.main(["inventory", str(report_path), "-o", str(json_path), "--json", "-q"]) == 0
    exported = json.loads(json_path.read_text(encoding="utf-8"))
    assert exported["summary"]["services"] == 2
    capsys.readouterr()


def test_inventory_cli_rejects_unsupported_output_extension(tmp_path):
    from moprix import cli

    report_path = tmp_path / "assessment.json"
    report_path.write_text(json.dumps(sample_report()), encoding="utf-8")
    assert cli.main(["inventory", str(report_path), "-o", str(tmp_path / "assets.xlsx"), "-q"]) == 2



def test_inventory_terminal_output_strips_control_sequences():
    data = {"tool": "moprix", "target": "example.test",
            "ports": {"open_ports": [{"port": 443, "service": "https",
                                       "version": "nginx\x1b[31mRED"}]}}
    result = build_inventory(data)
    rendered = to_terminal(result)
    assert "\x1b" not in rendered
    assert "nginx[31mRED" in rendered
