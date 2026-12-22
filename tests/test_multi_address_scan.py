"""Regression tests for multi-address TCP scanning."""
from moprix import ports


def test_scan_checks_every_resolved_address_and_records_ip(monkeypatch):
    records = [
        (2, 1, 6, "", ("192.0.2.10", 0)),
        (2, 1, 6, "", ("192.0.2.11", 0)),
        (2, 1, 6, "", ("192.0.2.10", 0)),
    ]
    calls = []

    monkeypatch.setattr(ports.socket, "getaddrinfo", lambda *args, **kwargs: records)

    def fake_scan_port(address, port, timeout, banners):
        calls.append((address, port))
        if address == "192.0.2.11":
            return {"port": port, "state": "open", "service": "https", "version": "", "banner": ""}
        return None

    monkeypatch.setattr(ports, "scan_port", fake_scan_port)
    progress = []
    result = ports.scan("multi.example.test", ports=[80, 443], threads=4,
                        progress=lambda done, total: progress.append((done, total)))

    assert result["resolved_ips"] == ["192.0.2.10", "192.0.2.11"]
    assert result["ip"] == "192.0.2.10"
    assert result["scanned"] == 2
    assert result["scanned_total"] == 4
    assert result["scan_type"] == "tcp-connect"
    assert result["protocol"] == "TCP"
    assert result["udp_scanned"] is False
    assert set(calls) == {
        ("192.0.2.10", 80), ("192.0.2.10", 443),
        ("192.0.2.11", 80), ("192.0.2.11", 443),
    }
    assert len(result["open_ports"]) == 2
    assert all(item["ip"] == "192.0.2.11" for item in result["open_ports"])
    assert progress[-1] == (4, 4)


def test_scan_reports_dns_failure_without_scanning(monkeypatch):
    def fail(*args, **kwargs):
        raise ports.socket.gaierror("name not known")

    monkeypatch.setattr(ports.socket, "getaddrinfo", fail)
    result = ports.scan("missing.example.test", ports=[80])

    assert result["error"].startswith("DNS resolution failed:")
    assert result["resolved_ips"] == []
    assert result["open_ports"] == []
