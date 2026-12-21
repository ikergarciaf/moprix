"""Normalise saved moprix reports into a portable host and service inventory."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
from urllib.parse import urlsplit


def _hostname(value: str) -> str:
    raw = value.strip()
    try:
        return str(ipaddress.ip_address(raw.strip("[]")))
    except ValueError:
        pass
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    host = parsed.hostname
    if not host:
        raise ValueError("Report target does not contain a valid hostname or IP address.")
    return host.rstrip(".").lower()


def _csv_safe(value) -> str:
    text = "" if value is None else str(value)
    if text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def build_inventory(data: dict) -> dict:
    """Build a deterministic asset inventory from one saved moprix report."""
    if not isinstance(data, dict) or data.get("tool") != "moprix":
        raise ValueError("Input must be a moprix JSON report.")
    target = data.get("target")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Report does not contain a valid target.")

    root = _hostname(target)
    ports = data.get("ports") if isinstance(data.get("ports"), dict) else {}
    addresses = []
    resolved = ports.get("ip")
    if isinstance(resolved, str) and resolved:
        try:
            addresses.append(str(ipaddress.ip_address(resolved)))
        except ValueError:
            pass
    try:
        addresses.append(str(ipaddress.ip_address(root)))
    except ValueError:
        pass

    hosts = {
        root: {
            "hostname": root,
            "role": "target",
            "addresses": sorted(set(addresses)),
            "services": [],
            "sources": ["target"] + (["ports"] if ports else []),
        }
    }

    subdomains = data.get("subdomains") if isinstance(data.get("subdomains"), dict) else {}
    for item in subdomains.get("found", []):
        if not isinstance(item, dict):
            continue
        name = item.get("subdomain")
        if not isinstance(name, str) or not name.strip():
            continue
        name = name.rstrip(".").lower()
        resolved_ips = []
        for address in item.get("ips") or []:
            try:
                resolved_ips.append(str(ipaddress.ip_address(address)))
            except (ValueError, TypeError):
                continue
        existing = hosts.get(name)
        if existing:
            existing["addresses"] = sorted(set(existing["addresses"]) | set(resolved_ips))
            if "subdomains" not in existing["sources"]:
                existing["sources"].append("subdomains")
        else:
            hosts[name] = {
                "hostname": name,
                "role": "subdomain",
                "addresses": sorted(set(resolved_ips)),
                "services": [],
                "sources": ["subdomains"],
            }

    for item in ports.get("open_ports", []) or []:
        if not isinstance(item, dict):
            continue
        number = item.get("port")
        if not isinstance(number, int) or not 1 <= number <= 65535:
            continue
        hosts[root]["services"].append({
            "port": number,
            "transport": "tcp",
            "service": str(item.get("service") or "unknown"),
            "version": str(item.get("version") or ""),
        })
    for host in hosts.values():
        host["services"].sort(key=lambda service: service["port"])

    address_hosts = {}
    for host in hosts.values():
        for address in host["addresses"]:
            address_hosts.setdefault(address, []).append(host["hostname"])
    address_records = [
        {"address": address, "hosts": sorted(names)}
        for address, names in sorted(address_hosts.items())
    ]
    host_records = [hosts[name] for name in sorted(hosts)]
    service_count = sum(len(host["services"]) for host in host_records)
    return {
        "schema_version": 1,
        "tool": "moprix",
        "target": target,
        "generated": data.get("generated"),
        "summary": {
            "hosts": len(host_records),
            "addresses": len(address_records),
            "services": service_count,
        },
        "hosts": host_records,
        "addresses": address_records,
    }


def to_json(inventory: dict) -> str:
    return json.dumps(inventory, indent=2, ensure_ascii=False)


def to_csv(inventory: dict) -> str:
    """Flatten hosts and TCP services; neutralise spreadsheet formula cells."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(["hostname", "role", "addresses", "port", "transport", "service", "version"])
    for host in inventory.get("hosts", []):
        services = host.get("services") or [{}]
        for service in services:
            writer.writerow([
                _csv_safe(host.get("hostname")),
                _csv_safe(host.get("role")),
                _csv_safe(";".join(host.get("addresses", []))),
                _csv_safe(service.get("port")),
                _csv_safe(service.get("transport")),
                _csv_safe(service.get("service")),
                _csv_safe(service.get("version")),
            ])
    return buffer.getvalue()


def _terminal_safe(value) -> str:
    text = "" if value is None else str(value)
    return "".join(char for char in text if char.isprintable() or char == "\t")


def to_terminal(inventory: dict) -> str:
    summary = inventory.get("summary", {})
    lines = [
        "moprix asset inventory: {}".format(_terminal_safe(inventory.get("target", ""))),
        "Hosts: {} | Addresses: {} | TCP services: {}".format(
            summary.get("hosts", 0), summary.get("addresses", 0), summary.get("services", 0)),
    ]
    for host in inventory.get("hosts", []):
        lines.append("{} [{}]".format(_terminal_safe(host.get("hostname")), _terminal_safe(host.get("role"))))
        lines.append("  Addresses: {}".format(", ".join(_terminal_safe(x) for x in host.get("addresses", [])) or "not resolved"))
        for service in host.get("services", []):
            lines.append("  TCP/{} {} {}".format(
                service.get("port"), _terminal_safe(service.get("service")), _terminal_safe(service.get("version", ""))).rstrip())
    return "\n".join(lines)
