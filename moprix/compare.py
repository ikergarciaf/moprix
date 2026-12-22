"""Compare two saved moprix JSON reports without rescanning a target."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_report(path: str) -> dict:
    """Load and validate a JSON report produced by moprix."""
    source = Path(path)
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError("{} is not valid JSON: {}".format(source, exc)) from exc
    if not isinstance(data, dict) or data.get("tool") != "moprix":
        raise ValueError("{} is not a moprix JSON report.".format(source))
    if not isinstance(data.get("target"), str) or not data["target"].strip():
        raise ValueError("{} does not contain a valid target.".format(source))
    return data


def _stable(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _diff_maps(category: str, before: dict, after: dict, changes: list) -> None:
    for key in sorted(set(before) | set(after), key=str):
        old, new = before.get(key), after.get(key)
        if key not in before:
            changes.append({"category": category, "key": str(key), "status": "added", "before": None, "after": new})
        elif key not in after:
            changes.append({"category": category, "key": str(key), "status": "removed", "before": old, "after": None})
        elif _stable(old) != _stable(new):
            changes.append({"category": category, "key": str(key), "status": "changed", "before": old, "after": new})


def _index(items, key):
    result = {}
    for item in items or []:
        if isinstance(item, dict):
            value = key(item)
            if value is not None:
                result[str(value)] = item
    return result


def compare_reports(baseline: dict, current: dict) -> dict:
    """Return a deterministic inventory diff for two reports of the same target."""
    if baseline.get("tool") != "moprix" or current.get("tool") != "moprix":
        raise ValueError("Both inputs must be moprix JSON reports.")
    old_target, new_target = baseline.get("target"), current.get("target")
    if not isinstance(old_target, str) or not isinstance(new_target, str) or not old_target.strip() or old_target.casefold() != new_target.casefold():
        raise ValueError("Reports must refer to the same target.")
    changes = []
    compared, unavailable = [], []
    scope_warnings = []

    def section(name):
        old, new = baseline.get(name), current.get(name)
        if not isinstance(old, dict) or not isinstance(new, dict):
            unavailable.append(name)
            return None, None
        if old.get("error") or new.get("error"):
            unavailable.append(name + " (module error)")
            return None, None
        compared.append(name)
        return old, new

    old, new = section("ports")
    if old is not None:
        if old.get("ip") != new.get("ip"):
            changes.append({"category": "TCP scan", "key": "resolved address", "status": "changed", "before": old.get("ip"), "after": new.get("ip")})
        old_scope, new_scope = old.get("requested_ports"), new.get("requested_ports")
        comparable_ports = None
        valid_old_scope = isinstance(old_scope, list) and all(
            isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
            for port in old_scope
        )
        valid_new_scope = isinstance(new_scope, list) and all(
            isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
            for port in new_scope
        )
        if valid_old_scope and valid_new_scope:
            old_set, new_set = set(old_scope), set(new_scope)
            if old_set != new_set:
                scope_warnings.append(
                    "TCP port scan coverage differs between the baseline and current report; "
                    "only ports tested in both scans are compared."
                )
                comparable_ports = old_set & new_set
                if not comparable_ports:
                    scope_warnings.append(
                        "No common TCP ports were tested; the TCP port inventory was not compared."
                    )
        else:
            scope_warnings.append(
                "TCP port scope metadata is missing or invalid in one or both reports; "
                "port additions/removals may not be directly comparable."
            )
        if old.get("timeout_seconds") is not None and new.get("timeout_seconds") is not None:
            if old.get("timeout_seconds") != new.get("timeout_seconds"):
                scope_warnings.append(
                    "TCP connection timeout differs between reports; slow or filtered services "
                    "may be classified differently."
                )
        if comparable_ports is None or comparable_ports:
            old_open = old.get("open_ports", [])
            new_open = new.get("open_ports", [])
            if comparable_ports is not None:
                old_open = [item for item in old_open if isinstance(item, dict) and item.get("port") in comparable_ports]
                new_open = [item for item in new_open if isinstance(item, dict) and item.get("port") in comparable_ports]
            _diff_maps("TCP port", _index(old_open, lambda x: x.get("port")),
                       _index(new_open, lambda x: x.get("port")), changes)

    old, new = section("subdomains")
    if old is not None:
        _diff_maps("subdomain", _index(old.get("found"), lambda x: x.get("subdomain")),
                   _index(new.get("found"), lambda x: x.get("subdomain")), changes)
        if old.get("wildcard_dns") != new.get("wildcard_dns"):
            changes.append({"category": "DNS discovery", "key": "wildcard DNS", "status": "changed", "before": old.get("wildcard_dns"), "after": new.get("wildcard_dns")})

    old, new = section("crawl")
    if old is not None:
        _diff_maps("web page", _index(old.get("pages"), lambda x: x.get("url")),
                   _index(new.get("pages"), lambda x: x.get("url")), changes)
        if old.get("limits") != new.get("limits"):
            changes.append({"category": "web crawl", "key": "crawl limits", "status": "changed", "before": old.get("limits"), "after": new.get("limits")})
            scope_warnings.append(
                "Crawler limits differ between reports; page and resource differences may reflect coverage changes."
            )
        _diff_maps("form", _index(old.get("forms"), lambda x: "|".join(
            str(x.get(k, "")) for k in ("page", "method", "action"))), _index(new.get("forms"), lambda x: "|".join(
            str(x.get(k, "")) for k in ("page", "method", "action"))), changes)
        for field, category in (("parameter_names", "parameter"), ("resources", "resource")):
            _diff_maps(category, {str(x): x for x in (old.get(field) or [])},
                       {str(x): x for x in (new.get(field) or [])}, changes)

    old, new = section("headers")
    if old is not None:
        _diff_maps("HTTP header finding", _index(old.get("findings"), lambda x: x.get("header")),
                   _index(new.get("findings"), lambda x: x.get("header")), changes)
        for field in ("grade", "score", "status"):
            if old.get(field) != new.get(field):
                changes.append({"category": "HTTP header assessment", "key": field,
                                "status": "changed", "before": old.get(field), "after": new.get(field)})

    old, new = section("web")
    if old is not None:
        _diff_maps("web configuration finding",
                   _index(old.get("findings"), lambda x: "|".join((str(x.get("title", "")), str(x.get("detail", ""))))),
                   _index(new.get("findings"), lambda x: "|".join((str(x.get("title", "")), str(x.get("detail", ""))))), changes)
        for field in ("status", "options_status", "cookies_checked"):
            if old.get(field) != new.get(field):
                changes.append({"category": "web configuration", "key": field, "status": "changed",
                                "before": old.get(field), "after": new.get(field)})

    old, new = section("fingerprint")
    if old is not None:
        _diff_maps("technology", _index(old.get("technologies"), lambda x: x.get("name")),
                   _index(new.get("technologies"), lambda x: x.get("name")), changes)

    old, new = section("tls")
    if old is not None:
        fields = ("protocol", "cipher", "subject", "issuer", "not_after", "trusted")
        for field in fields:
            if old.get(field) != new.get(field):
                changes.append({"category": "TLS", "key": field, "status": "changed",
                                "before": old.get(field), "after": new.get(field)})

    counts = {status: sum(1 for item in changes if item["status"] == status)
              for status in ("added", "removed", "changed")}
    return {
        "target": new_target,
        "baseline_generated": baseline.get("generated"),
        "current_generated": current.get("generated"),
        "compared_sections": sorted(compared),
        "unavailable_sections": sorted(set(unavailable)),
        "scope_warnings": list(dict.fromkeys(scope_warnings)),
        "changes": changes,
        "counts": counts,
        "total_changes": len(changes),
        "interpretation": "A difference is an observed inventory change, not automatically a vulnerability. Missing modules and scan-scope differences can affect the comparison.",
    }
