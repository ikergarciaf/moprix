"""Load and validate reusable JSON assessment profiles."""
from __future__ import annotations

import json
import math
from pathlib import Path


_ALLOWED = {
    "name", "description", "profile", "ports", "timeout", "threads",
    "no_banner", "insecure", "include_subdomains", "wordlist",
    "max_pages", "max_depth", "max_requests", "delay", "crawl_timeout",
}


def _number(value, name: str, *, minimum: float, maximum: float | None = None,
            integer: bool = False) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("Profile setting '{}' must be a number.".format(name))
    if not math.isfinite(value) or value < minimum or (maximum is not None and value > maximum):
        if maximum is None:
            expected = "greater than or equal to {}".format(minimum)
        else:
            expected = "between {} and {}".format(minimum, maximum)
        raise ValueError("Profile setting '{}' must be {}.".format(name, expected))
    if integer and not isinstance(value, int):
        raise ValueError("Profile setting '{}' must be an integer.".format(name))


def load_profile(path: str) -> dict:
    """Load a small JSON profile and reject unknown or unsafe configuration."""
    source = Path(path)
    try:
        if source.stat().st_size > 65536:
            raise ValueError("Profile file must not exceed 64 KiB.")
        raw = source.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError("Unable to read profile file {}: {}".format(source, exc)) from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("{} is not valid JSON: {}".format(source, exc)) from exc

    if not isinstance(data, dict):
        raise ValueError("Profile file must contain a JSON object.")
    unknown = sorted(set(data) - _ALLOWED)
    if unknown:
        raise ValueError("Unknown profile setting(s): {}.".format(", ".join(unknown)))

    for key in ("name", "description", "ports", "wordlist"):
        if key in data and (not isinstance(data[key], str) or not data[key].strip()):
            raise ValueError("Profile setting '{}' must be a non-empty string.".format(key))
    if "profile" in data and data["profile"] not in ("standard", "deep"):
        raise ValueError("Profile setting 'profile' must be 'standard' or 'deep'.")

    for key in ("no_banner", "insecure", "include_subdomains"):
        if key in data and not isinstance(data[key], bool):
            raise ValueError("Profile setting '{}' must be true or false.".format(key))

    if "timeout" in data:
        _number(data["timeout"], "timeout", minimum=0.001)
    if "threads" in data:
        _number(data["threads"], "threads", minimum=1, maximum=500, integer=True)
    if "max_pages" in data:
        _number(data["max_pages"], "max_pages", minimum=1, maximum=500, integer=True)
    if "max_depth" in data:
        _number(data["max_depth"], "max_depth", minimum=0, maximum=10, integer=True)
    if "max_requests" in data:
        _number(data["max_requests"], "max_requests", minimum=1, maximum=1000, integer=True)
    if "delay" in data:
        _number(data["delay"], "delay", minimum=0.5, maximum=60)
    if "crawl_timeout" in data:
        _number(data["crawl_timeout"], "crawl_timeout", minimum=0.001)

    return data


def apply_profile(args, settings: dict, explicit_options: set[str] | None = None) -> None:
    """Apply profile defaults while preserving explicitly supplied CLI options."""
    explicit = explicit_options or set()
    option_map = {
        "profile": {"--profile"},
        "ports": {"-p", "--ports"},
        "timeout": {"-t", "--timeout"},
        "threads": {"--threads"},
        "no_banner": {"--no-banner"},
        "insecure": {"--insecure"},
        "include_subdomains": {"--include-subdomains"},
        "wordlist": {"-w", "--wordlist"},
        "max_pages": {"--max-pages"},
        "max_depth": {"--max-depth"},
        "max_requests": {"--max-requests"},
        "delay": {"--delay"},
        "crawl_timeout": {"--crawl-timeout"},
    }
    for key, value in settings.items():
        if key in option_map and not (option_map[key] & explicit):
            setattr(args, key, value)
    args.profile_name = settings.get("name")
