"""Regression tests for malformed URLs discovered by the crawler."""

import pytest

from moprix.crawler import _normalise


@pytest.mark.parametrize(
    "url",
    [
        "https://example.test:99999/",
        "https://example.test:not-a-port/",
        "https://example.test:0/",
        "https://[invalid-ipv6]/",
        "http://example.test:65536/path",
    ],
)
def test_normalise_rejects_malformed_authorities_without_raising(url):
    assert _normalise(url) is None


def test_normalise_preserves_valid_non_default_port_and_ipv6():
    assert _normalise("http://example.test:8080/a") == "http://example.test:8080/a"
    assert _normalise("http://[::1]:8080/a") == "http://[::1]:8080/a"


def test_normalise_rejects_malformed_remote_link_without_aborting_parent_page():
    links = [
        "https://example.test:bad/path",
        "/safe",
        "http://[broken",
    ]
    accepted = [_normalise(link, "https://example.test/") for link in links]
    assert accepted == [None, "https://example.test/safe", None]
