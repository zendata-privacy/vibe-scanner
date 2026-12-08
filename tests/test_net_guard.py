"""Code review P2-46: the scanner fetches only public internet addresses."""
import socket

import pytest
import requests

from utils import net_guard
from utils.net_guard import BlockedURL, check_url, clean_domain, safe_request


def _resolve_to(monkeypatch, mapping):
    def fake(host, port, *a, **kw):
        if host not in mapping:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in mapping[host]]
    monkeypatch.setattr(net_guard.socket, "getaddrinfo", fake)


@pytest.mark.parametrize("raw,expected", [
    ("acme.com", "acme.com"),
    ("WWW.Acme.com.", "www.acme.com"),
    ("https://acme.com/careers?x=1", "acme.com"),
    ("http://shop.acme.co.uk", "shop.acme.co.uk"),
])
def test_clean_domain_accepts_public_names(raw, expected):
    assert clean_domain(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "localhost", "intranet", "10.0.0.5", "http://169.254.169.254/latest", "[::1]",
    "acme.com:8443", "https://user:pw@acme.com", "ftp://acme.com", "acme.123",
    "dashboard.zendata.dev", "safebound.ai", "ip-10-0-0-1.ec2.internal",
    "bucket.s3.amazonaws.com", "-bad-.com", "a" * 300 + ".com",
])
def test_clean_domain_refuses_everything_else(raw):
    with pytest.raises(BlockedURL):
        clean_domain(raw)


def test_check_url_refuses_names_that_resolve_inside(monkeypatch):
    _resolve_to(monkeypatch, {"evil.example": ["10.1.2.3"], "meta.example": ["169.254.169.254"],
                              "mixed.example": ["93.184.216.34", "127.0.0.1"], "ok.example": ["93.184.216.34"]})
    for host in ("evil.example", "meta.example", "mixed.example", "missing.example"):
        with pytest.raises(BlockedURL):
            check_url(f"https://{host}/")
    assert check_url("https://ok.example/a") == "https://ok.example/a"


def test_check_url_refuses_ports_ip_literals_and_credentials(monkeypatch):
    _resolve_to(monkeypatch, {"ok.example": ["93.184.216.34"]})
    for url in ("https://ok.example:8080/", "http://93.184.216.34/", "https://u:p@ok.example/", "file:///etc/passwd"):
        with pytest.raises(BlockedURL):
            check_url(url)


class _Resp:
    def __init__(self, status, location=None):
        self.status_code = status
        self.headers = {"Location": location} if location else {}
        self.is_redirect = location is not None


def test_redirect_to_an_internal_address_is_refused(monkeypatch):
    _resolve_to(monkeypatch, {"app.example": ["93.184.216.34"], "internal.example": ["192.168.1.10"]})
    calls = []
    def fake_request(method, url, **kw):
        calls.append(url)
        assert kw["allow_redirects"] is False
        return _Resp(302, "http://internal.example/admin")
    monkeypatch.setattr(requests, "request", fake_request)
    with pytest.raises(BlockedURL):
        safe_request("GET", "https://app.example/")
    assert calls == ["https://app.example/"]


def test_public_redirect_is_followed(monkeypatch):
    _resolve_to(monkeypatch, {"app.example": ["93.184.216.34"], "www.app.example": ["93.184.216.35"]})
    seq = iter([_Resp(301, "https://www.app.example/"), _Resp(200)])
    monkeypatch.setattr(requests, "request", lambda m, u, **kw: next(seq))
    assert safe_request("GET", "https://app.example/").status_code == 200


def test_cli_refuses_a_bad_domain_before_any_work(monkeypatch, capsys):
    import sys
    from scans import vibe_scan_cli
    monkeypatch.setattr(sys, "argv", ["vibe_scan_cli", "--domain", "http://169.254.169.254/latest/meta-data"])
    monkeypatch.setattr(vibe_scan_cli, "get_secret", lambda k: pytest.fail("must not reach discovery"))
    assert vibe_scan_cli.main() == 2
    assert '"type": "error"' in capsys.readouterr().out


def test_crawler_seed_is_only_the_cleaned_host(monkeypatch):
    from scans import _target_map
    seen = []
    monkeypatch.setattr(_target_map, "safe_request", lambda m, u, **kw: seen.append(u) or (_ for _ in ()).throw(BlockedURL("x")))
    _target_map.crawl_target("http://10.0.0.1:8080/admin", "acme.com")
    assert seen == ["https://acme.com"]
