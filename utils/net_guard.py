"""Outbound request guard for the vibe scanner (code review P2-46).

The scan domain comes from an anonymous web form, and the crawler, the app
probe and the Supabase check all fetch URLs derived from it or from pages it
found. Every one of those requests goes through safe_request(), which:

- accepts only http/https on the default ports, with no user:password@ part;
- refuses IP literals and hosts under DENY_SUFFIXES (Zendata's own sites and
  internal names), so the scanner cannot be pointed at pages that allow-list it;
- resolves the host and refuses it unless every address is public (no private,
  loopback, link-local, metadata, reserved or multicast range);
- follows redirects itself, checking each hop the same way.

A resolver could answer differently between the check and the connection
(DNS rebinding). That window is small and the scanner never sends credentials,
so it is accepted here.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
from urllib.parse import urljoin, urlparse

import requests

DEFAULT_DENY = "zendata.dev,zendata.xyz,safebound.ai,localhost,local,internal,localdomain,amazonaws.com,compute.internal"
DENY_SUFFIXES = tuple(s.strip().lower().lstrip(".") for s in os.getenv("VIBE_DENY_HOST_SUFFIXES", DEFAULT_DENY).split(",") if s.strip())
MAX_REDIRECTS = 3
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class BlockedURL(ValueError):
    """The URL or domain is not a public internet address the scanner may fetch."""


def _denied(host: str) -> bool:
    return any(host == s or host.endswith("." + s) for s in DENY_SUFFIXES)


def clean_domain(raw: str) -> str:
    """The user's input as a bare public hostname, or BlockedURL.

    Accepts "acme.com", "www.acme.com" or "https://acme.com/anything"; returns
    only the lower-case hostname. Refuses IP addresses, ports, credentials,
    single-label names and denied suffixes.
    """
    s = (raw or "").strip()
    if not s or len(s) > 300:
        raise BlockedURL("Enter a company domain, for example acme.com.")
    parsed = urlparse(s if "://" in s else "https://" + s)
    if parsed.scheme not in ("http", "https") or parsed.username or parsed.password or parsed.port:
        raise BlockedURL("Enter a company domain, for example acme.com.")
    host = (parsed.hostname or "").rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        raise BlockedURL("Enter a domain name, not an IP address.")
    except ValueError as e:
        if isinstance(e, BlockedURL):
            raise
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL.match(l) for l in labels) or not re.match(r"^[a-z]{2,63}$|^xn--[a-z0-9-]+$", labels[-1]):
        raise BlockedURL("Enter a company domain, for example acme.com.")
    if _denied(host):
        raise BlockedURL("This domain cannot be scanned.")
    return host


def _public(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def check_url(url: str) -> str:
    """Return url unchanged if the scanner may fetch it, else BlockedURL."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or p.username or p.password:
        raise BlockedURL("scheme or credentials not allowed")
    if p.port not in (None, 80, 443):
        raise BlockedURL("port not allowed")
    host = (p.hostname or "").rstrip(".").lower()
    if not host:
        raise BlockedURL("no host")
    try:
        ipaddress.ip_address(host)
        raise BlockedURL("IP address hosts not allowed")
    except ValueError as e:
        if isinstance(e, BlockedURL):
            raise
    if _denied(host):
        raise BlockedURL("host not allowed")
    try:
        infos = socket.getaddrinfo(host, p.port or (443 if p.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise BlockedURL("host does not resolve")
    addrs = {i[4][0] for i in infos}
    if not addrs or not all(_public(a) for a in addrs):
        raise BlockedURL("host resolves to a non-public address")
    return url


def safe_request(method: str, url: str, **kwargs) -> requests.Response:
    """requests.request with every hop checked by check_url().

    Raises BlockedURL (a ValueError) or requests.RequestException. The final
    response's .url is the last hop.
    """
    kwargs.pop("allow_redirects", None)
    kwargs.setdefault("timeout", 10)
    for _ in range(MAX_REDIRECTS + 1):
        check_url(url)
        r = requests.request(method, url, allow_redirects=False, **kwargs)
        if r.is_redirect and r.headers.get("Location"):
            url = urljoin(url, r.headers["Location"])
            if method.upper() == "HEAD" or r.status_code in (301, 302, 303):
                method = "HEAD" if method.upper() == "HEAD" else "GET"
            continue
        return r
    raise BlockedURL("too many redirects")
