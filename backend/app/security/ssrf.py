from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

from app.core.config import settings

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}
DOMAIN_LABEL_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


class SSRFBlockedError(ValueError):
    """Raised when a URL fails SSRF or target safety validation."""


@dataclass
class ValidatedTarget:
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: List[str]


def is_ip_allowed(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False

    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NETWORK:
        return False

    return True


def _validate_hostname_syntax(hostname: str) -> None:
    if not hostname or len(hostname) > 253:
        raise SSRFBlockedError("Invalid or empty hostname.")
    lower = hostname.lower().rstrip(".")
    if lower in BLOCKED_HOSTNAMES or lower.endswith(".localhost") or lower.endswith(".local"):
        raise SSRFBlockedError(f"Hostname '{hostname}' is blocked for safety (local/internal target).")
    # Check literal IP (raise SSRFBlockedError outside except ValueError!)
    parsed_ip = None
    try:
        parsed_ip = ipaddress.ip_address(lower)
    except ValueError:
        parsed_ip = None
    if parsed_ip is not None:
        if not is_ip_allowed(lower):
            raise SSRFBlockedError(f"IP address '{lower}' is not a publicly routable target.")
        return
    labels = lower.split(".")
    if len(labels) < 2:
        raise SSRFBlockedError("Single-label/internal hostnames are not permitted for live URL scanning.")
    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            raise SSRFBlockedError(f"Hostname contains invalid characters: '{hostname}'.")


def validate_url_syntax_only(raw_url: str) -> Tuple[str, str, str, int]:
    """Validates URL scheme, credentials, and hostname syntax without DNS lookup."""
    url = (raw_url or "").strip()
    if not url:
        raise SSRFBlockedError("URL cannot be empty.")
    if len(url) > 2048:
        raise SSRFBlockedError("URL exceeds maximum allowed length (2048 chars).")
    if any(ch in url for ch in ("\r", "\n", "\t", " ")):
        raise SSRFBlockedError("URL contains forbidden whitespace or control characters.")

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Unsupported URL scheme '{scheme or 'none'}'. Only http and https are permitted.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded URL credentials are not permitted.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    _validate_hostname_syntax(hostname)

    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError("Invalid URL port number.") from exc
    if not (1 <= port <= 65535):
        raise SSRFBlockedError("Port number out of valid range.")

    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    port_part = "" if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) else f":{port}"
    normalized = f"{scheme}://{hostname}{port_part}{path}{query}"
    return normalized, scheme, hostname, port


def resolve_and_validate_url(raw_url: str) -> ValidatedTarget:
    """Validates URL syntax AND resolves DNS to ensure every IP is publicly routable."""
    normalized, scheme, hostname, port = validate_url_syntax_only(raw_url)
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    resolved_ips: List[str] = []
    for entry in addr_info:
        ip = entry[4][0]
        if ip not in resolved_ips:
            resolved_ips.append(ip)
        if not is_ip_allowed(ip):
            raise SSRFBlockedError(
                f"Target '{hostname}' resolves to non-public/blocked IP address ({ip}). Scan refused (SSRF protection)."
            )

    if not resolved_ips:
        raise SSRFBlockedError(f"No IP addresses resolved for '{hostname}'.")

    return ValidatedTarget(
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=resolved_ips,
    )


def safe_http_get(
    url: str,
    timeout: Optional[int] = None,
    max_redirects: int = 5,
    max_bytes: int = 2 * 1024 * 1024,
    headers: Optional[dict[str, str]] = None,
    verify_tls: bool = True,
) -> Tuple[requests.Response, List[str]]:
    """
    Performs an HTTP GET while validating the initial URL and EVERY redirect target
    against SSRF rules. Caps downloaded response body size.
    """
    req_timeout = timeout or settings.HTTP_TIMEOUT_SECONDS
    req_headers = {"User-Agent": settings.USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
    if headers:
        req_headers.update(headers)

    current_url = url
    redirect_chain: List[str] = []

    with requests.Session() as session:
        session.trust_env = False
        for _ in range(max_redirects + 1):
            target = resolve_and_validate_url(current_url)
            resp = session.get(
                target.normalized_url,
                headers=req_headers,
                timeout=req_timeout,
                allow_redirects=False,
                stream=True,
                verify=verify_tls,
            )
            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location")
                resp.close()
                if not location:
                    return resp, redirect_chain
                next_url = urljoin(target.normalized_url, location)
                redirect_chain.append(f"{resp.status_code} -> {next_url}")
                current_url = next_url
                continue

            chunks: List[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    chunks.append(chunk[: max(0, max_bytes - (total - len(chunk)))])
                    break
                chunks.append(chunk)
            resp._content = b"".join(chunks)
            resp.close()
            return resp, redirect_chain

    raise SSRFBlockedError(f"Exceeded maximum allowed redirects ({max_redirects}).")
