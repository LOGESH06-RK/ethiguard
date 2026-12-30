from __future__ import annotations

import re
import shutil
import socket
import ssl
import subprocess
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

import dns.resolver
import requests
from bs4 import BeautifulSoup

from app.core.config import settings
from app.security.ssrf import (
    SSRFBlockedError,
    is_ip_allowed,
    resolve_and_validate_url,
    safe_http_get,
)

LogCallback = Callable[[int, str, str], None]

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
]

TECH_SIGNATURES: List[Tuple[str, str, str]] = [
    ("wordpress", "WordPress", "CMS"),
    ("wp-content/", "WordPress", "CMS"),
    ("wp-includes/", "WordPress", "CMS"),
    ("drupal", "Drupal", "CMS"),
    ("joomla", "Joomla", "CMS"),
    ("shopify", "Shopify", "E-Commerce"),
    ("nextjs", "Next.js", "Framework"),
    ("__next", "Next.js", "Framework"),
    ("_next/static", "Next.js", "Framework"),
    ("react", "React", "Frontend Library"),
    ("ng-version", "Angular", "Frontend Framework"),
    ("vue", "Vue.js", "Frontend Framework"),
    ("nuxt", "Nuxt.js", "Framework"),
    ("jquery", "jQuery", "JavaScript Library"),
    ("bootstrap", "Bootstrap", "CSS Framework"),
    ("tailwind", "Tailwind CSS", "CSS Framework"),
    ("django", "Django", "Backend Framework"),
    ("csrfmiddlewaretoken", "Django", "Backend Framework"),
    ("laravel", "Laravel", "Backend Framework"),
    ("rails", "Ruby on Rails", "Backend Framework"),
    ("flutter", "Flutter Web", "Frontend Framework"),
    ("graphql", "GraphQL", "API"),
    ("swagger", "OpenAPI / Swagger", "API Docs"),
]

API_PATH_RE = re.compile(r"(/api/[^\s\"'<>?#]*|/graphql\b|/v[0-9]+/[^\s\"'<>?#]*)", re.IGNORECASE)
JS_ENDPOINT_RE = re.compile(r"""["'](/(?:api|auth|login|admin|user|graphql|v\d+)[a-zA-Z0-9_/\-]*)["']""")


def _root_domain(hostname: str) -> str:
    parts = hostname.lower().rstrip(".").split(".")
    if len(parts) <= 2:
        return hostname.lower().rstrip(".")
    # Handle common two-part public suffixes
    two_part_tlds = {"co.uk", "org.uk", "ac.uk", "co.in", "org.in", "com.au", "co.jp", "com.br"}
    if ".".join(parts[-2:]) in two_part_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _serialize_dt(val: Any) -> Any:
    if isinstance(val, datetime):
        return val.isoformat()
    if isinstance(val, list):
        return [_serialize_dt(item) for item in val]
    return val


def collect_whois(domain: str, log: LogCallback) -> Dict[str, Any]:
    try:
        import whois as python_whois

        data = python_whois.whois(domain)
        result = {
            "domain_name": _serialize_dt(getattr(data, "domain_name", None)),
            "registrar": getattr(data, "registrar", None),
            "creation_date": _serialize_dt(getattr(data, "creation_date", None)),
            "expiration_date": _serialize_dt(getattr(data, "expiration_date", None)),
            "updated_date": _serialize_dt(getattr(data, "updated_date", None)),
            "name_servers": _serialize_dt(getattr(data, "name_servers", None)),
            "organization": getattr(data, "org", None),
            "country": getattr(data, "country", None),
            "status": _serialize_dt(getattr(data, "status", None)),
            "available": True,
        }
        log(2, "INFO", f"WHOIS lookup completed for {domain}.")
        return result
    except Exception as exc:
        log(2, "WARN", f"WHOIS lookup unavailable for {domain}: {exc}")
        return {"available": False, "error": str(exc)}


def collect_dns(hostname: str, resolved_ips: List[str], log: LogCallback) -> Dict[str, Any]:
    dns_data: Dict[str, Any] = {
        "A": [],
        "MX": [],
        "NS": [],
        "resolved_ips": resolved_ips,
    }
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 6.0

    for record_type in ("A", "MX", "NS"):
        try:
            answers = resolver.resolve(hostname, record_type)
            if record_type == "MX":
                dns_data["MX"] = sorted([f"{r.preference} {str(r.exchange).rstrip('.')}" for r in answers])
            else:
                dns_data[record_type] = sorted([str(r).rstrip(".") for r in answers])
        except Exception:
            # Try root domain fallback for MX/NS
            root = _root_domain(hostname)
            if record_type in ("MX", "NS") and root != hostname:
                try:
                    answers = resolver.resolve(root, record_type)
                    if record_type == "MX":
                        dns_data["MX"] = sorted([f"{r.preference} {str(r.exchange).rstrip('.')}" for r in answers])
                    else:
                        dns_data["NS"] = sorted([str(r).rstrip(".") for r in answers])
                except Exception:
                    dns_data[record_type] = []
            else:
                dns_data[record_type] = []

    log(2, "INFO", f"DNS records collected (A={len(dns_data['A'])}, MX={len(dns_data['MX'])}, NS={len(dns_data['NS'])}).")
    return dns_data


def discover_subdomains(hostname: str, log: LogCallback) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    root = _root_domain(hostname)
    try:
        resp = requests.get(
            f"https://crt.sh/?q=%25.{root}&output=json",
            headers={"User-Agent": settings.USER_AGENT},
            timeout=10,
        )
        if resp.status_code != 200:
            msg = f"crt.sh returned HTTP {resp.status_code}; subdomain enumeration incomplete."
            log(2, "WARN", msg)
            return [], msg

        raw = resp.json()
        unique: Set[str] = set()
        for entry in raw:
            name_value = str(entry.get("name_value", ""))
            for line in name_value.splitlines():
                candidate = line.strip().lower().lstrip("*.")
                if candidate and candidate.endswith(root) and " " not in candidate:
                    unique.add(candidate)

        ordered = sorted(unique)[:40]
        results: List[Dict[str, Any]] = []
        for idx, sub in enumerate(ordered):
            if idx < 15:
                try:
                    infos = socket.getaddrinfo(sub, 443, type=socket.SOCK_STREAM)
                    ips = sorted({i[4][0] for i in infos})
                    public_ips = [ip for ip in ips if is_ip_allowed(ip)]
                    results.append({
                        "subdomain": sub,
                        "source": "crt.sh",
                        "resolved_ips": ips[:4],
                        "reachability": "dns_resolved_public" if public_ips else "dns_resolved_nonpublic",
                    })
                except socket.gaierror:
                    results.append({
                        "subdomain": sub,
                        "source": "crt.sh",
                        "resolved_ips": [],
                        "reachability": "unresolved",
                    })
            else:
                results.append({
                    "subdomain": sub,
                    "source": "crt.sh",
                    "resolved_ips": [],
                    "reachability": "not_checked",
                })

        log(2, "INFO", f"crt.sh discovered {len(results)} unique subdomain(s) for {root}.")
        return results, None
    except Exception as exc:
        msg = f"crt.sh subdomain discovery unavailable: {exc}"
        log(2, "WARN", msg)
        return [], msg


def inspect_tls(hostname: str, port: int, log: LogCallback) -> Dict[str, Any]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=6) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                cipher = tls_sock.cipher()
                protocol = tls_sock.version()

        not_after_str = cert.get("notAfter")
        days_remaining: Optional[int] = None
        if not_after_str:
            try:
                not_after_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_remaining = (not_after_dt - datetime.now(timezone.utc)).days
            except ValueError:
                pass

        issuer = dict(x[0] for x in cert.get("issuer", [])) if cert.get("issuer") else {}
        subject = dict(x[0] for x in cert.get("subject", [])) if cert.get("subject") else {}
        san = [entry[1] for entry in cert.get("subjectAltName", []) if entry[0] == "DNS"]

        log(2, "INFO", f"TLS certificate inspected ({protocol}, expires in {days_remaining} days).")
        return {
            "https_available": True,
            "verified": True,
            "protocol": protocol,
            "cipher": cipher[0] if cipher else None,
            "issuer": issuer.get("organizationName") or issuer.get("commonName"),
            "subject": subject.get("commonName"),
            "not_before": cert.get("notBefore"),
            "not_after": not_after_str,
            "days_remaining": days_remaining,
            "san_count": len(san),
        }
    except ssl.SSLCertVerificationError as exc:
        log(2, "WARN", f"TLS certificate verification failed for {hostname}: {exc}")
        return {"https_available": True, "verified": False, "error": str(exc)}
    except Exception as exc:
        log(2, "WARN", f"TLS inspection unavailable for {hostname}:{port}: {exc}")
        return {"https_available": False, "verified": False, "error": str(exc)}


def run_nmap_scan(resolved_ip: str, enabled: bool, log: LogCallback) -> Tuple[Dict[str, Any], Optional[str]]:
    if not enabled:
        return {"status": "disabled", "ports": [], "note": "Nmap port scan was not enabled for this scan."}, None

    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        limitation = "Nmap binary is not installed in this environment; port/service enumeration was skipped."
        log(2, "WARN", limitation)
        return {"status": "unavailable", "ports": [], "note": limitation}, limitation

    if not is_ip_allowed(resolved_ip):
        msg = f"Refused Nmap scan against non-public IP {resolved_ip}."
        log(2, "WARN", msg)
        return {"status": "blocked", "ports": [], "note": msg}, msg

    try:
        proc = subprocess.run(
            [nmap_bin, "-Pn", "-sV", "--top-ports", "50", "-T3", "--host-timeout", "30s", resolved_ip],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        ports: List[Dict[str, Any]] = []
        for line in proc.stdout.splitlines():
            match = re.match(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)\s*(.*)$", line.strip())
            if match:
                ports.append({
                    "port": int(match.group(1)),
                    "protocol": match.group(2),
                    "state": match.group(3),
                    "service": match.group(4),
                    "version": match.group(5).strip(),
                })
        log(2, "INFO", f"Nmap completed on {resolved_ip}: {len(ports)} port entry(ies) reported.")
        return {"status": "completed", "target_ip": resolved_ip, "ports": ports}, None
    except subprocess.TimeoutExpired:
        msg = "Nmap scan timed out after 45 seconds."
        log(2, "WARN", msg)
        return {"status": "timeout", "ports": [], "note": msg}, msg
    except Exception as exc:
        msg = f"Nmap execution failed: {exc}"
        log(2, "WARN", msg)
        return {"status": "error", "ports": [], "note": msg}, msg


def _parse_cookies(headers: Any) -> List[Dict[str, Any]]:
    cookies: List[Dict[str, Any]] = []
    raw_headers: List[str] = []
    if hasattr(headers, "get_list"):
        raw_headers = headers.get_list("Set-Cookie") or []
    elif isinstance(headers, dict):
        val = headers.get("Set-Cookie") or headers.get("set-cookie")
        if val:
            raw_headers = [val]
    for raw in raw_headers:
        parts = [p.strip() for p in raw.split(";")]
        name_val = parts[0]
        name = name_val.split("=", 1)[0].strip()
        flags = {p.lower().split("=", 1)[0].strip(): p for p in parts[1:]}
        samesite_val = flags.get("samesite", "").split("=", 1)[-1].strip() if "samesite" in flags else None
        cookies.append({
            "name": name,
            "secure": "secure" in flags,
            "httponly": "httponly" in flags,
            "samesite": samesite_val or None,
        })
    return cookies


def detect_technologies(headers: Dict[str, str], html: str, cookies: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    found: Dict[str, Dict[str, str]] = {}

    for header_name, label in (("Server", "Web Server"), ("X-Powered-By", "Runtime / Framework"), ("X-AspNet-Version", "Framework")):
        val = headers.get(header_name)
        if val:
            key = f"{header_name}:{val}"
            found[key] = {"name": val, "category": label, "evidence": f"HTTP header {header_name}: {val}"}

    if headers.get("CF-Ray"):
        found["cloudflare"] = {"name": "Cloudflare", "category": "CDN / WAF", "evidence": "CF-Ray header present"}

    soup = BeautifulSoup(html or "", "html.parser")
    meta_gen = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
    if meta_gen and meta_gen.get("content"):
        val = str(meta_gen["content"]).strip()
        found[f"meta:{val}"] = {"name": val, "category": "CMS / Generator", "evidence": f"<meta name='generator' content='{val}'>"}

    lower_html = (html or "").lower()
    for needle, tech_name, category in TECH_SIGNATURES:
        if needle in lower_html and tech_name not in {v["name"] for v in found.values()}:
            found[f"sig:{tech_name}"] = {
                "name": tech_name,
                "category": category,
                "evidence": f"HTML/asset reference matching '{needle}'",
            }

    cookie_names = {c["name"].lower() for c in cookies}
    cookie_hints = {
        "phpsessid": ("PHP", "Backend Language"),
        "jsessionid": ("Java Servlet / JSP", "Backend Platform"),
        "asp.net_sessionid": ("ASP.NET", "Backend Framework"),
        "csrftoken": ("Django / CSRF Token", "Backend Framework"),
        "laravel_session": ("Laravel", "Backend Framework"),
        "connect.sid": ("Express.js", "Backend Framework"),
    }
    for cname, (label, category) in cookie_hints.items():
        if cname in cookie_names and label not in {v["name"] for v in found.values()}:
            found[f"cookie:{cname}"] = {"name": label, "category": category, "evidence": f"Cookie '{cname}' observed"}

    return list(found.values())


def crawl_website(start_url: str, initial_html: str, max_pages: int, log: LogCallback) -> Dict[str, Any]:
    origin = urlparse(start_url)
    origin_netloc = origin.netloc.lower()
    visited: Set[str] = set()
    queue: List[Tuple[str, Optional[str]]] = [(start_url, initial_html)]
    pages: List[Dict[str, Any]] = []
    forms: List[Dict[str, Any]] = []
    parameters: Set[str] = set()
    endpoints: Set[str] = set()
    scripts: Set[str] = set()
    external_links: Set[str] = set()

    while queue and len(visited) < max_pages:
        url, prefetched_html = queue.pop(0)
        clean_url = url.split("#", 1)[0]
        if clean_url in visited:
            continue
        visited.add(clean_url)

        html = prefetched_html
        status_code = 200
        if html is None:
            try:
                resp, _ = safe_http_get(clean_url, max_bytes=1024 * 1024)
                status_code = resp.status_code
                ctype = resp.headers.get("Content-Type", "")
                if "html" not in ctype.lower():
                    continue
                html = resp.text
            except Exception:
                continue

        soup = BeautifulSoup(html or "", "html.parser")
        title = soup.title.string.strip()[:120] if soup.title and soup.title.string else ""
        pages.append({"url": clean_url, "status_code": status_code, "title": title})

        parsed = urlparse(clean_url)
        for param in parse_qs(parsed.query).keys():
            parameters.add(param)

        for anchor in soup.find_all("a", href=True):
            href = anchor["href"].strip()
            if not href or href.startswith(("javascript:", "mailto:", "tel:", "#")):
                continue
            full = urljoin(clean_url, href).split("#", 1)[0]
            p = urlparse(full)
            if p.scheme not in ("http", "https"):
                continue
            if p.netloc.lower() == origin_netloc:
                if full not in visited and len(queue) < max_pages * 3:
                    queue.append((full, None))
                for param in parse_qs(p.query).keys():
                    parameters.add(param)
                if API_PATH_RE.search(p.path):
                    endpoints.add(p.path)
            else:
                external_links.add(full)

        for form in soup.find_all("form"):
            action = urljoin(clean_url, form.get("action") or clean_url)
            method = (form.get("method") or "GET").upper()
            inputs = []
            has_csrf = False
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name") or ""
                itype = (inp.get("type") or inp.name).lower()
                if name:
                    parameters.add(name)
                    if any(k in name.lower() for k in ("csrf", "xsrf", "authenticity_token", "_token")):
                        has_csrf = True
                inputs.append({"name": name, "type": itype})
            forms.append({
                "page_url": clean_url,
                "action": action,
                "method": method,
                "has_csrf_field": has_csrf,
                "inputs": inputs[:20],
            })

        for script in soup.find_all("script"):
            src = script.get("src")
            if src:
                scripts.add(urljoin(clean_url, src))
            elif script.string:
                for match in JS_ENDPOINT_RE.findall(script.string):
                    endpoints.add(match)

    log(2, "INFO", f"Crawled {len(pages)} page(s), {len(forms)} form(s), {len(endpoints)} API/endpoint reference(s).")
    return {
        "pages": pages,
        "forms": forms,
        "parameters": sorted(parameters)[:80],
        "endpoints": sorted(endpoints)[:50],
        "scripts": sorted(scripts)[:50],
        "external_links_count": len(external_links),
        "external_links_sample": sorted(external_links)[:20],
    }


def run_live_recon(
    url: str,
    config: Dict[str, Any],
    log: LogCallback,
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """
    Runs authorized live website reconnaissance with strict SSRF protection.
    Returns (recon_dict, limitations, extracted_code_snippets_for_ai).
    """
    limitations: List[str] = []
    target = resolve_and_validate_url(url)
    log(2, "INFO", f"Target validated: {target.normalized_url} (IPs: {', '.join(target.resolved_ips[:3])})")

    recon: Dict[str, Any] = {
        "target_url": target.normalized_url,
        "domain": target.hostname,
        "scheme": target.scheme,
        "port": target.port,
        "resolved_ips": target.resolved_ips,
        "whois": {},
        "dns": {},
        "subdomains": [],
        "network": {},
        "technologies": [],
        "http_security": {},
        "crawl": {},
    }

    if config.get("reconnaissance", True):
        recon["whois"] = collect_whois(target.hostname, log)
        recon["dns"] = collect_dns(target.hostname, target.resolved_ips, log)
        subs, sub_lim = discover_subdomains(target.hostname, log)
        recon["subdomains"] = subs
        if sub_lim:
            limitations.append(sub_lim)

        net_info, nmap_lim = run_nmap_scan(
            target.resolved_ips[0],
            bool(config.get("nmap_enabled", False)),
            log,
        )
        recon["network"] = net_info
        if nmap_lim:
            limitations.append(nmap_lim)
    else:
        limitations.append("WHOIS/DNS/subdomain reconnaissance was disabled in scan configuration.")

    # TLS inspection
    tls_info = inspect_tls(target.hostname, 443, log)

    # HTTP fetch
    initial_html = ""
    http_security: Dict[str, Any] = {
        "reachable": False,
        "tls": tls_info,
        "headers": {},
        "missing_security_headers": [],
        "present_security_headers": {},
        "cookies": [],
        "redirect_chain": [],
        "robots_txt": {"exists": False},
        "sitemap_xml": {"exists": False},
    }
    raw_headers: Dict[str, str] = {}
    cookies: List[Dict[str, Any]] = []

    try:
        resp, redirects = safe_http_get(target.normalized_url)
        initial_html = resp.text if "html" in resp.headers.get("Content-Type", "").lower() else ""
        raw_headers = {k: v for k, v in resp.headers.items()}
        cookies = _parse_cookies(resp.raw.headers if hasattr(resp.raw, "headers") else resp.headers)
        if not cookies and resp.headers.get("Set-Cookie"):
            cookies = _parse_cookies({"Set-Cookie": resp.headers.get("Set-Cookie")})

        present_sec: Dict[str, str] = {}
        missing_sec: List[str] = []
        lower_map = {k.lower(): v for k, v in raw_headers.items()}
        for sec_h in SECURITY_HEADERS:
            if sec_h.lower() in lower_map:
                present_sec[sec_h] = lower_map[sec_h.lower()]
            else:
                missing_sec.append(sec_h)

        http_security.update({
            "reachable": True,
            "final_url": resp.url,
            "status_code": resp.status_code,
            "content_type": raw_headers.get("Content-Type", ""),
            "server": raw_headers.get("Server"),
            "x_powered_by": raw_headers.get("X-Powered-By"),
            "https_used": urlparse(resp.url).scheme.lower() == "https",
            "redirect_chain": redirects,
            "present_security_headers": present_sec,
            "missing_security_headers": missing_sec,
            "cookies": cookies,
            "headers": {k: v for k, v in list(raw_headers.items())[:40]},
        })
        log(2, "INFO", f"HTTP response received: {resp.status_code} ({len(missing_sec)} security header(s) absent).")
    except SSRFBlockedError:
        raise
    except Exception as exc:
        msg = f"HTTP request to target failed: {exc}"
        log(2, "ERROR", msg)
        limitations.append(msg)
        http_security["error"] = str(exc)

    # robots.txt & sitemap.xml
    base_origin = f"{target.scheme}://{target.hostname}" + (
        "" if (target.scheme == "http" and target.port == 80) or (target.scheme == "https" and target.port == 443) else f":{target.port}"
    )
    if http_security["reachable"]:
        for path, key in (("/robots.txt", "robots_txt"), ("/sitemap.xml", "sitemap_xml")):
            try:
                r, _ = safe_http_get(base_origin + path, timeout=6, max_bytes=128 * 1024)
                exists = r.status_code == 200 and len(r.text.strip()) > 0
                http_security[key] = {
                    "exists": exists,
                    "status_code": r.status_code,
                    "preview": r.text[:600] if exists else "",
                }
            except Exception:
                http_security[key] = {"exists": False}

    recon["http_security"] = http_security

    if config.get("technology_detection", True) and http_security["reachable"]:
        recon["technologies"] = detect_technologies(raw_headers, initial_html, cookies)
        log(2, "INFO", f"Detected {len(recon['technologies'])} technology fingerprint(s).")

    if config.get("reconnaissance", True) and http_security["reachable"]:
        max_pages = int(config.get("max_crawl_pages", settings.MAX_CRAWL_PAGES))
        recon["crawl"] = crawl_website(http_security.get("final_url", target.normalized_url), initial_html, max_pages, log)

    # Extract small inline script snippets for optional AI screening
    ai_snippets: List[str] = []
    if initial_html:
        soup = BeautifulSoup(initial_html, "html.parser")
        for script in soup.find_all("script"):
            if script.string and len(script.string.strip()) >= 25:
                ai_snippets.append(script.string.strip()[:1200])
            if len(ai_snippets) >= 12:
                break

    limitations.append(
        "Headless browser rendering (Playwright) and active OWASP ZAP daemon are optional external integrations not executed in this baseline live scan."
    )
    return recon, limitations, ai_snippets
