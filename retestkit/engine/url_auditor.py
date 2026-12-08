"""Non-destructive Public & Internal URL / Link Security Auditor."""

from __future__ import annotations

import html
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse

import httpx
from sqlalchemy.orm import Session

from retestkit.config import SCREENSHOTS_DIR, TESTS_DIR, settings
from retestkit.core.exceptions import AuthorizationDeniedError, EmergencyStopActiveError
from retestkit.database.models import Asset, AuditLog, Authorization
from retestkit.evidence.manager import redact_sensitive_data
from retestkit.findings.manager import upsert_finding
from retestkit.verifiers.cookie_verifier import _parse_cookie_flags
from retestkit.verifiers.cors_verifier import BENIGN_TEST_ORIGIN
from retestkit.verifiers.dns_verifier import _query_txt_records
from retestkit.verifiers.tls_verifier import TLS_VERSIONS, _inspect_certificate, _probe_single_tls_version
from retestkit.yaml_engine.loader import sync_tests_directory

URL_AUDIT_HISTORY: deque[dict[str, Any]] = deque(maxlen=30)
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")

SECURITY_HEADERS_POLICY: list[tuple[str, str, str]] = [
    ("strict-transport-security", "Medium", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ("content-security-policy", "Medium", "Define a restrictive Content-Security-Policy header"),
    ("x-content-type-options", "Low", "Set X-Content-Type-Options: nosniff"),
    ("x-frame-options", "Medium", "Set X-Frame-Options: DENY or SAMEORIGIN"),
    ("referrer-policy", "Low", "Set Referrer-Policy: strict-origin-when-cross-origin"),
    ("permissions-policy", "Informational", "Configure Permissions-Policy to restrict browser features"),
    ("cross-origin-opener-policy", "Informational", "Set Cross-Origin-Opener-Policy: same-origin to isolate browsing context"),
    ("cross-origin-resource-policy", "Informational", "Set Cross-Origin-Resource-Policy: same-origin or same-site"),
]

DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "via")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_META_TAG_RE = re.compile(r"<meta\s+([^>]+?)/?>", re.IGNORECASE | re.DOTALL)
_LINK_TAG_RE = re.compile(r"<link\s+([^>]+?)/?>", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(r'([a-zA-Z0-9:_-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))')
_HTML_LANG_RE = re.compile(r'<html[^>]+lang\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
_SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE | re.DOTALL)
_ASSET_URL_RE = re.compile(r'(?:src|href)\s*=\s*["\'](https?://[^"\'\s>]+)["\']', re.IGNORECASE)
_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
_MULTIPART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "com.au", "co.nz", "com.br",
    "co.jp", "co.in", "co.ma", "com.tr", "com.mx", "co.za",
}


def _extract_apex_domain(host: str) -> str | None:
    """Extract the apex domain for passive subdomain discovery, or None for IP/localhost."""
    h = host.strip().lower().rstrip(".")
    if not h or h == "localhost" or _is_ip_literal(h):
        return None
    parts = [p for p in h.split(".") if p]
    if len(parts) < 2:
        return None
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTIPART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _doh_query(domain: str, rtype: str, timeout: float = 2.5) -> list[str]:
    """Best-effort DNS-over-HTTPS query via Cloudflare DoH JSON API."""
    try:
        r = httpx.get(
            "https://cloudflare-dns.com/dns-query",
            params={"name": domain, "type": rtype},
            headers={"Accept": "application/dns-json"},
            timeout=timeout,
        )
        if r.status_code != 200:
            return []
        data = r.json()
        answers = data.get("Answer") or []
        out: list[str] = []
        for ans in answers:
            val = str(ans.get("data", "")).strip()
            if val.startswith('"') and val.endswith('"'):
                val = val[1:-1]
            if val and val not in out:
                out.append(val)
        return out
    except Exception:
        return []


def _query_extended_dns(domain: str) -> dict[str, Any]:
    """Collect TXT (SPF, DMARC, verification tokens), MX, NS, and CAA records."""
    root_txts = _doh_query(domain, "TXT") or _query_txt_records(domain, timeout=3.0)
    dmarc_txts = _doh_query(f"_dmarc.{domain}", "TXT") or _query_txt_records(f"_dmarc.{domain}", timeout=3.0)
    mx = _doh_query(domain, "MX")
    ns = _doh_query(domain, "NS")
    caa = _doh_query(domain, "CAA")

    spf = [r for r in root_txts if r.lower().startswith("v=spf1")]
    dmarc = [r for r in dmarc_txts if r.lower().startswith("v=dmarc1")]
    verification_tokens = [
        r for r in root_txts
        if not r.lower().startswith("v=spf1")
        and ("verification" in r.lower() or "ms=" in r.lower() or "v=" in r.lower())
    ][:10]
    return {
        "checked": True,
        "domain": domain,
        "spf": spf,
        "dmarc": dmarc,
        "mx": mx[:10],
        "ns": ns[:10],
        "caa": caa[:10],
        "verification_tokens": verification_tokens,
    }


def _parse_tag_attrs(attr_str: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for m in _ATTR_RE.finditer(attr_str):
        k = m.group(1).lower()
        v = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
        attrs[k] = html.unescape(v.strip())
    return attrs


def _extract_page_intelligence(
    html_text: str,
    final_url: str,
    raw_headers: dict[str, str],
    cookies_info: list[dict[str, Any]],
    body_size_bytes: int,
    content_type: str,
) -> tuple[dict[str, Any], list[dict[str, str]], set[str]]:
    """Extract metadata, security posture counts, passive tech stack, and referenced hostnames."""
    parsed_final = urlparse(final_url)
    final_scheme = (parsed_final.scheme or "http").lower()
    final_host = (parsed_final.hostname or "").lower()

    meta_map: dict[str, str] = {}
    for m in _META_TAG_RE.finditer(html_text[:131072]):
        attrs = _parse_tag_attrs(m.group(1))
        key = (attrs.get("name") or attrs.get("property") or "").lower()
        if key and "content" in attrs and key not in meta_map:
            meta_map[key] = attrs["content"][:300]

    canonical: str | None = None
    favicon_url: str | None = None
    for m in _LINK_TAG_RE.finditer(html_text[:131072]):
        attrs = _parse_tag_attrs(m.group(1))
        rel = attrs.get("rel", "").lower()
        href = attrs.get("href")
        if not href:
            continue
        if "canonical" in rel and not canonical:
            canonical = urljoin(final_url, href)
        if ("icon" in rel or "shortcut icon" in rel) and not favicon_url:
            favicon_url = urljoin(final_url, href)

    lang_m = _HTML_LANG_RE.search(html_text[:8192])
    language = lang_m.group(1).strip() if lang_m else None

    forms_count = len(re.findall(r"<form\b", html_text, re.IGNORECASE))
    scripts_count = 0
    external_scripts_count = 0
    scripts_missing_sri = 0
    for sm in _SCRIPT_TAG_RE.finditer(html_text[:262144]):
        scripts_count += 1
        attrs = _parse_tag_attrs(sm.group(1))
        src = attrs.get("src", "")
        if src.lower().startswith(("http://", "https://", "//")):
            src_host = (urlparse(urljoin(final_url, src)).hostname or "").lower()
            if src_host and src_host != final_host:
                external_scripts_count += 1
                if not attrs.get("integrity"):
                    scripts_missing_sri += 1

    mixed_content_count = 0
    internal_links_count = 0
    external_links_count = 0
    html_hostnames: set[str] = set()
    for um in _ASSET_URL_RE.finditer(html_text[:262144]):
        raw_u = um.group(1)
        pu = urlparse(raw_u)
        uh = (pu.hostname or "").lower()
        if uh:
            html_hostnames.add(uh)
            if uh == final_host:
                internal_links_count += 1
            else:
                external_links_count += 1
        if final_scheme == "https" and raw_u.lower().startswith("http://"):
            mixed_content_count += 1

    # Passive Technology Fingerprinting
    tech_seen: set[str] = set()
    technologies: list[dict[str, str]] = []

    def _add_tech(name: str, category: str) -> None:
        if name not in tech_seen:
            tech_seen.add(name)
            technologies.append({"name": name, "category": category})

    hdr_blob = " ".join(f"{k}:{v}" for k, v in raw_headers.items()).lower()
    cookie_names = " ".join(c.get("name", "").lower() for c in cookies_info)
    html_lower = html_text[:131072].lower()
    gen = meta_map.get("generator", "").lower()

    # CDN / WAF / Hosting
    if "cf-ray" in raw_headers or "cloudflare" in hdr_blob:
        _add_tech("Cloudflare", "CDN / WAF")
    if "x-amz-cf-id" in raw_headers or "cloudfront" in hdr_blob:
        _add_tech("Amazon CloudFront", "CDN")
    if "x-served-by" in raw_headers or "fastly" in hdr_blob:
        _add_tech("Fastly", "CDN")
    if "akamai" in hdr_blob or "x-akamai" in hdr_blob:
        _add_tech("Akamai", "CDN / WAF")
    if "x-vercel-id" in raw_headers or "vercel" in hdr_blob:
        _add_tech("Vercel", "Hosting / Edge")
    if "x-nf-request-id" in raw_headers or "netlify" in hdr_blob:
        _add_tech("Netlify", "Hosting / Edge")
    if "x-github-request-id" in raw_headers or "github.com" in hdr_blob:
        _add_tech("GitHub Pages", "Hosting")
    if "x-azure-ref" in raw_headers or "azure" in hdr_blob:
        _add_tech("Microsoft Azure", "Cloud / Edge")

    # Web Servers
    srv = raw_headers.get("server", "").lower()
    for s_key, s_name in (("nginx", "Nginx"), ("apache", "Apache HTTP Server"), ("iis", "Microsoft IIS"), ("litespeed", "LiteSpeed"), ("caddy", "Caddy"), ("envoy", "Envoy")):
        if s_key in srv:
            _add_tech(s_name, "Web Server")

    # Frameworks & Libraries
    if "__next_data__" in html_lower or "_next/static" in html_lower or "next.js" in hdr_blob:
        _add_tech("Next.js", "Framework")
    if "__nuxt" in html_lower or "/_nuxt/" in html_lower:
        _add_tech("Nuxt", "Framework")
    if "react" in html_lower or "data-reactroot" in html_lower:
        _add_tech("React", "Frontend")
    if "data-v-" in html_lower or "vue" in html_lower:
        _add_tech("Vue.js", "Frontend")
    if "ng-version" in html_lower or "angular" in html_lower:
        _add_tech("Angular", "Frontend")
    if "svelte" in html_lower:
        _add_tech("Svelte", "Frontend")
    if "wp-content" in html_lower or "wordpress" in gen:
        _add_tech("WordPress", "CMS")
    if "cdn.shopify.com" in html_lower or "shopify" in hdr_blob or "shopify" in cookie_names:
        _add_tech("Shopify", "E-Commerce")
    if "drupal" in gen or "drupal" in html_lower:
        _add_tech("Drupal", "CMS")
    if "tailwind" in html_lower:
        _add_tech("Tailwind CSS", "UI")
    if "bootstrap" in html_lower:
        _add_tech("Bootstrap", "UI")
    if "jquery" in html_lower:
        _add_tech("jQuery", "Library")
    if "googletagmanager.com" in html_lower or "google-analytics.com" in html_lower or "gtag(" in html_lower:
        _add_tech("Google Analytics / GTM", "Analytics")

    page_meta = {
        "description": meta_map.get("description"),
        "language": language,
        "canonical": canonical,
        "generator": meta_map.get("generator"),
        "og_title": meta_map.get("og:title"),
        "og_description": meta_map.get("og:description"),
        "og_image": urljoin(final_url, meta_map["og:image"]) if meta_map.get("og:image") else None,
        "favicon_url": favicon_url,
        "body_size_bytes": body_size_bytes,
        "content_type": content_type,
        "forms_count": forms_count,
        "scripts_count": scripts_count,
        "external_scripts_count": external_scripts_count,
        "scripts_missing_sri": scripts_missing_sri,
        "mixed_content_count": mixed_content_count,
        "internal_links_count": internal_links_count,
        "external_links_count": external_links_count,
    }
    return page_meta, technologies, html_hostnames


def _discover_subdomains(host: str, tls_sans: list[str], html_hostnames: set[str]) -> dict[str, Any]:
    """Passively discover subdomains via Certificate Transparency (crt.sh), TLS SANs, and HTML links."""
    apex = _extract_apex_domain(host)
    if not apex:
        return {"checked": False, "apex_domain": None, "count": 0, "sources": {}, "items": []}

    found: dict[str, str] = {}
    src_counts = {"crt_sh": 0, "tls_san": 0, "html_link": 0}

    def _record(candidate: str, source: str) -> None:
        c = candidate.strip().lower().lstrip("*.").rstrip(".")
        if not c or not _HOSTNAME_RE.match(c):
            return
        if c == apex or c.endswith(f".{apex}"):
            if c not in found:
                found[c] = source
                src_counts[source] = src_counts.get(source, 0) + 1

    for san in tls_sans:
        _record(san, "tls_san")
    for h in html_hostnames:
        _record(h, "html_link")

    try:
        resp = httpx.get(
            f"https://crt.sh/?q=%25.{apex}&output=json",
            timeout=4.5,
            headers={"User-Agent": "RetestKit-Auditor/1.1"},
        )
        if resp.status_code == 200 and resp.text.strip().startswith("["):
            rows = resp.json()
            for row in rows[:250]:
                nv = str(row.get("name_value", ""))
                for line in nv.splitlines():
                    _record(line, "crt_sh")
    except Exception:
        pass

    sorted_items = [{"hostname": h, "source": found[h]} for h in sorted(found.keys())][:60]
    return {
        "checked": True,
        "apex_domain": apex,
        "count": len(sorted_items),
        "sources": src_counts,
        "items": sorted_items,
    }


def _find_headless_browser() -> str | None:
    """Locate Chrome or Edge executable for passive headless screenshot capture."""
    for name in ("chrome", "google-chrome", "chromium", "msedge"):
        p = shutil.which(name)
        if p:
            return p
    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for c in candidates:
        if Path(c).exists():
            return c
    return None


def _capture_screenshot(url: str) -> dict[str, Any]:
    """Capture a passive 1280x720 screenshot of the target URL using headless Chrome/Edge."""
    browser = _find_headless_browser()
    if not browser:
        return {"captured": False, "reason": "No Chrome or Edge executable found on host."}

    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"shot_{uuid.uuid4().hex[:12]}.png"
    out_path = SCREENSHOTS_DIR / filename

    try:
        with tempfile.TemporaryDirectory(prefix="retestkit_shot_") as tmp_profile:
            cmd = [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--hide-scrollbars",
                "--disable-extensions",
                "--ignore-certificate-errors",
                "--window-size=1280,720",
                f"--user-data-dir={tmp_profile}",
                f"--screenshot={out_path}",
                url,
            ]
            subprocess.run(cmd, capture_output=True, timeout=9, check=False)

        if out_path.exists() and out_path.stat().st_size > 0:
            # Prune old screenshots beyond 30
            existing = sorted(SCREENSHOTS_DIR.glob("shot_*.png"), key=lambda p: p.stat().st_mtime, reverse=True)
            for old in existing[30:]:
                try:
                    old.unlink()
                except OSError:
                    pass
            return {
                "captured": True,
                "filename": filename,
                "url": f"/api/audit/screenshot/{filename}",
                "engine": Path(browser).stem,
            }
        return {"captured": False, "reason": "Headless browser did not produce an image."}
    except subprocess.TimeoutExpired:
        return {"captured": False, "reason": "Headless screenshot timed out (9s limit)."}
    except Exception as exc:
        return {"captured": False, "reason": str(exc)}


def _resolve_network_info(host: str) -> tuple[list[str], str | None]:
    """Resolve IPv4/IPv6 addresses and best-effort reverse DNS (PTR) for the target host."""
    ips: list[str] = []
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
            if family in (socket.AF_INET, socket.AF_INET6) and sockaddr:
                addr = sockaddr[0]
                if addr not in ips:
                    ips.append(addr)
            if len(ips) >= 8:
                break
    except OSError:
        pass

    rdns: str | None = None
    if ips:
        try:
            rdns = socket.gethostbyaddr(ips[0])[0]
        except OSError:
            rdns = None
    return ips, rdns


def _lookup_ip_intelligence(ip_str: str) -> dict[str, Any]:
    """Passively look up IP scope, ASN, ISP, and geolocation for a resolved IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_link_local:
            return {"ip": ip_str, "is_private": True, "scope": "Private / Local Network"}
    except ValueError:
        return {}

    try:
        resp = httpx.get(
            f"http://ip-api.com/json/{ip_str}",
            params={"fields": "status,country,regionName,city,isp,org,as,asname,reverse,hosting,proxy,mobile,query"},
            timeout=2.5,
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                return {
                    "ip": ip_str,
                    "is_private": False,
                    "country": data.get("country"),
                    "region": data.get("regionName"),
                    "city": data.get("city"),
                    "isp": data.get("isp"),
                    "org": data.get("org"),
                    "asn": data.get("as"),
                    "asname": data.get("asname"),
                    "hosting": data.get("hosting"),
                    "proxy": data.get("proxy"),
                }
    except Exception:
        pass
    return {"ip": ip_str, "is_private": False}


def _normalize_url(raw_url: str) -> tuple[str, str, int, str, str]:
    text = raw_url.strip()
    if not text:
        raise ValueError("URL cannot be empty")
    if "://" not in text:
        text = f"https://{text}"
    parsed = urlparse(text)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme '{scheme}'. Only http and https are allowed.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("URL must include a valid hostname or IP")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME_RE.match(host):
            raise ValueError(f"Invalid hostname in URL: '{host}'")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    normalized = f"{scheme}://{host}:{port}{path}" if parsed.port else f"{scheme}://{host}{path}"
    return normalized, scheme, port, host, path


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _parse_url_components(raw_url: str) -> dict[str, Any]:
    """Decompose a URL into all 8 structural components (scheme, subdomain, SLD, TLD, port, path/slug, query, fragment)."""
    text = raw_url.strip()
    if "://" not in text:
        text = f"https://{text}"
    parsed = urlparse(text)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    is_ip = _is_ip_literal(host)

    subdomain: str | None = None
    sld: str | None = None
    tld: str | None = None

    if is_ip or host == "localhost" or "." not in host:
        sld = host or None
    else:
        parts = [p for p in host.split(".") if p]
        if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTIPART_TLDS:
            tld = "." + ".".join(parts[-2:])
            sld = parts[-3]
            subdomain = ".".join(parts[:-3]) or None
        elif len(parts) >= 2:
            tld = "." + parts[-1]
            sld = parts[-2]
            subdomain = ".".join(parts[:-2]) or None
        else:
            sld = host

    port_explicit = parsed.port
    port = port_explicit or (443 if scheme == "https" else 80)
    raw_path = parsed.path or "/"
    segments = [seg for seg in raw_path.split("/") if seg]
    slug = segments[-1] if segments else None

    sensitive_keys = ("token", "secret", "password", "passwd", "api_key", "apikey", "auth", "key")
    query_params = [
        {
            "key": k,
            "value": "[REDACTED]" if any(s in k.lower() for s in sensitive_keys) else v,
        }
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
    ]

    return {
        "scheme": scheme,
        "is_secure": scheme == "https",
        "host": host,
        "is_ip": is_ip,
        "subdomain": subdomain,
        "sld": sld,
        "tld": tld,
        "port": port,
        "port_explicit": port_explicit,
        "path": raw_path,
        "slug": slug,
        "query_string": parsed.query or None,
        "query_params": query_params,
        "fragment": parsed.fragment or None,
    }


def _score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 35:
        return "D"
    return "F"


def audit_url_posture(
    db: Session,
    url: str,
    authorized_confirmed: bool,
    check_dns: bool = True,
    save_as_findings: bool = False,
    discover_subdomains: bool = True,
    capture_screenshot: bool = False,
    actor: str = "web",
) -> dict[str, Any]:
    """Run non-destructive passive security checks on a public or internal URL."""
    if settings.EMERGENCY_STOP:
        raise EmergencyStopActiveError("Global emergency stop is active; URL auditing is halted.")
    if not authorized_confirmed:
        db.add(
            AuditLog(
                actor=actor,
                action="audit_url",
                decision="DENY",
                target=url[:255],
                reason="Explicit authorization confirmation checkbox was not checked.",
            )
        )
        db.commit()
        raise AuthorizationDeniedError("Explicit authorization confirmation is required before auditing any URL.")

    normalized_url, scheme, port, host, path = _normalize_url(url)
    url_components = _parse_url_components(url)
    db.add(
        AuditLog(
            actor=actor,
            action="audit_url",
            decision="ALLOW",
            target=normalized_url[:255],
            reason="User confirmed explicit authorization for non-destructive passive URL posture audit.",
            authorization_reference="USER-CONFIRMED-URL",
        )
    )
    db.commit()

    weaknesses: list[dict[str, str]] = []
    penalty = 0

    def _add_weakness(title: str, severity: str, category: str, evidence: str, remediation: str) -> None:
        nonlocal penalty
        weights = {"Critical": 30, "High": 20, "Medium": 10, "Low": 5, "Informational": 2}
        penalty += weights.get(severity, 5)
        weaknesses.append(
            {
                "title": title,
                "severity": severity,
                "category": category,
                "evidence": evidence,
                "remediation": remediation,
            }
        )

    # 1. DNS Resolution + Safe HTTP GET + CORS Origin check
    resolved_ips, reverse_dns = _resolve_network_info(host)
    http_info: dict[str, Any] = {"reachable": False}
    cookies_info: list[dict[str, Any]] = []
    cors_info: dict[str, Any] = {}
    header_checks: list[dict[str, Any]] = []
    disclosure_found: dict[str, str] = {}
    redirect_chain: list[dict[str, Any]] = []
    posture_files: dict[str, Any] = {
        "security_txt_present": False,
        "robots_txt_present": False,
        "sitemap_xml_present": False,
        "security_txt_preview": None,
        "robots_txt_preview": None,
    }
    page_meta: dict[str, Any] = {}
    technologies: list[dict[str, str]] = []
    html_hostnames: set[str] = set()
    response_time_ms: float | None = None
    http_version: str | None = None
    page_title: str | None = None
    final_scheme = scheme
    final_host = host
    final_port = port

    try:
        with httpx.Client(follow_redirects=True, max_redirects=settings.MAX_REDIRECTS, timeout=6.0, verify=False) as client:
            t0 = time.perf_counter()
            resp = client.get(normalized_url, headers={"Origin": BENIGN_TEST_ORIGIN, "User-Agent": "RetestKit-Auditor/1.1"})
            response_time_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            http_version = getattr(resp, "http_version", None)
            redirect_chain = [
                {"url": str(r.url), "status_code": r.status_code}
                for r in resp.history
            ] + [{"url": str(resp.url), "status_code": resp.status_code}]

            final_parsed = urlparse(str(resp.url))
            final_scheme = (final_parsed.scheme or scheme).lower()
            final_host = (final_parsed.hostname or host).lower()
            final_port = final_parsed.port or (443 if final_scheme == "https" else 80)
            if final_host != host:
                resolved_ips, reverse_dns = _resolve_network_info(final_host)

            content_type = resp.headers.get("content-type", "").lower()
            body_size_bytes = len(resp.content or b"")
            raw_headers = {k.lower(): v for k, v in resp.headers.items()}
            redacted_headers = redact_sensitive_data(raw_headers)
            raw_cookies = resp.headers.get_list("set-cookie")
            cookies_info = [_parse_cookie_flags(c) for c in raw_cookies]

            if "html" in content_type and resp.text:
                m_title = _TITLE_RE.search(resp.text[:32768])
                if m_title:
                    cleaned_title = " ".join(html.unescape(m_title.group(1)).split())
                    page_title = cleaned_title[:120] if cleaned_title else None
                page_meta, technologies, html_hostnames = _extract_page_intelligence(
                    resp.text, str(resp.url), raw_headers, cookies_info, body_size_bytes, content_type
                )
            else:
                page_meta = {"body_size_bytes": body_size_bytes, "content_type": content_type}

            http_info = {
                "reachable": True,
                "status_code": resp.status_code,
                "final_url": str(resp.url),
                "https_enforced": final_scheme == "https",
                "http_version": http_version,
                "response_time_ms": response_time_ms,
                "page_title": page_title,
                "redirect_chain": redirect_chain,
                "headers": redacted_headers,
            }

            if page_meta.get("mixed_content_count", 0) > 0:
                _add_weakness(
                    "Mixed Content References on HTTPS Page",
                    "Low",
                    "Transport",
                    f"Detected {page_meta['mixed_content_count']} http:// asset reference(s) on HTTPS page.",
                    "Upgrade all embedded scripts, stylesheets, and images to HTTPS.",
                )
            if page_meta.get("scripts_missing_sri", 0) > 0:
                _add_weakness(
                    "External Scripts Missing Subresource Integrity (SRI)",
                    "Informational",
                    "Client Security",
                    f"{page_meta['scripts_missing_sri']} external <script> tag(s) lack an integrity attribute.",
                    "Add SRI integrity hashes to third-party script tags.",
                )

            if final_scheme != "https":
                _add_weakness(
                    "Unencrypted HTTP Endpoint (No HTTPS Redirect)",
                    "High",
                    "Transport",
                    f"Final URL is {resp.url}",
                    "Serve traffic exclusively over HTTPS and redirect HTTP (80) to HTTPS (443).",
                )

            for hdr, sev, rem in SECURITY_HEADERS_POLICY:
                present = hdr in raw_headers
                header_checks.append(
                    {
                        "header": hdr,
                        "present": present,
                        "value": redacted_headers.get(hdr),
                        "severity": sev,
                        "recommendation": rem,
                    }
                )
                if not present:
                    _add_weakness(
                        f"Missing Security Header: {hdr}",
                        sev,
                        "HTTP Headers",
                        f"Header '{hdr}' absent in response from {resp.url}",
                        rem,
                    )

            for dhdr in DISCLOSURE_HEADERS:
                if dhdr in raw_headers:
                    disclosure_found[dhdr] = str(redacted_headers.get(dhdr, raw_headers[dhdr]))
                    _add_weakness(
                        f"Technology Disclosure Header ({dhdr})",
                        "Low",
                        "Information Disclosure",
                        f"{dhdr}: {raw_headers[dhdr]}",
                        f"Remove or obfuscate the '{dhdr}' response header.",
                    )

            # Passive security posture files
            base_origin = f"{final_scheme}://{final_host}" + (
                f":{final_port}" if (final_scheme == "https" and final_port != 443) or (final_scheme == "http" and final_port != 80) else ""
            )
            for key_name, rel_path, preview_key in (
                ("security_txt_present", "/.well-known/security.txt", "security_txt_preview"),
                ("robots_txt_present", "/robots.txt", "robots_txt_preview"),
                ("sitemap_xml_present", "/sitemap.xml", None),
            ):
                try:
                    p_resp = client.get(f"{base_origin}{rel_path}", timeout=2.5, headers={"User-Agent": "RetestKit-Auditor/1.1"})
                    ok = p_resp.status_code == 200 and len(p_resp.content) > 0
                    posture_files[key_name] = ok
                    if ok and preview_key and p_resp.text:
                        posture_files[preview_key] = p_resp.text[:600]
                except httpx.HTTPError:
                    posture_files[key_name] = False

            # Cookies (never store values)
            for ck in cookies_info:
                missing_flags = []
                if not ck["secure"]:
                    missing_flags.append("Secure")
                if not ck["httponly"]:
                    missing_flags.append("HttpOnly")
                if not ck["samesite"]:
                    missing_flags.append("SameSite")
                if missing_flags:
                    _add_weakness(
                        f"Cookie '{ck['name']}' Missing Security Flags",
                        "Medium",
                        "Cookies",
                        f"Missing flags: {', '.join(missing_flags)}",
                        "Set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies.",
                    )

            # CORS
            acao = resp.headers.get("access-control-allow-origin")
            acac = resp.headers.get("access-control-allow-credentials")
            cors_info = {"acao": acao, "acac": acac}
            if acao == BENIGN_TEST_ORIGIN:
                _add_weakness(
                    "CORS Arbitrary Origin Reflection",
                    "High",
                    "CORS",
                    f"Server echoed untrusted Origin '{BENIGN_TEST_ORIGIN}'",
                    "Validate Origin against an explicit server-side allowlist.",
                )
            elif acao == "*" and str(acac or "").lower() == "true":
                _add_weakness(
                    "CORS Wildcard (*) with Credentials Enabled",
                    "High",
                    "CORS",
                    "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
                    "Never combine wildcard origins with Allow-Credentials: true.",
                )
    except httpx.HTTPError as exc:
        http_info = {"reachable": False, "error": str(exc)}
        _add_weakness(
            "Target HTTP Endpoint Unreachable",
            "Informational",
            "Connectivity",
            str(exc),
            "Verify network connectivity, firewall rules, and target availability.",
        )

    # 2. TLS & X.509 Check (if HTTPS)
    tls_info: dict[str, Any] = {"checked": False}
    if final_scheme == "https":
        probes = {
            lbl: _probe_single_tls_version(final_host, final_port, final_host, ver, 3.0, False)
            for lbl, ver in TLS_VERSIONS.items()
        }
        supported = [lbl for lbl, res in probes.items() if res == "supported"]
        cert = _inspect_certificate(final_host, final_port, final_host, 3.0) if supported else {}
        tls_info = {"checked": True, "supported_versions": supported, "probes": probes, "certificate": cert}

        obsolete = [v for v in ("TLSv1.0", "TLSv1.1") if v in supported]
        if obsolete:
            _add_weakness(
                f"Obsolete TLS Version(s) Enabled ({', '.join(obsolete)})",
                "High",
                "TLS",
                f"Negotiated obsolete TLS: {obsolete}",
                "Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3.",
            )
        days_left = cert.get("days_until_expiry")
        if cert.get("cert_valid") is False:
            _add_weakness(
                "Untrusted or Invalid TLS Certificate",
                "High",
                "TLS Certificate",
                cert.get("cert_error") or "Certificate chain or hostname verification failed.",
                "Install a valid certificate trusted by standard CAs matching the target hostname.",
            )
        if days_left is not None and days_left < 0:
            _add_weakness(
                "Expired TLS Certificate",
                "Critical",
                "TLS Certificate",
                f"Certificate expired {abs(days_left)} days ago ({cert.get('not_after')})",
                "Renew and deploy a valid X.509 certificate immediately.",
            )
        elif days_left is not None and days_left < 15:
            _add_weakness(
                "TLS Certificate Expiring Soon",
                "Medium",
                "TLS Certificate",
                f"Certificate expires in {days_left} days ({cert.get('not_after')})",
                "Renew the TLS certificate before expiration.",
            )

    # 3. Extended DNS Intelligence (SPF, DMARC, MX, NS, CAA, Verification Tokens)
    dns_info: dict[str, Any] = {"checked": False}
    if check_dns and not _is_ip_literal(final_host):
        dns_info = _query_extended_dns(final_host)
        spf = dns_info.get("spf", [])
        dmarc = dns_info.get("dmarc", [])
        if not spf:
            _add_weakness(
                "Missing DNS SPF Record",
                "Low",
                "DNS / Email",
                f"No v=spf1 TXT record found for {final_host}",
                "Publish an SPF TXT record to restrict authorized mail senders.",
            )
        if not dmarc:
            _add_weakness(
                "Missing DNS DMARC Record",
                "Low",
                "DNS / Email",
                f"No v=DMARC1 TXT record found at _dmarc.{final_host}",
                "Publish a DMARC record with p=quarantine or p=reject.",
            )

    # 4. Passive Subdomain Discovery (crt.sh + TLS SANs + HTML links)
    tls_sans = list(tls_info.get("certificate", {}).get("san_dns") or [])
    subdomains_info: dict[str, Any] = {"checked": False, "apex_domain": None, "count": 0, "sources": {}, "items": []}
    if discover_subdomains:
        subdomains_info = _discover_subdomains(final_host, tls_sans, html_hostnames)

    # 5. Headless Browser Live Screenshot (optional)
    screenshot_info: dict[str, Any] = {"captured": False, "reason": "Screenshot capture disabled."}
    if capture_screenshot:
        if http_info.get("reachable"):
            screenshot_info = _capture_screenshot(http_info.get("final_url") or normalized_url)
        else:
            screenshot_info = {"captured": False, "reason": "Target unreachable; screenshot skipped."}

    ip_intel = _lookup_ip_intelligence(resolved_ips[0]) if resolved_ips else {}
    audit_id = f"AUD-{uuid.uuid4().hex[:8].upper()}"

    weaknesses.sort(key=lambda w: _SEVERITY_ORDER.get(w["severity"], 99))
    score = max(0, min(100, 100 - penalty))
    grade = _score_to_grade(score)

    created_finding_id: str | None = None
    if save_as_findings and http_info.get("reachable"):
        slug = re.sub(r"[^a-zA-Z0-9]+", "-", final_host).strip("-").upper()[:24]
        asset_id = f"ASSET-URL-{slug}"
        test_id = f"TEST-URL-{slug}"
        finding_id = f"FIND-URL-{slug}-{uuid.uuid4().hex[:4].upper()}"

        asset = db.query(Asset).filter(Asset.asset_id == asset_id).first()
        if asset is None:
            asset = Asset(asset_id=asset_id, host=final_host, owner="appsec", enabled=True)
            db.add(asset)
        asset.allowed_ports_json = json.dumps([final_port])
        asset.allowed_protocols_json = json.dumps([final_scheme.upper()])
        asset.enabled = True
        db.flush()

        now = datetime.now(timezone.utc)
        if not asset.authorizations:
            db.add(
                Authorization(
                    asset_db_id=asset.id,
                    authorization_reference="AUTH-URL-AUDIT",
                    authorization_start=now - timedelta(minutes=5),
                    authorization_end=now + timedelta(days=30),
                    enabled=True,
                )
            )

        TESTS_DIR.mkdir(parents=True, exist_ok=True)
        yaml_file = TESTS_DIR / f"test_url_{slug.lower()}.yaml"
        yaml_file.write_text(
            f"""test_id: {test_id}
name: URL Security Headers ({final_host})
description: Auto-generated non-destructive header check from URL Auditor.
category: web
finding_reference: {finding_id}
definition_version: "1.0.0"
target:
  host: {final_host}
  port: {final_port}
  protocol: {final_scheme.upper()}
  path: {path}
verification_method: http_headers
expected_state:
  http_method: GET
  verify_tls: false
  required_headers:
    Strict-Transport-Security:
      contains: max-age=
    Content-Security-Policy: "*"
    X-Content-Type-Options:
      equals: nosniff
    X-Frame-Options: "*"
timeout_seconds: 5.0
risk_classification: Medium
""",
            encoding="utf-8",
        )
        sync_tests_directory(db, TESTS_DIR)

        top_sev = "High" if any(w["severity"] in {"Critical", "High"} for w in weaknesses) else "Medium"
        upsert_finding(
            db,
            {
                "finding_id": finding_id,
                "title": f"Web Posture Weaknesses on {final_host}",
                "description": f"URL Auditor found {len(weaknesses)} weakness(es) on {normalized_url} (Grade {grade}).",
                "severity": top_sev,
                "asset_id": asset_id,
                "asset": final_host,
                "owner": "appsec",
                "source": "url-auditor",
                "test_ids": [test_id],
            },
        )
        db.commit()
        created_finding_id = finding_id

    result = {
        "audit_id": audit_id,
        "url": url,
        "normalized_url": normalized_url,
        "url_components": url_components,
        "host": final_host,
        "resolved_ips": resolved_ips,
        "reverse_dns": reverse_dns,
        "ip_intel": ip_intel,
        "response_time_ms": response_time_ms,
        "http_version": http_version,
        "page_title": page_title,
        "redirect_chain": redirect_chain,
        "header_checks": header_checks,
        "disclosure_headers": disclosure_found,
        "posture_files": posture_files,
        "page_meta": page_meta,
        "technologies": technologies,
        "subdomains": subdomains_info,
        "screenshot": screenshot_info,
        "score": score,
        "grade": grade,
        "weaknesses_count": len(weaknesses),
        "weaknesses": weaknesses,
        "http": http_info,
        "tls": tls_info,
        "cookies": cookies_info,
        "cors": cors_info,
        "dns": dns_info,
        "saved_finding_id": created_finding_id,
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }
    URL_AUDIT_HISTORY.appendleft(result)
    return result


def get_url_audit_history() -> list[dict[str, Any]]:
    """Return recent URL security audits."""
    return list(URL_AUDIT_HISTORY)
