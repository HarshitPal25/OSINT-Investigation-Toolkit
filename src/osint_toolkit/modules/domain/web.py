"""Web fingerprinting module (skipped when --passive-only is set)."""

from __future__ import annotations

import json
import logging
import re
from functools import lru_cache
from importlib import resources
from typing import Any

import httpx
from bs4 import BeautifulSoup

from osint_toolkit.http import HttpClientError
from osint_toolkit.models import (
    Entity,
    EntityType,
    Finding,
    ModuleResult,
    ModuleStatus,
    Relationship,
    Severity,
    Source,
    Target,
    TargetType,
    utc_now,
)
from osint_toolkit.modules.base import BaseModule, ModuleContext, register_module

logger = logging.getLogger(__name__)

MAX_REDIRECTS = 3
SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)


@lru_cache(maxsize=1)
def load_signatures() -> list[dict[str, Any]]:
    """Load the bundled web technology signature definitions."""
    raw = (
        resources.files("osint_toolkit.modules.domain")
        .joinpath("signatures.json")
        .read_text(encoding="utf-8")
    )
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("signatures.json must contain a JSON array.")
    return data


def _extract_cookie_names(response: httpx.Response) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()

    for name in response.cookies.keys():
        if name not in seen:
            seen.add(name)
            names.append(name)

    for header_val in response.headers.get_list("set-cookie"):
        cookie_part = header_val.split(";", 1)[0].strip()
        if "=" in cookie_part:
            cookie_name = cookie_part.split("=", 1)[0].strip()
            if cookie_name and cookie_name not in seen:
                seen.add(cookie_name)
                names.append(cookie_name)

    return names


def _match_patterns(patterns: list[str], values: list[str]) -> tuple[bool, str | None]:
    for pattern in patterns:
        regex = re.compile(pattern, re.IGNORECASE)
        for value in values:
            match = regex.search(value)
            if match:
                version = match.group(1) if match.lastindex and match.group(1) else None
                return True, version
    return False, None


def detect_technologies(
    *,
    headers: httpx.Headers,
    cookies: list[str],
    meta_generator: str | None,
    scripts: list[str],
    stylesheets: list[str],
    html_text: str,
    signatures: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Match extracted HTTP/HTML signals against bundled technology signatures."""
    sigs = signatures if signatures is not None else load_signatures()
    detected: list[dict[str, Any]] = []

    for sig in sigs:
        evidence: list[str] = []
        version: str | None = None

        for header_name, patterns in (sig.get("headers") or {}).items():
            header_vals = headers.get_list(header_name)
            if header_vals:
                matched, ver = _match_patterns(patterns, header_vals)
                if matched:
                    evidence.append(f"header:{header_name}")
                    version = version or ver

        cookie_patterns = sig.get("cookies") or []
        if cookie_patterns and cookies:
            matched, ver = _match_patterns(cookie_patterns, cookies)
            if matched:
                evidence.append("cookie")
                version = version or ver

        gen_patterns = sig.get("meta_generator") or []
        if gen_patterns and meta_generator:
            matched, ver = _match_patterns(gen_patterns, [meta_generator])
            if matched:
                evidence.append("meta:generator")
                version = version or ver

        script_patterns = sig.get("scripts") or []
        if script_patterns and scripts:
            matched, ver = _match_patterns(script_patterns, scripts)
            if matched:
                evidence.append("script")
                version = version or ver

        css_patterns = sig.get("stylesheets") or []
        if css_patterns and stylesheets:
            matched, ver = _match_patterns(css_patterns, stylesheets)
            if matched:
                evidence.append("stylesheet")
                version = version or ver

        html_patterns = sig.get("html") or []
        if html_patterns and html_text:
            matched, ver = _match_patterns(html_patterns, [html_text])
            if matched:
                evidence.append("html")
                version = version or ver

        if evidence:
            detected.append(
                {
                    "name": sig["name"],
                    "category": sig.get("category", "Other"),
                    "version": version,
                    "evidence": evidence,
                }
            )

    return detected


def _parse_homepage(response: httpx.Response) -> dict[str, Any]:
    html_text = response.text
    soup = BeautifulSoup(html_text, "html.parser")

    title: str | None = None
    if soup.title and soup.title.string:
        title = " ".join(soup.title.string.split()) or None

    meta_generator: str | None = None
    for meta in soup.find_all("meta"):
        name_attr = meta.get("name")
        if isinstance(name_attr, str) and name_attr.strip().lower() == "generator":
            content_attr = meta.get("content")
            if isinstance(content_attr, str) and content_attr.strip():
                meta_generator = content_attr.strip()
                break

    scripts: list[str] = []
    seen_scripts: set[str] = set()
    for tag in soup.find_all("script", src=True):
        src = str(tag["src"]).strip()
        if src and src not in seen_scripts:
            seen_scripts.add(src)
            scripts.append(src)

    stylesheets: list[str] = []
    seen_css: set[str] = set()
    for tag in soup.find_all("link", href=True):
        rel = [str(r).lower() for r in (tag.get("rel") or [])]
        if "stylesheet" in rel:
            href = str(tag["href"]).strip()
            if href and href not in seen_css:
                seen_css.add(href)
                stylesheets.append(href)

    cookies = _extract_cookie_names(response)
    technologies = detect_technologies(
        headers=response.headers,
        cookies=cookies,
        meta_generator=meta_generator,
        scripts=scripts,
        stylesheets=stylesheets,
        html_text=html_text,
    )

    security_headers: dict[str, dict[str, Any]] = {}
    missing_security_headers: list[str] = []
    for header in SECURITY_HEADERS:
        val = response.headers.get(header)
        present = val is not None and bool(val.strip())
        security_headers[header] = {"present": present, "value": val}
        if not present:
            missing_security_headers.append(header)

    return {
        "url": str(response.url),
        "status_code": response.status_code,
        "title": title,
        "server": response.headers.get("server"),
        "x_powered_by": response.headers.get("x-powered-by"),
        "cookies": cookies,
        "meta_generator": meta_generator,
        "scripts": scripts,
        "stylesheets": stylesheets,
        "technologies": technologies,
        "security_headers": security_headers,
        "missing_security_headers": missing_security_headers,
    }


def _looks_like_html(response: httpx.Response) -> bool:
    ctype = (response.headers.get("content-type") or "").lower()
    if "text/html" in ctype:
        return True
    head = response.text[:256].lstrip().lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


def _fetch_auxiliary_text(
    ctx: ModuleContext,
    url: str,
) -> tuple[dict[str, Any], str | None]:
    try:
        resp = ctx.http_client.get(url, max_redirects=MAX_REDIRECTS, check_ssrf=True)
    except (httpx.HTTPError, HttpClientError) as exc:
        return {"url": url, "present": False, "status_code": None}, f"{url}: {exc}"

    present = resp.status_code == 200 and bool(resp.text.strip()) and not _looks_like_html(resp)
    preview = resp.text[:1000] if present else None
    return {
        "url": str(resp.url),
        "present": present,
        "status_code": resp.status_code,
        "preview": preview,
    }, None


@register_module
class DomainWebModule(BaseModule):
    """Fingerprint target web server, technologies, security headers, and well-known files."""

    name = "domain.web"
    supported_targets = (TargetType.DOMAIN,)

    def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
        domain = target.value
        started_at = utc_now()

        if ctx.passive_only:
            return ModuleResult(
                module=self.name,
                status=ModuleStatus.OK,
                findings=[
                    Finding(
                        module=self.name,
                        category="web_skipped",
                        title="Web fingerprinting skipped (--passive-only)",
                        data={"skipped": True, "reason": "passive_only"},
                        severity=Severity.INFO,
                        sources=[],
                    )
                ],
                started_at=started_at,
                finished_at=utc_now(),
            )

        base_url = f"https://{domain}/"
        robots_url = f"https://{domain}/robots.txt"
        security_url = f"https://{domain}/.well-known/security.txt"
        errors: list[str] = []

        try:
            home_resp = ctx.http_client.get(base_url, max_redirects=MAX_REDIRECTS, check_ssrf=True)
        except (httpx.HTTPError, HttpClientError) as exc:
            logger.warning("Web fingerprint failed for %s: %s", base_url, exc)
            return ModuleResult(
                module=self.name,
                status=ModuleStatus.ERROR,
                errors=[f"Homepage fetch failed: {exc}"],
                started_at=started_at,
                finished_at=utc_now(),
            )

        home_data = _parse_homepage(home_resp)
        home_source = Source(name="Web Homepage", url=str(home_resp.url), retrieved_at=utc_now())

        robots_data, robots_err = _fetch_auxiliary_text(ctx, robots_url)
        if robots_err:
            errors.append(f"robots.txt fetch failed ({robots_err})")

        security_data, security_err = _fetch_auxiliary_text(ctx, security_url)
        if security_err:
            errors.append(f"security.txt fetch failed ({security_err})")

        findings = [
            Finding(
                module=self.name,
                category="web_fingerprint",
                title=f"Web fingerprint for {domain}",
                data=home_data,
                severity=Severity.INFO,
                sources=[home_source],
            ),
            Finding(
                module=self.name,
                category="security_headers",
                title=f"Security headers for {domain}",
                data={
                    "headers": home_data["security_headers"],
                    "missing": home_data["missing_security_headers"],
                },
                severity=Severity.INFO,
                sources=[home_source],
            ),
            Finding(
                module=self.name,
                category="robots_txt",
                title=f"robots.txt status for {domain}",
                data=robots_data,
                severity=Severity.INFO,
                sources=[Source(name="robots.txt", url=robots_url, retrieved_at=utc_now())],
            ),
            Finding(
                module=self.name,
                category="security_txt",
                title=f"security.txt status for {domain}",
                data=security_data,
                severity=Severity.INFO,
                sources=[Source(name="security.txt", url=security_url, retrieved_at=utc_now())],
            ),
        ]

        domain_entity = Entity(type=EntityType.DOMAIN, value=domain)
        entities: list[Entity] = [domain_entity]
        relationships: list[Relationship] = []

        for tech in home_data["technologies"]:
            sw_entity = Entity(
                type=EntityType.SOFTWARE,
                value=tech["name"],
                attributes={
                    "category": tech["category"],
                    "version": tech["version"],
                    "evidence": tech["evidence"],
                },
            )
            entities.append(sw_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=sw_entity, kind="uses_technology")
            )

        status = ModuleStatus.PARTIAL if errors else ModuleStatus.OK
        return ModuleResult(
            module=self.name,
            status=status,
            findings=findings,
            entities=entities,
            relationships=relationships,
            errors=errors,
            started_at=started_at,
            finished_at=utc_now(),
        )
