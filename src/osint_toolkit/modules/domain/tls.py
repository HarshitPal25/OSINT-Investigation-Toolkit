"""TLS certificate inspection module (skipped when --passive-only is set)."""

from __future__ import annotations

import logging
import socket
import ssl
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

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


def fetch_peer_certificate_der(domain: str, timeout: float) -> bytes:
    """Perform a single unverified TLS handshake on port 443 and return DER cert bytes."""
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ssl_ctx.check_hostname = False
    # Verification is intentionally disabled here so expired or self-signed certs can be inspected.
    ssl_ctx.verify_mode = ssl.CERT_NONE  # noqa: S501

    with socket.create_connection((domain, 443), timeout=timeout) as sock:
        with ssl_ctx.wrap_socket(sock, server_hostname=domain) as tls_sock:
            der_bytes = tls_sock.getpeercert(binary_form=True)
            if not der_bytes:
                raise ValueError(f"No peer certificate returned by {domain}:443.")
            return der_bytes


def _extract_name_attrs(name: x509.Name) -> dict[str, str]:
    attrs: dict[str, str] = {}
    mapping = (
        ("common_name", NameOID.COMMON_NAME),
        ("organization", NameOID.ORGANIZATION_NAME),
        ("country", NameOID.COUNTRY_NAME),
    )
    for key, oid in mapping:
        values = name.get_attributes_for_oid(oid)
        if values:
            attrs[key] = str(values[0].value)
    return attrs


def _describe_public_key(public_key: Any) -> tuple[str, int | None]:
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return f"EC ({public_key.curve.name})", public_key.key_size
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 448
    return type(public_key).__name__, getattr(public_key, "key_size", None)


def parse_certificate_der(der_bytes: bytes, domain: str) -> dict[str, Any]:
    """Parse DER-encoded X.509 certificate metadata and SAN subdomains."""
    cert = x509.load_der_x509_certificate(der_bytes)
    subject = _extract_name_attrs(cert.subject)
    issuer = _extract_name_attrs(cert.issuer)

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        raw_sans = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        raw_sans = []

    sans: list[str] = []
    seen_san: set[str] = set()
    for name in raw_sans:
        cleaned = name.strip().rstrip(".").lower()
        if cleaned and cleaned not in seen_san:
            seen_san.add(cleaned)
            sans.append(cleaned)

    suffix = f".{domain}"
    san_subdomains = [
        name for name in sans
        if "*" not in name and name.endswith(suffix) and name != domain
    ]

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    now = utc_now()
    days_until_expiry = (not_after - now).days
    is_expired = not_after <= now

    sig_alg = cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string
    key_type, key_size = _describe_public_key(cert.public_key())

    return {
        "subject": subject,
        "subject_rfc4514": cert.subject.rfc4514_string(),
        "issuer": issuer,
        "issuer_rfc4514": cert.issuer.rfc4514_string(),
        "san": sans,
        "san_subdomains": san_subdomains,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_until_expiry": days_until_expiry,
        "is_expired": is_expired,
        "signature_algorithm": sig_alg,
        "key_type": key_type,
        "key_size": key_size,
    }


@register_module
class DomainTlsModule(BaseModule):
    """Inspect the TLS certificate presented on port 443."""

    name = "domain.tls"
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
                        category="tls_skipped",
                        title="TLS inspection skipped (--passive-only)",
                        data={"skipped": True, "reason": "passive_only"},
                        severity=Severity.INFO,
                        sources=[],
                    )
                ],
                started_at=started_at,
                finished_at=utc_now(),
            )

        tls_url = f"tls://{domain}:443"
        try:
            ctx.http_client.validate_url(f"https://{domain}:443/")
            der_bytes = fetch_peer_certificate_der(domain, timeout=ctx.settings.http_timeout)
            cert_data = parse_certificate_der(der_bytes, domain)
        except (OSError, ssl.SSLError, HttpClientError, ValueError) as exc:
            logger.warning("TLS inspection failed for %s: %s", domain, exc)
            return ModuleResult(
                module=self.name,
                status=ModuleStatus.ERROR,
                errors=[f"TLS inspection failed: {exc}"],
                started_at=started_at,
                finished_at=utc_now(),
            )

        source = Source(name="TLS Certificate", url=tls_url, retrieved_at=utc_now())
        finding = Finding(
            module=self.name,
            category="tls_certificate",
            title=f"TLS certificate for {domain}",
            data=cert_data,
            severity=Severity.INFO,
            sources=[source],
        )

        domain_entity = Entity(type=EntityType.DOMAIN, value=domain)
        entities: list[Entity] = [domain_entity]
        relationships: list[Relationship] = []

        for sub in cert_data["san_subdomains"]:
            sub_entity = Entity(
                type=EntityType.HOSTNAME,
                value=sub,
                attributes={"role": "subdomain", "source": "tls_san"},
            )
            entities.append(sub_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=sub_entity, kind="has_subdomain")
            )

        subject_org = cert_data["subject"].get("organization")
        if subject_org:
            org_entity = Entity(
                type=EntityType.ORG,
                value=subject_org,
                attributes={"role": "certificate_subject"},
            )
            entities.append(org_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=org_entity, kind="issued_to_org")
            )

        issuer_org = cert_data["issuer"].get("organization")
        if issuer_org:
            issuer_entity = Entity(
                type=EntityType.ORG,
                value=issuer_org,
                attributes={"role": "certificate_issuer"},
            )
            entities.append(issuer_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=issuer_entity, kind="issued_by")
            )

        return ModuleResult(
            module=self.name,
            status=ModuleStatus.OK,
            findings=[finding],
            entities=entities,
            relationships=relationships,
            started_at=started_at,
            finished_at=utc_now(),
        )
