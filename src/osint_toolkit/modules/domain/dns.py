"""DNS records, SPF, and DMARC collection module using dnspython."""

from __future__ import annotations

import logging
from typing import Any

import dns.exception
import dns.resolver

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

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "CAA")


def _decode_txt_rdata(rdata: Any) -> str:
    strings = getattr(rdata, "strings", None)
    if strings is not None:
        return b"".join(
            part if isinstance(part, bytes) else str(part).encode("utf-8")
            for part in strings
        ).decode("utf-8", errors="replace")
    return str(rdata.to_text()).strip('"')


def _parse_spf(txt_records: list[str]) -> dict[str, Any]:
    spf_records = [
        txt for txt in txt_records
        if txt.lower() == "v=spf1" or txt.lower().startswith("v=spf1 ")
    ]
    if not spf_records:
        return {
            "present": False,
            "records": [],
            "all_mechanism": None,
            "includes": [],
            "redirect": None,
        }

    primary = spf_records[0]
    tokens = primary.split()
    all_mechanism: str | None = None
    includes: list[str] = []
    redirect: str | None = None

    for token in tokens[1:]:
        lowered = token.lower()
        if lowered in {"-all", "~all", "?all", "+all", "all"}:
            all_mechanism = "+all" if lowered == "all" else lowered
        elif lowered.startswith("include:"):
            includes.append(token.split(":", 1)[1])
        elif lowered.startswith("redirect="):
            redirect = token.split("=", 1)[1]

    return {
        "present": True,
        "records": spf_records,
        "all_mechanism": all_mechanism,
        "includes": includes,
        "redirect": redirect,
    }


def _parse_dmarc(txt_records: list[str]) -> dict[str, Any]:
    dmarc_records = [
        txt for txt in txt_records
        if txt.lower().startswith("v=dmarc1")
    ]
    if not dmarc_records:
        return {
            "present": False,
            "records": [],
            "policy": None,
            "subdomain_policy": None,
            "pct": None,
            "rua": [],
            "ruf": [],
        }

    tags: dict[str, str] = {}
    for part in dmarc_records[0].split(";"):
        piece = part.strip()
        if "=" in piece:
            key, value = piece.split("=", 1)
            tags[key.strip().lower()] = value.strip()

    policy = tags.get("p")
    sub_policy = tags.get("sp")
    pct_raw = tags.get("pct")
    try:
        pct = int(pct_raw) if pct_raw is not None else None
    except ValueError:
        pct = None

    rua = [item.strip() for item in tags.get("rua", "").split(",") if item.strip()]
    ruf = [item.strip() for item in tags.get("ruf", "").split(",") if item.strip()]

    return {
        "present": True,
        "records": dmarc_records,
        "policy": policy.lower() if policy else None,
        "subdomain_policy": sub_policy.lower() if sub_policy else None,
        "pct": pct,
        "rua": rua,
        "ruf": ruf,
    }


def _format_rdata(rdtype: str, rdata: Any) -> Any:
    if rdtype in {"A", "AAAA"}:
        return str(rdata.address)
    if rdtype == "MX":
        return {
            "preference": int(rdata.preference),
            "exchange": str(rdata.exchange).rstrip(".").lower(),
        }
    if rdtype in {"NS", "CNAME"}:
        return str(rdata.target).rstrip(".").lower()
    if rdtype == "TXT":
        return _decode_txt_rdata(rdata)
    if rdtype == "SOA":
        return {
            "mname": str(rdata.mname).rstrip(".").lower(),
            "rname": str(rdata.rname).rstrip(".").lower(),
            "serial": int(rdata.serial),
            "refresh": int(rdata.refresh),
            "retry": int(rdata.retry),
            "expire": int(rdata.expire),
            "minimum": int(rdata.minimum),
        }
    if rdtype == "CAA":
        raw_val = getattr(rdata, "value", b"")
        val_str = (
            raw_val.decode("utf-8", errors="replace")
            if isinstance(raw_val, bytes)
            else str(raw_val)
        )
        return {
            "flags": int(rdata.flags),
            "tag": str(rdata.tag),
            "value": val_str,
        }
    return str(rdata.to_text())


@register_module
class DomainDnsModule(BaseModule):
    """Resolve core DNS records plus SPF and DMARC policies."""

    name = "domain.dns"
    supported_targets = (TargetType.DOMAIN,)

    def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
        domain = target.value
        started_at = utc_now()
        timeout = ctx.settings.http_timeout
        records: dict[str, list[Any]] = {rdtype: [] for rdtype in RECORD_TYPES}
        errors: list[str] = []
        nxdomain_hits = 0
        successful_queries = 0

        for rdtype in RECORD_TYPES:
            try:
                answer = dns.resolver.resolve(domain, rdtype, lifetime=timeout)
                parsed_items = [_format_rdata(rdtype, rdata) for rdata in answer]
                if rdtype == "MX":
                    parsed_items.sort(key=lambda item: (item["preference"], item["exchange"]))
                records[rdtype] = parsed_items
                successful_queries += 1
            except dns.resolver.NoAnswer:
                records[rdtype] = []
                successful_queries += 1
            except dns.resolver.NXDOMAIN:
                records[rdtype] = []
                nxdomain_hits += 1
                successful_queries += 1
            except (dns.exception.DNSException, ValueError, TypeError, AttributeError) as exc:
                errors.append(f"DNS {rdtype} lookup failed: {exc}")

        dmarc_qname = f"_dmarc.{domain}"
        dmarc_txt: list[str] = []
        try:
            dmarc_answer = dns.resolver.resolve(dmarc_qname, "TXT", lifetime=timeout)
            dmarc_txt = [_decode_txt_rdata(rdata) for rdata in dmarc_answer]
            successful_queries += 1
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            dmarc_txt = []
            successful_queries += 1
        except (dns.exception.DNSException, ValueError, TypeError, AttributeError) as exc:
            errors.append(f"DNS DMARC lookup failed: {exc}")

        spf_data = _parse_spf(records["TXT"])
        dmarc_data = _parse_dmarc(dmarc_txt)

        dns_source = Source(name="DNS", url=f"dns://{domain}", retrieved_at=utc_now())
        dmarc_source = Source(name="DNS", url=f"dns://{dmarc_qname}", retrieved_at=utc_now())

        findings = [
            Finding(
                module=self.name,
                category="dns_records",
                title=f"DNS records for {domain}",
                data={
                    "records": records,
                    "nxdomain": nxdomain_hits == len(RECORD_TYPES),
                },
                severity=Severity.INFO,
                sources=[dns_source],
            ),
            Finding(
                module=self.name,
                category="spf",
                title=f"SPF policy for {domain}",
                data=spf_data,
                severity=Severity.INFO,
                sources=[dns_source],
            ),
            Finding(
                module=self.name,
                category="dmarc",
                title=f"DMARC policy for {domain}",
                data=dmarc_data,
                severity=Severity.INFO,
                sources=[dmarc_source],
            ),
        ]

        domain_entity = Entity(type=EntityType.DOMAIN, value=domain)
        entities: list[Entity] = [domain_entity]
        relationships: list[Relationship] = []

        for ip_addr in records["A"]:
            ip_entity = Entity(type=EntityType.IP, value=ip_addr, attributes={"version": 4})
            entities.append(ip_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=ip_entity, kind="resolves_to")
            )

        for ip_addr in records["AAAA"]:
            ip_entity = Entity(type=EntityType.IP, value=ip_addr, attributes={"version": 6})
            entities.append(ip_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=ip_entity, kind="resolves_to")
            )

        for ns in records["NS"]:
            ns_entity = Entity(
                type=EntityType.HOSTNAME,
                value=ns,
                attributes={"role": "nameserver"},
            )
            entities.append(ns_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=ns_entity, kind="uses_nameserver")
            )

        for mx in records["MX"]:
            mx_entity = Entity(
                type=EntityType.HOSTNAME,
                value=mx["exchange"],
                attributes={"role": "mail_server", "preference": mx["preference"]},
            )
            entities.append(mx_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=mx_entity, kind="uses_mail_server")
            )

        for cname in records["CNAME"]:
            cname_entity = Entity(
                type=EntityType.HOSTNAME,
                value=cname,
                attributes={"role": "cname"},
            )
            entities.append(cname_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=cname_entity, kind="aliases_to")
            )

        if not errors:
            status = ModuleStatus.OK
        elif successful_queries == 0:
            status = ModuleStatus.ERROR
        else:
            status = ModuleStatus.PARTIAL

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
