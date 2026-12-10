"""Registration data module using RDAP with python-whois fallback."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

import httpx
import whois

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

RDAP_BASE_URL = "https://rdap.org/domain"
_REDACTED_MARKERS = (
    "redacted",
    "privacy",
    "not disclosed",
    "statutory masking",
    "gdpr",
    "data protected",
    "withheld",
    "please query",
)


def _parse_datetime(value: Any) -> datetime | None:
    if isinstance(value, list):
        for item in value:
            parsed = _parse_datetime(item)
            if parsed is not None:
                return parsed
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    return None


def _is_redacted(text: str | None) -> bool:
    if not text:
        return True
    cleaned = text.strip()
    if not cleaned:
        return True
    lowered = cleaned.lower()
    return any(marker in lowered for marker in _REDACTED_MARKERS)


def _extract_vcard_fields(entity: dict[str, Any]) -> dict[str, str]:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return {}

    fields: dict[str, str] = {}
    for prop in vcard[1]:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        prop_name = str(prop[0]).lower()
        prop_val = prop[3]
        if prop_name in {"fn", "org", "email"}:
            if isinstance(prop_val, list):
                text = " ".join(str(part) for part in prop_val if part).strip()
            else:
                text = str(prop_val).strip()
            if not _is_redacted(text):
                fields[prop_name] = text
        elif prop_name == "adr" and isinstance(prop_val, list) and prop_val:
            country = str(prop_val[-1]).strip()
            if not _is_redacted(country):
                fields["country"] = country
    return fields


def _walk_entities(entities: Any) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    if not isinstance(entities, list):
        return collected
    for item in entities:
        if isinstance(item, dict):
            collected.append(item)
            collected.extend(_walk_entities(item.get("entities")))
    return collected


def _parse_rdap_payload(payload: dict[str, Any]) -> dict[str, Any]:
    events_by_action: dict[str, datetime] = {}
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).strip().lower()
        dt = _parse_datetime(event.get("eventDate"))
        if action and dt is not None and action not in events_by_action:
            events_by_action[action] = dt

    created_dt = events_by_action.get("registration") or events_by_action.get("registered")
    updated_dt = events_by_action.get("last changed")
    expiry_dt = events_by_action.get("expiration")

    nameservers: list[str] = []
    seen_ns: set[str] = set()
    for ns in payload.get("nameservers") or []:
        if isinstance(ns, dict):
            raw_name = ns.get("ldhName") or ns.get("unicodeName") or ""
            raw_ns = str(raw_name).strip().rstrip(".").lower()
            if raw_ns and raw_ns not in seen_ns:
                seen_ns.add(raw_ns)
                nameservers.append(raw_ns)

    status_flags: list[str] = []
    seen_status: set[str] = set()
    for flag in payload.get("status") or []:
        text = str(flag).strip()
        if text and text not in seen_status:
            seen_status.add(text)
            status_flags.append(text)

    registrar: str | None = None
    registrant: dict[str, str] = {}
    for entity in _walk_entities(payload.get("entities")):
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        vcard_fields = _extract_vcard_fields(entity)
        if "registrar" in roles and registrar is None:
            registrar = vcard_fields.get("fn") or vcard_fields.get("org")
        if "registrant" in roles and not registrant and vcard_fields:
            registrant = vcard_fields

    age_days = max(0, (utc_now() - created_dt).days) if created_dt is not None else None
    return {
        "registrar": registrar,
        "created": created_dt.isoformat() if created_dt else None,
        "updated": updated_dt.isoformat() if updated_dt else None,
        "expires": expiry_dt.isoformat() if expiry_dt else None,
        "domain_age_days": age_days,
        "status": status_flags,
        "nameservers": nameservers,
        "registrant": registrant or None,
    }


def _normalize_whois_list(raw: Any, *, lowercase: bool = False) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, (list, set, tuple)):
        items = list(raw)
    else:
        items = []
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        text = str(item).strip()
        if lowercase:
            text = text.rstrip(".").lower()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


def _parse_whois_entry(entry: Any) -> dict[str, Any]:
    created_dt = _parse_datetime(getattr(entry, "creation_date", None))
    updated_dt = _parse_datetime(getattr(entry, "updated_date", None))
    expiry_dt = _parse_datetime(getattr(entry, "expiration_date", None))

    registrar_raw = getattr(entry, "registrar", None)
    registrar = (
        str(registrar_raw).strip()
        if isinstance(registrar_raw, str) and not _is_redacted(registrar_raw)
        else None
    )

    status_flags = _normalize_whois_list(getattr(entry, "status", None))
    nameservers = _normalize_whois_list(getattr(entry, "name_servers", None), lowercase=True)

    registrant: dict[str, str] = {}
    for attr, key in (("name", "fn"), ("org", "org"), ("country", "country")):
        val = getattr(entry, attr, None)
        if isinstance(val, str) and not _is_redacted(val):
            registrant[key] = val.strip()

    has_any = any(
        [registrar, created_dt, updated_dt, expiry_dt, status_flags, nameservers, registrant]
    )
    if not has_any:
        raise ValueError("WHOIS response contained no usable registration fields.")

    age_days = max(0, (utc_now() - created_dt).days) if created_dt is not None else None
    return {
        "registrar": registrar,
        "created": created_dt.isoformat() if created_dt else None,
        "updated": updated_dt.isoformat() if updated_dt else None,
        "expires": expiry_dt.isoformat() if expiry_dt else None,
        "domain_age_days": age_days,
        "status": status_flags,
        "nameservers": nameservers,
        "registrant": registrant or None,
    }


@register_module
class DomainRdapModule(BaseModule):
    """Collect domain registration details via RDAP with python-whois fallback."""

    name = "domain.rdap"
    supported_targets = (TargetType.DOMAIN,)

    def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
        domain = target.value
        started_at = utc_now()
        rdap_url = f"{RDAP_BASE_URL}/{domain}"
        errors: list[str] = []
        reg_data: dict[str, Any] | None = None
        source: Source | None = None

        try:
            response = ctx.http_client.get(rdap_url, check_ssrf=False)
            if response.status_code >= 400:
                raise ValueError(f"RDAP returned HTTP {response.status_code}")
            payload = response.json()
            if not isinstance(payload, dict) or "errorCode" in payload:
                raise ValueError("RDAP returned an invalid or error payload.")
            reg_data = _parse_rdap_payload(payload)
            source = Source(name="RDAP", url=rdap_url, retrieved_at=utc_now())
        except (httpx.HTTPError, HttpClientError, ValueError, TypeError) as exc:
            logger.warning("RDAP lookup failed for %s (%s); falling back to WHOIS.", domain, exc)
            errors.append(f"RDAP lookup failed ({exc}); fell back to WHOIS.")

        if reg_data is None or source is None:
            try:
                whois_entry = whois.whois(domain)
                reg_data = _parse_whois_entry(whois_entry)
                source = Source(name="WHOIS", url=f"whois://{domain}", retrieved_at=utc_now())
            except Exception as exc:
                errors.append(f"WHOIS fallback failed: {exc}")
                return ModuleResult(
                    module=self.name,
                    status=ModuleStatus.ERROR,
                    errors=errors,
                    started_at=started_at,
                    finished_at=utc_now(),
                )

        domain_entity = Entity(type=EntityType.DOMAIN, value=domain)
        entities: list[Entity] = [domain_entity]
        relationships: list[Relationship] = []

        registrar = reg_data.get("registrar")
        if registrar:
            reg_entity = Entity(
                type=EntityType.ORG,
                value=registrar,
                attributes={"role": "registrar"},
            )
            entities.append(reg_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=reg_entity, kind="registered_with")
            )

        for ns in reg_data.get("nameservers") or []:
            ns_entity = Entity(
                type=EntityType.HOSTNAME,
                value=ns,
                attributes={"role": "nameserver"},
            )
            entities.append(ns_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=ns_entity, kind="uses_nameserver")
            )

        registrant = reg_data.get("registrant") or {}
        if registrant.get("org"):
            org_entity = Entity(
                type=EntityType.ORG,
                value=registrant["org"],
                attributes={"role": "registrant"},
            )
            entities.append(org_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=org_entity, kind="registered_by")
            )
        if registrant.get("fn"):
            person_entity = Entity(
                type=EntityType.PERSON,
                value=registrant["fn"],
                attributes={"role": "registrant"},
            )
            entities.append(person_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=person_entity, kind="registered_by")
            )

        finding = Finding(
            module=self.name,
            category="registration",
            title=f"Registration data for {domain}",
            data=reg_data,
            severity=Severity.INFO,
            sources=[source],
        )

        status = ModuleStatus.PARTIAL if errors else ModuleStatus.OK
        return ModuleResult(
            module=self.name,
            status=status,
            findings=[finding],
            entities=entities,
            relationships=relationships,
            errors=errors,
            started_at=started_at,
            finished_at=utc_now(),
        )
