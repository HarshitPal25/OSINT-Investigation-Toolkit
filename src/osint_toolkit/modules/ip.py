"""IP address intelligence module: validation, PTR, Cymru ASN, RDAP, Geo, InternetDB, AbuseIPDB."""

from __future__ import annotations

import ipaddress
import logging
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any

import dns.exception
import dns.resolver
import dns.reversename
import httpx
from rich.console import Console
from rich.table import Table

from osint_toolkit.http import HttpClient, HttpClientError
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

GEO_APPROXIMATION_NOTE = "approximate: reflects the ISP or registration location, not a person."
IP_RDAP_BASE_URL = "https://rdap.org/ip"
INTERNETDB_BASE_URL = "https://internetdb.shodan.io"
ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class IpValidationError(ValueError):
    """Raised when an IP input is invalid or falls in a non-public range."""


def _describe_non_public_reason(ip_obj: IPAddress) -> str | None:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped_reason = _describe_non_public_reason(ip_obj.ipv4_mapped)
        if mapped_reason is not None:
            return f"IPv4-mapped {mapped_reason}"
    if ip_obj.is_loopback:
        return "loopback address"
    if ip_obj.is_link_local:
        return "link-local address"
    if ip_obj.is_multicast:
        return "multicast address"
    if ip_obj.is_unspecified:
        return "unspecified address"
    if ip_obj.is_private:
        return "private or non-globally-routable address"
    if ip_obj.is_reserved:
        return "reserved address"
    if not ip_obj.is_global:
        return "non-global address"
    return None


def normalize_public_ip(raw: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address, rejecting non-public ranges."""
    cleaned = raw.strip()
    if not cleaned:
        raise IpValidationError("IP address cannot be empty.")

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise IpValidationError(f"Invalid IP address: {raw!r}.") from exc

    reason = _describe_non_public_reason(ip_obj)
    if reason is not None:
        raise IpValidationError(
            f"Refused {ip_obj.compressed}: {reason} has no public OSINT intelligence."
        )

    return ip_obj.compressed


def _decode_txt_rdata(rdata: Any) -> str:
    strings = getattr(rdata, "strings", None)
    if strings is not None:
        return b"".join(
            part if isinstance(part, bytes) else str(part).encode("utf-8")
            for part in strings
        ).decode("utf-8", errors="replace")
    return str(rdata.to_text()).strip('"')


def _cymru_origin_qname(ip_obj: IPAddress) -> str:
    rev = str(dns.reversename.from_address(ip_obj.compressed))
    if ip_obj.version == 4:
        return rev.removesuffix(".in-addr.arpa.") + ".origin.asn.cymru.com"
    return rev.removesuffix(".ip6.arpa.") + ".origin6.asn.cymru.com"


def _parse_cymru_origin_txt(txt: str) -> dict[str, Any]:
    parts = [part.strip() for part in txt.split("|")]
    if len(parts) < 5:
        raise ValueError(f"Malformed Team Cymru origin TXT record: {txt!r}")

    asn_tokens = [tok for tok in parts[0].split() if tok.isdigit()]
    if not asn_tokens:
        raise ValueError(f"Missing ASN in Team Cymru TXT record: {txt!r}")

    return {
        "asn": int(asn_tokens[0]),
        "asn_label": f"AS{asn_tokens[0]}",
        "all_asns": [int(tok) for tok in asn_tokens],
        "prefix": parts[1] or None,
        "country": parts[2] or None,
        "registry": parts[3] or None,
        "allocated": parts[4] or None,
    }


def _parse_cymru_asname_txt(txt: str) -> str | None:
    parts = [part.strip() for part in txt.split("|")]
    if len(parts) < 5:
        return None
    name = parts[4].strip()
    return name or None


def _parse_iso_datetime(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.isoformat()


def _walk_rdap_entities(entities: Any) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    if not isinstance(entities, list):
        return collected
    for item in entities:
        if isinstance(item, dict):
            collected.append(item)
            collected.extend(_walk_rdap_entities(item.get("entities")))
    return collected


def _extract_vcard_contact(entity: dict[str, Any]) -> dict[str, str]:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return {}

    fields: dict[str, str] = {}
    for prop in vcard[1]:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        prop_name = str(prop[0]).lower()
        prop_val = prop[3]
        if prop_name in {"fn", "org", "email", "tel"}:
            if isinstance(prop_val, list):
                val_str = " ".join(str(p) for p in prop_val if p).strip()
            else:
                val_str = str(prop_val).strip()
            if val_str and prop_name not in fields:
                fields[prop_name] = val_str
    return fields


def _extract_rdap_cidrs(payload: dict[str, Any]) -> list[str]:
    cidrs: list[str] = []
    for entry in payload.get("cidr0_cidrs") or []:
        if not isinstance(entry, dict):
            continue
        prefix = entry.get("v4prefix") or entry.get("v6prefix")
        length = entry.get("length")
        if prefix is not None and length is not None:
            cidrs.append(f"{prefix}/{length}")

    if cidrs:
        return cidrs

    start_raw = payload.get("startAddress")
    end_raw = payload.get("endAddress")
    if isinstance(start_raw, str) and isinstance(end_raw, str):
        try:
            start_ip = ipaddress.ip_address(start_raw.strip())
            end_ip = ipaddress.ip_address(end_raw.strip())
            return [str(net) for net in ipaddress.summarize_address_range(start_ip, end_ip)]
        except ValueError:
            return []
    return []


def _parse_ip_rdap_payload(payload: dict[str, Any]) -> dict[str, Any]:
    events: dict[str, str] = {}
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction") or "").strip().lower()
        ts = _parse_iso_datetime(event.get("eventDate"))
        if action and ts and action not in events:
            events[action] = ts

    organization: str | None = None
    abuse_contact: str | None = None
    for entity in _walk_rdap_entities(payload.get("entities")):
        roles = {str(r).lower() for r in (entity.get("roles") or [])}
        contact = _extract_vcard_contact(entity)
        if organization is None and roles & {"registrant", "administrative", "technical"}:
            organization = contact.get("org") or contact.get("fn")
        if abuse_contact is None and "abuse" in roles:
            abuse_contact = contact.get("email") or contact.get("fn") or contact.get("tel")

    if organization is None:
        for entity in _walk_rdap_entities(payload.get("entities")):
            contact = _extract_vcard_contact(entity)
            if contact.get("org") or contact.get("fn"):
                organization = contact.get("org") or contact.get("fn")
                break

    return {
        "network_name": payload.get("name"),
        "handle": payload.get("handle"),
        "cidrs": _extract_rdap_cidrs(payload),
        "start_address": payload.get("startAddress"),
        "end_address": payload.get("endAddress"),
        "country": payload.get("country"),
        "organization": organization,
        "abuse_contact": abuse_contact,
        "registered": events.get("registration") or events.get("registered"),
        "last_changed": events.get("last changed"),
    }


class GeoLocationProvider(ABC):
    """Swappable interface for approximate IP geolocation providers."""

    name: str

    @abstractmethod
    def build_url(self, ip: str) -> str:
        """Return the provider query URL for `ip`."""

    @abstractmethod
    def parse_response(self, payload: Any) -> dict[str, Any]:
        """Validate and normalize provider JSON into standard geolocation fields."""

    def lookup(self, ip: str, http_client: HttpClient) -> tuple[dict[str, Any], Source]:
        """Query the geolocation provider via HttpClient and attach the disclaimer."""
        url = self.build_url(ip)
        response = http_client.get(url, check_ssrf=False)
        if response.status_code >= 400:
            raise ValueError(f"{self.name} returned HTTP {response.status_code}")

        payload = response.json()
        parsed = self.parse_response(payload)
        parsed["provider"] = self.name
        parsed["note"] = GEO_APPROXIMATION_NOTE
        source = Source(name=self.name, url=url, retrieved_at=utc_now())
        return parsed, source


class IpApiProvider(GeoLocationProvider):
    """Default geolocation provider using ip-api.com (HTTP free tier, non-commercial)."""

    name = "ip-api.com"

    def build_url(self, ip: str) -> str:
        # ip-api.com free tier supports HTTP only.
        return (
            f"http://ip-api.com/json/{ip}"
            "?fields=status,message,country,countryCode,regionName,city,isp,org"
        )

    def parse_response(self, payload: Any) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("ip-api.com returned a non-object JSON payload.")
        if payload.get("status") != "success":
            raise ValueError(str(payload.get("message") or "ip-api.com lookup failed."))
        return {
            "country": payload.get("country"),
            "country_code": payload.get("countryCode"),
            "region": payload.get("regionName"),
            "city": payload.get("city"),
            "isp": payload.get("isp"),
            "org": payload.get("org"),
        }


class IpWhoIsProvider(GeoLocationProvider):
    """Alternative geolocation provider using ipwho.is."""

    name = "ipwho.is"

    def build_url(self, ip: str) -> str:
        return f"https://ipwho.is/{ip}"

    def parse_response(self, payload: Any) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("ipwho.is returned a non-object JSON payload.")
        if payload.get("success") is not True:
            raise ValueError(str(payload.get("message") or "ipwho.is lookup failed."))
        connection = payload.get("connection")
        conn_dict = connection if isinstance(connection, dict) else {}
        return {
            "country": payload.get("country"),
            "country_code": payload.get("country_code"),
            "region": payload.get("region"),
            "city": payload.get("city"),
            "isp": conn_dict.get("isp"),
            "org": conn_dict.get("org"),
        }


@register_module
class IpModule(BaseModule):
    """Collect passive OSINT intelligence for a public IPv4 or IPv6 address."""

    name = "ip"
    supported_targets = (TargetType.IP,)

    def __init__(self, geo_provider: GeoLocationProvider | None = None) -> None:
        self.geo_provider = geo_provider or IpApiProvider()

    def _lookup_ptr(
        self,
        ip_str: str,
        timeout: float,
        ip_entity: Entity,
    ) -> tuple[Finding | None, list[Entity], list[Relationship], str | None]:
        rev_name = str(dns.reversename.from_address(ip_str))
        try:
            answer = dns.resolver.resolve(rev_name, "PTR", lifetime=timeout)
            hostnames = sorted(
                {str(rdata.target).rstrip(".").lower() for rdata in answer if str(rdata.target)}
            )
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            hostnames = []
        except (dns.exception.DNSException, ValueError, AttributeError) as exc:
            return None, [], [], f"Reverse DNS (PTR) failed: {exc}"

        entities: list[Entity] = []
        relationships: list[Relationship] = []
        for host in hostnames:
            host_entity = Entity(
                type=EntityType.HOSTNAME,
                value=host,
                attributes={"role": "ptr"},
            )
            entities.append(host_entity)
            relationships.append(
                Relationship(source=ip_entity, destination=host_entity, kind="has_ptr")
            )

        finding = Finding(
            module=self.name,
            category="ptr",
            title=f"Reverse DNS for {ip_str}",
            data={"hostnames": hostnames},
            severity=Severity.INFO,
            sources=[
                Source(
                    name="DNS PTR",
                    url=f"dns://{rev_name.rstrip('.')}",
                    retrieved_at=utc_now(),
                )
            ],
        )
        return finding, entities, relationships, None

    def _lookup_cymru_asn(
        self,
        ip_obj: IPAddress,
        timeout: float,
        ip_entity: Entity,
    ) -> tuple[Finding | None, list[Entity], list[Relationship], str | None]:
        origin_qname = _cymru_origin_qname(ip_obj)
        try:
            origin_answer = dns.resolver.resolve(origin_qname, "TXT", lifetime=timeout)
            txt_values = [_decode_txt_rdata(rdata) for rdata in origin_answer]
            if not txt_values:
                raise ValueError("Team Cymru returned an empty TXT answer.")
            cymru_data = _parse_cymru_origin_txt(txt_values[0])
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return (
                Finding(
                    module=self.name,
                    category="asn",
                    title=f"ASN lookup for {ip_obj.compressed}",
                    data={"found": False},
                    severity=Severity.INFO,
                    sources=[
                        Source(
                            name="Team Cymru DNS",
                            url=f"dns://{origin_qname}",
                            retrieved_at=utc_now(),
                        )
                    ],
                ),
                [],
                [],
                None,
            )
        except (dns.exception.DNSException, ValueError, TypeError, AttributeError) as exc:
            return None, [], [], f"Team Cymru ASN lookup failed: {exc}"

        as_name_qname = f"AS{cymru_data['asn']}.asn.cymru.com"
        as_name: str | None = None
        sources = [
            Source(
                name="Team Cymru DNS",
                url=f"dns://{origin_qname}",
                retrieved_at=utc_now(),
            )
        ]
        try:
            as_answer = dns.resolver.resolve(as_name_qname, "TXT", lifetime=timeout)
            as_txts = [_decode_txt_rdata(rdata) for rdata in as_answer]
            if as_txts:
                as_name = _parse_cymru_asname_txt(as_txts[0])
                sources.append(
                    Source(
                        name="Team Cymru AS Name",
                        url=f"dns://{as_name_qname}",
                        retrieved_at=utc_now(),
                    )
                )
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
            pass

        cymru_data["as_name"] = as_name
        cymru_data["found"] = True

        entities: list[Entity] = []
        relationships: list[Relationship] = []
        asn_entity = Entity(
            type=EntityType.ASN,
            value=cymru_data["asn_label"],
            attributes={
                "number": cymru_data["asn"],
                "name": as_name,
                "prefix": cymru_data["prefix"],
                "country": cymru_data["country"],
                "registry": cymru_data["registry"],
            },
        )
        entities.append(asn_entity)
        relationships.append(
            Relationship(source=ip_entity, destination=asn_entity, kind="announced_by")
        )

        if as_name:
            org_entity = Entity(
                type=EntityType.ORG,
                value=as_name,
                attributes={"role": "asn_holder"},
            )
            entities.append(org_entity)
            relationships.append(
                Relationship(source=asn_entity, destination=org_entity, kind="owned_by")
            )

        if cymru_data.get("country"):
            country_entity = Entity(
                type=EntityType.LOCATION,
                value=str(cymru_data["country"]),
                attributes={"kind": "country", "source": "cymru"},
            )
            entities.append(country_entity)

        finding = Finding(
            module=self.name,
            category="asn",
            title=f"ASN and BGP prefix for {ip_obj.compressed}",
            data=cymru_data,
            severity=Severity.INFO,
            sources=sources,
        )
        return finding, entities, relationships, None

    def _lookup_rdap(
        self,
        ip_str: str,
        ctx: ModuleContext,
        ip_entity: Entity,
    ) -> tuple[Finding | None, list[Entity], list[Relationship], str | None]:
        rdap_url = f"{IP_RDAP_BASE_URL}/{ip_str}"
        try:
            response = ctx.http_client.get(rdap_url, check_ssrf=False)
            if response.status_code >= 400:
                raise ValueError(f"RDAP returned HTTP {response.status_code}")
            payload = response.json()
            if not isinstance(payload, dict) or "errorCode" in payload:
                raise ValueError("RDAP returned an invalid or error payload.")
            rdap_data = _parse_ip_rdap_payload(payload)
        except (httpx.HTTPError, HttpClientError, ValueError, TypeError) as exc:
            return None, [], [], f"IP RDAP lookup failed: {exc}"

        entities: list[Entity] = []
        relationships: list[Relationship] = []
        if rdap_data.get("organization"):
            org_entity = Entity(
                type=EntityType.ORG,
                value=str(rdap_data["organization"]),
                attributes={"role": "network_owner", "cidrs": rdap_data["cidrs"]},
            )
            entities.append(org_entity)
            relationships.append(
                Relationship(source=ip_entity, destination=org_entity, kind="owned_by")
            )

        if rdap_data.get("country"):
            entities.append(
                Entity(
                    type=EntityType.LOCATION,
                    value=str(rdap_data["country"]),
                    attributes={"kind": "country", "source": "rdap"},
                )
            )

        finding = Finding(
            module=self.name,
            category="rdap",
            title=f"RDAP network registration for {ip_str}",
            data=rdap_data,
            severity=Severity.INFO,
            sources=[Source(name="RDAP", url=rdap_url, retrieved_at=utc_now())],
        )
        return finding, entities, relationships, None

    def _lookup_geolocation(
        self,
        ip_str: str,
        ctx: ModuleContext,
        ip_entity: Entity,
    ) -> tuple[Finding | None, list[Entity], list[Relationship], str | None]:
        try:
            geo_data, source = self.geo_provider.lookup(ip_str, ctx.http_client)
        except (httpx.HTTPError, HttpClientError, ValueError, TypeError) as exc:
            return None, [], [], f"Geolocation ({self.geo_provider.name}) failed: {exc}"

        entities: list[Entity] = []
        relationships: list[Relationship] = []
        location_parts = [
            str(part)
            for part in (geo_data.get("city"), geo_data.get("region"), geo_data.get("country"))
            if part
        ]
        if location_parts:
            loc_entity = Entity(
                type=EntityType.LOCATION,
                value=", ".join(location_parts),
                attributes={
                    "country": geo_data.get("country"),
                    "country_code": geo_data.get("country_code"),
                    "region": geo_data.get("region"),
                    "city": geo_data.get("city"),
                    "approximate": True,
                    "note": GEO_APPROXIMATION_NOTE,
                },
            )
            entities.append(loc_entity)
            relationships.append(
                Relationship(source=ip_entity, destination=loc_entity, kind="located_in")
            )

        finding = Finding(
            module=self.name,
            category="geolocation",
            title=f"Approximate geolocation for {ip_str}",
            data=geo_data,
            severity=Severity.INFO,
            sources=[source],
        )
        return finding, entities, relationships, None

    def _lookup_internetdb(
        self,
        ip_obj: IPAddress,
        ctx: ModuleContext,
        ip_entity: Entity,
    ) -> tuple[Finding | None, list[Entity], list[Relationship], str | None]:
        if ip_obj.version == 6:
            return (
                Finding(
                    module=self.name,
                    category="internetdb",
                    title=f"Shodan InternetDB skipped for IPv6 ({ip_obj.compressed})",
                    data={
                        "skipped": True,
                        "reason": "Shodan InternetDB covers IPv4 addresses only.",
                    },
                    severity=Severity.INFO,
                    sources=[],
                ),
                [],
                [],
                None,
            )

        url = f"{INTERNETDB_BASE_URL}/{ip_obj.compressed}"
        source = Source(name="Shodan InternetDB", url=url, retrieved_at=utc_now())
        try:
            response = ctx.http_client.get(url, check_ssrf=False)
            if response.status_code == 404:
                return (
                    Finding(
                        module=self.name,
                        category="internetdb",
                        title=f"Shodan InternetDB has no record for {ip_obj.compressed}",
                        data={
                            "found": False,
                            "ports": [],
                            "cpes": [],
                            "hostnames": [],
                            "tags": [],
                            "vulns": [],
                        },
                        severity=Severity.INFO,
                        sources=[source],
                    ),
                    [],
                    [],
                    None,
                )
            if response.status_code >= 400:
                raise ValueError(f"InternetDB returned HTTP {response.status_code}")

            payload = response.json()
            if not isinstance(payload, dict):
                raise ValueError("InternetDB returned a non-object JSON payload.")

            def _str_list(key: str) -> list[str]:
                raw = payload.get(key) or []
                if not isinstance(raw, list):
                    raise ValueError(f"InternetDB field {key!r} must be a list.")
                return [str(item) for item in raw]

            raw_ports = payload.get("ports") or []
            if not isinstance(raw_ports, list):
                raise ValueError("InternetDB field 'ports' must be a list.")
            ports = [int(p) for p in raw_ports]
            cpes = _str_list("cpes")
            hostnames = sorted({h.rstrip(".").lower() for h in _str_list("hostnames") if h})
            tags = _str_list("tags")
            vulns = _str_list("vulns")
        except (httpx.HTTPError, HttpClientError, ValueError, TypeError) as exc:
            return None, [], [], f"Shodan InternetDB lookup failed: {exc}"

        entities: list[Entity] = []
        relationships: list[Relationship] = []
        for host in hostnames:
            host_entity = Entity(
                type=EntityType.HOSTNAME,
                value=host,
                attributes={"role": "internetdb_hostname"},
            )
            entities.append(host_entity)
            relationships.append(
                Relationship(source=ip_entity, destination=host_entity, kind="associated_with")
            )

        for cpe in cpes:
            sw_entity = Entity(
                type=EntityType.SOFTWARE,
                value=cpe,
                attributes={"source": "internetdb"},
            )
            entities.append(sw_entity)
            relationships.append(
                Relationship(source=ip_entity, destination=sw_entity, kind="observed_software")
            )

        finding = Finding(
            module=self.name,
            category="internetdb",
            title=f"Public exposure (Shodan InternetDB) for {ip_obj.compressed}",
            data={
                "found": True,
                "ports": ports,
                "cpes": cpes,
                "hostnames": hostnames,
                "tags": tags,
                "vulns": vulns,
            },
            severity=Severity.INFO,
            sources=[source],
        )
        return finding, entities, relationships, None

    def _lookup_abuseipdb(
        self,
        ip_str: str,
        ctx: ModuleContext,
    ) -> tuple[Finding | None, str | None]:
        api_key = ctx.settings.abuseipdb_api_key
        if not api_key:
            return (
                Finding(
                    module=self.name,
                    category="reputation",
                    title=f"AbuseIPDB check skipped for {ip_str}",
                    data={
                        "skipped": True,
                        "reason": "ABUSEIPDB_API_KEY is not set.",
                    },
                    severity=Severity.INFO,
                    sources=[],
                ),
                None,
            )

        try:
            response = ctx.http_client.get(
                ABUSEIPDB_CHECK_URL,
                params={"ipAddress": ip_str, "maxAgeInDays": "90"},
                headers={"Key": api_key, "Accept": "application/json"},
                check_ssrf=False,
            )
            if response.status_code >= 400:
                raise ValueError(f"AbuseIPDB returned HTTP {response.status_code}")
            payload = response.json()
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
                raise ValueError("AbuseIPDB returned an invalid JSON payload.")
            data_block = payload["data"]
            rep_data = {
                "skipped": False,
                "abuse_confidence_score": data_block.get("abuseConfidenceScore"),
                "total_reports": data_block.get("totalReports"),
                "num_distinct_users": data_block.get("numDistinctUsers"),
                "usage_type": data_block.get("usageType"),
                "isp": data_block.get("isp"),
                "is_whitelisted": data_block.get("isWhitelisted"),
                "last_reported_at": data_block.get("lastReportedAt"),
            }
        except (httpx.HTTPError, HttpClientError, ValueError, TypeError) as exc:
            return None, f"AbuseIPDB lookup failed: {exc}"

        source = Source(
            name="AbuseIPDB",
            url=f"{ABUSEIPDB_CHECK_URL}?ipAddress={ip_str}&maxAgeInDays=90",
            retrieved_at=utc_now(),
        )
        return (
            Finding(
                module=self.name,
                category="reputation",
                title=f"AbuseIPDB reputation for {ip_str}",
                data=rep_data,
                severity=Severity.INFO,
                sources=[source],
            ),
            None,
        )

    def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
        started_at = utc_now()
        try:
            normalized = normalize_public_ip(target.value)
        except IpValidationError as exc:
            return ModuleResult(
                module=self.name,
                status=ModuleStatus.ERROR,
                errors=[str(exc)],
                started_at=started_at,
                finished_at=utc_now(),
            )

        ip_obj = ipaddress.ip_address(normalized)
        timeout = ctx.settings.http_timeout
        ip_entity = Entity(
            type=EntityType.IP,
            value=normalized,
            attributes={"version": ip_obj.version},
        )

        findings: list[Finding] = []
        entities: list[Entity] = [ip_entity]
        relationships: list[Relationship] = []
        errors: list[str] = []
        network_successes = 0

        for step_result in (
            self._lookup_ptr(normalized, timeout, ip_entity),
            self._lookup_cymru_asn(ip_obj, timeout, ip_entity),
            self._lookup_rdap(normalized, ctx, ip_entity),
            self._lookup_geolocation(normalized, ctx, ip_entity),
            self._lookup_internetdb(ip_obj, ctx, ip_entity),
        ):
            finding, step_entities, step_rels, err = step_result
            if err is not None:
                logger.warning("IP module step warning for %s: %s", normalized, err)
                errors.append(err)
            if finding is not None:
                findings.append(finding)
                if not finding.data.get("skipped"):
                    network_successes += 1
            entities.extend(step_entities)
            relationships.extend(step_rels)

        rep_finding, rep_err = self._lookup_abuseipdb(normalized, ctx)
        if rep_err is not None:
            logger.warning("IP module reputation warning for %s: %s", normalized, rep_err)
            errors.append(rep_err)
        if rep_finding is not None:
            findings.append(rep_finding)
            if not rep_finding.data.get("skipped"):
                network_successes += 1

        if not errors:
            status = ModuleStatus.OK
        elif network_successes == 0:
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


def _find_finding(result: ModuleResult, category: str) -> Finding | None:
    for finding in result.findings:
        if finding.category == category:
            return finding
    return None


def _kv_table(title: str, rows: list[tuple[str, str]]) -> Table:
    table = Table(title=title, show_header=True, header_style="bold cyan")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    for key, val in rows:
        table.add_row(key, val)
    return table


def render_ip_summary(console: Console, ip_address: str, result: ModuleResult) -> None:
    """Render Rich summary tables for an IP address investigation."""
    console.print(f"\n[bold]IP Investigation:[/bold] {ip_address}")

    ptr_f = _find_finding(result, "ptr")
    ptr_rows = (
        [("Hostnames", ", ".join(ptr_f.data.get("hostnames") or []) or "-")]
        if ptr_f
        else [("Status", "Unavailable")]
    )

    asn_f = _find_finding(result, "asn")
    if asn_f and asn_f.data.get("found"):
        d = asn_f.data
        asn_rows = [
            ("ASN", str(d.get("asn_label") or "-")),
            ("AS Name", str(d.get("as_name") or "-")),
            ("BGP Prefix", str(d.get("prefix") or "-")),
            ("Country", str(d.get("country") or "-")),
            ("Registry", str(d.get("registry") or "-")),
            ("Allocated", str(d.get("allocated") or "-")),
        ]
    else:
        asn_rows = [("Status", "Not found" if asn_f else "Unavailable")]

    rdap_f = _find_finding(result, "rdap")
    if rdap_f:
        d = rdap_f.data
        rdap_rows = [
            ("Network Name", str(d.get("network_name") or "-")),
            ("Handle", str(d.get("handle") or "-")),
            ("CIDR", ", ".join(d.get("cidrs") or []) or "-"),
            ("Country", str(d.get("country") or "-")),
            ("Organization", str(d.get("organization") or "-")),
            ("Abuse Contact", str(d.get("abuse_contact") or "-")),
            ("Registered", str(d.get("registered") or "-")),
            ("Last Changed", str(d.get("last_changed") or "-")),
        ]
    else:
        rdap_rows = [("Status", "Unavailable")]

    geo_f = _find_finding(result, "geolocation")
    if geo_f:
        d = geo_f.data
        geo_rows = [
            ("Provider", str(d.get("provider") or "-")),
            ("Country", str(d.get("country") or "-")),
            ("Region", str(d.get("region") or "-")),
            ("City", str(d.get("city") or "-")),
            ("ISP", str(d.get("isp") or "-")),
            ("Organization", str(d.get("org") or "-")),
            ("Notice", str(d.get("note") or GEO_APPROXIMATION_NOTE)),
        ]
    else:
        geo_rows = [("Status", "Unavailable"), ("Notice", GEO_APPROXIMATION_NOTE)]

    idb_f = _find_finding(result, "internetdb")
    if idb_f and idb_f.data.get("skipped"):
        idb_rows = [("Status", f"Skipped ({idb_f.data.get('reason')})")]
    elif idb_f and idb_f.data.get("found") is False:
        idb_rows = [("Status", "No record found (HTTP 404)")]
    elif idb_f:
        d = idb_f.data
        idb_rows = [
            ("Ports", ", ".join(str(p) for p in (d.get("ports") or [])) or "-"),
            ("Software (CPE)", ", ".join(d.get("cpes") or []) or "-"),
            ("Hostnames", ", ".join(d.get("hostnames") or []) or "-"),
            ("Tags", ", ".join(d.get("tags") or []) or "-"),
            ("CVEs", ", ".join(d.get("vulns") or []) or "-"),
        ]
    else:
        idb_rows = [("Status", "Unavailable")]

    rep_f = _find_finding(result, "reputation")
    if rep_f and rep_f.data.get("skipped"):
        rep_rows = [("Status", f"Skipped ({rep_f.data.get('reason')})")]
    elif rep_f:
        d = rep_f.data
        rep_rows = [
            ("Abuse Confidence", f"{d.get('abuse_confidence_score')}%"),
            ("Total Reports", str(d.get("total_reports", "-"))),
            ("Distinct Reporters", str(d.get("num_distinct_users", "-"))),
            ("Usage Type", str(d.get("usage_type") or "-")),
            ("ISP", str(d.get("isp") or "-")),
            ("Whitelisted", str(d.get("is_whitelisted"))),
            ("Last Reported", str(d.get("last_reported_at") or "-")),
        ]
    else:
        rep_rows = [("Status", "Unavailable")]

    for title, rows in (
        ("1. Reverse DNS (PTR)", ptr_rows),
        ("2. ASN & BGP Prefix (Team Cymru)", asn_rows),
        ("3. Network Ownership (RDAP)", rdap_rows),
        ("4. Approximate Geolocation", geo_rows),
        ("5. Public Exposure (Shodan InternetDB)", idb_rows),
        ("6. Reputation (AbuseIPDB)", rep_rows),
    ):
        console.print(_kv_table(title, rows))

    if result.errors:
        console.print("\n[yellow]Warnings / Errors:[/yellow]")
        for err in result.errors:
            console.print(f"  - {err}")
