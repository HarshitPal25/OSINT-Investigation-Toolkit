"""Domain intelligence sub-modules package."""

from osint_toolkit.modules.domain.dns import DomainDnsModule
from osint_toolkit.modules.domain.rdap import DomainRdapModule
from osint_toolkit.modules.domain.subdomains import DomainSubdomainsModule
from osint_toolkit.modules.domain.tls import DomainTlsModule
from osint_toolkit.modules.domain.validation import DomainValidationError, normalize_domain
from osint_toolkit.modules.domain.wayback import DomainWaybackModule
from osint_toolkit.modules.domain.web import DomainWebModule

__all__ = [
    "DomainDnsModule",
    "DomainRdapModule",
    "DomainSubdomainsModule",
    "DomainTlsModule",
    "DomainValidationError",
    "DomainWaybackModule",
    "DomainWebModule",
    "normalize_domain",
]
