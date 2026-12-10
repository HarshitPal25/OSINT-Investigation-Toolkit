# OSINT Investigation Toolkit

A Python command-line toolkit that collects passive OSINT intelligence for a domain, IP address, or file, saves investigations to SQLite, and exports structured JSON and self-contained HTML reports.

> **Authorization Notice:** Use this toolkit only against targets you own or have explicit written permission to assess. The toolkit performs passive checks only and is intended for authorized reconnaissance, defensive auditing, and evidence organization.

## Setup

Requires Python 3.12 or newer.

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
cp .env.example .env
```

## Usage

```bash
osint --help
osint --version

# Investigate a domain, IP address, or local file
osint domain example.com
osint domain example.com --passive-only --html out.html --json out.json
osint ip 1.1.1.1
osint file ./sample.pdf

# Review and export saved investigations
osint history
osint show 1
osint report 1 --format html -o report.html
osint report 1 --format json
```

Available commands:

- `osint domain` — Domain registration, DNS, subdomains, TLS, web tech, Wayback history, and depth-1 IP pivoting
- `osint ip` — IP validation, PTR, Team Cymru ASN, RDAP, approximate geolocation, Shodan InternetDB, and optional AbuseIPDB reputation
- `osint file` — Offline hashes, magic-byte type checks, EXIF/GPS, PDF, and Office document metadata
- `osint history` — List saved investigations from SQLite
- `osint show` — Display a saved investigation in full
- `osint report` — Export saved investigations as JSON or self-contained HTML reports

## Reports

JSON reports include `schema_version`, `tool_version`, `run_metadata`, summary counts, notable findings, findings grouped by module, entities, relationships, and the full source list. HTML reports render offline in a single file with inline CSS, print-friendly PDF styles, autoescaped output, and the SHA-256 hash of the matching JSON report in the footer.

*(Report screenshot placeholder — generate a real HTML report on a domain you own with `osint domain <your-domain> --html report.html` and add a screenshot here during Phase 7 release polish.)*

## Development

```bash
pytest
ruff check .
```
