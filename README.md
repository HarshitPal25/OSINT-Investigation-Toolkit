# OSINT Investigation Toolkit

[![CI](https://github.com/HarshitPal25/OSINT-Investigation-Toolkit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/HarshitPal25/OSINT-Investigation-Toolkit/actions/workflows/ci.yml)

A passive-first Python CLI toolkit that automates reconnaissance and evidence collection across a **domain**, **public IP address**, or **local file**, deduplicates findings and entities, evaluates security insights, persists history in SQLite, and exports self-contained HTML and JSON reports.

> **Ethics & Legal Authorization Notice:** Use this toolkit **only** against domains, IP addresses, or files that you own or have explicit written authorization to assess. The toolkit performs passive checks (plus an optional single TLS handshake and homepage fetch that can be disabled with `--passive-only`) and never performs port scans, brute-forcing, zone transfers, or login attempts.

---

## Why This Exists

Manually opening RDAP, DNS lookup tools, crt.sh, Wayback Machine, Shodan InternetDB, and EXIF/PDF inspectors for every triage ticket is slow and error-prone. One `osint` command runs all applicable checks concurrently, preserves source provenance and timestamps, correlates entities across sources, flags notable security issues, stores the run in SQLite, and produces a portable, offline-safe report.

## Installation

Requires **Python 3.12+**.

```bash
git clone https://github.com/HarshitPal25/OSINT-Investigation-Toolkit.git
cd OSINT-Investigation-Toolkit

python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e .
# Or include test/lint/audit tooling:
pip install -e ".[dev]"

cp .env.example .env
```

Optional environment variables in `.env`:

- `ABUSEIPDB_API_KEY` — Enables AbuseIPDB IP reputation lookups (skipped cleanly if unset).
- `USER_AGENT` — Custom `User-Agent` sent on outbound HTTP requests.
- `HTTP_TIMEOUT` — Default HTTP timeout in seconds (default `10`).
- `OSINT_DB_PATH` — Override SQLite database location (default `~/.osint-toolkit/osint.db`).

---

## Usage Examples

```bash
# Show all commands and exit codes
osint --help
osint --version

# Investigate a domain you own and export HTML + JSON reports
osint domain yourdomain.com --html reports/yourdomain.html --json reports/yourdomain.json

# Strictly passive domain investigation (no port 443 TLS or direct web requests)
osint domain yourdomain.com --passive-only --depth 0

# Investigate a public IPv4 or IPv6 address
osint ip 1.1.1.1
osint ip 2606:4700:4700::1111 --geo-provider ipwho.is

# Extract offline metadata from an image, PDF, or Office file
osint file ./tests/fixtures/sample_exif_gps.jpg
osint file ./tests/fixtures/sample_doc.pdf
osint file ./tests/fixtures/sample_doc.docx

# Review and re-export past investigations
osint history
osint show 1
osint report 1 --format html -o report.html
osint report 1 --format json
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (all executed modules returned `ok`) |
| `1` | Partial results or one or more modules reported errors |
| `2` | Invalid input (e.g., private IP, malformed domain, missing/>50 MB file, unknown investigation ID) |

---

## Sample Report Preview

![HTML Report Preview](docs/assets/report-preview.svg)

Offline fixture-generated sample reports (produced from recorded fixtures in `tests/fixtures/`):

- HTML report: [docs/sample-report/example.com.html](docs/sample-report/example.com.html)
- Matching JSON report: [docs/sample-report/example.com.json](docs/sample-report/example.com.json)

Generate a live report against a domain you own with:

```bash
osint domain yourdomain.com --reports
```

---

## Architecture

```mermaid
flowchart LR
    CLI["Typer CLI (domain, ip, file, history, show, report)"] --> Runner["Engine Runner (ThreadPoolExecutor <= 4)"]
    Runner --> Modules["Registered Modules (Domain, IP, Metadata)"]
    Modules --> HTTP["Shared HttpClient (SSRF guard, retries, 5 MB cap, cache)"]
    Modules --> Pivot["Depth-1 Pivot (Domain A/AAAA -> IpModule, <= 10 IPs)"]
    Runner --> Normalize["Normalize & Dedupe (SHA-256 fingerprints, merge entities)"]
    Pivot --> Normalize
    Normalize --> Insights["13 Pure Insight Rules (High -> Info)"]
    Insights --> Storage["SQLite Repository (~/.osint-toolkit/osint.db)"]
    Storage --> Reports["JSON & Autoescaped HTML Reports"]
```

---

## Modules

| Module | Target | Data Sources & Checks | `--passive-only` |
| --- | --- | --- | --- |
| `domain.rdap` | Domain | RDAP (`rdap.org`) with `python-whois` fallback, age, registrar, nameservers | Runs |
| `domain.dns` | Domain | `dnspython` for A, AAAA, MX, NS, TXT, SOA, CNAME, CAA, SPF, DMARC (`p=`) | Runs |
| `domain.subdomains` | Domain | crt.sh CT logs (30s timeout, 3 retries, optional `--resolve-subdomains` up to 100) | Runs |
| `domain.tls` | Domain | Single unverified TLS handshake on port 443, `cryptography` X.509 & SANs | Skipped |
| `domain.web` | Domain | Homepage (max 3 redirects, 5 MB cap), `robots.txt`, `security.txt`, headers, `signatures.json` | Skipped |
| `domain.wayback` | Domain | Wayback Machine CDX API first/latest capture and captures per year | Runs |
| `ip` | IP | Validation, PTR, Team Cymru ASN/BGP, RDAP, swappable Geo (`ip-api`/`ipwho.is`), InternetDB (IPv4), optional AbuseIPDB | Runs |
| `metadata` | File | Magic bytes (`filetype`), MD5/SHA-1/SHA-256, Pillow EXIF/GPS, PyMuPDF PDF, `zipfile` + `defusedxml` Office | Runs offline |

---

## Known Limitations

- **Passive visibility only:** The toolkit does not brute-force subdomains/directories, scan ports, attempt logins, or execute active vulnerability checks.
- **CT log & archive coverage:** `crt.sh` and Wayback Machine can experience upstream slowdowns or incomplete historical coverage.
- **Redacted registration data:** Modern RDAP/WHOIS responses commonly redact registrant names and emails for privacy.
- **Approximate IP geolocation:** Geolocation reflects ISP or RIR registration metadata, not a physical person or street address.
- **Shodan InternetDB scope:** Covers IPv4 addresses only (IPv6 is skipped) and reflects weekly passive snapshots.
- **Sanitized web files:** Many CDNs and publishing pipelines strip EXIF and document author metadata before serving files publicly.

---

## Security & Development

See [SECURITY.md](SECURITY.md) for the ticked-off v0.1.0 security self-audit checklist (`no shell=True`, `no eval/exec`, parameterized SQL, timeouts/size caps, autoescaped HTML, env-only secrets, and `pip-audit`).

```bash
ruff check .
pytest --cov=osint_toolkit --cov-report=term-missing --cov-fail-under=80
pip-audit
```
