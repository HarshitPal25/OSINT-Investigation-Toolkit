# OSINT Investigation Toolkit — Basic Version Build Plan

Dec 9, 2026 · @Harshit

## What we're building

A Python command-line toolkit that takes one target (a domain, an IP address or a file), runs passive OSINT checks, and saves the results to SQLite with a JSON and HTML investigation report. Instead of opening a dozen websites by hand, you run one command and get one organized, sourced result.

| Target | What it collects | Example command |
| --- | --- | --- |
| Domain | Registration data (RDAP/WHOIS), DNS records, SPF and DMARC policy, subdomains from certificate transparency logs, TLS certificate, web technology fingerprint, security headers, Wayback Machine history | `osint domain yourdomain.com` |
| IP address | Reverse DNS, ASN and network owner, approximate location, ports and CVEs seen in public scan data, optional abuse reputation | `osint ip 203.0.113.10` |
| File | Hashes, real file type, EXIF (camera, GPS, timestamps, editing software), PDF and Office metadata (author, tool, dates) | `osint file ./report.pdf` |

A domain run also pivots one level: the IP addresses the domain resolves to are investigated automatically, and everything lands in one investigation.

Illustrative output of a finished run:

```text
$ osint domain yourdomain.com
[1/4] Domain module ........ done (41 findings)
[2/4] Pivot: 2 IPs found ... IP module done (12 findings)
[3/4] Saved as investigation #7
[4/4] Report: reports/yourdomain.com-20261210T071500Z.html

Notable findings
  MEDIUM  No DMARC record published
  LOW     TLS certificate expires in 21 days
  INFO    14 subdomains in certificate logs (3 look like dev/staging)
```

The plan has eight phases (0 to 7). With Antigravity writing the code and you reviewing each phase, expect roughly 7 to 12 working days.

## What you can investigate with it

The toolkit covers the reconnaissance and footprinting stage of security work: mapping what an organization exposes publicly, triaging suspicious infrastructure, and pulling hidden details out of files. Use it only on targets you own or are authorized to assess.

| Use case | What the toolkit gives you | Modules |
| --- | --- | --- |
| Attack-surface mapping (authorized pentest or bug bounty scope) | Subdomains from certificate logs, hosting IPs and ASNs, technology stack, dev/staging-style hostnames | Domain, IP |
| Suspicious or phishing domain triage | Registration date and registrar, nameservers, certificate issue date, hosting provider, whether it resolves | Domain, IP |
| Email spoofing exposure check | SPF, DMARC and MX posture; a missing DMARC record or a permissive SPF means the domain is easier to spoof | Domain |
| Infrastructure pivoting | Group domains and IPs that share an IP, ASN, nameserver or certificate to find related assets | Engine |
| Document leak footprinting | Author names, usernames, software versions and dates inside PDFs and Office files a company publishes | Metadata |
| Photo analysis and geolocation | GPS coordinates, device model, capture time and editing software from EXIF | Metadata |
| Historical research | Wayback Machine capture history to find when a site appeared and how long it has existed | Domain |
| IP attribution | Who owns the address, its approximate location, and ports or CVEs seen in public scan data | IP |
| CTF OSINT challenges | A fast first pass on a given domain, image or PDF before manual digging | All |

The toolkit gathers and organizes evidence; it does not exploit anything, and it does not build profiles of individual people.

## Scope and ground rules

The basic version is domain, IP and file investigation with one engine, one database and two report formats; everything else waits until that core is solid.

**In scope**

- Typer command-line interface
- Domain, IP and file (metadata) modules
- Investigation engine: dedupe, entity extraction, one-level pivot, rule-based notable findings
- SQLite investigation history
- JSON and HTML reports with source references and timestamps
- Tests, CI and a README

**Out of scope for now**

- Email-address and username investigation, public-records modules
- Entity graph (NetworkX), PDF export, FastAPI dashboard, scheduled monitoring

**Ground rules the code must follow**

- Passive first. Allowed: DNS queries, public APIs and archives, and a few ordinary requests to the target (one TLS handshake, the homepage, `robots.txt`, `security.txt`), the same as a browser visit.
- Never: port scanning, subdomain or directory brute-forcing, zone transfers, login attempts, vulnerability exploitation.
- A `--passive-only` flag turns off every direct contact with the target, so only third-party public sources are used.
- Run it only against targets you own or have written permission to assess. The README and every report footer carry this notice.
- Respect each source's terms and rate limits, send a clear User-Agent, and cache responses.
- Treat all collected data as untrusted: set timeouts, cap response sizes, escape everything rendered into HTML, never `eval` or execute it.
- Keep API keys in `.env`, never in the repository.

## Tech stack and project structure

Everything runs on Python 3.12 with a small set of well-known libraries; nothing needs an external binary.

| Component | Choice | Used for |
| --- | --- | --- |
| CLI | Typer + Rich | Commands, flags, readable terminal tables |
| HTTP | httpx + tenacity | Public APIs, retries with backoff, timeouts |
| DNS | dnspython | Record lookups, reverse DNS, ASN lookups |
| Registration data | RDAP over httpx, python-whois as fallback | Domain and IP ownership |
| Certificates | cryptography | Parsing the TLS certificate |
| HTML parsing | BeautifulSoup4 | Title, meta tags, script and link URLs |
| Metadata | Pillow, PyMuPDF, zipfile + defusedxml | EXIF, PDF, Office documents |
| Data models | Pydantic v2 | Validated, structured results |
| Storage | sqlite3 (standard library) | Investigation history |
| Reports | Jinja2 (autoescape on) | HTML report |
| Config | pydantic-settings + .env | API keys and timeouts |
| Quality | pytest, respx, ruff, GitHub Actions | Offline tests, linting, CI |

ExifTool, NetworkX and FastAPI from the original idea are deferred to the upgrade roadmap at the end.

Target folder structure:

```text
osint-toolkit/
├── pyproject.toml
├── README.md
├── PLAN.md
├── .env.example
├── src/osint_toolkit/
│   ├── cli.py                 # Typer app: domain, ip, file, history, show, report
│   ├── config.py              # settings, API keys, timeouts
│   ├── models.py              # Target, Source, Finding, Entity, Relationship, ModuleResult, Investigation
│   ├── http.py                # shared httpx client: retries, rate limit, cache, size cap, User-Agent
│   ├── modules/
│   │   ├── base.py            # BaseModule interface and registry
│   │   ├── domain/            # rdap.py, dns.py, subdomains.py, tls.py, web.py, wayback.py
│   │   ├── ip.py
│   │   └── metadata/          # hashes.py, exif.py, pdf.py, office.py
│   ├── engine/
│   │   ├── runner.py          # picks modules, runs them, isolates failures
│   │   ├── normalize.py       # dedupe, entity extraction, relationships
│   │   ├── pivot.py           # domain -> IPs -> IP module
│   │   └── insights.py        # rule-based notable findings
│   ├── storage/
│   │   ├── db.py              # connection and schema migrations
│   │   └── repository.py      # save and load investigations
│   └── reporting/
│       ├── json_report.py
│       ├── html_report.py
│       └── templates/report.html.j2
├── tests/
│   ├── fixtures/              # recorded API responses, sample JPEG, PDF, DOCX
│   └── test_*.py
└── reports/                   # generated output (gitignored)
```

## How to run this plan in Antigravity

Give Antigravity one phase at a time, never the whole plan as a single task. Small phases keep the generated code reviewable and let you catch problems early.

1. Export this doc to Markdown and save it as `PLAN.md` in an empty Git repository.
2. Paste the master prompt below once at the start of the session.
3. Then send one phase per message: "Implement Phase 0 from PLAN.md."
4. After each phase, run the acceptance commands yourself, read the diff, answer the "Be able to explain" questions in your own words, and commit before starting the next phase.

Master prompt:

```text
You are building the project described in PLAN.md.

Rules:
- Build only the phase I name. Do not start the next phase.
- Follow the folder structure, models and ground rules in PLAN.md.
- Use only the libraries listed in PLAN.md. Ask before adding any other dependency.
- Every outbound HTTP request goes through the shared client in http.py.
- Never add active scanning: no port scans, brute-forcing, zone transfers or login attempts.
- Write pytest tests for everything you add. Mock all network access so tests run offline.
- Use parameterized SQL only. Never use shell=True, eval or exec.
- At the end of each phase, run the acceptance commands, show their output, and list the files you changed.
- If a requirement is unclear, ask me before guessing.
```

The point of reviewing each phase is that the project is yours: you should be able to open any file and explain what it does and why.

## Phase 0: Project skeleton and tooling

Goal: a runnable, empty command-line tool with clean project hygiene, about half a day of work.

**Build**

- `pyproject.toml` with Python 3.12 or newer, a `src` layout, dependencies from the stack table, and an `osint` console script pointing at `osint_toolkit.cli:app`.
- A Typer app with six commands (`domain`, `ip`, `file`, `history`, `show`, `report`) that each print "not implemented yet", plus `--version` and `--verbose`.
- `config.py` reading `.env` through pydantic-settings: `ABUSEIPDB_API_KEY` (optional), `USER_AGENT` (default includes the project name and a contact URL), `HTTP_TIMEOUT` (default 10 seconds).
- Rich-based logging that respects `--verbose`.
- Ruff and pytest configuration, a `.gitignore` covering `.venv`, `.env`, `reports/` and `*.db`, a `.env.example`, and a README skeleton that includes the authorization notice.

**Acceptance**

- `python -m venv .venv` then `pip install -e .` succeeds.
- `osint --help` lists the six commands; `osint --version` prints a version.
- `pytest` passes with one smoke test that invokes the CLI.
- `ruff check .` reports no problems.

**Be able to explain:** what the `src` layout protects against, and how the `osint` command gets from `pyproject.toml` to your Python function.

## Phase 1: Data models, module interface and HTTP client

Goal: the shared foundation every module plugs into, about one day of work.

**Build**

- `models.py` with Pydantic v2 models:
  - `Target`: type (`domain`, `ip`, `file`) and normalized value.
  - `Source`: name, URL, retrieved-at timestamp (UTC).
  - `Finding`: module, category, title, data (dict), severity (`info`, `low`, `medium`, `high`), list of sources.
  - `Entity`: type (`domain`, `ip`, `asn`, `org`, `hostname`, `person`, `software`, `location`), value, attributes.
  - `Relationship`: source entity, destination entity, kind (for example `resolves_to`, `owned_by`).
  - `ModuleResult`: module name, status (`ok`, `partial`, `error`), findings, entities, relationships, errors, start and finish times.
  - `Investigation`: target, run flags, started and finished times, list of `ModuleResult`.
- `modules/base.py`: an abstract `BaseModule` with `name`, `supported_targets` and `run(target, ctx) -> ModuleResult`, plus a decorator that registers modules. `ctx` carries settings, the HTTP client and the `passive_only` flag.
- `http.py`: one wrapper around `httpx.Client` with a default 10-second timeout, two retries with backoff on timeouts, 429 and 5xx, the configured User-Agent, a 5 MB response size cap, a minimum interval between requests to the same host, and an optional one-hour on-disk cache.
- SSRF guard: before fetching any URL derived from the target, resolve it and refuse loopback, private and link-local addresses unless `--allow-private` is set.
- Error policy: a module never crashes the run. Exceptions become entries in `ModuleResult.errors` and the status becomes `partial` or `error`.

**Acceptance**

- Tests (with respx) cover retry on 503, giving up after the retry limit, the size cap, and the private-address refusal.
- A `ModuleResult` survives a JSON round trip unchanged.
- A dummy module registered in a test runs through the registry.

**Be able to explain:** why every module returns the same result shape, and what an SSRF attack is and why a recon tool that fetches attacker-influenced URLs needs the guard.

## Phase 2: Domain intelligence module

Goal: `osint domain <domain>` returns a full, sourced picture of a domain, about three days of work. This is the biggest phase, so build and commit each sub-step separately.

**Sub-steps**

1. Input handling. Lowercase the domain, strip any scheme or path, convert internationalized names to punycode, and reject IP addresses and invalid names with a clear message.
2. Registration data. Query RDAP through `https://rdap.org/domain/<domain>` for registrar, created, updated and expiry dates, status flags and nameservers. Fall back to python-whois if RDAP fails. Record the domain age in days. Registrant details are usually redacted; store them only if present.
3. DNS records. Use dnspython for A, AAAA, MX, NS, TXT, SOA, CNAME and CAA. Parse the SPF record (the TXT value starting with `v=spf1`) and the DMARC record at `_dmarc.<domain>`, including the `p=` policy (`none`, `quarantine`, `reject`).
4. Subdomains from passive sources. Query certificate transparency through crt.sh (`https://crt.sh/?q=%25.<domain>&output=json`). Remove wildcards and duplicates, and keep first-seen and last-seen dates. crt.sh is often slow or returns 5xx errors, so use a 30-second timeout, three retries, and fail soft with a warning. An optional `--resolve-subdomains` flag resolves up to 100 names with plain DNS queries.
5. TLS certificate (skipped with `--passive-only`). Make one TLS handshake to port 443, read the certificate in binary form, and parse it with `cryptography`: subject, issuer, subject alternative names, validity dates, days until expiry, signature algorithm, key type and size. Disable verification for this single read so expired or self-signed certificates can still be inspected. Add the alternative names to the subdomain list.
6. Web fingerprint (skipped with `--passive-only`). Fetch `https://<domain>/` once (at most three redirects, size-capped), plus `/robots.txt` and `/.well-known/security.txt`. Extract the page title, the `Server` and `X-Powered-By` headers, cookie names, the meta generator tag, and script and stylesheet URLs. Match these against a bundled `signatures.json` of about 30 common technologies (nginx, Apache, Cloudflare, WordPress, React and similar). Also record which of HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy are present.
7. History. Query the Wayback Machine CDX API (`https://web.archive.org/cdx/search/cdx?url=<domain>&output=json&collapse=timestamp:6`) for the first capture, the latest capture and captures per year.

Every finding carries its `Source` (name, URL, timestamp). The module also emits entities: domains, subdomains, IPs, nameservers, mail servers, organizations from certificates, and detected software.

**Acceptance**

- `osint domain <a domain you own>` prints a Rich summary with one table per sub-step.
- With `--passive-only`, a test proves no request goes to the target's own web server and no connection is opened to its port 443.
- Each sub-step has tests built on recorded fixtures for RDAP, crt.sh, Wayback and DNS answers, including a timeout and a malformed-response case.

**Be able to explain:** what certificate transparency logs are and why subdomains show up in them, how SPF, DKIM and DMARC differ, and why RDAP is preferred over WHOIS.

## Phase 3: IP intelligence module

Goal: `osint ip <address>` explains who owns an address, roughly where it sits, and what is publicly known about it, about one and a half days of work.

**Build**

1. Validation with the standard `ipaddress` module. Private, loopback and reserved ranges are rejected with a clear message, since they have no public intelligence.
2. Reverse DNS (PTR record) with dnspython.
3. ASN, prefix and country through Team Cymru's DNS service: query the reversed address under `origin.asn.cymru.com` (IPv6 uses `origin6.asn.cymru.com`) as a TXT record, then look up the AS name under `AS<number>.asn.cymru.com`. No API key needed.
4. Network ownership through RDAP (`https://rdap.org/ip/<address>`): network name, CIDR range, organization, abuse contact, allocation dates.
5. Approximate geolocation (country, region, city) behind a small provider interface so it can be swapped. The default is ip-api.com, whose free tier is HTTP-only, limited to about 45 requests per minute and for non-commercial use; ipwho.is is the alternative. Label every result "approximate: reflects the ISP or registration location, not a person."
6. Public exposure through Shodan InternetDB (`https://internetdb.shodan.io/<address>`, no key): ports, software identifiers, hostnames, tags and CVE IDs that Shodan has already observed. The data covers IPv4 only (skip IPv6 addresses), is refreshed weekly, is free for non-commercial use, and a 404 response simply means Shodan has no record. The toolkit never scans the address itself.
7. Optional reputation: if `ABUSEIPDB_API_KEY` is set, fetch the abuse confidence score and report count; otherwise skip with an informational note.

Entities emitted: the IP, its ASN, organization, hostnames and country, with relationships such as `ip -> asn` and `ip -> org`.

**Acceptance**

- `osint ip 1.1.1.1` returns findings from every source that is reachable and degrades gracefully when one is not.
- A private address such as `192.168.1.1` is refused with an explanation.
- Running without the AbuseIPDB key works and mentions the skipped check.
- Tests use recorded fixtures for each source, including an IPv6 address, where the InternetDB step is skipped.

**Be able to explain:** what an ASN and a BGP prefix are, and why IP geolocation is only approximate.

## Phase 4: Metadata intelligence module

Goal: `osint file <path>` extracts the hidden details inside images, PDFs and Office documents, about one and a half days of work. It runs entirely offline.

**Build**

1. File checks. Detect the real type from the file's leading bytes with the `filetype` package instead of trusting the extension, refuse files over 50 MB, and open everything read-only. The toolkit never executes or renders embedded content.
2. Hashes. MD5, SHA-1 and SHA-256, recorded as evidence of exactly which file was analyzed.
3. Images (JPEG, PNG, TIFF) with Pillow: camera make and model, lens, software, original capture time, dimensions, orientation. Convert GPS coordinates from degrees-minutes-seconds to decimal degrees and add an OpenStreetMap link for them.
4. PDF with PyMuPDF: title, author, creator, producer, creation and modification dates (parse the `D:YYYYMMDDHHmmSS` format), page count, encryption flag, number of embedded files, and the external URLs found in links.
5. Office files (`.docx`, `.xlsx`, `.pptx`) by reading `docProps/core.xml` and `docProps/app.xml` from the zip archive with `zipfile`, parsed with `defusedxml`: creator, last modified by, created and modified dates, revision, application and version, company. Macros are never extracted or run.

Entities emitted: people or usernames from author fields, software from creator and producer fields, devices from camera models, locations from GPS data.

**Acceptance**

- Fixtures in `tests/fixtures`: a small JPEG with EXIF and GPS, a PDF with an author, and a DOCX with a last-modified-by value. `osint file` prints a table for each, and tests assert the exact extracted values.
- A renamed file (a PDF saved as `.jpg`) is identified by its real type.
- A corrupted or truncated file produces an error finding, not a crash.

**Be able to explain:** what a photo's GPS EXIF tags can reveal about its owner, why magic bytes beat file extensions, and why XML from untrusted files is parsed with `defusedxml`.

## Phase 5: Investigation engine and SQLite storage

Goal: one command runs the right modules, merges their output into a clean investigation, flags what matters, and remembers it, about two days of work.

**Build**

1. Runner. Detect the target type, select the matching modules from the registry, and run them concurrently with a `ThreadPoolExecutor` (at most 4 workers) under an overall time limit. One module failing never stops the others.
2. Normalization. Give every finding a fingerprint (SHA-256 of module, category and canonical value) and drop duplicates, keeping the union of their sources. Canonicalize first: lowercase domains, compressed IPv6. Merge duplicate entities the same way, so a subdomain seen in both crt.sh and the TLS certificate appears once with both sources.
3. Pivot. For a domain run, take the A and AAAA addresses (at most 10) and run the IP module on each, linking them with `resolves_to` relationships. `--depth 1` is the default and `--depth 0` turns pivoting off. Pivoting stops at depth 1 so a run can never spread across the internet.
4. Notable findings. `insights.py` holds small pure functions over the merged findings, each returning a severity and a one-line explanation. Starter rules:

| Rule | Severity |
| --- | --- |
| SPF record missing, or ending in `+all` | medium, high |
| DMARC record missing | medium |
| DMARC policy is `p=none` | low |
| Domain registered less than 30 days ago | medium |
| TLS certificate already expired | high |
| TLS certificate expires within 30 days | low |
| Subdomain names containing dev, staging, test, admin, vpn, internal or jenkins | low |
| HSTS or CSP header missing | low |
| Server header exposes a software version | low |
| `security.txt` not published | info |
| IP has CVE IDs listed in InternetDB | medium |
| Image contains GPS coordinates | medium |
| Document exposes an author or last-modified-by name | info |

5. Storage. A SQLite file at `~/.osint-toolkit/osint.db` (path overridable by environment variable) with tables `investigations`, `findings`, `entities` and `relationships`. Track the schema version with `PRAGMA user_version` and apply migrations in code. Use parameterized SQL only.
6. Commands. `osint history` lists past investigations (id, target, type, date, finding count, notable count) and `osint show <id>` prints one in full.

**Acceptance**

- Running `osint domain <your domain>` twice stores two investigations, and `osint history` lists both.
- Unit tests cover deduplication, fingerprint stability, entity merging, each insight rule (one passing and one failing case), and a repository save-and-load round trip.
- A search of the code finds no SQL built with string formatting.

**Be able to explain:** how the fingerprint makes deduplication reliable, what pivoting means in an investigation, and why each insight rule is a separate testable function.

## Phase 6: JSON and HTML reporting

Goal: every investigation can be exported as a machine-readable JSON file and a polished, self-contained HTML report, about two days of work.

**Build**

- JSON report with a `schema_version`, tool version, run metadata (flags used, start and finish times in UTC ISO 8601), the target, summary counts, notable findings, findings grouped by module, entities, relationships and the full source list. The output must validate against the Pydantic models.
- HTML report as a single file with inline CSS and no external scripts, fonts or images, rendered by Jinja2 with autoescape on. Layout:
  - Header: target, date, tool version, mode (standard or passive-only).
  - Summary cards: modules run, total findings, notable findings by severity.
  - Notable findings sorted by severity, each with its evidence source link.
  - One section per module with tables of results.
  - Entities grouped by type.
  - Sources appendix: name, URL and retrieval timestamp for every source used.
  - Footer: the authorization notice and the SHA-256 of the matching JSON report.
- Print-friendly CSS so the HTML can be saved as PDF from the browser.
- Commands: `osint domain <target> --html out.html --json out.json` at run time, and `osint report <id> --format html|json -o <file>` for stored investigations. Default output goes to `reports/<target>-<UTC timestamp>.<ext>` with the target name sanitized for use in a filename.

**Acceptance**

- Reports generated from a fixture investigation open correctly offline in a browser.
- A test puts `<script>alert(1)</script>` in a finding value and asserts it appears escaped in the HTML.
- The JSON output loads back into the `Investigation` model without errors.
- The README shows a screenshot of a real report.

**Be able to explain:** why data collected from the internet must be escaped even in an offline report, and what the report hash is for.

## Phase 7: Testing, documentation and polish

Goal: a v0.1.0 release that a stranger can clone, run and trust, about one to two days of work.

**Build**

- Test coverage of at least 80 percent on the engine, models and parsers. All network and DNS access is mocked so the suite runs offline. Every module has tests for a timeout, an HTTP 429, an HTTP 500 and malformed JSON.
- GitHub Actions workflow running `ruff` and `pytest` on Python 3.12 for every push.
- Self-audit checklist, ticked off in the README or a `SECURITY.md`: no `shell=True`, no `eval` or `exec`, parameterized SQL only, timeouts and size caps everywhere, HTML escaped, secrets read only from the environment, and `pip-audit` clean.
- README with: what it does and why, install steps, usage examples with a screenshot or GIF, a Mermaid architecture diagram, a module table, the ethics and legal notice, known limitations, and a sample report generated against a domain you own.
- Friendly `--help` text, meaningful exit codes (0 success, 1 partial results, 2 invalid input), and a tagged `v0.1.0` release.

**Acceptance**

- A fresh clone followed by `pip install -e .` and `osint domain <your domain>` produces both reports.
- The CI badge is green on the main branch.

**Be able to explain:** the architecture and data flow from command to report, why you chose these data sources, and what the toolkit cannot see (limitations).
