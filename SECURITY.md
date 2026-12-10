# Security Self-Audit & Policy

## Responsible Use

This toolkit is strictly passive-first and must only be used against domains, IP addresses, or files that you own or have explicit written authorization to assess.

## v0.1.0 Self-Audit Checklist

- [x] **No `shell=True`**: No `subprocess` calls with `shell=True` exist anywhere in `src/osint_toolkit/`.
- [x] **No `eval` or `exec`**: No dynamic code evaluation (`eval(`, `exec(`) exists anywhere in `src/osint_toolkit/`.
- [x] **Parameterized SQL only**: Every SQL statement in [db.py](src/osint_toolkit/storage/db.py) and [repository.py](src/osint_toolkit/storage/repository.py) is a static string literal with `?` parameter bindings (zero SQL string formatting or concatenation).
- [x] **Timeouts and size caps everywhere**:
  - Outbound HTTP via [http.py](src/osint_toolkit/http.py) enforces a 10s default timeout (30s for `crt.sh`), bounded retries, per-host rate limiting, a 5 MB streaming response cap, max 3 redirects, and an SSRF guard blocking loopback/private/link-local targets unless `--allow-private` is passed.
  - Concurrent engine execution ([runner.py](src/osint_toolkit/engine/runner.py), [pivot.py](src/osint_toolkit/engine/pivot.py)) bounds thread workers (`<= 4`), pivot depth (`<= 1`), pivot IP count (`<= 10`), and overall timeout (`60s`).
  - File inspection ([metadata](src/osint_toolkit/modules/metadata/__init__.py)) detects magic bytes via `filetype`, opens files strictly read-only, enforces a 50 MB file cap, enforces a 2 MB XML cap in [office.py](src/osint_toolkit/modules/metadata/office.py), and parses Office XML strictly with `defusedxml`.
- [x] **HTML escaped**: [html_report.py](src/osint_toolkit/reporting/html_report.py) enables Jinja2 `autoescape`, blocks non-`http(s)` links (including `javascript:`) in clickable `<a>` tags, embeds inline CSS with no external scripts/fonts/images, and is verified by XSS tests in [tests/test_reporting.py](tests/test_reporting.py).
- [x] **Secrets read only from the environment**: API keys (`ABUSEIPDB_API_KEY`) are loaded via `pydantic-settings` ([config.py](src/osint_toolkit/config.py)) from environment variables or `.env` (`.env` is gitignored; `.env.example` contains placeholders only).
- [x] **`pip-audit` clean**: Verified with `pip-audit` returning `No known vulnerabilities found` (after upgrading `pip` to `26.3.1`).
