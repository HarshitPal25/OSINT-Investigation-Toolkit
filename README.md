# OSINT Investigation Toolkit

A Python command-line toolkit that collects passive OSINT intelligence for a domain, IP address, or file and exports structured results.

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
```

Available commands (implementation in progress):

- `osint domain` — Domain intelligence
- `osint ip` — IP address intelligence
- `osint file` — File metadata extraction
- `osint history` — List past investigations
- `osint show` — Show a saved investigation
- `osint report` — Export investigation reports

## Development

```bash
pytest
ruff check .
```
