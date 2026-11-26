# Subdomain Enumerator (`subdomain_enum.py`)

A lightweight hybrid subdomain discovery tool written in Python for attack surface mapping and security reconnaissance. It combines passive Certificate Transparency log mining with active DNS dictionary brute-forcing and automatic Wildcard DNS filtering.

## Features

- **Passive Discovery (`crt.sh`):** Queries public Certificate Transparency logs to uncover historical and active subdomains without sending direct traffic to the target servers.
- **Active DNS Brute-Force:** Resolves high-value infrastructure prefixes (`api`, `dev`, `staging`, `vpn`, `jenkins`, `grafana`, etc.) using Python's built-in `socket` library.
- **Wildcard DNS Filtering:** Sends a randomized probe query before scanning to detect catch-all DNS configurations (`*.domain.com`) and eliminate false positives.
- **Live vs. Historical Status Classification:** Separates currently resolving hosts (`[LIVE -> IP]`) from decommissioned certificate records (`[HISTORICAL / NO DNS]`) to help identify potential Subdomain Takeover candidates.
- **URL Input Sanitization:** Automatically strips protocols (`http://`, `https://`), paths, and leading dots from raw URLs.

## Requirements

- Python 3.9+
- `requests`

## Installation

Install the required dependency:

```bash
pip install -r requirements.txt
```

## Usage

Scan a single domain:

```bash
python3 subdomain_enum.py iana.org
```

Scan multiple domains in a single run:

```bash
python3 subdomain_enum.py iana.org github.com
```

Pass a full URL directly (automatically cleaned to the root domain):

```bash
python3 subdomain_enum.py [https://github.com/login](https://github.com/login)
```

## Example Output

```text
[*] Enumerating subdomains for: github.com
====================================================================
Target Domain: github.com | Total Found: 123
====================================================================
  admin.github.com                    [LIVE -> 20.9.125.224]  (DNS brute-force)
  api.github.com                      [LIVE -> 140.82.121.6]  (DNS brute-force)
  api.security.github.com             [LIVE -> 140.82.112.21] (crt.sh (passive))
  api.stars.github.com                [HISTORICAL / NO DNS]   (crt.sh (passive))
  docs.github.com                     [LIVE -> 185.199.110.154] (crt.sh + DNS)
```

## Disclaimer

This tool is built for educational purposes, authorized security assessments, and bug bounty reconnaissance. Only scan domains you own or have explicit permission to test.

## Author

**Artem Kysylov** — [Syntax Labs](https://syntaxlabsapp.com)