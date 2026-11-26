from __future__ import annotations

import socket
import sys
import warnings
from dataclasses import dataclass

import requests

warnings.filterwarnings("ignore", message="urllib3 v2 only supports OpenSSL")


class Colors:
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


@dataclass
class SubdomainResult:
    subdomain: str
    ip_address: str | None
    source: str


class SubdomainEnumerator:
    DEFAULT_WORDLIST = (
        "www", "api", "dev", "staging", "stage", "test", "beta",
        "admin", "portal", "dashboard", "app", "auth", "login",
        "mail", "vpn", "remote", "cdn", "static", "assets",
        "blog", "shop", "docs", "status", "support",
        "gitlab", "jenkins", "grafana", "jira", "db", "internal",
    )

    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (SubdomainEnumerator/1.0)"
        })

    def _clean_domain(self, domain: str) -> str:
        domain = domain.strip().lower().removeprefix("https://").removeprefix("http://")
        return domain.split("/")[0].lstrip(".")

    def _resolve_ip(self, hostname: str) -> str | None:
        """Resolve hostname to an IPv4 address via system DNS."""
        try:
            return socket.gethostbyname(hostname)
        except socket.gaierror:
            return None

    def _detect_wildcard_ip(self, domain: str) -> str | None:
        """Check if *.domain resolves random subdomains to a catch-all IP."""
        probe_host = f"nonexistent-wildcard-probe-948271.{domain}"
        return self._resolve_ip(probe_host)

    def _fetch_from_crtsh(self, domain: str) -> set[str]:
        """Passively collect subdomains from Certificate Transparency logs."""
        found: set[str] = set()
        url = f"https://crt.sh/?q=%.{domain}&output=json"

        try:
            response = self.session.get(url, timeout=self.timeout)
            if response.status_code != 200:
                print(
                    f"{Colors.YELLOW}[!] crt.sh returned HTTP {response.status_code}, "
                    f"skipping passive check.{Colors.RESET}"
                )
                return found

            entries = response.json()
            for entry in entries:
                raw_names = entry.get("name_value", "")
                for name in raw_names.splitlines():
                    clean_name = name.strip().lower().removeprefix("*.")
                    if clean_name.endswith(f".{domain}") and clean_name != domain:
                        found.add(clean_name)

        except (requests.RequestException, ValueError) as err:
            print(f"{Colors.YELLOW}[!] Passive crt.sh lookup skipped: {err}{Colors.RESET}")

        return found

    def _bruteforce_dns(self, domain: str, wildcard_ip: str | None) -> dict[str, str]:
        """Actively resolve common subdomain prefixes via DNS."""
        active_hosts: dict[str, str] = {}

        for word in self.DEFAULT_WORDLIST:
            candidate = f"{word}.{domain}"
            ip = self._resolve_ip(candidate)
            if ip and ip != wildcard_ip:
                active_hosts[candidate] = ip

        return active_hosts

    def enumerate(self, target_domain: str) -> list[SubdomainResult]:
        domain = self._clean_domain(target_domain)
        print(f"\n{Colors.CYAN}[*] Enumerating subdomains for: {Colors.BOLD}{domain}{Colors.RESET}")

        wildcard_ip = self._detect_wildcard_ip(domain)
        if wildcard_ip:
            print(
                f"{Colors.YELLOW}[!] Wildcard DNS detected (*.{domain} -> {wildcard_ip}). "
                f"Filtering false positives.{Colors.RESET}"
            )

        # 1. Passive discovery via Certificate Transparency
        passive_subdomains = self._fetch_from_crtsh(domain)

        # 2. Active discovery via DNS dictionary lookup
        active_map = self._bruteforce_dns(domain, wildcard_ip)

        # 3. Merge both sources into a unique sorted set
        all_subdomains = sorted(passive_subdomains | set(active_map.keys()))
        results: list[SubdomainResult] = []

        for sub in all_subdomains:
            if sub in active_map and sub in passive_subdomains:
                source = "crt.sh + DNS"
                ip = active_map[sub]
            elif sub in active_map:
                source = "DNS brute-force"
                ip = active_map[sub]
            else:
                source = "crt.sh (passive)"
                ip = self._resolve_ip(sub)
                if ip and ip == wildcard_ip:
                    continue

            results.append(SubdomainResult(subdomain=sub, ip_address=ip, source=source))

        return results


def print_results(domain: str, results: list[SubdomainResult]) -> None:
    print(f"{Colors.CYAN}{'=' * 68}{Colors.RESET}")
    print(f"{Colors.BOLD}Target Domain:{Colors.RESET} {domain} | {Colors.BOLD}Total Found:{Colors.RESET} {len(results)}")
    print(f"{Colors.CYAN}{'=' * 68}{Colors.RESET}")

    if not results:
        print(f"{Colors.YELLOW}No subdomains discovered.{Colors.RESET}\n")
        return

    for item in results:
        if item.ip_address:
            status = f"{Colors.GREEN}[LIVE -> {item.ip_address}]{Colors.RESET}"
        else:
            status = f"{Colors.YELLOW}[HISTORICAL / NO DNS]{Colors.RESET}"

        print(f"  {item.subdomain:<35} {status:<32} ({item.source})")
    print()


if __name__ == "__main__":
    targets = sys.argv[1:] if len(sys.argv) > 1 else ["example.com"]
    enumerator = SubdomainEnumerator()

    for target in targets:
        discovered = enumerator.enumerate(target)
        print_results(target, discovered)