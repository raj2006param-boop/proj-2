"""
S3-OSINT-Probe
--------------
Passive reconnaissance tool that correlates Shodan intelligence with
unauthenticated S3 bucket enumeration to surface publicly-listable
cloud storage exposed by a target organisation.

Legal use only. Read ETHICS.md before running.
"""

import sys
import re
import time
import json
import argparse
import ipaddress
from dataclasses import dataclass, field, asdict
from typing import Optional
from urllib.parse import urlparse

import requests
import tldextract
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.rule import Rule
from rich import box

try:
    import shodan as shodan_lib
    SHODAN_AVAILABLE = True
except ImportError:
    SHODAN_AVAILABLE = False

console = Console(force_terminal=True)

# ── Bucket name generation ────────────────────────────────────────────────────

SUFFIXES = [
    "", "-backup", "-backups", "-bak", "-archive", "-archives",
    "-dev", "-develop", "-development", "-staging", "-stage", "-stg",
    "-prod", "-production", "-live",
    "-assets", "-asset", "-static", "-media", "-uploads", "-upload",
    "-data", "-logs", "-log", "-reports", "-exports", "-dump",
    "-public", "-private", "-internal", "-files", "-docs", "-documents",
    "-test", "-testing", "-qa", "-uat",
    "-website", "-web", "-site", "-cdn",
    ".backup", ".dev", ".prod", ".staging", ".assets",
]

PREFIXES = ["", "dev-", "staging-", "prod-", "backup-", "static-", "media-"]


def generate_bucket_names(domain: str, company: str) -> list[str]:
    ext = tldextract.extract(domain)
    root = ext.domain.lower().strip()
    company_slug = re.sub(r"[^a-z0-9-]", "-", company.lower().strip()).strip("-")

    seeds = list({root, company_slug, domain.lower().rstrip(".")})
    seeds = [s for s in seeds if s and len(s) >= 3]

    names = set()
    for seed in seeds:
        for prefix in PREFIXES:
            for suffix in SUFFIXES:
                candidate = f"{prefix}{seed}{suffix}"
                # S3 bucket naming rules: 3-63 chars, lowercase alphanumeric + hyphens + dots
                if re.match(r'^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$', candidate):
                    names.add(candidate)
    return sorted(names)


# ── S3 bucket checking ────────────────────────────────────────────────────────

@dataclass
class BucketResult:
    name: str
    status: str          # PUBLIC | PRIVATE | NOT_FOUND | ERROR
    url: str = ""
    objects_visible: int = 0
    sample_keys: list[str] = field(default_factory=list)
    region: str = ""
    note: str = ""


def check_bucket(name: str, timeout: int = 6) -> BucketResult:
    url = f"https://{name}.s3.amazonaws.com/"
    result = BucketResult(name=name, url=url, status="ERROR")

    try:
        resp = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "S3-OSINT-Probe/1.0 (security research)"},
        )

        # Extract region from response headers if present
        region_header = resp.headers.get("x-amz-bucket-region", "")
        result.region = region_header

        if resp.status_code == 200:
            result.status = "PUBLIC"
            # Parse XML listing to count/sample keys
            keys = re.findall(r"<Key>([^<]+)</Key>", resp.text)
            result.objects_visible = len(keys)
            result.sample_keys = keys[:5]
            is_truncated = "<IsTruncated>true</IsTruncated>" in resp.text
            if is_truncated:
                result.note = "listing truncated (more objects exist)"

        elif resp.status_code == 403:
            # Bucket exists but is private (or ACL denies listing)
            result.status = "PRIVATE"
            result.note = "bucket exists, listing denied"

        elif resp.status_code == 301:
            # Redirect to regional endpoint — bucket exists
            result.status = "PRIVATE"
            location = resp.headers.get("Location", "")
            region_match = re.search(r"s3[.-]([a-z0-9-]+)\.amazonaws", location)
            if region_match:
                result.region = region_match.group(1)
            result.note = "exists (regional redirect)"

        elif resp.status_code == 404:
            result.status = "NOT_FOUND"

        else:
            result.status = "ERROR"
            result.note = f"HTTP {resp.status_code}"

    except requests.exceptions.ConnectionError:
        result.status = "NOT_FOUND"
    except requests.exceptions.Timeout:
        result.status = "ERROR"
        result.note = "timeout"
    except Exception as e:
        result.status = "ERROR"
        result.note = str(e)[:60]

    return result


# ── Shodan integration ────────────────────────────────────────────────────────

@dataclass
class ShodanFinding:
    query: str
    ip: str
    hostnames: list[str]
    ports: list[int]
    org: str
    s3_refs: list[str]


def shodan_search(api_key: str, domain: str, company: str) -> list[ShodanFinding]:
    """
    Run several Shodan queries to find infrastructure associated with the target.
    Extracts any S3 bucket references found in SSL certs or HTTP headers.
    """
    api = shodan_lib.Shodan(api_key)
    findings = []
    seen_ips = set()

    queries = [
        f'ssl:"{domain}"',
        f'hostname:"{domain}"',
    ]
    if company and company.lower() != tldextract.extract(domain).domain.lower():
        queries.append(f'org:"{company}"')

    for query in queries:
        console.print(f"  [bright_black]Shodan: {query}[/bright_black]")
        try:
            results = api.search(query, limit=50)
        except shodan_lib.APIError as e:
            if "No information available" in str(e):
                continue
            console.print(f"  [yellow]Shodan query skipped: {e}[/yellow]")
            continue
        time.sleep(1)  # free-tier rate limit

        for match in results.get("matches", []):
            ip = match.get("ip_str", "")
            if ip in seen_ips:
                continue
            seen_ips.add(ip)

            raw = json.dumps(match)
            # Extract any S3 bucket references embedded in cert SANs / HTTP data
            s3_refs = list(set(re.findall(
                r'["\s]([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com',
                raw, re.IGNORECASE
            )))

            findings.append(ShodanFinding(
                query=query,
                ip=ip,
                hostnames=match.get("hostnames", []),
                ports=[match.get("port", 0)],
                org=match.get("org", ""),
                s3_refs=s3_refs,
            ))

    return findings


def extract_shodan_buckets(findings: list[ShodanFinding]) -> list[str]:
    names = set()
    for f in findings:
        names.update(f.s3_refs)
        for hostname in f.hostnames:
            # e.g. assets.example.com.s3.amazonaws.com
            m = re.match(r'^([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3', hostname, re.I)
            if m:
                names.add(m.group(1).lower())
    return sorted(names)


# ── Output rendering ──────────────────────────────────────────────────────────

STATUS_STYLE = {
    "PUBLIC":    ("[bold red]PUBLIC[/bold red]",    "red"),
    "PRIVATE":   ("[yellow]PRIVATE[/yellow]",       "yellow"),
    "NOT_FOUND": ("[bright_black]NOT FOUND[/bright_black]", "bright_black"),
    "ERROR":     ("[bright_black]ERROR[/bright_black]",     "bright_black"),
}


def render_shodan_section(findings: list[ShodanFinding]):
    if not findings:
        console.print("  [bright_black]No Shodan results.[/bright_black]\n")
        return

    t = Table(box=box.SIMPLE, show_header=True, header_style="bold white",
              border_style="bright_black")
    t.add_column("IP", style="cyan", no_wrap=True)
    t.add_column("Org")
    t.add_column("Ports")
    t.add_column("Hostnames")
    t.add_column("S3 refs found", style="yellow")

    for f in findings:
        hostnames_str = ", ".join(f.hostnames[:3])
        if len(f.hostnames) > 3:
            hostnames_str += f" +{len(f.hostnames)-3}"
        t.add_row(
            f.ip,
            f.org[:30],
            ", ".join(str(p) for p in f.ports),
            hostnames_str or "-",
            "\n".join(f.s3_refs) if f.s3_refs else "-",
        )
    console.print(t)


def render_bucket_table(results: list[BucketResult]):
    public  = [r for r in results if r.status == "PUBLIC"]
    private = [r for r in results if r.status == "PRIVATE"]
    other   = [r for r in results if r.status not in ("PUBLIC", "PRIVATE")]

    ordered = public + private + other

    t = Table(box=box.ROUNDED, show_header=True, header_style="bold white",
              border_style="bright_black", expand=True)
    t.add_column("Bucket Name", style="cyan", no_wrap=True)
    t.add_column("Status", justify="center", width=12)
    t.add_column("Region", width=14)
    t.add_column("Objects", justify="right", width=8)
    t.add_column("Notes / Sample keys", overflow="fold")

    for r in ordered:
        status_markup, _ = STATUS_STYLE.get(r.status, (r.status, "white"))
        notes = r.note
        if r.sample_keys:
            notes += ("\n" if notes else "") + "  " + ", ".join(r.sample_keys[:3])
            if len(r.sample_keys) == 5:
                notes += " ..."

        t.add_row(
            r.name,
            status_markup,
            r.region or "-",
            str(r.objects_visible) if r.objects_visible else "-",
            notes or "-",
        )

    console.print(t)
    return public, private


def render_summary(public: list, private: list, total: int):
    console.print()
    console.print(Rule("[bold]Findings Summary[/bold]", style="cyan"))
    lines = [
        f"[bold]Buckets checked:[/bold]  {total}",
        f"[bold red]Publicly listable:[/bold red] {len(public)}",
        f"[bold yellow]Exists (private):[/bold yellow] {len(private)}",
    ]
    if public:
        lines.append("")
        lines.append("[bold red]!! ACTION REQUIRED if these belong to you:[/bold red]")
        for r in public:
            obj_note = f"  ({r.objects_visible} objects visible)" if r.objects_visible else ""
            lines.append(f"  [red]{r.url}[/red]{obj_note}")
        lines.append("")
        lines.append("[bright_black]Remediation: Block public ACL via S3 > Permissions > Block Public Access.[/bright_black]")
    console.print(Panel("\n".join(lines), border_style="cyan"))


def render_json_output(shodan_findings, bucket_results):
    out = {
        "shodan": [asdict(f) for f in shodan_findings],
        "buckets": [asdict(r) for r in bucket_results],
        "public_count": sum(1 for r in bucket_results if r.status == "PUBLIC"),
    }
    console.print_json(json.dumps(out, indent=2))


# ── CLI ───────────────────────────────────────────────────────────────────────

ETHICAL_BANNER = """
[bold yellow]ETHICAL USAGE NOTICE[/bold yellow]
This tool performs passive, unauthenticated checks only.
It does NOT download, modify, or exfiltrate any data.
Only use against domains/organisations you own or have
explicit written permission to test. Unauthorised access
to computer systems is illegal in most jurisdictions.
"""


def parse_args():
    p = argparse.ArgumentParser(
        prog="probe",
        description="S3-OSINT-Probe: passive recon for exposed S3 buckets",
        epilog="Example: python probe.py -d acme.com -c 'Acme Corp' -k YOUR_KEY",
    )
    p.add_argument("-d", "--domain", required=True,
                   help="Target domain (e.g. example.com)")
    p.add_argument("-c", "--company", default="",
                   help="Company / organisation name (improves wordlist quality)")
    p.add_argument("-k", "--shodan-key", default="",
                   help="Shodan API key (omit to skip Shodan phase)")
    p.add_argument("--wordlist", metavar="FILE",
                   help="Extra bucket names to check, one per line")
    p.add_argument("--no-wordlist", action="store_true",
                   help="Skip generated wordlist; only check Shodan-derived names")
    p.add_argument("--timeout", type=int, default=6,
                   help="HTTP timeout per bucket check (default: 6s)")
    p.add_argument("--threads", type=int, default=20,
                   help="Concurrent HTTP workers (default: 20)")
    p.add_argument("--json", action="store_true",
                   help="Output raw JSON")
    p.add_argument("--save", metavar="FILE",
                   help="Save JSON results to file")
    p.add_argument("--show-not-found", action="store_true",
                   help="Include NOT_FOUND entries in output table")
    return p.parse_args()


def main():
    args = parse_args()
    domain = args.domain.lower().strip().lstrip("https://").lstrip("http://").rstrip("/")
    company = args.company or tldextract.extract(domain).domain

    console.print(Panel(ETHICAL_BANNER, border_style="yellow"))
    console.print()
    console.print(f"[bold cyan]Target:[/bold cyan] {domain}  |  "
                  f"[bold cyan]Company:[/bold cyan] {company}")
    console.print()

    # ── Phase 1: Shodan ──────────────────────────────────────────────────────
    shodan_findings = []
    shodan_buckets = []

    console.print(Rule("[bold]Phase 1 - Shodan Intelligence[/bold]", style="cyan"))
    if args.shodan_key:
        console.print()
        shodan_findings = shodan_search(args.shodan_key, domain, company)
        render_shodan_section(shodan_findings)
        shodan_buckets = extract_shodan_buckets(shodan_findings)
        if shodan_buckets:
            console.print(f"  [green]Extracted {len(shodan_buckets)} bucket name(s) from Shodan data.[/green]")
    else:
        console.print(
            "  [bright_black]No Shodan API key provided -- skipping. "
            "Pass -k <key> to enable (free key at shodan.io).[/bright_black]"
        )
    console.print()

    # ── Phase 2: Build bucket list ───────────────────────────────────────────
    console.print(Rule("[bold]Phase 2 - Bucket Name Enumeration[/bold]", style="cyan"))
    console.print()

    bucket_names = set(shodan_buckets)

    if not args.no_wordlist:
        generated = generate_bucket_names(domain, company)
        bucket_names.update(generated)
        console.print(f"  Generated [cyan]{len(generated)}[/cyan] candidate names from domain/company wordlist.")

    if args.wordlist:
        try:
            with open(args.wordlist) as f:
                extra = [l.strip() for l in f if l.strip()]
            bucket_names.update(extra)
            console.print(f"  Loaded [cyan]{len(extra)}[/cyan] names from {args.wordlist}.")
        except FileNotFoundError:
            console.print(f"  [yellow]Wordlist not found: {args.wordlist}[/yellow]")

    all_names = sorted(bucket_names)
    console.print(f"  [bold]Total candidates to check:[/bold] {len(all_names)}")
    console.print()

    # ── Phase 3: S3 checks ───────────────────────────────────────────────────
    console.print(Rule("[bold]Phase 3 - S3 Bucket Probing (unauthenticated)[/bold]", style="cyan"))
    console.print()

    from concurrent.futures import ThreadPoolExecutor, as_completed

    results: list[BucketResult] = []
    checked = 0

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = {pool.submit(check_bucket, name, args.timeout): name for name in all_names}
        for fut in as_completed(futures):
            r = fut.result()
            results.append(r)
            checked += 1
            if r.status == "PUBLIC":
                console.print(f"  [bold red][PUBLIC][/bold red] {r.name}  "
                               f"({r.objects_visible} objects) {r.region}")
            elif r.status == "PRIVATE":
                console.print(f"  [yellow][EXISTS][/yellow] {r.name}  {r.note}")
            if checked % 50 == 0:
                console.print(f"  [bright_black]... {checked}/{len(all_names)} checked[/bright_black]")

    console.print(f"\n  Done. {checked} buckets checked.")
    console.print()

    # ── Output ───────────────────────────────────────────────────────────────
    if args.json:
        render_json_output(shodan_findings, results)
    else:
        display = [r for r in results if r.status != "NOT_FOUND" or args.show_not_found]
        display.sort(key=lambda r: {"PUBLIC": 0, "PRIVATE": 1, "ERROR": 2, "NOT_FOUND": 3}[r.status])

        if display:
            console.print(Rule("[bold]Results[/bold]", style="cyan"))
            console.print()
            render_bucket_table(display)

        public  = [r for r in results if r.status == "PUBLIC"]
        private = [r for r in results if r.status == "PRIVATE"]
        render_summary(public, private, len(all_names))

    if args.save:
        out = {
            "target": {"domain": domain, "company": company},
            "shodan": [asdict(f) for f in shodan_findings],
            "buckets": [asdict(r) for r in results],
        }
        with open(args.save, "w") as f:
            json.dump(out, f, indent=2)
        console.print(f"\n[green]Results saved to {args.save}[/green]")


if __name__ == "__main__":
    main()
