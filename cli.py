import sys
import json
import click
from datetime import datetime, timezone
from scanner.port_scanner import scan_host, resolve_host, COMMON_PORTS
from scanner.service_detect import enrich_results
from scanner.vuln_checks import run_checks
from scanner.reporter import save_json, save_html

SEV_COLOUR = {"HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "white"}

@click.group()
@click.version_option(version="1.0.0")
def cli():
    """🔐 net-scanner — Network security scanner CLI.

    Only scan hosts you own or have explicit permission to scan.
    """

# ── scan command ────────────────────────────────────────────────────────────

@cli.command()
@click.argument("host")
@click.option("--ports", "-p", default="common",
    help="'common' | '1-1024' | '80,443,8080' (default: common)")
@click.option("--timeout", "-t", default=1.0, help="Socket timeout in seconds")
@click.option("--workers", "-w", default=100, help="Concurrent scan threads")
@click.option("--no-vuln", is_flag=True, help="Skip vulnerability checks")
@click.option("--no-nmap", is_flag=True, help="Skip nmap service detection")
@click.option("--output", "-o", default=None, help="Save JSON results to file")
@click.option("--html", is_flag=True, help="Also save an HTML report")
def scan(host, ports, timeout, workers, no_vuln, no_nmap, output, html):
    """Scan HOST for open ports, services, and misconfigurations.

    Examples:\n
      net-scanner scan localhost\n
      net-scanner scan 192.168.1.1 --ports 1-1024\n
      net-scanner scan scanme.nmap.org --html
    """
    # Resolve hostname first
    try:
        ip = resolve_host(host)
    except ValueError as e:
        click.secho(f"✗ Error: {e}", fg="red")
        sys.exit(1)

    # Parse port range
    port_list = _parse_ports(ports)
    click.secho(f"\n🔍 Scanning {host} ({ip}) — {len(port_list)} ports\n", bold=True)

    # Run port scan
    results   = scan_host(host, port_list, timeout=timeout, workers=workers)
    open_only = [r for r in results if r.state == "open"]

    # Enrich with service detection
    results = enrich_results(host, results, use_nmap=not no_nmap)

    # Print open ports table
    click.secho(f"{'PORT':8} {'STATE':10} {'SERVICE':20} {'LATENCY':10} BANNER", bold=True)
    click.echo("─" * 70)

    for r in open_only:
        banner_short = (r.banner[:30] + "...") if len(r.banner) > 30 else r.banner
        click.secho(
            f"{r.port:8} {'open':10} {r.service[:20]:20} {f'{r.latency_ms}ms':10} {banner_short}",
            fg="green"
        )

    click.echo(f"\n{'─'*70}")
    click.echo(f"Found {len(open_only)} open port(s) out of {len(port_list)} scanned\n")

    # Run vulnerability checks
    if not no_vuln and open_only:
        findings = run_checks(results)
        if findings:
            click.secho("⚠️  FINDINGS\n", bold=True)
            for f in findings:
                click.secho(f"  [{f.severity}] Port {f.port} — {f.title}",
                               fg=SEV_COLOUR[f.severity], bold=True)
                click.echo(f"         {f.description}")
                click.secho(f"         Fix: {f.remediation}\n", fg="cyan")
    else:
        findings = []

    # Save reports if requested
    if output or html:
        data = _build_report_data(host, ip, results, findings)
        if output:
            save_json(data, output)
            click.secho(f"✓ JSON saved → {output}", fg="green")
        if html:
            html_path = (output or f"scan_{host}").replace(".json","") + ".html"
            save_html(data, html_path)
            click.secho(f"✓ HTML saved → {html_path}", fg="green")


def _parse_ports(ports_arg: str) -> list[int]:
    if ports_arg == "common":
        return list(COMMON_PORTS.keys())
    if "-" in ports_arg:
        start, end = ports_arg.split("-")
        return list(range(int(start), int(end) + 1))
    return [int(p) for p in ports_arg.split(",")]


def _build_report_data(host, ip, results, findings) -> dict:
    return {
        "host": host, "ip": ip,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "ports": [vars(r) for r in results if r.state == "open"],
        "findings": [vars(f) for f in findings],
    }


if __name__ == "__main__":
    cli()