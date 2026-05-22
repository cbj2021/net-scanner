from dataclasses import dataclass
from scanner.port_scanner import PortResult

@dataclass
class Finding:
    severity:    str   # "HIGH" | "MEDIUM" | "LOW" | "INFO"
    port:        int
    title:       str
    description: str
    remediation: str


def run_checks(results: list[PortResult]) -> list[Finding]:
    """Run all vulnerability checks against open port results."""
    open_ports = {r.port: r for r in results if r.state == "open"}
    findings   = []

    # Telnet open — plaintext protocol, always a HIGH risk
    if 23 in open_ports:
        findings.append(Finding(
            severity="HIGH", port=23,
            title="Telnet exposed",
            description="Telnet transmits credentials and data in plaintext.",
            remediation="Disable Telnet. Use SSH instead.",
        ))

    # SSH on default port — not a vuln but a hardening opportunity
    if 22 in open_ports:
        banner = open_ports[22].banner
        findings.append(Finding(
            severity="LOW", port=22,
            title="SSH on default port 22",
            description=f"SSH is open. Banner: {banner[:80] or 'none'}",
            remediation="Disable password auth, enforce key-only login, consider non-default port.",
        ))

    # FTP open — plaintext, often allows anonymous access
    if 21 in open_ports:
        findings.append(Finding(
            severity="HIGH", port=21,
            title="FTP service exposed",
            description="FTP transmits credentials in plaintext. May allow anonymous login.",
            remediation="Replace with SFTP or FTPS. Disable anonymous access.",
        ))

    # HTTP without HTTPS — check if 80 is open but 443 is not
    if 80 in open_ports and 443 not in open_ports:
        findings.append(Finding(
            severity="MEDIUM", port=80,
            title="HTTP without HTTPS",
            description="Port 80 is open but 443 is not. Traffic is unencrypted.",
            remediation="Enable HTTPS with a valid TLS certificate. Redirect HTTP → HTTPS.",
        ))

    # Databases exposed directly to the network
    for port, db in {3306: "MySQL", 5432: "PostgreSQL",
                      27017: "MongoDB", 6379: "Redis"}.items():
        if port in open_ports:
            findings.append(Finding(
                severity="HIGH", port=port,
                title=f"{db} exposed to network",
                description=f"{db} port {port} is reachable. Databases should not be publicly accessible.",
                remediation=f"Bind {db} to localhost only. Use a firewall to restrict access.",
            ))

    # RDP open — common ransomware entry point
    if 3389 in open_ports:
        findings.append(Finding(
            severity="HIGH", port=3389,
            title="RDP exposed",
            description="RDP (port 3389) is a frequent ransomware and brute-force target.",
            remediation="Restrict RDP behind a VPN. Enforce MFA. Disable if not needed.",
        ))

    return sorted(findings, key=lambda f: ["HIGH","MEDIUM","LOW","INFO"].index(f.severity))