from dataclasses import dataclass
from scanner.port_scanner import PortResult

@dataclass
class Finding:
    severity: str
    port: int
    title: str
    description: str
    remediation: str

def run_checks(results):
    open_ports = {r.port: r for r in results if r.state == "open"}
    findings = []

    if 23 in open_ports:
        findings.append(Finding(severity="HIGH", port=23, title="Telnet exposed",
            description="Telnet transmits credentials and data in plaintext.",
            remediation="Disable Telnet. Use SSH instead."))

    if 22 in open_ports:
        banner = open_ports[22].banner
        findings.append(Finding(severity="LOW", port=22, title="SSH on default port 22",
            description=f"SSH is open. Banner: {banner[:80] or 'none'}",
            remediation="Disable password auth, enforce key-only login."))

    if 21 in open_ports:
        findings.append(Finding(severity="HIGH", port=21, title="FTP service exposed",
            description="FTP transmits credentials in plaintext.",
            remediation="Replace with SFTP or FTPS. Disable anonymous access."))

    if 80 in open_ports and 443 not in open_ports:
        findings.append(Finding(severity="MEDIUM", port=80, title="HTTP without HTTPS",
            description="Port 80 is open but 443 is not. Traffic is unencrypted.",
            remediation="Enable HTTPS with a valid TLS certificate."))

    for port, db in {3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis"}.items():
        if port in open_ports:
            findings.append(Finding(severity="HIGH", port=port,
                title=f"{db} exposed to network",
                description=f"{db} port {port} is reachable. Databases should not be publicly accessible.",
                remediation=f"Bind {db} to localhost only. Use a firewall to restrict access."))

    if 3389 in open_ports:
        findings.append(Finding(severity="HIGH", port=3389, title="RDP exposed",
            description="RDP is a frequent ransomware and brute-force target.",
            remediation="Restrict RDP behind a VPN. Enforce MFA."))

    return sorted(findings, key=lambda f: ["HIGH","MEDIUM","LOW","INFO"].index(f.severity))
