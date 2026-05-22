import nmap
import logging
from scanner.port_scanner import PortResult

logger = logging.getLogger(__name__)

BANNER_SIGS = {
    "SSH": ["SSH-", "OpenSSH"], "FTP": ["220", "FTP", "vsFTPd"],
    "HTTP": ["HTTP/", "nginx", "Apache"], "Redis": ["+PONG"],
    "MySQL": ["mysql", "MariaDB"], "Telnet": ["login:"],
}

def identify_from_banner(banner):
    if not banner:
        return ""
    banner_lower = banner.lower()
    for service, sigs in BANNER_SIGS.items():
        if any(s.lower() in banner_lower for s in sigs):
            return service
    return ""

def nmap_service_scan(host, open_ports):
    if not open_ports:
        return {}
    nm = nmap.PortScanner()
    port_arg = ",".join(str(p) for p in open_ports)
    try:
        nm.scan(hosts=host, ports=port_arg, arguments="-sV --version-intensity 5")
    except Exception as e:
        logger.warning(f"nmap scan failed: {e}")
        return {}
    services = {}
    for h in nm.all_hosts():
        for proto in nm[h].all_protocols():
            for port in nm[h][proto]:
                info = nm[h][proto][port]
                services[port] = {"name": info.get("name",""), "product": info.get("product",""), "version": info.get("version","")}
    return services

def enrich_results(host, results, use_nmap=True):
    open_results = [r for r in results if r.state == "open"]
    open_ports = [r.port for r in open_results]
    for r in open_results:
        if r.banner and not r.service:
            r.service = identify_from_banner(r.banner)
    if use_nmap and open_ports:
        nmap_data = nmap_service_scan(host, open_ports)
        for r in open_results:
            if r.port in nmap_data:
                nd = nmap_data[r.port]
                r.service = f"{nd['product']} {nd['version']}".strip() or r.service
    return results
