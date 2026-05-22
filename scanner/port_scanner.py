import socket
import time
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

logger = logging.getLogger(__name__)

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

@dataclass
class PortResult:
    port: int
    state: str
    service: str = ""
    banner: str = ""
    latency_ms: float = 0.0

def scan_port(host, port, timeout=1.0):
    service = COMMON_PORTS.get(port, "")
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            latency = (time.perf_counter() - start) * 1000
            banner = ""
            try:
                sock.settimeout(2.0)
                banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            except (socket.timeout, OSError):
                pass
            return PortResult(port=port, state="open", service=service, banner=banner[:200], latency_ms=round(latency, 2))
    except ConnectionRefusedError:
        return PortResult(port=port, state="closed", service=service)
    except socket.timeout:
        return PortResult(port=port, state="filtered", service=service)
    except OSError:
        return PortResult(port=port, state="filtered", service=service)

def scan_host(host, ports, timeout=1.0, workers=100):
    results = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(scan_port, host, port, timeout): port for port in ports}
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as e:
                logger.error(f"Port scan error: {e}")
    return sorted(results, key=lambda r: r.port)

def resolve_host(host):
    try:
        ip = socket.gethostbyname(host)
        return ip
    except socket.gaierror:
        raise ValueError(f"Cannot resolve hostname: {host}")
