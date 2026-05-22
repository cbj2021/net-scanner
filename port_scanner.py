import socket
import time
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

# Common ports with known service names
COMMON_PORTS = {
    21: "FTP",    22: "SSH",     23: "Telnet",
    25: "SMTP",   53: "DNS",     80: "HTTP",
    110: "POP3", 143: "IMAP",   443: "HTTPS",
    445: "SMB",  3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    27017: "MongoDB",
}


@dataclass
class PortResult:
    port:        int
    state:       str          # "open" | "closed" | "filtered"
    service:     str = ""
    banner:      str = ""
    latency_ms:  float = 0.0


def scan_port(host: str, port: int, timeout: float = 1.0) -> PortResult:
    """Attempt a TCP connect to host:port. Returns a PortResult."""
    service = COMMON_PORTS.get(port, "")
    start   = time.perf_counter()

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            latency = (time.perf_counter() - start) * 1000

            # Try to grab a banner — many services send one on connect
            banner = ""
            try:
                sock.settimeout(2.0)
                banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            except (socket.timeout, OSError):
                pass

            return PortResult(
                port=port, state="open",
                service=service, banner=banner[:200],
                latency_ms=round(latency, 2),
            )

    except ConnectionRefusedError:
        return PortResult(port=port, state="closed", service=service)
    except socket.timeout:
        return PortResult(port=port, state="filtered", service=service)
    except OSError:
        return PortResult(port=port, state="filtered", service=service)


def scan_host(
    host: str,
    ports: list[int],
    timeout: float = 1.0,
    workers: int = 100,
) -> list[PortResult]:
    """
    Scan a list of ports on host concurrently using a thread pool.
    Returns all results sorted by port number.
    """
    results = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(scan_port, host, port, timeout): port
            for port in ports
        }
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as e:
                logger.error(f"Port scan error: {e}")

    return sorted(results, key=lambda r: r.port)


def resolve_host(host: str) -> str:
    """Resolve hostname to IP. Raises ValueError if it can't be resolved."""
    try:
        ip = socket.gethostbyname(host)
        logger.info(f"Resolved {host} → {ip}")
        return ip
    except socket.gaierror:
        raise ValueError(f"Cannot resolve hostname: {host}")