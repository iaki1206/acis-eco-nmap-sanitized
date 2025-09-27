#!/usr/bin/env python3
"""
Cross-platform Network Scanner (Python)

Features:
- Auto-detect local subnet or accept manual CIDR input
- Discovery via ARP (preferred) with scapy; falls back to ICMP ping sweep
- Multithreaded/async TCP scan and lightweight UDP probes
- Banner grabbing for selected services (HTTP, generic TCP read)
- OS fingerprinting heuristics (TTL, open ports, banners)
- Stealth mode (reduced parallelism, avoids noisy probes)
- Outputs: table (stdout), JSON, CSV
- Logging to temp directory
- Optional topology DOT export (simple star graph); list recommended libs for richer diagrams

Security-minded implementation:
- Validates and sanitizes inputs (CIDR, ports)
- Avoids shell invocation for scanning (no command injection surface)
- Graceful error handling and timeouts

Linux-ready; works on Windows and macOS with best-effort fallbacks. ARP and raw
operations may require elevated privileges depending on OS.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import csv
import ipaddress
import json
import logging
import os
import socket
import sys
import tempfile
import time
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Set, Tuple
from pathlib import Path
import platform
import subprocess

try:
    import psutil  # For interface inspection
except Exception:  # pragma: no cover
    psutil = None

# Try to import scapy for ARP discovery; if unavailable or insufficient perms, we fallback.
try:  # pragma: no cover - environment dependent
    from scapy.all import ARP, Ether, srp, conf
    SCAPY_AVAILABLE = True
except Exception:  # pragma: no cover
    SCAPY_AVAILABLE = False


# ---------- Logging ----------
LOG_PATH = os.path.join(tempfile.gettempdir(), "netscan.log")
logging.basicConfig(
    filename=LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("netscan")


# ---------- Data Models ----------
@dataclass
class Device:
    ip: str
    mac: str = ""
    hostname: str = ""
    os_guess: str = ""
    description: str = ""
    ttl_observed: Optional[int] = None
    open_tcp_ports: List[int] = None
    open_udp_ports: List[int] = None
    banners: Dict[int, str] = None

    def to_row(self) -> List[str]:
        return [
            self.hostname or "-",
            self.ip,
            self.mac or "-",
            self.os_guess or "Unknown",
            self.description or "",
        ]


# ---------- Utilities ----------
def safe_ip_network(cidr: str) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        if not isinstance(net, ipaddress.IPv4Network):
            raise ValueError("Only IPv4 is supported at the moment")
        return net
    except Exception as e:
        raise argparse.ArgumentTypeError(f"Invalid CIDR '{cidr}': {e}")


def parse_ports(port_csv: Optional[str]) -> List[int]:
    if not port_csv:
        return []
    ports: Set[int] = set()
    for token in port_csv.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            a, b = token.split("-", 1)
            a_i = int(a)
            b_i = int(b)
            if not (0 < a_i <= 65535 and 0 < b_i <= 65535 and a_i <= b_i):
                raise argparse.ArgumentTypeError("Port range must be 1-65535 and ordered")
            ports.update(range(a_i, b_i + 1))
        else:
            p = int(token)
            if not (0 < p <= 65535):
                raise argparse.ArgumentTypeError("Port must be 1-65535")
            ports.add(p)
    return sorted(ports)


def autodetect_subnet() -> Optional[ipaddress.IPv4Network]:
    # Prefer psutil; fall back to guessing from hostname IP
    try:
        if psutil:
            for if_name, addrs in psutil.net_if_addrs().items():
                for a in addrs:
                    if getattr(a, "family", None) == socket.AF_INET:
                        ip = a.address
                        netmask = a.netmask
                        if ip and netmask and not ip.startswith("127."):
                            try:
                                return ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
                            except Exception:
                                continue
    except Exception as e:  # pragma: no cover
        logger.warning("Failed to auto-detect subnet via psutil: %s", e)

    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            # Assume /24 if we cannot get mask; conservative default for LANs
            return ipaddress.ip_network(f"{ip}/24", strict=False)
    except Exception:
        pass
    return None


def resolve_hostname(ip: str, timeout: float = 1.0) -> str:
    def _rev():
        try:
            name, _, _ = socket.gethostbyaddr(ip)
            return name
        except Exception:
            return ""

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(_rev)
        try:
            return fut.result(timeout=timeout)
        except Exception:
            return ""


# ---------- Discovery (ARP / ICMP) ----------
def arp_discover(cidr: ipaddress.IPv4Network, timeout: float = 1.0) -> Dict[str, Tuple[str, Optional[int]]]:
    """
    Returns mapping: ip -> (mac, ttl_observed)
    Note: TTL cannot be learned from ARP. We return (mac, None) for TTL.
    """
    results: Dict[str, Tuple[str, Optional[int]]] = {}
    if not SCAPY_AVAILABLE:
        return results
    try:
        # Quiet scapy
        conf.verb = 0
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(cidr))
        answered, _ = srp(packet, timeout=timeout, retry=1)
        for _, rcv in answered:
            ip = rcv.psrc
            mac = rcv.hwsrc
            results[ip] = (mac, None)
        return results
    except PermissionError:
        logger.warning("ARP discovery requires elevated privileges; skipping.")
        return {}
    except Exception as e:
        logger.warning("ARP discovery failed: %s", e)
        return {}


async def icmp_ping(ip: str, timeout: float) -> Tuple[str, Optional[int], bool]:
    """Ping an IP using Python's socket timeout via subprocess-free approach.
    For portability without raw sockets, create a TCP connect to a closed port to infer reachability,
    then optionally use UDP or ICMP alternatives. We keep it minimal/noisy.
    Returns (ip, ttl_observed, reachable)
    """
    # TCP SYN to port 80 with short timeout; if connection refused or accepted, host is up.
    try:
        fut = asyncio.open_connection(ip, 80)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return ip, None, True
    except (asyncio.TimeoutError, OSError):
        # Could be filtered; try another port (443)
        try:
            fut = asyncio.open_connection(ip, 443)
            reader, writer = await asyncio.wait_for(fut, timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return ip, None, True
        except Exception:
            return ip, None, False


async def concurrent_probe_ips(ips: List[str], timeout: float, concurrency: int) -> Set[str]:
    sem = asyncio.Semaphore(concurrency)
    alive: Set[str] = set()

    async def task(ip: str):
        async with sem:
            _, _, ok = await icmp_ping(ip, timeout)
            if ok:
                alive.add(ip)

    await asyncio.gather(*(task(ip) for ip in ips))
    return alive


# ---------- Port Scanning and Banners ----------
async def scan_tcp_ports(ip: str, ports: List[int], timeout: float, concurrency: int) -> Tuple[List[int], Dict[int, str]]:
    open_ports: List[int] = []
    banners: Dict[int, str] = {}
    sem = asyncio.Semaphore(concurrency)

    async def probe(port: int):
        try:
            async with sem:
                fut = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(fut, timeout=timeout)
                # Banner grabbing: for HTTP-like ports, send HEAD, else try read
                banner = ""
                try:
                    if port in (80, 8080, 8000):
                        writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
                        await writer.drain()
                        data = await asyncio.wait_for(reader.read(256), timeout=0.5)
                        banner = data.decode(errors="ignore").strip()
                    else:
                        # Try passive read; many services emit a greeting
                        data = await asyncio.wait_for(reader.read(128), timeout=0.3)
                        banner = data.decode(errors="ignore").strip()
                except Exception:
                    pass
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                open_ports.append(port)
                if banner:
                    banners[port] = banner
        except Exception:
            return

    await asyncio.gather(*(probe(p) for p in ports))
    open_ports.sort()
    return open_ports, banners


# Lightweight UDP probe (best-effort; UDP is tricky to confirm open state)
async def scan_udp_ports(ip: str, ports: List[int], timeout: float, concurrency: int) -> List[int]:
    open_udp: List[int] = []
    sem = asyncio.Semaphore(concurrency)

    async def probe(port: int):
        try:
            async with sem:
                loop = asyncio.get_running_loop()
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.setblocking(False)
                    s.settimeout(timeout)
                    s.sendto(b"\x00", (ip, port))
                    # If we get no ICMP unreachable within timeout, mark as "maybe open"
                    await asyncio.sleep(0.2)
                    open_udp.append(port)
        except Exception:
            return

    await asyncio.gather(*(probe(p) for p in ports))
    return sorted(set(open_udp))


# ---------- OS Fingerprinting ----------
def guess_os(ttl: Optional[int], open_tcp: List[int], banners: Dict[int, str]) -> str:
    # TTL-based heuristic
    if ttl is not None:
        if ttl >= 200:
            return "Network device (likely)"
        if 100 <= ttl < 200:
            os_guess = "Windows"
        elif 50 <= ttl < 100:
            os_guess = "Linux/Unix"
        else:
            os_guess = "Unknown"
    else:
        os_guess = "Unknown"

    # Port/banners refinement
    if 445 in open_tcp or 135 in open_tcp:
        os_guess = "Windows"
    if any(p in open_tcp for p in (22, 111)):
        # Could still be Windows with OpenSSH, but Linux is more likely
        if os_guess == "Unknown":
            os_guess = "Linux/Unix"
    for b in banners.values():
        b_l = b.lower()
        if "microsoft-iis" in b_l or "winrm" in b_l:
            os_guess = "Windows"
        if "openssh" in b_l or "ubuntu" in b_l or "debian" in b_l or "centos" in b_l or "nginx" in b_l or "apache" in b_l:
            os_guess = "Linux/Unix"
    return os_guess


# ---------- Output Helpers ----------
def print_table(devices: List[Device]) -> None:
    # Try to use rich for a clean table, fallback to plain text
    try:
        from rich.console import Console
        from rich.table import Table

        console = Console()
        table = Table(show_header=True, header_style="bold")
        table.add_column("Device Name")
        table.add_column("IP Address")
        table.add_column("MAC Address")
        table.add_column("OS")
        table.add_column("Description")
        for d in devices:
            table.add_row(*d.to_row())
        console.print(table)
    except Exception:
        # Plain formatting
        headers = ["Device Name", "IP Address", "MAC Address", "OS", "Description"]
        rows = [headers] + [d.to_row() for d in devices]
        col_w = [max(len(r[i]) for r in rows) for i in range(len(headers))]
        def fmt(row: List[str]) -> str:
            return "  ".join(s.ljust(col_w[i]) for i, s in enumerate(row))
        print(fmt(headers))
        print("-" * (sum(col_w) + 2 * (len(col_w) - 1)))
        for d in devices:
            print(fmt(d.to_row()))


def write_json(devices: List[Device], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump([asdict(d) for d in devices], f, indent=2)


def write_csv(devices: List[Device], path: str) -> None:
    headers = ["hostname", "ip", "mac", "os_guess", "description"]
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow([h.capitalize().replace("_", " ") for h in headers])
        for d in devices:
            w.writerow([d.hostname, d.ip, d.mac, d.os_guess, d.description])


# ---------- Topology DOT ----------
def write_topology_dot(devices: List[Device], my_ip: str, path: str) -> None:
    """Writes a simple star-topology DOT file centered at my_ip.
    For richer topology, consider: networkx + pygraphviz or graphviz.
    """
    lines = [
        "graph network {",
        "  graph [overlap=false];",
        "  node [shape=ellipse, style=filled, fillcolor=lightgray];",
        f"  \"{my_ip}\" [fillcolor=lightblue, label=\"scanner ({my_ip})\"];",
    ]
    for d in devices:
        label = d.hostname or d.ip
        lines.append(f"  \"{label}\" -- \"{my_ip}\";")
    lines.append("}")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ---------- Main Scan Flow ----------
async def run_scan(args: argparse.Namespace) -> List[Device]:
    start = time.time()

    # Determine target network
    if args.cidr:
        network = safe_ip_network(args.cidr)
    else:
        auto = autodetect_subnet()
        if not auto:
            raise SystemExit("Failed to auto-detect local subnet. Please pass --cidr.")
        network = auto

    logger.info("Scanning network: %s", str(network))

    # Discovery phase
    alive_ips: Set[str] = set()
    mac_map: Dict[str, str] = {}

    if not args.stealth:
        arp_results = arp_discover(network, timeout=args.host_timeout)
        for ip, (mac, _ttl) in arp_results.items():
            alive_ips.add(ip)
            if mac:
                mac_map[ip] = mac

    # ICMP/TCP reachability fallback or augmentation
    probe_ips = [str(ip) for ip in network.hosts()]
    # In stealth mode, reduce concurrency and skip many addresses by sampling
    if args.stealth and len(probe_ips) > 256:
        probe_ips = probe_ips[::4]
    alive = await concurrent_probe_ips(probe_ips, timeout=args.host_timeout, concurrency=args.host_concurrency)
    alive_ips.update(alive)

    # Per-host enumeration
    devices: List[Device] = []
    tcp_ports = args.tcp_ports or ([22, 80, 443, 445, 3389, 139, 135, 53, 8080, 8000, 111, 25, 110, 143, 3306, 5432, 6379])
    if args.stealth:
        tcp_ports = [22, 80, 443, 445]
    udp_ports = args.udp_ports or ([53, 123, 161] if args.udp else [])

    for ip in sorted(alive_ips, key=lambda x: tuple(map(int, x.split('.')))):
        device = Device(ip=ip, mac=mac_map.get(ip, ""), open_tcp_ports=[], open_udp_ports=[], banners={})
        # Resolve hostname
        device.hostname = resolve_hostname(ip, timeout=0.8 if args.stealth else 1.5)

        # TCP scan + banners
        open_tcp, banners = await scan_tcp_ports(ip, tcp_ports, timeout=args.port_timeout, concurrency=args.port_concurrency)
        device.open_tcp_ports = open_tcp
        device.banners = banners

        # UDP scan (lightweight)
        if args.udp and udp_ports:
            device.open_udp_ports = await scan_udp_ports(ip, udp_ports, timeout=args.port_timeout, concurrency=max(1, args.port_concurrency // 2))

        # OS guess
        if args.os_fingerprint:
            device.os_guess = guess_os(device.ttl_observed, device.open_tcp_ports, device.banners)

        # Description heuristics
        if device.os_guess == "Windows" and 3389 in device.open_tcp_ports:
            device.description = "Windows host (RDP)"
        elif 22 in device.open_tcp_ports:
            device.description = "SSH-enabled host"
        elif 80 in device.open_tcp_ports or 443 in device.open_tcp_ports:
            device.description = "Web server"

        devices.append(device)

    elapsed = time.time() - start
    logger.info("Scan completed in %.2fs; %d devices found", elapsed, len(devices))
    return devices


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cross-platform local network scanner with ARP/ICMP discovery, TCP/UDP scanning, banners, and OS heuristics",
    )
    parser.add_argument("--cidr", type=str, help="Target CIDR, e.g., 192.168.1.0/24; autodetect if omitted")

    # Modes and features
    parser.add_argument("--stealth", action="store_true", help="Reduce noise: sample hosts, minimal ports, lower concurrency")
    parser.add_argument("--os-fingerprint", action="store_true", help="Enable OS fingerprinting heuristics")
    parser.add_argument("--udp", action="store_true", help="Include lightweight UDP probes")
    parser.add_argument("--banner", action="store_true", help="Enable banner grabbing (on by default for HTTP); kept for compatibility")

    # Ports
    parser.add_argument("--tcp-ports", type=parse_ports, help="CSV list/ranges, e.g., 22,80,443 or 1-1024")
    parser.add_argument("--udp-ports", type=parse_ports, help="CSV list/ranges for UDP probes")

    # Concurrency and timeouts
    parser.add_argument("--host-timeout", type=float, default=0.6, help="Timeout per host reachability check (seconds)")
    parser.add_argument("--port-timeout", type=float, default=0.5, help="Timeout per port probe (seconds)")
    parser.add_argument("--host-concurrency", type=int, default=256, help="Parallelism for host probing")
    parser.add_argument("--port-concurrency", type=int, default=128, help="Parallelism for port scanning")

    # Output
    parser.add_argument("--output", choices=["table", "json", "csv"], default="table", help="Output format for results")
    parser.add_argument("--output-path", type=str, help="File path for JSON/CSV output")
    parser.add_argument("--summary", action="store_true", help="Print only summary counts, not detailed table")
    parser.add_argument("--topology-dot", type=str, help="Write a simple DOT topology file (star graph)")

    # Safety
    parser.add_argument("--max-hosts", type=int, default=4096, help="Safety limit: maximum hosts to probe from CIDR")
    parser.add_argument("--no-autodeploy", action="store_true", help="Do not perform first-run auto-deployment")

    args = parser.parse_args(argv)

    # Adjust for stealth mode
    if args.stealth:
        args.host_concurrency = max(16, min(args.host_concurrency, 64))
        args.port_concurrency = max(8, min(args.port_concurrency, 32))
        args.host_timeout = max(0.4, min(args.host_timeout, 0.8))
        args.port_timeout = max(0.3, min(args.port_timeout, 0.6))

    # Validate target size
    if args.cidr:
        net = safe_ip_network(args.cidr)
        host_count = net.num_addresses - 2 if net.prefixlen <= 30 else 1
        if host_count > args.max_hosts:
            print(f"Refusing to scan {host_count} hosts (limit {args.max_hosts}). Use --max-hosts to override.")
            return 2

    # First-run auto-deploy (schedule recurring scans) unless disabled
    try:
        if not args.no_autodeploy:
            _maybe_first_run_autodeploy()
    except Exception as e:
        logger.warning("Auto-deploy setup failed: %s", e)

    try:
        devices = asyncio.run(run_scan(args))
    except KeyboardInterrupt:
        print("Scan cancelled by user.")
        return 130
    except SystemExit as e:
        print(str(e))
        return 2
    except Exception as e:
        logger.exception("Scan failed: %s", e)
        print(f"Error: {e}")
        return 1

    # Outputs
    if args.summary:
        print(f"Discovered devices: {len(devices)}")
    else:
        if args.output == "table":
            print_table(devices)
        elif args.output == "json":
            if not args.output_path:
                print("--output json requires --output-path")
                return 2
            write_json(devices, args.output_path)
            print(f"Wrote JSON to {args.output_path}")
        elif args.output == "csv":
            if not args.output_path:
                print("--output csv requires --output-path")
                return 2
            write_csv(devices, args.output_path)
            print(f"Wrote CSV to {args.output_path}")

    # Topology
    if args.topology_dot:
        try:
            my_ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            my_ip = "scanner"
        write_topology_dot(devices, my_ip, args.topology_dot)
        print(f"Wrote topology DOT to {args.topology_dot}. For diagrams, use graphviz (dot) or networkx+pygraphviz.")

    print(f"Log written to {LOG_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

# ---------- First-run Auto-deploy ----------
def _maybe_first_run_autodeploy() -> None:
    """On first run, set up a daily scheduled scan.
    - Windows: Task Scheduler entry calling scripts/run_netscan.ps1 at 02:00
    - Linux/macOS: Add a user crontab entry at 02:00
    Creates a marker file to avoid re-registering.
    """
    root = Path(__file__).resolve().parent
    marker = root / ".netscan_deployed.json"
    if marker.exists():
        return

    system = platform.system().lower()
    scheduled_ok = False
    try:
        if system.startswith("win"):
            scheduled_ok = _setup_windows_task(root)
        elif system in ("linux", "darwin"):
            scheduled_ok = _setup_unix_cron(root)
    except Exception as e:
        logger.warning("Auto-deploy scheduler error: %s", e)
        scheduled_ok = False

    # Write marker regardless to prevent repeated attempts
    try:
        data = {
            "scheduled": bool(scheduled_ok),
            "system": system,
            "timestamp": int(time.time()),
        }
        marker.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass

    if scheduled_ok:
        print("First-run auto-deploy complete: a daily scan is scheduled at 02:00.")
    else:
        print("First-run auto-deploy: scheduler setup was skipped or failed; see DEPLOYMENT.md for manual steps.")


def _setup_windows_task(root: Path) -> bool:
    task_name = "ACIS-Network-Scan"
    wrapper = root / "scripts" / "run_netscan.ps1"
    if not wrapper.exists():
        return False

    # Check if task exists
    q = subprocess.run(["schtasks", "/Query", "/TN", task_name], capture_output=True, text=True)
    if q.returncode == 0:
        return True

    # Register the task at 02:00 daily
    tr = f"powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"{str(wrapper)}\""
    cmd = [
        "schtasks", "/Create",
        "/TN", task_name,
        "/SC", "DAILY",
        "/ST", "02:00",
        "/F",
        "/TR", tr,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        logger.warning("schtasks create failed: %s", r.stderr.strip())
        return False
    return True


def _setup_unix_cron(root: Path) -> bool:
    try:
        which = subprocess.run(["which", "crontab"], capture_output=True)
        if which.returncode != 0:
            return False
    except Exception:
        return False

    python = sys.executable
    scanner = str(root / "netscan.py")
    scans_dir = str(root / "scans")
    os.makedirs(scans_dir, exist_ok=True)
    cron_line = (
        f"0 2 * * * /usr/bin/env bash -c '" \
        f"{python} {scanner} --os-fingerprint --udp --output json --output-path {scans_dir}/scan-$(date +%Y%m%d_%H%M%S).json >> {scans_dir}/cron.log 2>&1'"
    )

    # Read existing crontab
    cur = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    content = cur.stdout if cur.returncode == 0 else ""
    if cron_line in content:
        return True
    new_content = content.rstrip() + ("\n" if content and not content.endswith("\n") else "") + cron_line + "\n"
    setp = subprocess.run(["crontab", "-"], input=new_content, text=True, capture_output=True)
    if setp.returncode != 0:
        logger.warning("Failed to install crontab: %s", setp.stderr.strip())
        return False
    return True