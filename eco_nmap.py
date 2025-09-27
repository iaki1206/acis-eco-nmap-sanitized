import os
import sys
import json
import time
import shutil
import socket
import platform
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# Minimal, quiet logging to file only
import logging
log = logging.getLogger("eco_nmap")
log.setLevel(logging.INFO)
fh = logging.FileHandler(Path(os.getenv("TEMP", ".")).joinpath("eco_nmap.log"))
fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
log.addHandler(fh)


def _ensure_python_deps() -> None:
    try:
        import nmap  # noqa: F401
    except Exception:
        _pip_install(["python-nmap"])  # lightweight wrapper to nmap
    try:
        import psutil  # noqa: F401
    except Exception:
        _pip_install(["psutil"])  # interface discovery
    try:
        from rich import box  # noqa: F401
    except Exception:
        _pip_install(["rich"])  # pretty tables


def _pip_install(packages: List[str]) -> None:
    cmd = [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check"] + packages
    try:
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        log.warning("pip install failed for %s: %s", packages, e)


def _which(exe: str) -> Optional[str]:
    return shutil.which(exe)


def _ensure_nmap_installed() -> bool:
    if _which("nmap"):
        return True
    system = platform.system().lower()
    # Try to auto-install on Windows via winget or choco
    if system.startswith("win"):
        if _which("winget"):
            cmd = [
                "winget", "install", "-e", "--id", "Insecure.Nmap",
                "--accept-package-agreements", "--accept-source-agreements", "--silent",
            ]
            try:
                subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception as e:
                log.warning("winget nmap install failed: %s", e)
        elif _which("choco"):
            try:
                subprocess.run(["choco", "install", "nmap", "-y"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception as e:
                log.warning("choco nmap install failed: %s", e)
    # Re-check
    return _which("nmap") is not None


def _detect_local_cidrs() -> List[str]:
    import psutil
    cidrs: List[str] = []
    for ifname, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if getattr(a, 'family', None) == socket.AF_INET:
                ip = a.address
                netmask = getattr(a, 'netmask', None)
                if not ip or ip.startswith("127.") or not netmask:
                    continue
                try:
                    import ipaddress
                    network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                    if network.is_private:
                        cidrs.append(str(network))
                except Exception:
                    continue
    # de-dup preserve order
    seen = set()
    out = []
    for c in cidrs:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out or ["192.168.1.0/24"]


def _is_admin() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        else:
            return os.geteuid() == 0
    except Exception:
        return False


def _run_nmap(cidr: str) -> Dict:
    import nmap
    nm = nmap.PortScanner()
    # Fast-first strategy:
    # 1) Discover live hosts quickly (-sn)
    # 2) Target only live hosts with version+OS on top 100 TCP ports
    nm.scan(hosts=cidr, arguments="-sn -T4 -n")
    live_hosts = [h for h in nm.all_hosts() if nm[h].state() == 'up']
    if not live_hosts:
        return nm._scan_result
    syn_or_connect = "-sS" if _is_admin() else "-sT"
    args = f"-n {syn_or_connect} -O -sV --top-ports 50 --open -T4 -Pn --max-retries 1 --host-timeout 30s"
    nm.scan(hosts=" ".join(live_hosts), arguments=args)
    return nm._scan_result


def _vendor_from_host(h: Dict) -> Optional[str]:
    # nmap python returns vendor mapping under addresses/vendor sometimes
    try:
        addrs = h.get('addresses', {})
        mac = addrs.get('mac')
        vendor_map = h.get('vendor', {}) or {}
        if mac and mac.upper() in vendor_map:
            return vendor_map.get(mac.upper())
    except Exception:
        pass
    return None


def _guess_type(h: Dict, vendor: Optional[str]) -> Optional[str]:
    # Prefer OS class type
    osc = None
    try:
        osmatches = h.get('osmatch', [])
        if osmatches:
            classes = osmatches[0].get('osclass', [])
            if classes:
                osc = classes[0].get('type')
    except Exception:
        pass
    if osc:
        return osc
    # Heuristic by vendor
    v = (vendor or "").lower()
    if any(k in v for k in ["hp", "canon", "epson", "brother", "xerox", "kyocera"]):
        return "printer"
    if any(k in v for k in ["cisco", "mikrotik", "ubiquiti", "tplink", "tp-link", "netgear", "juniper", "huawei", "zyxel", "d-link"]):
        return "router/switch"
    return None


def _os_name(h: Dict) -> Optional[str]:
    try:
        osmatches = h.get('osmatch', [])
        if osmatches:
            return osmatches[0].get('name')
    except Exception:
        pass
    return None


def _open_ports(h: Dict) -> List[Tuple[int, str, str]]:
    ports = []
    for proto in ("tcp", "udp"):
        try:
            plist = h.get(proto, {})
            for p, info in plist.items():
                if info.get('state') == 'open':
                    service = info.get('name') or ''
                    product = info.get('product') or ''
                    ports.append((int(p), proto, f"{service} {product}".strip()))
        except Exception:
            continue
    return sorted(ports, key=lambda x: (x[1], x[0]))


def _eco_analyze(device: Dict) -> Tuple[str, List[str]]:
    # Returns (status, recommendations)
    ports = device.get('ports', [])  # list of (port, proto, desc)
    vendor = (device.get('vendor') or '').lower()
    dtype = (device.get('type') or '').lower()
    open_set = {(p, pr) for p, pr, _ in ports}
    rec: List[str] = []
    severity = 0  # 0 OK, 1 WARN, 2 CRITICAL

    def mark(level: int, text: str):
        nonlocal severity
        severity = max(severity, level)
        rec.append(text)

    # Insecure services
    if (23, 'tcp') in open_set:
        mark(2, 'Telnet open (23/tcp) — disable or restrict access')
    if (21, 'tcp') in open_set:
        mark(2, 'FTP open (21/tcp) — use SFTP/FTPS and restrict access')
    if (161, 'udp') in open_set:
        mark(1, 'SNMP exposed (161/udp) — verify community, restrict or disable')
    if (80, 'tcp') in open_set and (443, 'tcp') not in open_set:
        mark(1, 'HTTP management without TLS — enable HTTPS')
    if (139, 'tcp') in open_set or (445, 'tcp') in open_set:
        mark(1, 'SMB exposed — restrict to trusted subnets, patch and harden')
    if (3389, 'tcp') in open_set:
        mark(2, 'RDP exposed — restrict by ACL/VPN and enable MFA')
    if (5900, 'tcp') in open_set:
        mark(2, 'VNC exposed — disable or tunnel over SSH with auth')
    if (9100, 'tcp') in open_set:
        mark(1, 'Raw printing (9100/tcp) — restrict and segment printers')
    if any(p in open_set for p in [(23, 'tcp'), (2323, 'tcp')]):
        if any(k in vendor for k in ['dahua', 'hikvision', 'tplink', 'tp-link', 'tenda', 'zyxel', 'mikrotik']):
            mark(2, 'Default credentials likely — change admin password and update firmware')

    # Device-specific checks
    if 'router' in dtype or 'switch' in dtype:
        # Management surface
        if any(p in open_set for p in [(22, 'tcp'), (23, 'tcp'), (80, 'tcp'), (443, 'tcp'), (161, 'udp')]):
            mark(1, 'Network device exposes management — lock down mgmt plane and segment')
    if 'printer' in dtype:
        if (9100, 'tcp') in open_set or (515, 'tcp') in open_set or (631, 'tcp') in open_set:
            mark(1, 'Printer services exposed — restrict to print servers/VLAN')

    status = 'OK'
    if severity == 1:
        status = 'WARN'
    elif severity >= 2:
        status = 'CRITICAL'
    return status, rec


def _first_run_autodeploy(root: Path) -> None:
    marker = root / ".eco_nmap_deployed.json"
    if marker.exists():
        return
    system = platform.system().lower()
    scheduled = False
    try:
        if system.startswith("win"):
            scheduled = _schedule_windows_task(root)
        elif system in ("linux", "darwin"):
            scheduled = _schedule_cron(root)
    except Exception as e:
        log.warning("Auto-deploy failed: %s", e)
    try:
        marker.write_text(json.dumps({
            "scheduled": scheduled,
            "at": int(time.time()),
            "system": system,
        }, indent=2), encoding="utf-8")
    except Exception:
        pass


def _schedule_windows_task(root: Path) -> bool:
    wrapper = root / "scripts" / "run_eco_nmap.ps1"
    if not wrapper.exists():
        return False
    name = "ACIS-ECO-Nmap"
    q = subprocess.run(["schtasks", "/Query", "/TN", name], capture_output=True, text=True)
    if q.returncode == 0:
        return True
    tr = f"powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"{str(wrapper)}\""
    cmd = ["schtasks", "/Create", "/TN", name, "/SC", "DAILY", "/ST", "02:30", "/F", "/TR", tr]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        log.warning("schtasks create failed: %s", r.stderr.strip())
        return False
    return True


def _schedule_cron(root: Path) -> bool:
    scans = root / "eco_scans"
    scans.mkdir(exist_ok=True)
    py = sys.executable
    script = str(root / "eco_nmap.py")
    cron_line = (
        "30 2 * * * /usr/bin/env bash -c '"
        f"{py} {script} --json {str(scans)}/scan-$(date +%Y%m%d_%H%M%S).json >> {str(scans)}/cron.log 2>&1'"
    )
    cur = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    content = cur.stdout if cur.returncode == 0 else ""
    if cron_line in content:
        return True
    newc = content.rstrip() + ("\n" if content and not content.endswith("\n") else "") + cron_line + "\n"
    setp = subprocess.run(["crontab", "-"], input=newc, text=True, capture_output=True)
    return setp.returncode == 0


def _collect_results(raw_scan: Dict) -> List[Dict]:
    results: List[Dict] = []
    for host, data in raw_scan.get('scan', {}).items():
        try:
            name = data.get('hostnames', [{}])[0].get('name') or data.get('hostname') or ''
            addrs = data.get('addresses', {})
            mac = addrs.get('mac') or ''
            vendor = _vendor_from_host(data) or ''
            dtype = _guess_type(data, vendor) or ''
            os_name = _os_name(data) or ''
            ports = _open_ports(data)
            device = {
                'name': name,
                'username': '',  # if available; not enumerated by default for safety
                'ip': host,
                'mac': mac,
                'vendor': vendor,
                'type': dtype,
                'os': os_name,
                'ports': ports,
            }
            status, recs = _eco_analyze(device)
            device['security_status'] = status
            device['recommendations'] = recs
            results.append(device)
        except Exception as e:
            log.warning("result parse error for %s: %s", host, e)
    return results


def _print_table(devices: List[Dict]) -> None:
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    console = Console()
    table = Table(show_header=True, header_style="bold", expand=True)
    table.add_column("Device", style="cyan", no_wrap=True)
    table.add_column("User", style="magenta")
    table.add_column("IP", style="white")
    table.add_column("MAC", style="white")
    table.add_column("Vendor", style="white")
    table.add_column("Type", style="white")
    table.add_column("OS", style="white")
    table.add_column("Security", style="bold")
    table.add_column("Recommendations", style="yellow")

    risk_emoji = {"OK": "✅", "WARN": "⚠️", "CRITICAL": "❗"}
    for d in devices:
        sec = d.get('security_status', 'OK')
        emoji = risk_emoji.get(sec, '')
        name = d.get('name') or d.get('ip')
        table.add_row(
            name,
            d.get('username', ''),
            d.get('ip', ''),
            d.get('mac', ''),
            d.get('vendor', ''),
            d.get('type', ''),
            d.get('os', ''),
            f"{emoji} {sec}",
            "; ".join(d.get('recommendations', []))[:500],
        )
    console.print(table)


def main(argv: Optional[List[str]] = None) -> int:
    argv = argv or sys.argv[1:]
    # Simple arg parsing to optionally write JSON
    out_json: Optional[str] = None
    target_cidr: Optional[str] = None
    # --json <path> and --cidr <cidr>
    i = 0
    while i < len(argv):
        if argv[i] == "--json" and i + 1 < len(argv):
            out_json = argv[i + 1]
            i += 2
            continue
        if argv[i] == "--cidr" and i + 1 < len(argv):
            target_cidr = argv[i + 1]
            i += 2
            continue
        i += 1

    _ensure_python_deps()
    root = Path(__file__).resolve().parent
    _first_run_autodeploy(root)

    have_nmap = _ensure_nmap_installed()
    cidrs = [target_cidr] if target_cidr else _detect_local_cidrs()

    all_devices: List[Dict] = []
    for cidr in cidrs:
        if not have_nmap:
            # If nmap is missing, skip scanning but leave empty results (periodic job may succeed later)
            log.warning("nmap not available; skipping scan for %s", cidr)
            continue
        try:
            raw = _run_nmap(cidr)
            devices = _collect_results(raw)
            all_devices.extend(devices)
        except Exception as e:
            log.warning("nmap scan failed for %s: %s", cidr, e)

    # Persist JSON if requested and to periodic folder
    if out_json:
        try:
            Path(out_json).parent.mkdir(parents=True, exist_ok=True)
            with open(out_json, "w", encoding="utf-8") as f:
                json.dump({"generated_at": datetime.utcnow().isoformat() + "Z", "devices": all_devices}, f, indent=2)
        except Exception as e:
            log.warning("failed to write json: %s", e)
    else:
        # Also keep a rolling snapshot in eco_scans
        try:
            scans = root / "eco_scans"
            scans.mkdir(exist_ok=True)
            p = scans / f"scan-{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"generated_at": datetime.utcnow().isoformat() + "Z", "devices": all_devices}, f, indent=2)
        except Exception as e:
            log.warning("failed to write periodic json: %s", e)

    # Interface output strictly to requirements: only the table with warnings
    _print_table(all_devices)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())