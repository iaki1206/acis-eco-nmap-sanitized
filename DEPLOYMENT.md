Deployment Guide
================

This project includes two tools:
- `enhanced_acis_ultimate.py` — the ACIS CLI (status/threats/quantum/topology/etc.)
- `netscan.py` — a cross‑platform local network scanner (ARP/ICMP discovery, TCP/UDP scanning, banners, OS heuristics)

Windows (Task Scheduler)
------------------------
Prerequisites:
- Windows 10/11 or Server, PowerShell with admin rights
- Python 3.9+ available on PATH

Steps:
1) Open an elevated PowerShell in the repository folder.
2) Run the deploy script to create a venv, install dependencies, and register a daily task:
   `.\n+   deploy.ps1 -ScheduleTime 02:00 -OSFingerprint -UDP`
   - Optional: add `-CIDR 192.168.1.0/24` to target a specific subnet
   - Optional: add `-Stealth` to reduce noise (sampling, fewer ports)
3) Results: timestamped JSON and run logs will be in `scans\`.
4) Logs: netscan runtime log at `%TEMP%\netscan.log`.

To run a one‑off scan:
- `.
  venv\Scripts\python.exe netscan.py --os-fingerprint --udp --output table`

Linux (systemd)
---------------
Prerequisites:
- Python 3.9+
- Optional: `sudo apt install python3-venv` on Debian/Ubuntu

Setup:
```
cd /opt/enhanced-acis-ultimate-cli
python3 -m venv venv
./venv/bin/pip install --upgrade pip
./venv/bin/pip install -r requirements.txt rich psutil scapy
```

Create systemd service and timer (as root):
`/etc/systemd/system/netscan.service`
```
[Unit]
Description=ACIS Network Scan

[Service]
Type=oneshot
WorkingDirectory=/opt/enhanced-acis-ultimate-cli
ExecStart=/usr/bin/env bash -c '/opt/enhanced-acis-ultimate-cli/venv/bin/python /opt/enhanced-acis-ultimate-cli/netscan.py --os-fingerprint --udp --output json --output-path /opt/enhanced-acis-ultimate-cli/scans/scan-$(date +%%Y%%m%%d_%%H%%M%%S).json'
```

`/etc/systemd/system/netscan.timer`
```
[Unit]
Description=Run ACIS Network Scan daily

[Timer]
OnCalendar=*-*-* 02:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

Enable and start:
```
sudo mkdir -p /opt/enhanced-acis-ultimate-cli/scans
sudo systemctl daemon-reload
sudo systemctl enable --now netscan.timer
```

Cron alternative:
```
0 2 * * * cd /opt/enhanced-acis-ultimate-cli && ./venv/bin/python netscan.py --os-fingerprint --udp --output json --output-path scans/scan-$(date +\%Y\%m\%d_\%H\%M\%S).json >> scans/cron.log 2>&1
```

Security & Permissions
----------------------
- ARP/low‑level probes may require elevated privileges, especially on Linux/macOS.
- Keep concurrency/timeouts modest in shared networks to reduce noise.
- No external shell tools are invoked by default (minimizes injection risk).

Tuning Profiles
---------------
- Stealth: add `--stealth` (sampling, minimal ports, lower concurrency)
- Balanced: default settings + `--os-fingerprint`
- Thorough: expand ports with `--tcp-ports`/`--udp-ports` (see README for port sets)

Topology Output
---------------
- `netscan.py --topology-dot topo.dot` writes a simple DOT star graph.
- For richer diagrams, consider graphviz (`dot`), networkx + pygraphviz.
First-Run Auto-Deploy
---------------------

- On first execution, the scanner auto-deploys a daily job at 02:00:
  - Windows: Task Scheduler job running `scripts/run_netscan.ps1`.
  - Linux/macOS: a user crontab entry.
- A marker file `.netscan_deployed.json` is created next to `netscan.py`.
- Disable this behavior with `--no-autodeploy` on any run.

ECO Nmap Scanner — Commands and Usage
-------------------------------------

The ECO Nmap scanner performs advanced discovery (OS + service fingerprinting) and security analysis per device, and auto-schedules periodic scans on first run.

Windows (PowerShell)
--------------------

- Verify Nmap availability:
  - `nmap --version`

- Scan auto-detected local subnets, show table and write JSON snapshot to `eco_scans/`:
  - `./venv/Scripts/python.exe eco_nmap.py`

- Scan a specific CIDR (e.g., home LAN):
  - `./venv/Scripts/python.exe eco_nmap.py --cidr 192.168.0.0/24`

- Save JSON results to a specific file:
  - `./venv/Scripts/python.exe eco_nmap.py --cidr 192.168.0.0/24 --json .\eco_scans\scan.json`

- Wrapper script (ensures venv and deps, timestamps output by default):
  - `./scripts/run_eco_nmap.ps1 -Cidr "192.168.0.0/24" -JsonOut .\eco_scans\scan-$(Get-Date -Format yyyyMMdd_HHmmss).json`

- Create a daily scheduled task at 02:30 for ECO Nmap:
  - `schtasks /Create /TN ACIS-ECO-Nmap /SC DAILY /ST 02:30 /F /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"$PWD\scripts\run_eco_nmap.ps1\""`

- Query the scheduled task:
  - `schtasks /Query /TN ACIS-ECO-Nmap`

- Delete the scheduled task:
  - `schtasks /Delete /TN ACIS-ECO-Nmap /F`

Notes:
- First run of `eco_nmap.py` attempts to auto-deploy itself and writes `.eco_nmap_deployed.json` in the repo root with status.
- Elevated privileges can improve OS detection and scan speed (SYN scan).

Linux/macOS
-----------

- Scan auto-detected local subnets:
  - `./venv/bin/python3 eco_nmap.py`

- Scan a specific CIDR and save JSON with timestamp:
  - `./venv/bin/python3 eco_nmap.py --cidr 192.168.0.0/24 --json ./eco_scans/scan-$(date +%Y%m%d_%H%M%S).json`

- Add a daily cron entry at 02:30 (user crontab):
  1) `crontab -l > /tmp/mycron || true`
  2) `echo "30 2 * * * /usr/bin/env bash -c './venv/bin/python3 $(pwd)/eco_nmap.py --json $(pwd)/eco_scans/scan-$(date +\%Y\%m\%d_\%H\%M\%S).json >> $(pwd)/eco_scans/cron.log 2>&1'" >> /tmp/mycron`
  3) `crontab /tmp/mycron && rm /tmp/mycron`

- List cron entries:
  - `crontab -l`

- Remove all cron entries (use with caution):
  - `crontab -r`

Output and Security Analysis
----------------------------

- Each device row includes: `Hostname`, `Username (if available)`, `IP`, `MAC`, `Manufacturer`, `Type`, `OS`, `Security`, and `Recommendations`.
- JSON snapshots are written to `eco_scans/` by default with timestamped filenames.

Related Commands (Troubleshooting)
----------------------------------

- Show local IPv4 networks (Windows): `ipconfig`
- Show local IPv4 networks (Linux/macOS): `ip a` or `ifconfig`
- Run classic netscan (table output): `./venv/Scripts/python.exe netscan.py --os-fingerprint --udp --output table`