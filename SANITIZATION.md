# Sanitized Distribution

This package is a sanitized export of the ACIS ECO Nmap tooling. It contains only source code and documentation, with no data or artifacts from any local network.

What was removed/excluded:
- No `eco_scans/` outputs or `.json` scan results
- No local deployment markers (e.g., `.eco_nmap_deployed.json`)
- No virtual environments (e.g., `venv/`)
- No logs or temporary files

Runtime behavior:
- On first run, the tool auto-detects local subnets and installs dependencies if needed.
- Scan results are created at runtime under `eco_scans/` (created automatically).
- All messages, docs, and outputs are in English.

Recommended next steps:
- Create a clean virtual environment (e.g., `python -m venv venv`) and install `requirements.txt`.
- Run a scan against your target network, for example: `./venv/Scripts/python.exe eco_nmap.py --cidr 192.168.0.0/24`.
- If publishing, ensure your repository excludes outputs via the provided `.gitignore`.