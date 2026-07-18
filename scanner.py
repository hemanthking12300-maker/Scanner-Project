"""
scanner.py
------------------
Core agent-less scanning logic.
Uses the 'nmap' command-line tool (via python-nmap) to:
  1. Discover live hosts in a network range
  2. Detect OS and open ports/services
  3. Run known vulnerability-check scripts against Windows services (SMB, RDP)

No software is installed on the target machines -- everything runs from
the scanning PC. That's what makes this "agent-less".
"""

import nmap
import os
import shutil
import ipaddress
import socket
import concurrent.futures
from typing import List, Dict

# Ports that are commonly abused / risky if left open on a Windows host
RISKY_PORTS = {
    21: "FTP - often unencrypted, credentials can be sniffed",
    23: "Telnet - unencrypted remote access, should be disabled",
    135: "MSRPC - can expose Windows internals to attackers",
    139: "NetBIOS - legacy protocol, information disclosure risk",
    445: "SMB - target of EternalBlue/WannaCry if unpatched",
    3389: "RDP - most common ransomware entry point",
    5900: "VNC - remote desktop, often weakly authenticated",
}

# Nmap Scripting Engine (NSE) scripts that check for specific, well-known
# Windows vulnerabilities without needing any credentials
VULN_SCRIPTS = "smb-os-discovery,smb-vuln-ms17-010,smb-vuln-ms08-067,rdp-vuln-ms12-020"


# Common install locations for nmap.exe on Windows. python-nmap will try
# these directly, so it works even if 'nmap' isn't on the system PATH.
NMAP_SEARCH_PATHS = [
    r'C:\Program Files (x86)\Nmap\nmap.exe',
    r'C:\Program Files\Nmap\nmap.exe',
    'nmap',  # fall back to PATH if the above aren't found
]


def find_nmap_executable():
    for path in NMAP_SEARCH_PATHS:
        if path == 'nmap':
            exe = shutil.which('nmap')
            if exe:
                return exe
        elif os.path.isfile(path):
            return path
    return None


def nmap_is_available() -> bool:
    """Return True if the nmap executable can be found."""
    return find_nmap_executable() is not None


def scan_network(target_range):
    """
    Scans the given target range (e.g. '192.168.1.0/24' or a single IP)
    and returns a list of dicts, one per discovered host.
    """
    nmap_path = find_nmap_executable()

    # If nmap is not available, fall back to a lightweight TCP-connect based
    # host-discovery so the app still works on systems without the nmap binary.
    if nmap_path is None:
        return fallback_scan_network(target_range)

    try:
        scanner = nmap.PortScanner(nmap_search_path=nmap_path)

        # -O          : try to detect the Operating System
        # -sV         : detect service/version running on each open port
        # --script    : run the specific vulnerability-check scripts above
        scanner.scan(hosts=target_range, arguments=f'-O -sV --script {VULN_SCRIPTS}')
    except Exception:
        # If nmap exists but fails (or python-nmap cannot invoke it), log
        # the error server-side and fall back to the lightweight scanner so
        # the UI remains usable instead of exposing an internal PATH dump.
        import logging

        logging.exception('nmap execution failed; falling back to TCP probe')
        return fallback_scan_network(target_range)

    results = []
    for host in scanner.all_hosts():
        host_info = {
            'ip': host,
            'hostname': scanner[host].hostname() or "Unknown",
            'state': scanner[host].state(),
            'os': 'Unknown',
            'ports': [],
            'vulnerabilities': [],
        }

        # ---- OS detection ----
        if 'osmatch' in scanner[host] and scanner[host]['osmatch']:
            host_info['os'] = scanner[host]['osmatch'][0]['name']

        # ---- Ports, services, and vuln script output ----
        for proto in scanner[host].all_protocols():
            for port in sorted(scanner[host][proto].keys()):
                port_info = scanner[host][proto][port]

                host_info['ports'].append({
                    'port': port,
                    'protocol': proto,
                    'state': port_info.get('state', ''),
                    'service': port_info.get('name', ''),
                    'version': port_info.get('version', ''),
                    'risk_note': RISKY_PORTS.get(port),
                })

                # Any NSE script results that report a vulnerability
                if 'script' in port_info:
                    for script_name, output in port_info['script'].items():
                        if 'VULNERABLE' in output.upper():
                            host_info['vulnerabilities'].append({
                                'port': port,
                                'script': script_name,
                                'details': output.strip(),
                            })

        results.append(host_info)

    return results


def _tcp_check(ip: str, port: int = 80, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except Exception:
        return False


def fallback_scan_network(target_range: str) -> List[Dict]:
    """
    Lightweight fallback that discovers live hosts in a CIDR or single IP
    by attempting a TCP connect (default port 80). Returns a list of host
    dicts with minimal fields so the UI remains functional when `nmap` is
    not installed.
    """
    hosts = []
    try:
        if '/' in target_range:
            net = ipaddress.ip_network(target_range, strict=False)
            candidates = [str(ip) for ip in net.hosts()]
        else:
            candidates = [target_range]
    except Exception:
        candidates = [target_range]

    results = []

    # We'll probe a few common ports to give the UI something useful.
    common_ports = [80, 443, 3389, 445, 22]

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        # For each candidate host, submit checks for all ports and collect results
        host_futures = {}
        for ip in candidates:
            for port in common_ports:
                fut = ex.submit(_tcp_check, ip, port)
                host_futures[fut] = (ip, port)

        alive_hosts = {}
        for fut in concurrent.futures.as_completed(host_futures):
            ip, port = host_futures[fut]
            try:
                is_open = fut.result()
            except Exception:
                is_open = False

            if is_open:
                if ip not in alive_hosts:
                    alive_hosts[ip] = {'ip': ip, 'hostname': ip, 'state': 'up', 'os': 'Unknown (nmap missing)', 'ports': [], 'vulnerabilities': []}
                alive_hosts[ip]['ports'].append({'port': port, 'protocol': 'tcp', 'state': 'open', 'service': '', 'version': '', 'risk_note': RISKY_PORTS.get(port)})

    # Convert dict to list
    results = list(alive_hosts.values())
    return results


if __name__ == '__main__':
    # Quick manual test: run "python scanner.py 192.168.1.1" from the terminal
    import sys
    import json

    target = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
    print(f"Scanning {target} ...")
    data = scan_network(target)
    print(json.dumps(data, indent=2))
