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
NMAP_SEARCH_PATHS = (
    r'C:\Program Files (x86)\Nmap\nmap.exe',
    r'C:\Program Files\Nmap\nmap.exe',
    'nmap',  # fall back to PATH if the above aren't found
)


def scan_network(target_range):
    """
    Scans the given target range (e.g. '192.168.1.0/24' or a single IP)
    and returns a list of dicts, one per discovered host.
    """
    if shutil.which('nmap') is None and not any(os.path.isfile(path) for path in NMAP_SEARCH_PATHS if path != 'nmap'):
        raise RuntimeError(
            'Nmap executable not found. Please install Nmap and ensure it is on the PATH, or update NMAP_SEARCH_PATHS in scanner.py.'
        )

    scanner = nmap.PortScanner(nmap_search_path=NMAP_SEARCH_PATHS)

    # -O          : try to detect the Operating System
    # -sV         : detect service/version running on each open port
    # --script    : run the specific vulnerability-check scripts above
    scanner.scan(hosts=target_range, arguments=f'-O -sV --script {VULN_SCRIPTS}')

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


if __name__ == '__main__':
    # Quick manual test: run "python scanner.py 192.168.1.1" from the terminal
    import sys
    import json

    target = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
    print(f"Scanning {target} ...")
    data = scan_network(target)
    print(json.dumps(data, indent=2))
