# Agent-less Windows System Vulnerability &amp; Network Scanner

A web-based tool that scans Windows machines over a network to find open ports,
identify running services, and flag known vulnerabilities (like the EternalBlue
SMB flaw) -- all **without installing anything on the target machines**.

## How it works (for your viva)

- **Agent-less** means the scanner doesn't need any client software running on
  the target PC. It works purely over the network, the same way tools like
  Nmap, Nessus, or OpenVAS do -- by sending crafted packets and reading the
  responses.
- We use **Nmap** (industry-standard network scanner) as the scanning engine,
  and **Nmap Scripting Engine (NSE)** scripts to check for specific known
  vulnerabilities:
  - `smb-os-discovery` -- identifies Windows version/OS from SMB banner
  - `smb-vuln-ms17-010` -- checks for the EternalBlue/WannaCry SMB vulnerability
  - `smb-vuln-ms08-067` -- checks for an older critical SMB vulnerability (Conficker)
  - `rdp-vuln-ms12-020` -- checks for a critical RDP vulnerability
- **Flask** (Python web framework) provides the browser-based GUI so you don't
  need any command-line usage during the demo.
- **Risky-port flagging**: even without a specific CVE match, we flag ports
  historically abused by attackers (Telnet, RDP, SMB, FTP, VNC) so the tool
  still gives useful output on a fully patched machine.

## Setup (do this once, ideally the day before your demo)

### 1. Install Nmap
Download and install from https://nmap.org/download.html (Windows installer).
**Important:** during installation, keep the "Npcap" checkbox checked --
Nmap needs it to send raw packets.

Verify it worked: open Command Prompt and type:
```
nmap -v
```
You should see a version number.

### 2. Install Python packages
Open Command Prompt in the project folder and run:
```
pip install -r requirements.txt
```

### 3. Run as Administrator
OS detection (`-O`) needs raw socket access, so **right-click Command Prompt
→ Run as Administrator**, then navigate to the project folder and run:
```
python app.py
```

### 4. Open the GUI
Go to `http://127.0.0.1:5000` in your browser.

### 5. Try a scan
In the college lab, ask your lab admin/teacher which IP range you're allowed
to scan (e.g. `192.168.1.0/24` for a whole subnet, or a single machine's IP).
Type it into the box and click **Scan Network**.

## Important notes for your demo

- **Only scan networks you have permission to scan.** Scanning networks you
  don't own or don't have explicit permission for is illegal in most
  countries, even for a "harmless" scan. For your hackathon, scan your own
  laptop (`127.0.0.1`), a VM you've set up, or your college lab machines with
  the lab's stated permission. This point is genuinely worth mentioning to
  judges -- it shows you understand responsible security practices, not just
  the code.
- A single scan with vuln scripts can take 30 seconds to a few minutes
  depending on the range size -- for a live demo, scan a single IP or a very
  small range (like `/30`) so it finishes quickly on stage.
- If a host shows no vulnerabilities, that's a *good* result worth explaining
  -- it means the machine is patched against the checks you ran.

## Possible extensions if you have extra time

- Add a "Export as PDF/CSV report" button
- Add a severity score/summary at the top (e.g. "2 Critical, 1 Medium")
- Add more NSE vuln scripts (`--script vuln` runs a much larger set, but is slower)
- Add a simple login page if you want to demo "who can run scans"

## Project structure
```
scanner_project/
├── app.py              # Flask app (GUI + routes)
├── scanner.py          # Core scanning logic (Nmap wrapper)
├── templates/
│   └── index.html      # Web page
├── requirements.txt
└── README.md
```
