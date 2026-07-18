"""
app.py
------------------
Simple Flask GUI for the agent-less scanner.
Run this file, then open http://127.0.0.1:5000 in your browser.
"""

from flask import Flask, render_template, request
from scanner import scan_network
import datetime
from flask import url_for

app = Flask(__name__)


@app.route('/', methods=['GET', 'POST'])
def index():
    results = None
    error = None
    target = ''
    scan_time = None

    if request.method == 'POST':
        target = request.form.get('target_range', '').strip()

        if not target:
            error = "Please enter an IP address or range (e.g. 192.168.1.10 or 192.168.1.0/24)"
        else:
            try:
                results = scan_network(target)
                scan_time = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                if not results:
                    error = "No live hosts found in that range. Check the IP/range and try again."
            except Exception as e:
                import logging

                logging.exception('Scan failed')
                # Provide a concise, user-friendly message instead of exposing
                # internal exception text (which may include full PATHs).
                error = (
                    "Scan failed. The server encountered an internal error while running the scan. "
                    "If Nmap is not installed on this machine, use the 'Install Nmap' helper."
                )

    return render_template(
        'index.html',
        results=results,
        error=error,
        target=target,
        scan_time=scan_time,
        nmap_available=__import__('scanner').nmap_is_available(),
    )


@app.route('/install_nmap')
def install_nmap():
    # Simple helper page with instructions and links to install Nmap on Windows
    return render_template('install.html')


if __name__ == '__main__':
    import os
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
