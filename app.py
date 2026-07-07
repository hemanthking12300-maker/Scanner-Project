"""
app.py
------------------
Simple Flask GUI for the agent-less scanner.
Run this file, then open http://127.0.0.1:5000 in your browser.
"""

from flask import Flask, render_template, request
from scanner import scan_network
import datetime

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
                error = f"Scan failed: {str(e)}"

    return render_template(
        'index.html',
        results=results,
        error=error,
        target=target,
        scan_time=scan_time,
    )


if __name__ == '__main__':
    app.run(debug=True)
