"""EDITH — Ethical Detection & Inspection of Threats."""
import os, time, threading
from flask import Flask, jsonify, request, render_template, abort, make_response
from scanner import validate_target, scan_target, ScanError
from storage import init_db, create_scan, get_scans, get_scan

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get('EDITH_SECRET_KEY', 'local-demo-change-me'), MAX_CONTENT_LENGTH=16384)
_rate_lock = threading.Lock()
_rate_events = {}

def rate_limited(ip):
    now=time.time()
    with _rate_lock:
        recent=[t for t in _rate_events.get(ip, []) if now-t < 60]
        if len(recent) >= 8: return True
        recent.append(now); _rate_events[ip]=recent
        return False

DB = os.environ.get('EDITH_DB', os.path.join(os.path.dirname(__file__), 'edith.sqlite3'))
init_db(DB)

@app.after_request
def headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    resp.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; font-src https://fonts.gstatic.com; script-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:"
    return resp

@app.get('/')
def home(): return render_template('index.html')
@app.get('/api/scans')
def scans(): return jsonify(get_scans(DB))
@app.get('/api/scans/<int:scan_id>')
def scan_detail(scan_id):
    item = get_scan(DB, scan_id)
    if not item: abort(404)
    return jsonify(item)
@app.post('/api/scans')
def new_scan():
    # Local single-user demonstration throttle: at most 8 scans per client per minute.
    if rate_limited(request.remote_addr or 'unknown'):
        return jsonify(error='Scan rate limit reached. Wait one minute before trying again.'), 429
    body = request.get_json(silent=True) or {}
    target = body.get('target', '')
    profile = body.get('profile', 'quick')
    scope = body.get('scope', '').strip()[:500]
    if body.get('authorized') is not True or not scope:
        return jsonify(error='Confirm authorization and define the authorized scope.'), 400
    if profile not in ('quick', 'standard'): return jsonify(error='Choose Quick Scan or Standard Scan.'), 400
    try: normalized = validate_target(target)
    except ScanError as e: return jsonify(error=str(e)), 400
    try: result = scan_target(normalized, profile)
    except ScanError as e: return jsonify(error=str(e)), 400
    item = create_scan(DB, normalized, profile, scope, True, result)
    return jsonify(item), 201
@app.get('/api/reports/<int:scan_id>')
def report(scan_id):
    item = get_scan(DB, scan_id)
    if not item: abort(404)
    result = item['results']
    rows = ''.join(f"<tr><td>{esc(f['title'])}</td><td>{esc(f['severity'])}</td><td>{esc(f['description'])}</td><td>{esc(f['remediation'])}</td></tr>" for f in result['findings'])
    html = f'''<!doctype html><html><head><meta charset="utf-8"><title>EDITH Assessment {item['id']}</title><style>body{{font:15px Arial;color:#30352C;max-width:900px;margin:40px auto}}h1{{color:#354936}}table{{border-collapse:collapse;width:100%}}td,th{{padding:10px;border:1px solid #c2a582;text-align:left}}th{{background:#e8ddc9}}.notice{{background:#f5f0e6;padding:16px}}</style></head><body><h1>EDITH — Ethical Detection &amp; Inspection of Threats</h1><p>Security Testing, Done Responsibly.</p><h2>Security Assessment Report #{item['id']}</h2><p>Target: {esc(item['target'])}<br>Scope: {esc(item['scope'])}<br>Profile: {esc(item['profile'])} · Completed: {esc(item['completed_at'] or '')}</p><div class="notice"><b>Limitations:</b> Non-invasive HTTP inspection only. Results reflect observable responses and are not proof of exploitability or comprehensive security.</div><h2>Summary</h2><p>{len(result['findings'])} observations; {result['checks_passed']} checks passed.</p><h2>Findings</h2><table><tr><th>Observation</th><th>Severity</th><th>Description</th><th>Recommendation</th></tr>{rows}</table><h2>Ethics &amp; compliance</h2><p>Assessment initiated with recorded authorization acknowledgement and defined scope. Use only for systems you own or have explicit permission to assess. Respect privacy and applicable laws.</p><button onclick="window.print()">Print / Save as PDF</button></body></html>'''
    return make_response(html, 200, {'Content-Type':'text/html; charset=utf-8', 'Content-Disposition':f'inline; filename=edith-report-{scan_id}.html'})
def esc(s):
    import html
    return html.escape(str(s))

if __name__ == '__main__': app.run(host='127.0.0.1', port=int(os.environ.get('PORT', 5000)), debug=False)
