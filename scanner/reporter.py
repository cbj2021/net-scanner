import json
import os
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

SEV_COLOUR = {"HIGH":"#f87171","MEDIUM":"#fbbf24","LOW":"#38bdf8","INFO":"#94a3b8"}
SEV_BG = {"HIGH":"rgba(248,113,113,0.1)","MEDIUM":"rgba(251,191,36,0.1)","LOW":"rgba(56,189,248,0.1)","INFO":"rgba(148,163,184,0.1)"}

def save_json(data, path):
    os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    logger.info(f"JSON saved -> {path}")
    return path

def save_html(data, path):
    os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
    host = data.get("host","unknown")
    ip = data.get("ip","")
    scanned_at = data.get("scanned_at", datetime.now(timezone.utc).isoformat())
    ports = data.get("ports",[])
    findings = data.get("findings",[])
    try:
        dt = datetime.fromisoformat(scanned_at.replace("Z","+00:00"))
        scan_time = dt.strftime("%B %d, %Y at %H:%M UTC")
    except:
        scan_time = scanned_at
    total_open = len(ports)
    high_count = sum(1 for f in findings if f.get("severity")=="HIGH")
    med_count = sum(1 for f in findings if f.get("severity")=="MEDIUM")
    low_count = sum(1 for f in findings if f.get("severity")=="LOW")
    risk_score = min(100, high_count*30 + med_count*10 + low_count*3)
    if risk_score >= 60: risk_label, risk_colour = "HIGH RISK","#f87171"
    elif risk_score >= 30: risk_label, risk_colour = "MEDIUM RISK","#fbbf24"
    elif risk_score > 0: risk_label, risk_colour = "LOW RISK","#38bdf8"
    else: risk_label, risk_colour = "CLEAN","#34d399"
    port_rows = ""
    for p in ports:
        port_rows += f"<tr><td><span style='color:#818cf8;font-weight:600'>{p.get('port','')}</span></td><td><span style='background:rgba(52,211,153,0.12);color:#34d399;border:1px solid rgba(52,211,153,0.3);border-radius:4px;padding:2px 6px;font-size:10px;font-weight:700'>open</span></td><td>{p.get('service','')}</td><td>{round(p.get('latency_ms',0),2)} ms</td><td style='color:#64748b;font-size:11px'>{p.get('banner','')[:60] or '-'}</td></tr>"
    finding_cards = ""
    for f in findings:
        sev = f.get("severity","INFO")
        colour = SEV_COLOUR.get(sev,"#94a3b8")
        bg = SEV_BG.get(sev,"rgba(148,163,184,0.1)")
        finding_cards += f"<div style='border-left:3px solid {colour};background:{bg};border-radius:8px;padding:14px;margin-bottom:12px'><div style='display:flex;align-items:center;gap:10px;margin-bottom:6px'><span style='background:{colour}20;color:{colour};border:1px solid {colour}40;border-radius:4px;padding:1px 7px;font-size:10px;font-weight:700'>{sev}</span><span style='font-family:monospace;font-size:11px;color:#64748b'>Port {f.get('port','')}</span><span style='font-size:13px;font-weight:700'>{f.get('title','')}</span></div><p style='font-size:12px;color:#64748b;margin-bottom:8px'>{f.get('description','')}</p><div style='font-size:11px;background:rgba(0,0,0,0.2);border-radius:6px;padding:8px 12px;font-family:monospace;color:#94a3b8'><span style='color:#34d399;font-weight:600'>Fix:</span> {f.get('remediation','')}</div></div>"
    if not finding_cards:
        finding_cards = "<p style='color:#34d399;text-align:center;padding:20px;background:rgba(52,211,153,0.05);border:1px solid rgba(52,211,153,0.2);border-radius:8px'>No misconfigurations detected.</p>"
    if not port_rows:
        port_rows = "<tr><td colspan='5' style='text-align:center;color:#64748b;padding:24px'>No open ports found</td></tr>"
    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Scan - {host}</title>
<style>*{{margin:0;padding:0;box-sizing:border-box}}body{{background:#08080f;color:#e2e8f0;font-family:sans-serif;min-height:100vh}}
.hdr{{background:linear-gradient(135deg,#08080f,#0f0f1a);border-bottom:1px solid #1e1e38;padding:28px 36px}}
h1{{font-size:26px;font-weight:800;margin-bottom:8px}}h1 span{{color:#f87171}}
.meta{{font-size:12px;color:#64748b;margin-top:8px}}
.risk{{display:inline-flex;align-items:center;gap:8px;border-radius:8px;padding:7px 14px;font-size:12px;font-weight:800;border:1px solid;margin-top:12px}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;padding:20px 36px}}
.stat{{background:#0f0f1a;border:1px solid #1e1e38;border-radius:10px;padding:14px;text-align:center}}
.sv{{font-size:26px;font-weight:800}}.sl{{font-size:10px;color:#64748b;text-transform:uppercase;margin-top:3px}}
.sec{{padding:0 36px 28px}}.st{{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:#64748b;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid #1e1e38}}
.tw{{background:#0f0f1a;border:1px solid #1e1e38;border-radius:10px;overflow:hidden}}
table{{width:100%;border-collapse:collapse;font-size:12px}}
th{{background:#16162a;padding:9px 14px;text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:.08em;color:#64748b;border-bottom:1px solid #1e1e38}}{{padding:9px 14px;border-bottom:1px solid #1e1e38;font-family:monospace}}
tr:last-child td{{border-bottom:none}}tr:hover td{{background:rgba(255,255,255,0.02)}}
footer{{text-align:center;padding:20px;font-size:11px;color:#64748b;border-top:1px solid #1e1e38;font-family:monospace}}</style></head>
<body><div class="hdr"><div style="font-size:11px;font-weight:600;color:#f87171;text-transform:uppercase;letter-spacing:.08em;margin-bottom:10px">🔐 Security Scan Report</div>
<h1>Scan: <span>{host}</span></h1>
<div class="meta">IP: {ip} &nbsp;|&nbsp; Scanned: {scan_time} &nbsp;|&nbsp; Open ports: {total_open} &nbsp;|&nbsp; Findings: {len(findings)}</div>
<div class="risk" style="color:{risk_colour};border-color:{risk_colour}40;background:{risk_colour}10">● Risk: {risk_label} ({risk_score}/100)</div></div>
<div class="stats">
<div class="stat"><div class="sv" style="color:#818cf8">{total_open}</div><div class="sl">Open Ports</div></div>
<div class="stat"><div class="sv" style="color:#f87171">{high_count}</div><div class="sl">High</div></div>
<div class="stat"><div class="sv" style="color:#fbbf24">{med_count}</div><div class="sl">Medium</div></div>
<div class="stat"><div class="sv" style="color:#38bdf8">{low_count}</div><div class="sl">Low</div></div>
<div class="stat"><div class="sv" style="color:{risk_colour}">{risk_score}</div><div class="sl">Risk Score</div></div></div>
<div class="sec"><div class="st">🔓 Open Ports</div><div class="tw"><table>
<thead><tr><th>Port</th><th>State</th><th>Service</th><th>Latency</th><th>Banner</th></tr></thead>
<tbody>{port_rows}</tbody></table></div></div>
<div class="sec"><div class="st">⚠️ Findings & Recommendations</div>{finding_cards}</div>
<footer>net-scanner v1.0.0 · {scan_time} · Python · socket · nmap · Click</footer></body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    logger.info(f"HTML saved -> {path}")
    return path
