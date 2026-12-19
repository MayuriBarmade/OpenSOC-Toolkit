"""Build a standalone, escaped HTML triage report; no network or JavaScript."""
from collections import Counter
from html import escape
import json


def render(alerts):
    if not isinstance(alerts, list) or any(not isinstance(item, dict) for item in alerts):
        raise ValueError("Report input must be an array of alert objects")
    counts = Counter(str(item.get("severity", "unclassified")) for item in alerts)
    cards = "".join(
        f'<div class="card"><strong>{count}</strong><span>{escape(sev)}</span></div>'
        for sev, count in sorted(counts.items())
    )
    rows = "".join(
        "<tr>" + "".join(
            f"<td>{escape(str(item.get(key, '—')))}</td>"
            for key in ("timestamp", "severity", "rule", "source_ip")
        ) + f"<td><pre>{escape(json.dumps(item, ensure_ascii=False, indent=2))}</pre></td></tr>"
        for item in alerts
    )
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpenSOC | Investigation Report</title>
<style>body{{margin:0;background:#101b29;color:#edf4fa;font:16px system-ui,sans-serif}}
main{{max-width:1200px;margin:auto;padding:32px}} h1{{font-size:2rem}} p{{color:#b9cbda}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:24px 0}} .card{{background:#203447;border:1px solid #38566c;border-radius:8px;padding:20px;min-width:100px}}
.card strong{{display:block;font-size:2rem;color:#83dfca}} .card span{{text-transform:capitalize}} .table{{overflow:auto}}
table{{border-collapse:collapse;width:100%;background:#172738}} th,td{{text-align:left;padding:12px;border-bottom:1px solid #38566c;vertical-align:top}} pre{{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px;margin:0}}</style>
<main><p>OpenSOC Toolkit · Local evidence review</p><h1>Investigation report</h1>
<p>{len(alerts)} alert(s). Findings are triage signals, not confirmed incidents.</p>
<div class="cards">{cards or '<p>No alerts in this input.</p>'}</div>
<h2>Alert details</h2><div class="table"><table><thead><tr>
<th>Time (UTC)</th><th>Severity</th><th>Rule</th><th>Source IP</th><th>Evidence</th>
</tr></thead><tbody>{rows}</tbody></table></div>
<p>Keep reports private. Verify evidence, document scope and escalate according to your playbook.</p>
</main></html>"""
