"""Self-contained HTML dashboard (no network, no libraries)."""
from __future__ import annotations

import json
from html import escape as h

from .analytics import best_path, explain, patch_priority, threshold_sweep
from .diagram import render_svg
from .traceability import LIMITS, checks

GROUP = {"threat-actor": 0, "campaign": 0, "malware": 0, "infrastructure": 1, "ip": 1, "domain": 1, "file-hash": 1}

CSS = """
:root{color-scheme:light;--bg:#f7f7f5;--card:#fff;--ink:#191919;--mut:#666;--line:#e2e2df;--s1:#257de0;--s2:#f47230;--s3:#00b894;--grey:#8b8f96;--ok:#0a7a1c;--bad:#c22f30}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#111;--card:#191919;--ink:#efefef;--mut:#9c9c9c;--line:#333;--s1:#338ced;--s2:#e76624;--s3:#00a888;--grey:#80858d;--ok:#0aac23;--bad:#eb6263}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 'Segoe UI',system-ui,Arial,sans-serif}
main{max-width:1180px;margin:auto;padding:28px 20px 60px}h1{font-size:28px;margin:0 0 4px}h2{font-size:20px;margin:40px 0 6px}p{max-width:78ch}.mut{color:var(--mut)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin-top:12px}.scroll{overflow-x:auto}
.kpi{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:18px}.kpi .card{margin:0}.kpi b{display:block;font-size:26px;font-weight:600}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mut);font-weight:600}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
code{font-family:Consolas,monospace;font-size:13px}.ok{color:var(--ok)}.bad{color:var(--bad)}
.ctl{display:flex;flex-wrap:wrap;gap:14px;align-items:center;margin-bottom:8px;font-size:14px}select,input{font:inherit}select{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:4px 8px;max-width:100%}
#g{width:100%;height:600px;display:block;touch-action:none}#info{min-height:96px;font-size:14px}.key i{display:inline-block;width:11px;height:11px;border-radius:50%;margin:0 5px 0 12px}
.bar{display:grid;grid-template-columns:140px 1fr 48px;gap:10px;align-items:center;margin:7px 0;font-size:14px}.bar span{height:14px;border-radius:0 4px 4px 0;background:var(--grey)}.bar.hi span{background:var(--s1)}.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:12px}
.white{background:#fff;border-radius:10px;border:1px solid var(--line);margin-top:12px}.white svg{min-width:1100px;width:100%;display:block}
"""

JS = r"""
const D=__DATA__,svg=document.getElementById('g'),NS='http://www.w3.org/2000/svg',W=1140,H=600;
const C=['var(--s2)','var(--s1)','var(--s3)','var(--grey)'],N=D.nodes,ix=Object.fromEntries(N.map((n,i)=>[n.id,i]));
let seed=5;const R=()=>(seed=(seed*16807)%2147483647)/2147483647;
N.forEach((n,i)=>{const a=i*2.4;n.x=W/2+Math.cos(a)*(60+i*3.6)+R();n.y=H/2+Math.sin(a)*(40+i*2.6)+R()});
const E=D.edges.map(e=>({...e,a:N[ix[e.s]],b:N[ix[e.o]]}));
for(let k=0;k<420;k++){const t=1-k/420;
 for(let i=0;i<N.length;i++)for(let j=i+1;j<N.length;j++){const p=N[i],q=N[j];let x=p.x-q.x,y=p.y-q.y,d=x*x+y*y+.1,f=Math.min(5200/d,14)*t;const l=Math.sqrt(d);x*=f/l;y*=f/l;p.x+=x;p.y+=y;q.x-=x;q.y-=y}
 for(const e of E){const x=e.b.x-e.a.x,y=e.b.y-e.a.y,l=Math.hypot(x,y)||1,f=(l-80)/l*.05*t;e.a.x+=x*f;e.a.y+=y*f;e.b.x-=x*f;e.b.y-=y*f}
 for(const n of N){n.x+=(W/2-n.x)*.006*t;n.y+=(H/2-n.y)*.012*t}}
for(const[k,lo,hi]of[['x',24,W-150],['y',20,H-20]]){const v=N.map(n=>n[k]),a=Math.min(...v),b=Math.max(...v);N.forEach(n=>n[k]=lo+(n[k]-a)/(b-a)*(hi-lo))}
svg.setAttribute('viewBox',`0 0 ${W} ${H}`);
const mk=(t,a,p)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);p.appendChild(e);return e};
const ge=mk('g',{},svg),gn=mk('g',{},svg);
E.forEach(e=>{e.el=mk('line',{stroke:'var(--grey)','stroke-width':.8+e.b1*1.6,'stroke-opacity':.55},ge);if(e.r==='attributed-to')e.el.setAttribute('stroke-dasharray','5 4')});
N.forEach(n=>{n.g=mk('g',{style:'cursor:pointer',tabindex:0,role:'button','aria-label':n.type+' '+n.label},gn);n.big=['threat-actor','campaign','malware','incident'].includes(n.type)||n.crown;mk('circle',{r:n.big?9:6,fill:C[n.group],stroke:'var(--card)','stroke-width':2},n.g);
 mk('circle',{r:14,fill:'transparent'},n.g);const t=mk('text',{x:12,y:4,'font-size':n.big?13:10.5,fill:'var(--ink)','paint-order':'stroke',stroke:'var(--card)','stroke-width':3},n.g);t.textContent=n.short;
 n.g.onclick=()=>pick(n);n.g.onkeydown=v=>{if(v.key==='Enter')pick(n)};n.g.onpointerenter=()=>{if(!sel)show(n)};
 n.g.onpointerdown=v=>{const m=q=>{const r=svg.getScreenCTM().inverse(),p=new DOMPoint(q.clientX,q.clientY).matrixTransform(r);n.x=p.x;n.y=p.y;draw()};const u=()=>{removeEventListener('pointermove',m);removeEventListener('pointerup',u)};addEventListener('pointermove',m);addEventListener('pointerup',u)}});
let sel=null,min=0;const info=document.getElementById('info');
function draw(){const on=sel?new Set([sel.id]):null;if(sel)E.forEach(e=>{if(e.b1>=min){if(e.s===sel.id)on.add(e.o);if(e.o===sel.id)on.add(e.s)}});
 E.forEach(e=>{const v=e.b1>=min;e.el.style.display=v?'':'none';e.el.setAttribute('x1',e.a.x);e.el.setAttribute('y1',e.a.y);e.el.setAttribute('x2',e.b.x);e.el.setAttribute('y2',e.b.y);e.el.style.opacity=!sel||e.s===sel.id||e.o===sel.id?1:.12});
 N.forEach(n=>{n.g.setAttribute('transform',`translate(${n.x},${n.y})`);n.g.style.opacity=!on||on.has(n.id)?1:.15})}
function show(n){info.textContent='';const b=document.createElement('b');b.textContent=n.label+' ('+n.type+')';info.appendChild(b);
 E.filter(e=>(e.s===n.id||e.o===n.id)&&e.b1>=min).sort((a,b)=>b.b1-a.b1).slice(0,9).forEach(e=>{const d=document.createElement('div');d.textContent=`${e.a.short}  ${e.r}  ${e.b.short}   belief ${e.b1.toFixed(2)}   ${e.refs}`;info.appendChild(d)})}
function pick(n){sel=sel===n?null:n;if(sel)show(n);draw()}
document.getElementById('min').oninput=v=>{min=+v.target.value;document.getElementById('mv').textContent=min.toFixed(2);draw();if(sel)show(sel)};draw();
const ps=document.getElementById('ps'),po=document.getElementById('po');D.paths.forEach((p,i)=>{const o=document.createElement('option');o.value=i;o.textContent=p.q;ps.appendChild(o)});
const sp=()=>{const p=D.paths[ps.value];po.textContent='';const t=document.createElement('p');t.textContent=`Path score ${p.score}, ${p.lines.length} hops`;po.appendChild(t);p.lines.forEach(l=>{const d=document.createElement('div'),c=document.createElement('code');c.textContent=l;d.appendChild(c);po.appendChild(d)})};ps.onchange=sp;sp();
"""


def table(head, rows, num=()):
    c = lambda i: ' class="n"' if i in num else ""
    return ('<div class="card scroll"><table><tr>' + "".join(f"<th{c(i)}>{h(x)}</th>" for i, x in enumerate(head)) + "</tr>"
            + "".join("<tr>" + "".join(f"<td{c(i)}>{x if str(x).startswith('<') else h(str(x))}</td>" for i, x in enumerate(r)) + "</tr>" for r in rows) + "</table></div>")


def mark(ok):
    return f'<span class="{"ok" if ok else "bad"}">{"✓ pass" if ok else "✗ fail"}</span>'


def bars(title, metrics, key):
    top = max(m[key] for m in metrics.values())
    return f'<div class="card"><b>{h(title)}</b>' + "".join(
        f'<div class="bar {"hi" if k == "graph-conv" else ""}" title="{h(k)}: {m[key]:.3f}"><div>{h(k)}</div><div><span style="display:block;width:{m[key] / 1 * 100:.0f}%"></span></div><div>{m[key]:.2f}</div></div>' for k, m in metrics.items()) + "</div>" if top else ""


def render(d) -> str:
    kg, a, lp = d["kg"], d["attribution"], d["linkpred"]
    short = lambda n: n.id[:8] + "…" if n.type == "file-hash" else n.id
    nodes = [{"id": n.id, "type": n.type, "label": n.label, "short": short(n), "group": GROUP.get(n.type, 2 if n.type in ("asset", "incident", "risk", "organization") else 3),
              "crown": bool(n.props.get("crown_jewel"))} for n in kg.nodes.values() if not n.id.startswith("198.51.100.1") and n.type != "organization"]
    keep = {n["id"] for n in nodes}
    edges = [{"s": e.s, "r": e.r, "o": e.o, "b1": kg.belief(e.key)["belief"], "refs": ", ".join(sorted({x["ref"] for x in e.assertions}))} for e in kg.edges.values() if e.s in keep and e.o in keep and e.r != "owns"]
    pairs = [("203.0.113.77", "PAPER VAULT", "C2 address to the 2025 campaign"), ("ALERT-2001", "ALERT-2004", "Phishing alert to core banking beacon"),
             ("ALERT-2003", "ALERT-2004", "Workstation alert to core banking beacon"), ("ALERT-2001", "ALERT-2002", "Phishing alert to SWIFT operator sign-in")]
    paths = []
    for s, o, q in pairs:
        p = best_path(kg, s, o)
        paths.append({"q": q, "score": p["score"], "lines": explain(kg, p)})
    data = json.dumps({"nodes": nodes, "edges": edges, "paths": paths}, ensure_ascii=False).replace("</", "<\\/")
    ck, st, e = checks(d), d["stats"], d["extraction"]
    H = []
    w = H.append
    w(f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AEGIS-KG dashboard</title><style>{CSS}</style><main>')
    w('<h1>AEGIS-KG</h1><div class="mut">A CTI knowledge graph layer for a bank. Project B prototype. The bank, actors, reports and indicators are fictional; ATT&amp;CK, CVE, CWE and CAPEC identifiers are real.</div>')
    big = d["correlation"]["clusters"][0]
    w('<div class="kpi">' + "".join(f'<div class="card"><b>{v}</b><span class="mut">{t}</span></div>' for v, t in (
        (f"{st['nodes']} / {st['edges']}", "nodes / relationships"), (f"{len(big)} of 6", "alerts joined into one case"), (f"{a['full']['posterior'][a['full']['leading']]:.2f}", f"for {a['full']['leading']}: attribution withheld"),
        (f"{sum(c[2] for c in ck)}/{len(ck)}", "brief requirements checked"))) + "</div>")
    w('<h2>Explore the graph</h2><p class="mut">Select a node to isolate it, drag to move it, and raise the belief cut-off to hide weak claims. The 14 password-spraying addresses are left out of this view.</p><div class="card"><div class="ctl"><label>Minimum belief <input id="min" type="range" min="0" max="0.9" step="0.05" value="0"> <span id="mv">0.00</span></label>'
      '<span class="key"><i style="background:var(--s2)"></i>Adversary<i style="background:var(--s1)"></i>Indicator<i style="background:var(--s3)"></i>Bank<i style="background:var(--grey)"></i>Vulnerability, technique, taxonomy</span></div><svg id="g" role="group" aria-label="Interactive knowledge graph"></svg><div id="info" class="mut">Point at a node to see its evidence.</div></div>')
    w('<h2>Ransomware knowledge graph (Task 5)</h2><div class="white scroll">' + render_svg(kg) + "</div>")
    w('<h2>Why are two things connected?</h2><div class="card scroll"><div class="ctl"><label>Question <select id="ps"></select></label></div><div id="po"></div></div>')
    w("<h3>How stable is the correlation?</h3><p>The result depends on the cut-off. At 0.20 five alerts form one case; at 0.25 the case splits. ALERT-2007, the control, is never merged. ALERT-2006 is an exposure found by a scan, not an attack.</p>")
    w(table(["Cut-off", "Groups with more than one alert"], [[f"{r['threshold']:.2f}", "; ".join(", ".join(c) for c in r["clusters"] if len(c) > 1) or "none"] for r in threshold_sweep(kg)]))
    w(f"<h2>Attribution</h2><p>{h(a['statement'])}</p>")
    act = [x for x in a["full"]["posterior"]]
    w(table(["Hypothesis", "Share", *[f"without {s}" for s in a["without"]]], [[x, f"{a['full']['posterior'][x]:.2f}", *[f"{r['p']:.2f}" if x == a["full"]["leading"] else ("leads" if r["leading"] == x else "") for r in a["without"].values()]] for x in act], {1, 2, 3, 4, 5}))
    w(table(["Evidence", "Strength", "Base rate", act[0], act[1]], [[r["evidence"], r["strength"], r["base_rate"], f"{r[act[0]]:+.2f}", f"{r[act[1]]:+.2f}"] for r in a["full"]["evidence"]], {1, 2, 3, 4}))
    w("<h2>TIP against knowledge graph (Task 6)</h2><p>Both sides receive the same reports. The baseline is a flat indicator table with tags and expiry, not a commercial TIP. The questions and the scenario were written for this prototype, so the graph's perfect score shows what the structure allows, not how it would perform on real data.</p>")
    w(table(["Capability", "Question", "Flat TIP (F1)", "Graph (F1)"], [[r["capability"], r["question"], f"{r['tip_f1']:.2f}", f"{r['kg_f1']:.2f}"] for r in d["benchmark"]], {2, 3}))
    w(f"<h2>AI on the graph (Task 4)</h2><h3>Extraction from reports</h3><p>The patterns reach F1 {e['dev']['f1']:.2f} on the texts they were written for and {e['held_out']['f1']:.2f} on three texts they had not seen. The drop is the honest result: hand-written patterns do not generalise.</p>")
    w(table(["Texts", "Precision", "Recall", "F1", "Triples"], [[k.replace("_", "-"), v["precision"], v["recall"], v["f1"], v["gold"]] for k, v in e.items()], {1, 2, 3, 4}))
    w("<h3>Gate for LLM output</h3>" + table(["Candidate triple (hand-written sample)", "Verdict"], [[" ".join(x["triple"]), x["verdict"]] for x in d["llm_gate"]]))
    if lp:
        t = lp["temporal_split"]
        w(f"<h3>Link prediction on {h(lp['data'])}</h3><p>{lp['edges']:,} real group-to-technique links. Hiding random links flatters every method. Training on links published before 2025 and predicting later ones is harder ({t['groups']} groups, {t['test_edges']} links), and graph convolution keeps only a small lead over guessing popular techniques.</p>")
        w('<div class="two">' + bars("AUC, random 20 % hidden (0.5 = chance)", lp["random_split"]["metrics"], "AUC") + bars("AUC, predicting links added since 2025", t["metrics"], "AUC") + "</div>")
        w(table(["Method", "AUC random", "R@20 random", "AUC temporal", "P@10 temporal", "R@20 temporal"], [[m, *(f"{x:.2f}" for x in (lp["random_split"]["metrics"][m]["AUC"], lp["random_split"]["metrics"][m]["R@20"], v["AUC"], v["P@10"], v["R@20"]))] for m, v in t["metrics"].items()], {1, 2, 3, 4, 5}))
    w("<h3>Predicted next techniques to hunt for</h3><p>Predictions are hunting ideas. They are never written into the graph as facts.</p>" + table(["Technique", "Tactics", "Because these real groups share behaviour"], [[f"{x['technique']} {x['name']}", ", ".join(x["tactics"]), ", ".join(x["because"])] for x in d["hunts"]]))
    w("<h3>Most similar real groups</h3><p>Similar behaviour is not attribution.</p>" + table(["Group", "Similarity", "Shared techniques"], [[f"{x['name']} ({x['group']})", f"{x['score']:.2f}", ", ".join(x["shared"])] for x in d["similar"]], {1}))
    w("<h2>Patch order</h2>" + table(["CVE", "Asset", "Score", "Used by", "Business risks reachable"], [[r["cve"], r["asset"], r["score"], ", ".join(r["used_by"]) or "no link", r["reachable_risks"]] for r in patch_priority(kg)], {2, 4}))
    w("<h2>Research challenges, tested (Task 7)</h2>" + table(["Challenge", "Control", "Without", "With", "What remains", "Test"], [[c["challenge"], c["control"], c["without"], c["with"], c["residual"], mark(c["ok"])] for c in d["challenges"]]))
    w("<h2>Limits of IOC-based CTI (Task 1)</h2>" + table(["Limit", "Where the prototype shows it"], LIMITS))
    w("<h2>Check against the brief</h2>" + table(["ID", "Requirement", "Result", "Detail"], [[i, n, mark(o), x] for i, n, o, x in ck]))
    w("</main><script>" + JS.replace("__DATA__", data) + "</script></html>")
    return "\n".join(H)
