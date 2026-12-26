"""The mandatory ransomware knowledge-graph diagram, drawn from the live graph.

Positions are fixed for readability; beliefs on the edges come from the graph.
"""
from __future__ import annotations

from html import escape

W, H, CW, CH = 1790, 1120, 206, 54
COL = {"adversary": "#ec4647", "infra": "#257de0", "behaviour": "#6a4ce2", "bank": "#008a17"}
X = [30, 300, 570, 930, 1270, 1555]
HASH = "9f2c1a7d4e8b0c3f5a6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b"
#: node -> (column, y, group, second line)
POS = {
    "VELVET HERON": (0, 240, "adversary", "Actor hypothesis H2"), "COPPER JACKAL": (0, 610, "adversary", "Actor hypothesis H1"),
    "GLASS LEDGER": (1, 330, "adversary", "Campaign, December 2026"), "PAPER VAULT": (1, 700, "adversary", "Campaign, October 2025"),
    "CVE-2023-4966": (2, 120, "behaviour", "Citrix Bleed, KEV"), "PaleLantern": (2, 500, "adversary", "Loader"),
    "LedgerLock": (2, 610, "adversary", "Ransomware"), "CVE-2020-1472": (2, 790, "behaviour", "Zerologon, KEV"),
    "secure-mailbox-verify.example": (3, 220, "infra", "Phishing domain"), "198.51.100.23": (3, 330, "infra", "AiTM proxy IP"),
    "vault-upload.example": (3, 415, "infra", "Exfiltration domain"), HASH: (3, 500, "infra", "Loader SHA-256"),
    "cdn-ledger-sync.example": (3, 585, "infra", "Staging domain"), "203.0.113.77": (3, 690, "infra", "C2 address"),
    "VPN-GW-01": (4, 120, "bank", "NetScaler, internet-facing"), "MAIL-GW-01": (4, 220, "bank", "Email gateway"),
    "WS-TRS-0007": (4, 330, "bank", "Treasury, SWIFT operator"), "WS-RET-0142": (4, 500, "bank", "Retail workstation"),
    "CBS-APP-01": (4, 690, "bank", "Core banking, crown jewel"), "DC-01": (4, 790, "bank", "Domain controller"),
    "RISK-PAYMENTS": (5, 240, "bank", "Payment and SWIFT outage"), "RISK-FRAUD": (5, 350, "bank", "Fraudulent wires"),
    "RISK-COREBANK": (5, 640, "bank", "Core banking down"), "RISK-PRIVACY": (5, 735, "bank", "Data disclosure, reporting"),
    "RISK-RECOVERY": (5, 830, "bank", "Backups destroyed"),
}
EDGES = [("GLASS LEDGER", "attributed-to", "VELVET HERON"), ("GLASS LEDGER", "attributed-to", "COPPER JACKAL"), ("PAPER VAULT", "attributed-to", "COPPER JACKAL"),
         ("GLASS LEDGER", "exploits", "CVE-2023-4966"), ("GLASS LEDGER", "uses", "PaleLantern"), ("GLASS LEDGER", "uses", "secure-mailbox-verify.example"),
         ("GLASS LEDGER", "uses", "vault-upload.example"), ("secure-mailbox-verify.example", "resolves-to", "198.51.100.23"), ("PaleLantern", "drops", "LedgerLock"),
         (HASH, "indicates", "PaleLantern"), ("PaleLantern", "communicates-with", "cdn-ledger-sync.example"), ("cdn-ledger-sync.example", "resolves-to", "203.0.113.77"),
         ("LedgerLock", "communicates-with", "203.0.113.77"), ("PAPER VAULT", "uses", "LedgerLock"), ("PAPER VAULT", "exploits", "CVE-2020-1472"),
         ("CVE-2023-4966", "affects", "VPN-GW-01"), ("CVE-2020-1472", "affects", "DC-01")]
ALERTS = [("secure-mailbox-verify.example", "ALERT-2001", "MAIL-GW-01"), ("198.51.100.23", "ALERT-2002", "WS-TRS-0007"), (HASH, "ALERT-2003", "WS-RET-0142"), ("203.0.113.77", "ALERT-2004", "CBS-APP-01")]
RISKS = [("WS-TRS-0007", "RISK-FRAUD", ""), ("WS-TRS-0007", "RISK-PAYMENTS", "via SWIFT-GW-01"), ("CBS-APP-01", "RISK-COREBANK", ""), ("CBS-APP-01", "RISK-PRIVACY", ""), ("DC-01", "RISK-RECOVERY", "via BKP-SRV-01")]


def render_svg(kg) -> str:
    out = []

    def text(x, y, s, size=13, weight=400, fill="#191919", anchor="start"):
        out.append(f'<text x="{x:.0f}" y="{y:.0f}" font-size="{size}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{escape(s)}</text>')

    def box(n):
        c, y, *_ = POS[n]
        return X[c], y

    def line(a, b, label, dashed=False, color="#7a7f87", refuted=False):
        (ax, ay), (bx, by) = box(a), box(b)
        if ax == bx:
            x1 = x2 = ax + CW / 2
            down = by > ay
            y1, y2 = (ay + CH, by - 7) if down else (ay, by + CH + 7)
            d, mx, my = f"M{x1},{y1} L{x2},{y2}", x1, (y1 + y2) / 2
        else:
            right = bx > ax
            x1, x2 = (ax + CW, bx - 7) if right else (ax, bx + CW + 7)
            y1, y2 = ay + CH / 2, by + CH / 2
            k = (x2 - x1) / 2
            d, mx, my = f"M{x1},{y1} C{x1 + k},{y1} {x2 - k},{y2} {x2},{y2}", (x1 + x2) / 2, (y1 + y2) / 2
        out.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="1.8" {"stroke-dasharray=" + chr(34) + "6 5" + chr(34) if dashed else ""} marker-end="url(#a)"/>')
        if label:
            labels.append((mx, my, label, refuted))
    labels = []
    out.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" font-family="Segoe UI, Arial, sans-serif"><title>CTI knowledge graph for the GLASS LEDGER ransomware campaign</title>'
               '<defs><marker id="a" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#7a7f87"/></marker></defs>'
               f'<rect width="{W}" height="{H}" fill="#fff"/>')
    text(30, 38, "CTI knowledge graph: GLASS LEDGER ransomware campaign against Northbridge Financial (fictional)", 22, 600)
    text(30, 62, "Numbers are the belief (0 to 1) stored on each edge. Dashed lines are judgements, not observations.", 14, 400, "#555")
    for x, h in zip(X, ("Actor hypotheses", "Campaigns", "Malware and CVEs", "Indicators (IoCs)", "Bank assets", "Organisational risks")):
        text(x, 98, h, 15, 600, "#444")
    for e in EDGES:
        b = kg.belief(e)
        ref = b["refute"] >= .5
        line(*[e[0], e[2]], f"{e[1]} {b['belief']:.2f}" + (" (disputed)" if ref else ""), e[1] == "attributed-to", "#c98a00" if ref else "#7a7f87", ref)
    for ioc, alert, asset in ALERTS:
        assert (alert, "involves", ioc) in kg.edges and (alert, "involves", asset) in kg.edges
        line(ioc, asset, alert)
    for a, r, via in RISKS:
        line(a, r, via)
    for n, (c, y, g, sub) in POS.items():
        x, col = X[c], COL[g]
        out.append(f'<rect x="{x}" y="{y}" width="{CW}" height="{CH}" rx="8" fill="#fff" stroke="{col}" stroke-width="2"/><rect x="{x}" y="{y + 8}" width="5" height="{CH - 16}" fill="{col}"/>')
        name = n[:18] + "…" if n == HASH else n
        text(x + 14, y + 23, name, 11.8 if len(name) > 24 else 14, 600)
        text(x + 14, y + 42, sub, 12, 400, "#555")
    for mx, my, s, ref in labels:
        w = len(s) * 6.1 + 10
        out.append(f'<rect x="{mx - w / 2:.0f}" y="{my - 10:.0f}" width="{w:.0f}" height="19" rx="4" fill="#fff" stroke="#e3e3e3"/>')
        text(mx, my + 4, s, 11.5, 400, "#8a5a00" if ref else "#333", "middle")
    # technique band
    text(30, 930, "ATT&CK techniques (v20.1). A technique listed more than once is a single node in the graph; it is repeated here to keep the drawing readable.", 14, 600, "#444")
    x = 30
    for owner in ("GLASS LEDGER", "LedgerLock", "COPPER JACKAL", "PAPER VAULT", "VELVET HERON"):
        ts = [t for t in kg.objects(owner, "uses", .5) if kg.nodes[t].type == "technique"]
        w = 340
        out.append(f'<rect x="{x}" y="945" width="{w - 14}" height="{34 + 21 * len(ts)}" rx="8" fill="#fff" stroke="{COL["behaviour"]}" stroke-width="1.5"/>')
        text(x + 12, 966, owner + " uses", 13, 600)
        for i, t in enumerate(ts):
            nm = kg.nodes[t].name
            text(x + 12, 988 + 21 * i, f"{t}  {nm if len(nm) < 33 else 'MFA Request Generation' if t == 'T1621' else nm[:31] + '…'}", 12.5, 400, "#333")
        x += w + 10
    lx = 30
    for g, l in (("adversary", "Adversary"), ("infra", "Indicator"), ("behaviour", "Vulnerability or technique"), ("bank", "Bank asset or risk")):
        out.append(f'<rect x="{lx}" y="1088" width="14" height="14" rx="3" fill="{COL[g]}"/>')
        text(lx + 21, 1100, l, 13)
        lx += 60 + len(l) * 8
    out.append("</svg>")
    return "\n".join(out)
