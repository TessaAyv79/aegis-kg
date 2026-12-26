<img src="https://tessaayv79.github.io/assets/art/aegis-kg.svg" width="100%" alt="A knowledge graph connecting entities.">

# AEGIS-KG

[Project brief (PDF)](https://tessaayv79.github.io/briefs/aegis-kg.pdf) · [Portfolio](https://tessaayv79.github.io)

A CTI knowledge graph layer for a bank. It combines knowledge graphs, graph analytics and AI.

It uses the same fictional bank and alerts as [AEGIS-SOC](https://github.com/TessaAyv79/aegis-soc). AEGIS-SOC decides what to do about one alert. AEGIS-KG shows how alerts, reports, actors, vulnerabilities and business risks connect.

The bank, actors, campaigns, malware, reports and indicators are **fictional** (RFC 5737 addresses, `.example` domains). ATT&CK v20.1 techniques and groups, CVE, CWE and CAPEC identifiers are **real**.

## Run it

Python 3.10 or later. Nothing to install, no internet needed.

```
python -m aegis_kg demo
```

On Windows, double-click `run_demo.bat`. The last check should read `RESULT: ALL CHECKS PASSED`. Then open `kg_output/dashboard.html`.

| Command | Shows |
|---|---|
| `demo` | Everything, and writes the dashboard, diagram, STIX bundle and Neo4j script |
| `verify` | 12 checks against the design requirements |
| `path ALERT-2001 ALERT-2004` | Why two things are connected, with beliefs and sources |
| `correlate` | Which alerts form one case |
| `attribution` | The attribution statement |
| `blast VPN-GW-01` / `patch` | Business risks reachable from an asset / patch order |
| `neighbours LedgerLock` | What to open next (personalised PageRank) |
| `benchmark` | Flat TIP against the graph |
| `challenges` | The ten research challenges as tests |
| `extract` / `linkpred` | Extraction scores / link prediction on real ATT&CK data |
| `serve` | Read-only TAXII 2.1 server on localhost |
| `python -m unittest discover -s tests` | 25 tests |

Write every command as `python -m aegis_kg <command>`.

## Where each task is answered

| Task | Code | Output |
|---|---|---|
| 1 Limits of traditional CTI | `tip.py` | Dashboard, "TIP against knowledge graph" and "Limits" |
| 2 Knowledge graph concepts | `ontology.py`, `graph.py`, `analytics.py` | 15 entity types, 16 relations, path explorer |
| 3 Standards | `stix_io.py`, `taxii.py` | `stix_bundle_TLP-GREEN.json` |
| 4 AI | `extract.py`, `linkpred.py` | Extraction scores, LLM gate, link prediction |
| 5 Ransomware graph | `pipeline.py`, `diagram.py` | `ransomware_graph.svg` / `.png` |
| 6 TIP against graph | `tip.py` | Nine questions over seven capabilities |
| 7 Challenges | `confidence.py`, `attribution.py`, `challenges.py` | Ten measured tests, each with what remains |

## Main results

| Result | Value |
|---|---|
| Alerts joined into one case | 5 of 6; the unrelated control stays out |
| Attribution | COPPER JACKAL leads at 0.45, so attribution is **withheld** |
| Relation extraction F1 | 0.98 on development texts, **0.60** on held-out texts |
| Link prediction AUC, random split | 0.86 graph convolution, 0.85 popularity |
| Link prediction AUC, links added since 2025 | 0.68 graph convolution, 0.62 popularity |

## Limits

* The scenario and the nine TIP questions were written for this prototype. The graph's perfect score shows what the structure makes possible. It is not evidence of real-world performance.
* The TIP baseline is a flat indicator table. Some platforms, such as OpenCTI, already store a graph.
* The correlation depends on the cut-off. At 0.20 five alerts join; at 0.25 the case splits. Paths through a shared CVE count half. That rule was added after the benchmark showed a misleading path through CVE-2023-4966.
* Confidence values are a transparent heuristic, not calibrated probabilities. Half-lives and base rates are assumptions.
* No LLM and no trained GNN is called. The LLM sample is hand-written to test the gate. `graph-conv` is an untrained linear graph convolution.
* The held-out set is three short texts, so 0.60 is indicative only.
* ATT&CK records what was published, not everything groups do. Link creation dates also reflect MITRE's own edits.
* A compromised A- or B-rated source is still believed. A test documents this gap.
* CVE to CWE to CAPEC to ATT&CK gives a classification, not evidence. For Zerologon it leads to T1110 Brute Force, so these edges are excluded from correlation.

## Data notes

* ATT&CK: Enterprise v20.1 from `mitre-attack/attack-stix-data`. © The MITRE Corporation. Reproduced and distributed with the permission of The MITRE Corporation.
* CWE-119 for CVE-2023-4966 is from the CVE record. CWE-330 for CVE-2020-1472 is from the KEV data; the CVE record itself gives no CWE.
* CAPEC links are from MITRE's CAPEC STIX data.
