# From prototype to paper

Notes for writing, not paper text. Numbers come from `kg_output/results.json`.

| Section (marks) | Words | Evidence from the prototype | Point to argue |
|---|---|---|---|
| Traditional CTI limits (10) | 350 | Flat table: 0 of 6 alerts linked; wrong malware tag on 203.0.113.77 | The weakness is missing relationships, not missing indicators |
| Graph concepts (15) | 500 | 15 entity types, 16 relations, one explained path | An ontology is a quality control as well as a vocabulary |
| Standards (15) | 500 | STIX round trip; TLP filter; the Zerologon chain ending in T1110 | Standards give interoperability, not truth |
| AI and graph analytics (20) | 700 | F1 0.98 to 0.60; AUC 0.86 to 0.68; LLM gate 3 of 6 refused | Evaluation design changes the conclusion |
| Architecture (20) | 650 | `ransomware_graph.png`, TIP table | Two hypotheses and a decision to withhold attribution |
| Risks and recommendations (20) | 650 | Ten challenges with "what remains" | Source trust is the weakest point |
| Conclusion | 150 | Equal scores on simple IOC questions | Analytical layer on top of the TIP |

The brief's TIP table needs your own judgement in words for each of the seven capabilities. The F1 values support it.

## Sources found

Read each one before citing it.

* Mouiche, I. and Saad, S. (2026). *Context-aware Entity-Relation Extraction for Threat Intelligence Knowledge Graphs.* arXiv:2605.15904. It matches the "recent 2026 work" in the brief: contextual embeddings plus a domain ontology.
* *CTINexus: Automatic Cyber Threat Intelligence Knowledge Graph Construction Using Large Language Models.* arXiv:2410.21060.
* *GRID: Graph Representation of Intelligence Data for Security Text Knowledge Graph Construction.* arXiv:2605.16714.
* *ANCHOR: Schema-Agnostic Threat Knowledge Graph Construction via Hybrid Ontology Discovery.* arXiv:2606.01208.
* *BEACON: Behavior-Anchored Cross-Source Knowledge Graph Construction for Cyber Threat Intelligence.* arXiv:2608.28394.
* CISA et al. (2023). *#StopRansomware: LockBit 3.0 Ransomware Affiliates Exploit CVE 2023-4966 Citrix Bleed Vulnerability.* AA23-325A.
* MITRE ATT&CK, *Updates, April 2026*: Defense Evasion was split into Stealth and Defense Impairment in v19.
* OASIS, *STIX Version 2.1* and *TAXII Version 2.1*. ODNI, *ICD 203* (already in the course notes).

Still missing: one peer-reviewed source each for graph neural networks, graph poisoning, and CTI sharing and privacy.
