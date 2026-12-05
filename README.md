# AI Worm Malware Research — Milestone Task 3

**Intern:** Prathmesh Humane (ID 2414)
**Program:** Cybersecurity Malware Research Internship — RedKross Research Foundation
**Scope:** Defensive, conceptual research only. **No functional malware, exploit code, or unsafe samples are included in this repository.**

---

## 1. Project Overview

This repository analyses four **conceptual AI-enhanced worm variants** and converts each into something defenders can act on: how it would behave, the attack chain it would follow, and the detection and mitigation that stop it.

A **worm** is malware that spreads by itself across a network — it finds new machines, copies itself, and repeats, with no user action required. An **AI worm** adds a decision-making layer: instead of identical hard-coded behaviour everywhere, it *decides* how to spread, what to target, and when to hide. The real academic anchor for this idea is the 2024 **"Morris II"** worm (Cohen & Nassi et al., arXiv:2403.02817), the first worm shown to propagate through AI systems.

### Assigned topics

| # | Topic | "AI" upgrade | Real-world anchor |
|---|-------|--------------|-------------------|
| 1 | Patch-Aware AI Worm | Targeting — prefers unpatched hosts | WannaCry / EternalBlue (2017) |
| 2 | Latency-Adaptive Network Worm | Propagation — tunes speed to stay hidden | Conficker (2008) |
| 3 | Cloud-Native AI Worm | Recon & exploitation — abuses cloud identity/APIs | Denonia, cloud cryptojacking |
| 4 | AI IoT Propagation Worm | Recon & access — picks devices and credentials | Mirai (2016) |

---

## 2. Architecture — the shared worm kill chain

All four variants follow the same five-stage loop; each topic makes one stage "smarter."

```
 [1] Reconnaissance  ──►  [2] Weaponisation & Targeting  ──►  [3] Exploitation / Initial Access
        ▲                                                                     │
        │                                                                     ▼
 [5] Propagation  ◄──────────────────────────────────────────  [4] Execution & Installation
   (copy to next host, restart loop)
```

- **Patch-Aware** upgrades stage 2 (targeting).
- **Latency-Adaptive** upgrades stage 5 (propagation speed).
- **Cloud-Native** upgrades stages 1–3 via the identity/permission graph instead of IP subnets.
- **AI IoT** upgrades stages 1 & 3 by classifying devices and picking the right credentials.

---

## 3. Topic Summaries

### 3.1 Patch-Aware AI Worm
Fingerprints each host to infer patch level and attacks only the unpatched ones, avoiding wasted (noisy) attempts. The AI is a scanning-efficiency multiplier, not a new way in — it still depends on known, patchable vulnerabilities. **Patch management defeats the entire premise.**

### 3.2 Latency-Adaptive Network Worm
Measures the network and changes its spread rate; slows or goes dormant when it senses monitoring, speeds up when safe. It attacks the *detection method* (the assumption that "loud = malicious"), so defence must shift to **behavioural** detection over long time windows.

### 3.3 Cloud-Native AI Worm
Spreads through cloud identity and APIs rather than a LAN: steals the permissions attached to a compromised workload and uses them to reach the next. **Blast radius = the stolen role's permissions.** An over-permissive IAM role is the cloud equivalent of an unpatched machine.

### 3.4 AI IoT Propagation Worm
Scans for IoT devices, classifies each one, and selects the matching default credentials or exploit — a device-aware upgrade of Mirai's fixed credential list. The real weakness is **scale plus weak defaults**, not sophistication.

---

## 4. MITRE ATT&CK Mapping

| Technique | Name | Variant(s) |
|-----------|------|------------|
| T1210 | Exploitation of Remote Services | Patch-Aware, Latency-Adaptive |
| T1570 | Lateral Tool Transfer | Patch-Aware |
| T1021 | Remote Services | Latency-Adaptive, Cloud-Native |
| T1497 | Virtualization / Sandbox Evasion | Latency-Adaptive |
| T1552 | Unsecured Credentials | Cloud-Native |
| T1528 | Steal Application Access Token | Cloud-Native |
| T1580 | Cloud Infrastructure Discovery | Cloud-Native |
| T1078 | Valid Accounts (default creds) | IoT Propagation |
| T1110 | Brute Force | IoT Propagation |
| T1498 | Network Denial of Service | IoT Propagation |

---

## 5. Indicators of Compromise (IoCs)

> Behavioural indicators — no file hashes are provided because these are conceptual variants, not real samples.

- One internal host probing/fingerprinting many peers in a short window.
- Exploit attempts that correlate tightly with specific unpatched versions.
- Low-volume, regular beaconing that pauses when monitoring tools are active.
- Cloud API calls from a workload to services it has never called before; token use from an unexpected IP/region.
- A surge of outbound Telnet/SSH (ports 23/2323/22) from an IoT device that should never initiate such traffic.

---

## 6. Detection

Detection rule concepts live in [`/detection-rules`](./detection-rules):

- `conceptual_worm.yar` — YARA, file/pattern based.
- `worm_recon.yml` — Sigma, log/behaviour based.

> ⚠️ **These rules are conceptual and experimental.** They illustrate the detection logic and **will produce false positives** (e.g. the YARA rule can match legitimate admin/scanning tools; the Sigma threshold is a starting guess). Tune them against real telemetry and baseline your own environment before any production use.

Safe analysis scripts and a runnable demonstration live in [`/scripts`](./scripts):

- `detect_worm_recon.py` — flags worm-style recon fan-out in a connection log (standard library only).
- `yara_scan.py` — applies the YARA rules to a folder and reports matches (`pip install yara-python`).
- `sample_firewall_log.csv` — demo log with one obvious recon pattern, so the detector runs out of the box.

These are detection tools only — they read and analyse data, and send/scan/propagate nothing.

---

## 7. Defensive Recommendations (defence-in-depth)

1. **Patch and harden** — timely patching + disabling legacy services (SMBv1, Telnet) removes the vulnerabilities every variant relies on.
2. **Least privilege** — minimal IAM roles and service accounts shrink the blast radius, on-prem and in cloud.
3. **Segmentation** — VLANs, micro-segmentation and strict egress filtering cap how far a worm can reach.
4. **Behavioural detection** — baseline normal east-west traffic; alert on anomalies, not just volume.
5. **Credential hygiene** — no default passwords, short-lived cloud tokens, MFA on admin access.
6. **Monitoring & decoys** — centralised logging (EDR, CloudTrail), honeypots, and NAC that scanning worms trip.

---

## 8. Ethics & Safe-Analysis Statement

All research here is conceptual and defensive. No functional malware, working exploit code, or unsafe samples are present. Propagation logic is described, never implemented. Any hands-on testing must occur only inside an **isolated, authorised lab** (air-gapped VM or sandbox) — never on a production or third-party network.

---

## 9. References

- Cohen, Nassi et al. — *Here Comes The AI Worm* (Morris II), [arXiv:2403.02817](https://arxiv.org/abs/2403.02817), 2024–25.
- IBM — [Malicious AI "worm" targeting generative AI systems](https://www.ibm.com/think/insights/malicious-ai-worm-targeting-generative-ai).
- [MITRE ATT&CK — Lateral Movement (TA0008)](https://attack.mitre.org/tactics/TA0008/).
- [YARA documentation](https://yara.readthedocs.io/) · [Sigma / SigmaHQ](https://github.com/SigmaHQ/sigma).
- Historical case studies (widely documented): Morris (1988), Conficker (2008), Stuxnet (2010), Mirai (2016), WannaCry/EternalBlue–MS17-010 (2017), Denonia (2022).

---

## 10. Repository Structure

```
redkross-task3/
├── README.md
├── .gitignore
├── detection-rules/
│   ├── conceptual_worm.yar        # YARA detection concept
│   └── worm_recon.yml             # Sigma detection concept
├── scripts/
│   ├── README.md
│   ├── detect_worm_recon.py       # behavioural log detector
│   ├── yara_scan.py               # YARA runner
│   └── sample_firewall_log.csv    # demo data
└── docs/
    ├── Technical_Report.pdf       # Deliverable 3 report
    ├── Technical_Report.docx      # editable version
    └── (add exported slide deck here)
```
