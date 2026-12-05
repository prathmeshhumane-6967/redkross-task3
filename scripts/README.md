# Safe Analysis Scripts & Research Demonstrations

These scripts support the AI Worm research in this repository. They are **defensive and safe**: they only *read and analyse* data to detect worm-like behaviour. None of them send network traffic, scan hosts, exploit anything, or self-propagate. There is no functional malware here.

| Script | Purpose | Needs |
|--------|---------|-------|
| `detect_worm_recon.py` | Reads a firewall/connection log and flags any source host reaching an unusually large number of distinct destinations in a short window — the reconnaissance stage common to all four worm variants. | Python 3 (standard library only) |
| `yara_scan.py` | Applies the conceptual YARA rules in `../detection-rules/` to a folder and reports which files matched. Shows how a defender would triage suspicious files. | `pip install yara-python` |
| `sample_firewall_log.csv` | A demonstration log containing one obvious worm-recon pattern (host `10.0.0.66` fanning out to 60 hosts) plus normal background traffic. | — |

## Quick demo

```bash
# 1. Behavioural detection on the sample log (no install needed)
python3 detect_worm_recon.py sample_firewall_log.csv --threshold 50 --window 300

# Expected: flags 10.0.0.66 reaching 60 distinct destinations.

# 2. File scanning with the YARA rules (needs yara-python)
pip install yara-python
python3 yara_scan.py /path/to/some/folder
```

### Tuning `detect_worm_recon.py`

- `--threshold` — distinct destinations per source before alerting (default 50).
- `--window` — time window in seconds (default 300). **Widen this** (e.g. `--window 86400`) to catch the slow, Latency-Adaptive variant that spreads over hours or days.
- `--action` — which log action to count (default `denied`; use `any` for all rows).

## Safety & ethics

All testing must happen only on logs you are authorised to analyse, or inside an isolated lab. These are detection aids — the rules and thresholds are **conceptual and will produce false positives** (legitimate vulnerability scanners and asset-discovery tools look like recon). Treat every alert as a lead to verify, not proof.
