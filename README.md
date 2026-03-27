# 🔎 Threat Intelligence Aggregator

Pulls IOCs from open-source threat intelligence feeds, stores them in a local database, and lets you look up IPs, domains, URLs, and hashes to check if they're known malicious.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue) ![Threat Intel](https://img.shields.io/badge/Topic-Threat%20Intelligence-purple) ![SOC](https://img.shields.io/badge/Topic-SOC-blue)

---

## Feeds Included (all free, no API key needed)

| Feed | IOC Types | Description |
|---|---|---|
| Feodo Tracker | IPs | Botnet C2 server IPs (Emotet, Dridex, TrickBot) |
| URLhaus | URLs | Malware distribution URLs |
| Tor Exit Nodes | IPs | Tor anonymizer exit nodes |

Easily extendable with more feeds (MalwareBazaar, Emerging Threats, etc.)

---

## Project Structure

```
03_threat_intel_aggregator/
├── threat_intel.py    # Feed parsers, database, CLI
├── ti_database.json   # Local IOC store (auto-created on first update)
├── requirements.txt   # No dependencies
└── README.md
```

---

## Usage

```bash
# Pull all feeds and build local database
python threat_intel.py update

# Check IOCs
python threat_intel.py lookup 45.33.32.156
python threat_intel.py lookup evil-domain.com
python threat_intel.py lookup http://malware.example.com/payload.exe

# Bulk check a list of IOCs
python threat_intel.py bulk suspicious_ips.txt

# Show database stats
python threat_intel.py stats

# Export to CSV
python threat_intel.py export ti_export.csv
```

---

## Sample Output

```
$ python threat_intel.py update
  Fetching feodo_tracker — Botnet C2 IPs...
    ✓ 847 IOCs processed
  Fetching urlhaus — Malware distribution URLs...
    ✓ 12,453 IOCs processed
  Fetching tor_exit_nodes — Tor exit nodes...
    ✓ 1,082 IOCs processed
  Done. Total IOCs in database: 14,382

$ python threat_intel.py lookup 185.220.101.182
  ✗ 185.220.101.182 — FOUND
    Type       : ip
    Source     : tor_project
    Confidence : 50/100
    Tags       : tor, anonymizer
    Geo        : Amsterdam, Netherlands / DigitalOcean
```

---

## Architecture

```
Open-Source Feeds (HTTP)
        │
        ▼
  Feed Parsers
  (parse_alienvault_otx,
   parse_urlhaus, etc.)
        │
        ▼
  IOC Normalizer
  (detect_type, dedup)
        │
        ▼
  Local JSON Database
  (ti_database.json)
        │
        ▼
  Lookup Engine → CLI/API
```

## Adding Your Own Feed

```python
FEEDS["my_feed"] = {
    "url":    "https://example.com/badips.txt",
    "parser": lambda t: parse_blocklist_de(t, "my_tag"),
    "desc":   "My custom blocklist",
}
```

---

## Skills Demonstrated

| Skill | Where |
|---|---|
| Threat intelligence lifecycle | Update → Store → Enrich → Query |
| IOC parsing and normalization | `detect_type()`, feed parsers |
| Open-source intelligence (OSINT) | Free feed integrations |
| IP geo-enrichment | `enrich_ip()` via ip-api.com |
| Local TI database design | JSON database with upsert |
| Bulk IOC screening | `bulk_lookup()` |

---

## Disclaimer

This tool uses only free, publicly available feeds. Verify all findings before taking action. IOC false positives are common (especially Tor exits).
