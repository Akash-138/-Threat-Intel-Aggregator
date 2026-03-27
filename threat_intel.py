"""
Threat Intelligence Aggregator
Pulls IOCs from open-source threat feeds, enriches them,
and generates a searchable local TI database.
Usage: python threat_intel.py --help
"""

import json
import csv
import hashlib
import urllib.request
import urllib.error
import urllib.parse
import argparse
import ipaddress
import re
import time
import os
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict


# ── IOC model ─────────────────────────────────────────────────────────────────

class IOC:
    def __init__(self, value, ioc_type, source, confidence, tags=None, description=""):
        self.value       = value.strip().lower()
        self.type        = ioc_type    # ip, domain, url, hash_md5, hash_sha256, email
        self.source      = source
        self.confidence  = confidence  # 1-100
        self.tags        = tags or []
        self.description = description
        self.first_seen  = datetime.now().isoformat()
        self.last_seen   = datetime.now().isoformat()
        self.hits        = 0

    def to_dict(self):
        return {
            "value":       self.value,
            "type":        self.type,
            "source":      self.source,
            "confidence":  self.confidence,
            "tags":        self.tags,
            "description": self.description,
            "first_seen":  self.first_seen,
            "last_seen":   self.last_seen,
            "hits":        self.hits,
        }


# ── IOC type detection ────────────────────────────────────────────────────────

def detect_type(value: str) -> str:
    value = value.strip()
    # IPv4
    try:
        ipaddress.IPv4Address(value)
        return "ip"
    except ValueError:
        pass
    # IPv6
    try:
        ipaddress.IPv6Address(value)
        return "ip"
    except ValueError:
        pass
    # MD5
    if re.match(r'^[a-fA-F0-9]{32}$', value):
        return "hash_md5"
    # SHA1
    if re.match(r'^[a-fA-F0-9]{40}$', value):
        return "hash_sha1"
    # SHA256
    if re.match(r'^[a-fA-F0-9]{64}$', value):
        return "hash_sha256"
    # Email
    if re.match(r'^[\w.+-]+@[\w-]+\.[a-z]{2,}$', value, re.I):
        return "email"
    # URL
    if value.startswith(('http://', 'https://', 'hxxp', 'ftp://')):
        return "url"
    # Domain
    if re.match(r'^([a-z0-9-]+\.)+[a-z]{2,}$', value, re.I):
        return "domain"
    return "unknown"


# ── Feed parsers ──────────────────────────────────────────────────────────────

def _fetch(url: str, timeout: int = 10) -> str | None:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ThreatIntelAggregator/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode('utf-8', errors='ignore')
    except Exception as e:
        print(f"  ⚠ Fetch error ({url[:60]}...): {e}")
        return None


def parse_alienvault_otx(text: str, tag: str = "") -> list[IOC]:
    """Parse AlienVault OTX pulse export (one IP/domain per line, # comments)."""
    iocs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        t = detect_type(line)
        if t != "unknown":
            iocs.append(IOC(line, t, "alienvault_otx", 70, [tag] if tag else []))
    return iocs


def parse_abuse_ipdb(text: str) -> list[IOC]:
    """Parse AbuseIPDB CSV export (ip,totalReports,...)."""
    iocs = []
    try:
        reader = csv.DictReader(text.splitlines())
        for row in reader:
            ip = row.get("ipAddress", row.get("ip", "")).strip()
            if not ip:
                continue
            reports = int(row.get("totalReports", row.get("reports", 0)) or 0)
            conf = min(100, 30 + reports * 2)
            iocs.append(IOC(ip, "ip", "abuseipdb", conf,
                           ["malicious"], f"{reports} reports"))
    except Exception as e:
        print(f"  ⚠ AbuseIPDB parse error: {e}")
    return iocs


def parse_blocklist_de(text: str, category: str = "all") -> list[IOC]:
    """Parse blocklist.de format (one IP per line)."""
    iocs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        t = detect_type(line)
        if t == "ip":
            iocs.append(IOC(line, "ip", "blocklist_de", 75, [category]))
    return iocs


def parse_urlhaus(text: str) -> list[IOC]:
    """Parse URLhaus CSV (id,dateadded,url,url_status,tags,urlhaus_link,reporter)."""
    iocs = []
    try:
        reader = csv.DictReader(text.splitlines())
        for row in reader:
            url = (row.get("url") or "").strip()
            if not url or url.startswith('#'):
                continue
            tags = [t.strip() for t in (row.get("tags") or "").split(',') if t.strip()]
            status = row.get("url_status", "")
            conf = 85 if status == "online" else 60
            iocs.append(IOC(url, "url", "urlhaus", conf, tags, f"Status: {status}"))
    except Exception as e:
        print(f"  ⚠ URLhaus parse error: {e}")
    return iocs


# ── Open-source feeds ─────────────────────────────────────────────────────────

FEEDS = {
    "feodo_tracker": {
        "url":    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "parser": lambda t: parse_blocklist_de(t, "c2"),
        "desc":   "Feodo Tracker — botnet C2 IPs",
    },
    "urlhaus": {
        "url":    "https://urlhaus.abuse.ch/downloads/csv/",
        "parser": parse_urlhaus,
        "desc":   "URLhaus — malware distribution URLs",
    },
    "tor_exit_nodes": {
        "url":    "https://check.torproject.org/torbulkexitlist",
        "parser": lambda t: [IOC(l.strip(), "ip", "tor_project", 50, ["tor", "anonymizer"])
                              for l in t.splitlines() if l.strip() and not l.startswith('#')
                              and detect_type(l.strip()) == "ip"],
        "desc":   "Tor exit node IPs",
    },
}


# ── Database ──────────────────────────────────────────────────────────────────

DB_PATH = Path("ti_database.json")

def load_db() -> dict:
    if DB_PATH.exists():
        with open(DB_PATH) as f:
            return json.load(f)
    return {"iocs": {}, "meta": {"updated": None, "count": 0}}

def save_db(db: dict):
    db["meta"]["updated"] = datetime.now().isoformat()
    db["meta"]["count"]   = len(db["iocs"])
    with open(DB_PATH, 'w') as f:
        json.dump(db, f, indent=2)

def upsert_ioc(db: dict, ioc: IOC):
    key = f"{ioc.type}:{ioc.value}"
    if key in db["iocs"]:
        existing = db["iocs"][key]
        existing["last_seen"]  = ioc.first_seen
        existing["confidence"] = max(existing["confidence"], ioc.confidence)
        for tag in ioc.tags:
            if tag not in existing["tags"]:
                existing["tags"].append(tag)
    else:
        db["iocs"][key] = ioc.to_dict()


# ── Lookup ────────────────────────────────────────────────────────────────────

def lookup(db: dict, value: str) -> dict | None:
    value = value.strip().lower()
    itype = detect_type(value)
    key   = f"{itype}:{value}"
    return db["iocs"].get(key)


def bulk_lookup(db: dict, values: list[str]) -> list[dict]:
    results = []
    for v in values:
        hit = lookup(db, v)
        results.append({
            "value":  v,
            "found":  hit is not None,
            "data":   hit,
        })
    return results


# ── Enrichment ────────────────────────────────────────────────────────────────

def enrich_ip(ip: str) -> dict:
    """Geo-enrich an IP using ip-api.com (free, no key needed)."""
    try:
        req = urllib.request.Request(
            f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as",
            headers={"User-Agent": "ThreatIntelAggregator/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())
    except Exception:
        return {}


# ── Reports ───────────────────────────────────────────────────────────────────

def print_ioc_report(result: dict):
    if not result["found"]:
        print(f"  ✓ {result['value']} — NOT in threat database")
        return
    d = result["data"]
    print(f"  ✗ {result['value']} — FOUND")
    print(f"    Type       : {d['type']}")
    print(f"    Source     : {d['source']}")
    print(f"    Confidence : {d['confidence']}/100")
    print(f"    Tags       : {', '.join(d['tags'])}")
    print(f"    Description: {d.get('description','—')}")
    print(f"    First seen : {d['first_seen'][:10]}")
    print(f"    Last seen  : {d['last_seen'][:10]}")

    if d['type'] == 'ip':
        geo = enrich_ip(d['value'])
        if geo.get('status') == 'success':
            print(f"    Geo        : {geo.get('city','')}, {geo.get('country','')} / {geo.get('isp','')}")


def print_db_stats(db: dict):
    iocs = list(db["iocs"].values())
    from collections import Counter
    by_type   = Counter(i["type"]   for i in iocs)
    by_source = Counter(i["source"] for i in iocs)
    by_conf   = {"high(80+)": sum(1 for i in iocs if i["confidence"] >= 80),
                 "med(50-79)": sum(1 for i in iocs if 50 <= i["confidence"] < 80),
                 "low(<50)": sum(1 for i in iocs if i["confidence"] < 50)}

    print(f"\n  ╔══════════════════════════════════════╗")
    print(f"  ║   THREAT INTEL DATABASE STATISTICS   ║")
    print(f"  ╚══════════════════════════════════════╝")
    print(f"  Total IOCs  : {len(iocs):,}")
    print(f"  Last update : {db['meta'].get('updated','never')}")
    print(f"\n  By Type:")
    for t, c in by_type.most_common():
        print(f"    {t:<15} {c:>6,}")
    print(f"\n  By Source:")
    for s, c in by_source.most_common():
        print(f"    {s:<20} {c:>6,}")
    print(f"\n  By Confidence:")
    for l, c in by_conf.items():
        print(f"    {l:<15} {c:>6,}")
    print()


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Threat Intelligence Aggregator")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("update",  help="Pull all feeds and update local database")
    sub.add_parser("stats",   help="Show database statistics")

    lu = sub.add_parser("lookup", help="Look up one or more IOCs")
    lu.add_argument("values", nargs="+", help="IP, domain, URL or hash to look up")

    bl = sub.add_parser("bulk",   help="Bulk lookup from a file (one IOC per line)")
    bl.add_argument("file",       help="File with IOCs")

    ex = sub.add_parser("export", help="Export database to CSV")
    ex.add_argument("output",     help="Output CSV path")

    args = parser.parse_args()

    if args.cmd == "update":
        db = load_db()
        total_new = 0
        for name, feed in FEEDS.items():
            print(f"  Fetching {name} — {feed['desc']}...")
            text = _fetch(feed["url"])
            if text:
                iocs = feed["parser"](text)
                for ioc in iocs:
                    upsert_ioc(db, ioc)
                print(f"    ✓ {len(iocs):,} IOCs processed")
                total_new += len(iocs)
            else:
                print(f"    ✗ Failed to fetch")
        save_db(db)
        print(f"\n  Done. Total IOCs in database: {db['meta']['count']:,}\n")

    elif args.cmd == "stats":
        db = load_db()
        print_db_stats(db)

    elif args.cmd == "lookup":
        db = load_db()
        print()
        for val in args.values:
            results = bulk_lookup(db, [val])
            print_ioc_report(results[0])
            print()

    elif args.cmd == "bulk":
        db = load_db()
        with open(args.file) as f:
            values = [l.strip() for l in f if l.strip() and not l.startswith('#')]
        results = bulk_lookup(db, values)
        hits = [r for r in results if r["found"]]
        print(f"\n  Checked {len(results)} IOCs — {len(hits)} matches found\n")
        for r in results:
            status = "🔴 FOUND" if r["found"] else "✓ clean"
            print(f"  {status}  {r['value']}")
        print()

    elif args.cmd == "export":
        db = load_db()
        with open(args.output, 'w', newline='') as f:
            w = csv.DictWriter(f, fieldnames=["value","type","source","confidence","tags","description","first_seen","last_seen"])
            w.writeheader()
            for ioc in db["iocs"].values():
                row = dict(ioc)
                row["tags"] = ",".join(ioc["tags"])
                w.writerow(row)
        print(f"  Exported {db['meta']['count']:,} IOCs to {args.output}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
