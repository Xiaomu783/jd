#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Auto-update Cloudflare preferred IP lists (US-only + SG+US).
Writes:
  - best-cf-us.txt          (US IPs found, capped at 200)
  - best-cf-us-top20.txt    (20 fastest live US)
  - best-cf-sg-us.txt       (SG first, then at most 20 US as supplement)
  - best-cf-sg-us-top20.txt (first 20 of the SG+US list, SG first)
Format per line (edgetunnel / cfnew compatible):
  IP:port#US 🇺🇸  /  IP:port#SG 🇸🇬
If fewer than 5 IPs are found for a list, its old files are kept
(no overwrite), so a temporary upstream outage does not empty your nodes.

v2 (2026-11-26): added SG+US lists for daily low-latency use.
v3 (2026-11-29): upstream top400 turned US-heavy (395 SG+US entries,
only 20 SG), so the SG+US list puts all SG first and caps the US
supplement at 20, keeping the daily list short and SG-first.
v4 (2026-11-30): no longer depends on a single upstream scanner.
  - Pulls SG entries from three extra public sources (bestcf
    tiancheng / tiancheng2 / gslege SG lists), CF-range filtered.
  - If SG entries from all sources drop below 15, it scans
    Cloudflare's own published IP ranges itself: TCP-connects to
    port 443 to find live edge IPs, then classifies country via
    ip-api.com batch lookup, keeping SG (and US if needed).
  - A small static SG fallback list is embedded as last resort.
v4.1 (2026-11-30): quality pass.
  - Fetches retry up to 3 times before giving up on a source.
  - Every run does a small top-up scan of three SG-labelled /24
    blocks (768 IPs) so fresh SG IPs keep flowing in even when
    the public sources are healthy.
  - Final SG list and US top20 are liveness-checked (TCP :443)
    and sorted by measured connect latency, dead IPs dropped.
    Latency is measured from the GitHub runner, so treat the
    order as rough; edgetunnel / client speed test still decides.
  - US full list capped at 200 entries to keep the file light.
  Country labels for anycast IPs are geo-database based (same basis
  as the public lists).
"""
import ipaddress
import json
import random
import re
import socket
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta

# Cloudflare IPv4 ranges (fallback if live fetch fails). Checked 2026-11-26
# from https://www.cloudflare.com/ips-v4/
CF_RANGES_FALLBACK = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]

# Static SG fallback (verified live in the 2026-11-30 top20 list).
# Used only when sources + self-scan cannot produce enough SG entries.
STATIC_SG_FALLBACK = [
    "104.18.34.230", "172.64.157.99", "172.64.144.5", "172.64.151.181",
    "172.64.148.88", "172.64.158.1", "172.64.153.126", "172.64.146.144",
    "172.64.150.250", "172.64.154.91", "172.64.149.173", "172.64.152.197",
    "104.18.38.28", "172.64.145.166", "104.18.36.91", "172.64.147.203",
    "104.18.35.36", "104.18.39.212", "104.18.47.195", "172.64.155.29",
    "108.162.192.9", "172.64.32.9", "162.159.0.1", "162.159.198.1",
]

# SG-labelled blocks scanned every run as a light top-up.
TOPUP_RANGES = ["108.162.192.0/24", "172.64.32.0/24", "162.159.0.0/24"]
# Full self-scan ranges (used only when source SG supply is thin).
SCAN_RANGES = TOPUP_RANGES + [
    "172.64.0.0/13", "104.16.0.0/13", "162.158.0.0/15",
    "188.114.96.0/20", "141.101.64.0/18", "190.93.240.0/20",
    "198.41.128.0/17",
]
SCAN_MAX_CANDIDATES = 3000
SCAN_MIN_SG = 15  # run full self-scan when source SG entries fall below this
US_FULL_CAP = 200


def fetch(url, data=None, timeout=30, retries=3):
    last_err = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(
                url,
                data=data,
                headers={"User-Agent": "my-cf-auto/4.1",
                         "Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="ignore")
        except Exception as e:
            last_err = e
            if attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
    raise last_err


def load_cf_networks():
    try:
        text = fetch("https://www.cloudflare.com/ips-v4/")
        nets = [ipaddress.ip_network(x.strip()) for x in text.splitlines() if x.strip()]
        if nets:
            return nets
    except Exception as e:
        print(f"WARN: CF ranges fetch failed, using fallback: {e}", file=sys.stderr)
    return [ipaddress.ip_network(x) for x in CF_RANGES_FALLBACK]


def is_cf_ip(ip, networks):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in networks)


# Public sources, checked 2026-11-30. Add/remove freely.
SOURCES = [
    # LancelotRar scanned lists (filter #US only) - largest pool
    ("https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top400.txt", "filter_us"),
    # US-specific lists mirrored at bestcf.pages.dev (all entries are US)
    ("https://bestcf.pages.dev/tiancheng/us.txt", "all_us"),
    ("https://bestcf.pages.dev/tiancheng2/us.txt", "all_us"),
    ("https://bestcf.pages.dev/gslege/US.txt", "all_us"),
]

# SG+US sources (country taken from each line's remark).
SG_US_SOURCES = [
    "https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top100.txt",
    "https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top400.txt",
    # v4: extra SG sources so one upstream stopping does not cut SG off.
    "https://bestcf.pages.dev/gslege/SG.txt",
    "https://bestcf.pages.dev/tiancheng/sg.txt",
    "https://bestcf.pages.dev/tiancheng2/sg.txt",
]

IP_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})#?(.*)$")
ALLOWED_PORTS = {"443", "8443", "2053", "2083", "2087", "2096"}


def parse(text, mode, networks):
    out = []
    skipped_non_cf = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = IP_PORT_RE.match(line)
        if not m:
            continue
        ip, port, remark = m.group(1), m.group(2), m.group(3) or ""
        if port not in ALLOWED_PORTS:
            continue
        if mode == "filter_us" and "US" not in remark.upper():
            continue
        # Only keep real Cloudflare edge IPs. Some public lists mix in
        # ProxyIP / VPS addresses, which do not work as edgetunnel preferred IPs.
        if not is_cf_ip(ip, networks):
            skipped_non_cf += 1
            continue
        out.append(f"{ip}:{port}#US 🇺🇸")
    if skipped_non_cf:
        print(f"  skipped {skipped_non_cf} non-Cloudflare IPs")
    return out


FLAG = {"SG": "🇸🇬", "US": "🇺🇸"}


def parse_sg_us(text, networks):
    """Keep SG and US entries, preserving country and source order."""
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = IP_PORT_RE.match(line)
        if not m:
            continue
        ip, port, remark = m.group(1), m.group(2), (m.group(3) or "").upper()
        if port not in ALLOWED_PORTS:
            continue
        country = None
        for code in ("SG", "US"):
            if code in remark:
                country = code
                break
        if not country:
            continue
        if not is_cf_ip(ip, networks):
            continue
        out.append(f"{ip}:{port}#{country} {FLAG[country]}")
    return out


# ---------------- v4 self-scan + v4.1 latency check ----------------

def _tcp_latency(ip, port=443, timeout=1.5):
    """Return (ip, connect_ms) or (ip, None) if unreachable."""
    start = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return ip, (time.monotonic() - start) * 1000
    except OSError:
        return ip, None


def check_and_sort(entries):
    """entries: 'IP:port#CC flag' strings. Drops dead, sorts by latency.
    If fewer than 5 survive, returns the original list unchanged."""
    if not entries:
        return entries
    ips = [e.split(":")[0] for e in entries]
    latency = {}
    with ThreadPoolExecutor(max_workers=100) as pool:
        for ip, ms in pool.map(_tcp_latency, ips):
            latency[ip] = ms
    live = [e for e in entries if latency.get(e.split(":")[0]) is not None]
    if len(live) < 5:
        print(f"  latency check: only {len(live)} live, keeping original order")
        return entries
    live.sort(key=lambda e: latency[e.split(":")[0]])
    dropped = len(entries) - len(live)
    print(f"  latency check: {len(live)} live, {dropped} dead dropped, "
          f"fastest {latency[live[0].split(':')[0]]:.0f}ms")
    return live


def _classify_countries(ips):
    """Batch geo lookup via ip-api.com (free, 100 IPs per request)."""
    result = {}
    for i in range(0, len(ips), 100):
        batch = ips[i:i + 100]
        payload = json.dumps(
            [{"query": ip, "fields": "status,countryCode,query"} for ip in batch]
        ).encode()
        try:
            data = json.loads(fetch("http://ip-api.com/batch", data=payload, timeout=30))
            for row in data:
                if row.get("status") == "success":
                    result[row["query"]] = row.get("countryCode", "")
        except Exception as e:
            print(f"WARN: geo lookup failed: {e}", file=sys.stderr)
    return result


def scan_ranges(ranges, networks, max_candidates, label):
    """Scan CF ranges for live :443 IPs, classify SG/US, sort by latency."""
    rng = random.Random(20261130)
    candidates = []
    for cidr in ranges:
        net = ipaddress.ip_network(cidr)
        hosts = list(net.hosts())
        rng.shuffle(hosts)
        take = min(len(hosts), 400)
        candidates.extend(str(h) for h in hosts[:take])
    rng.shuffle(candidates)
    candidates = candidates[:max_candidates]
    print(f"{label}: testing {len(candidates)} candidate IPs on :443 ...")
    latency = {}
    with ThreadPoolExecutor(max_workers=100) as pool:
        for ip, ms in pool.map(_tcp_latency, candidates):
            if ms is not None:
                latency[ip] = ms
    live = list(latency)
    print(f"{label}: {len(live)} live IPs, classifying countries ...")
    countries = _classify_countries(live)
    out = []
    for ip in live:
        code = countries.get(ip, "")
        if code in ("SG", "US") and is_cf_ip(ip, networks):
            out.append((latency[ip], f"{ip}:443#{code} {FLAG[code]}"))
    out.sort(key=lambda x: x[0])
    items = [it for _, it in out]
    sg = sum(1 for it in items if "#SG" in it)
    us = sum(1 for it in items if "#US" in it)
    print(f"{label} result: {sg} SG + {us} US")
    return items


def write_list(filename, items, label, now):
    with open(filename, "w", encoding="utf-8") as f:
        f.write(f"# {len(items)} {label} cf ips aggregated at {now} (Asia/Shanghai)\n")
        f.write("\n".join(items) + "\n")


def main():
    networks = load_cf_networks()
    seen = []
    seen_set = set()
    for url, mode in SOURCES:
        try:
            text = fetch(url)
            items = parse(text, mode, networks)
            print(f"{url} -> {len(items)} US entries")
            for it in items:
                key = it.split("#")[0]
                if key not in seen_set:
                    seen_set.add(key)
                    seen.append(it)
        except Exception as e:
            print(f"WARN: failed {url}: {e}", file=sys.stderr)

    print(f"Total unique US entries: {len(seen)}")
    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")

    if len(seen) >= 5:
        # v4.1: pick the 20 fastest live US from the first 60 candidates.
        us_top20 = check_and_sort(seen[:60])[:20]
        write_list("best-cf-us.txt", seen[:US_FULL_CAP], "US", now)
        write_list("best-cf-us-top20.txt", us_top20, "US", now)
        print("Wrote best-cf-us.txt and best-cf-us-top20.txt")
    else:
        print("Too few US entries (<5), keeping old US files.")

    # SG+US list from all public sources.
    sg_us = []
    sg_us_set = set()
    for url in SG_US_SOURCES:
        try:
            items = parse_sg_us(fetch(url), networks)
            print(f"{url} -> {len(items)} SG+US entries")
            for it in items:
                key = it.split("#")[0]
                if key not in sg_us_set:
                    sg_us_set.add(key)
                    sg_us.append(it)
        except Exception as e:
            print(f"WARN: failed {url}: {e}", file=sys.stderr)

    sg_count = sum(1 for it in sg_us if "#SG" in it)
    print(f"Source SG+US entries: {len(sg_us)} (SG: {sg_count})")

    # v4.1: light top-up scan of SG-labelled blocks every run.
    try:
        for it in scan_ranges(TOPUP_RANGES, networks, 768, "Top-up scan"):
            key = it.split("#")[0]
            if key not in sg_us_set:
                sg_us_set.add(key)
                sg_us.append(it)
    except Exception as e:
        print(f"WARN: top-up scan failed: {e}", file=sys.stderr)

    # v4: if SG supply is still thin, scan Cloudflare ranges broadly.
    sg_count = sum(1 for it in sg_us if "#SG" in it)
    if sg_count < SCAN_MIN_SG:
        try:
            for it in scan_ranges(SCAN_RANGES, networks, SCAN_MAX_CANDIDATES, "Self-scan"):
                key = it.split("#")[0]
                if key not in sg_us_set:
                    sg_us_set.add(key)
                    sg_us.append(it)
        except Exception as e:
            print(f"WARN: self-scan failed: {e}", file=sys.stderr)

    # v4: static SG fallback as last resort.
    sg_count = sum(1 for it in sg_us if "#SG" in it)
    if sg_count < 5:
        for ip in STATIC_SG_FALLBACK:
            key = f"{ip}:443"
            if key not in sg_us_set:
                sg_us_set.add(key)
                sg_us.append(f"{ip}:443#SG 🇸🇬")
        print("Added static SG fallback entries.")

    print(f"Total unique SG+US entries: {len(sg_us)}")
    # v3: SG first, US supplement capped at 20 (upstream top400 can be
    # US-heavy; the daily list should stay short and SG-first).
    # v4.1: SG entries liveness-checked and latency-sorted.
    sg_items = check_and_sort([it for it in sg_us if "#SG" in it])
    us_items = [it for it in sg_us if "#US" in it]
    balanced = sg_items + us_items[:20]
    print(f"Balanced SG+US: {len(sg_items)} SG + {min(len(us_items), 20)} US")
    if len(balanced) >= 5:
        write_list("best-cf-sg-us.txt", balanced, "SG+US", now)
        write_list("best-cf-sg-us-top20.txt", balanced[:20], "SG+US", now)
        print("Wrote best-cf-sg-us.txt and best-cf-sg-us-top20.txt")
    else:
        print("Too few SG+US entries (<5), keeping old SG+US files.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
