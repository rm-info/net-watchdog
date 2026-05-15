#!/usr/bin/env python3
"""Terminal dashboard for net-watchdog logs.

Reads ~/.local/share/net-watchdog/logs/watchdog.log (rotated daily) and
renders a colored, bucketed timeline across a configurable window (default 24h).
Adapts to the link type (wifi or ethernet) detected in the latest sample.

Optimized for low CPU :
  - Incremental log reading (tail-style, follows position)
  - Sliding window kept in a deque (no full re-parse on each refresh)
  - Heavy aggregations (buckets, summaries) recomputed only every N seconds
"""

import argparse
import gzip
import re
import shutil
import signal
import sys
import time
from collections import deque
from datetime import date, datetime, timedelta
from pathlib import Path
from statistics import mean

DEFAULT_LOG = Path.home() / ".local/share/net-watchdog/logs/watchdog.log"

ESC = "\x1b"
CLEAR, HIDE, SHOW = f"{ESC}[2J{ESC}[H", f"{ESC}[?25l", f"{ESC}[?25h"
RESET, BOLD, DIM = f"{ESC}[0m", f"{ESC}[1m", f"{ESC}[2m"
GREEN, YELLOW, RED, GRAY = f"{ESC}[32m", f"{ESC}[33m", f"{ESC}[31m", f"{ESC}[90m"

SPARK = "▁▂▃▄▅▆▇█"
MISSING = "·"
FAILED = "✗"

FAIL_MARKERS = {"TIMEOUT", "FAIL", "NA", "NO_ROUTE", "UNREACHABLE", "DOWN", "-"}


def parse_line(line):
    line = line.rstrip("\n\r")
    if not line:
        return None
    space = line.find(" ")
    if space < 0:
        return None
    try:
        t = datetime.fromisoformat(line[:space])
    except ValueError:
        return None
    rest = line[space + 1:].replace("\\ ", "\x01")
    d = {"time": t}
    for tok in rest.split():
        if "=" in tok:
            k, _, v = tok.partition("=")
            d[k] = v.replace("\x01", " ")
    return d


def num(v):
    if v is None or v in FAIL_MARKERS:
        return None
    try:
        return float(v)
    except ValueError:
        return None


ROTATED_RE = re.compile(r"\.(\d{4}-\d{2}-\d{2})\.gz$")


def bootstrap_from_rotated(log_path, window, samples):
    """Seed `samples` with rows from rotated `<log>.YYYY-MM-DD.gz` archives
    that fall inside the window.

    The watchdog rotates at midnight (gzip + truncate), so the active log
    only covers "since midnight" — without this, the dashboard's sliding
    window has nothing to slide over until a full day has elapsed.
    """
    logdir = log_path.parent
    if not logdir.exists():
        return
    cutoff = datetime.now().astimezone() - window
    cutoff_date = cutoff.date()
    candidates = []
    for p in logdir.glob(f"{log_path.name}.*.gz"):
        m = ROTATED_RE.search(p.name)
        if not m:
            continue
        try:
            file_date = date.fromisoformat(m.group(1))
        except ValueError:
            continue
        if file_date < cutoff_date:
            continue
        candidates.append((file_date, p))
    candidates.sort()
    for _, p in candidates:
        try:
            with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    s = parse_line(line)
                    if s and s["time"] >= cutoff:
                        samples.append(s)
        except OSError:
            continue


class IncrementalLogReader:
    """Tail-follow a log file, parsing only new lines on each poll().

    Detects rotation (different inode, or file got truncated) and rewinds
    to start of the (new) file in that case.
    """
    def __init__(self, path):
        self.path = Path(path)
        self.pos = 0
        self.inode = None

    def poll(self):
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return []

        rotated = (self.inode is not None and st.st_ino != self.inode)
        truncated = (st.st_size < self.pos)
        if rotated or truncated:
            self.pos = 0
        self.inode = st.st_ino

        if st.st_size == self.pos:
            return []

        new_samples = []
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(self.pos)
                for line in f:
                    s = parse_line(line)
                    if s:
                        new_samples.append(s)
                self.pos = f.tell()
        except FileNotFoundError:
            return []
        return new_samples


def bucketize(samples, field, n_buckets, now, window):
    start = now - window
    step = window / n_buckets
    raw = [[] for _ in range(n_buckets)]
    for s in samples:
        if s["time"] < start:
            continue
        idx = int((s["time"] - start) / step)
        if 0 <= idx < n_buckets:
            raw[idx].append(s.get(field))
    out = []
    for bucket in raw:
        if not bucket:
            out.append((None, 0.0, 0))
            continue
        values = [num(v) for v in bucket if v is not None]
        values = [v for v in values if v is not None]
        n = len(bucket)
        fails = sum(1 for v in bucket if v in FAIL_MARKERS)
        avg = mean(values) if values else None
        out.append((avg, fails / n if n else 0.0, n))
    return out


def level_for(mean_v, fail_ratio, warn, bad, higher_is_worse=True):
    if fail_ratio >= 0.5:
        return 2
    if fail_ratio > 0:
        return 1
    if mean_v is None:
        return 2
    if higher_is_worse:
        return 2 if mean_v >= bad else 1 if mean_v >= warn else 0
    return 2 if mean_v <= bad else 1 if mean_v <= warn else 0


def spark_line(buckets, vmin, vmax, warn, bad, higher_is_worse=True):
    parts = []
    span = max(vmax - vmin, 1e-9)
    for mean_v, fail_ratio, n in buckets:
        if n == 0:
            parts.append(f"{GRAY}{MISSING}{RESET}")
            continue
        if mean_v is None:
            parts.append(f"{RED}{FAILED}{RESET}")
            continue
        lvl = level_for(mean_v, fail_ratio, warn, bad, higher_is_worse)
        clamped = max(vmin, min(vmax, mean_v))
        idx = int((clamped - vmin) / span * (len(SPARK) - 1))
        idx = max(0, min(len(SPARK) - 1, idx))
        color = GREEN if lvl == 0 else YELLOW if lvl == 1 else RED
        parts.append(f"{color}{SPARK[idx]}{RESET}")
    return "".join(parts)


def summary(samples, field, unit="ms", fmt="{:.1f}"):
    present = []
    fails = 0
    total = 0
    for s in samples:
        v = s.get(field)
        if v is None:
            continue
        total += 1
        n = num(v)
        if n is None:
            fails += 1
        else:
            present.append(n)
    if total == 0:
        return f"{DIM}no data{RESET}"
    if not present:
        return f"{RED}all failed{RESET}"
    base = f"{fmt.format(min(present))}/{fmt.format(mean(present))}/{fmt.format(max(present))} {unit}"
    pct = 100 * fails / total
    marker = (f"{GREEN}0%{RESET}" if fails == 0 else
              f"{YELLOW}{pct:.1f}%{RESET}" if pct < 5 else
              f"{RED}{pct:.1f}%{RESET}")
    return f"{base} · {marker} fails"


def bssid_changes(samples):
    out = []
    prev = None
    for s in samples:
        b = s.get("bssid")
        if not b or b == "-":
            continue
        if prev and b != prev:
            out.append((s["time"], prev, b))
        prev = b
    return out


def uptime_pct(samples, field, up_value):
    if not samples:
        return 0.0
    ok = sum(1 for s in samples if s.get(field) == up_value)
    return 100 * ok / len(samples)


def fmt_current(s, field, fmt="{:.1f}", unit="ms", fail_text="—"):
    v = s.get(field)
    if v is None:
        return fail_text
    n = num(v)
    if n is None:
        return v
    return f"{fmt.format(n)} {unit}".strip()


def compute_aggregates(samples, n_buckets, now, window, link_type):
    """Run all heavy aggregations. Returns a dict cached between refreshes."""
    samples = list(samples)
    agg = {
        "samples_count": len(samples),
        "gw":   (bucketize(samples, "gw_ms",      n_buckets, now, window),
                 summary(samples, "gw_ms")),
        "inet": (bucketize(samples, "inet_ms",    n_buckets, now, window),
                 summary(samples, "inet_ms")),
        "dns":  (bucketize(samples, "dns_ms",     n_buckets, now, window),
                 summary(samples, "dns_ms", fmt="{:.0f}")),
        "peer": (bucketize(samples, "ts_peer_ms", n_buckets, now, window),
                 summary(samples, "ts_peer_ms", fmt="{:.0f}")),
        "ts_pct": uptime_pct(samples, "ts", "UP"),
    }
    if link_type == "wifi":
        agg["sig"] = (bucketize(samples, "sig", n_buckets, now, window),
                      summary(samples, "sig", unit="dBm", fmt="{:.0f}"))
        agg["roams"] = bssid_changes(samples)
    elif link_type == "eth":
        agg["speed"] = (bucketize(samples, "speed", n_buckets, now, window),
                        summary(samples, "speed", unit="Mbps", fmt="{:.0f}"))
    return agg


def render_link_section(cur, agg, spark_w, link_type, row):
    """Render the LINK section, adapting to wifi or eth."""
    lines = []
    if link_type == "wifi":
        sig_b, sig_stat = agg["sig"]
        lines.append(row(
            "WIFI", "signal", fmt_current(cur, "sig", fmt="{:.0f}", unit="dBm"),
            spark_line(sig_b, -80, -30, warn=-65, bad=-75, higher_is_worse=False),
            sig_stat,
        ))
        roams = agg["roams"]
        roam_msg = (f"{GREEN}no roams{RESET}" if not roams else
                    f"{YELLOW}{len(roams)} roam(s){RESET}" if len(roams) <= 2 else
                    f"{RED}{len(roams)} roams{RESET}")
        if roams:
            roam_msg += f" · last {roams[-1][0]:%H:%M}"
        lines.append(row(
            "", "bssid", (cur.get("bssid", "—") or "—")[-9:],
            " " * spark_w, roam_msg,
        ))
    elif link_type == "eth":
        speed_b, speed_stat = agg["speed"]
        lines.append(row(
            "ETH", "iface", cur.get("iface", "—"),
            " " * spark_w, f"link={cur.get('link', '?')}",
        ))
        lines.append(row(
            "", "speed", fmt_current(cur, "speed", fmt="{:.0f}", unit="Mbps"),
            spark_line(speed_b, 0, 1000, warn=100, bad=10, higher_is_worse=False),
            speed_stat,
        ))
    else:
        lines.append(row(
            "LINK", "iface", cur.get("iface", "—"),
            " " * spark_w, f"{DIM}link_type unknown{RESET}",
        ))
    return lines


def render(samples_window, agg, hours, term_w, total_seen, link_type):
    now = datetime.now().astimezone()

    label_w = 28
    stats_w = 40
    spark_w = max(20, term_w - label_w - stats_w - 4)

    lines = []
    head = (f"{BOLD}net-watchdog{RESET}  {DIM}last {hours}h · "
            f"{agg['samples_count']:,}/{total_seen:,} samples · "
            f"{now:%Y-%m-%d %H:%M:%S}{RESET}")
    lines.append(head)
    lines.append(f"{DIM}{'─' * min(term_w, 96)}{RESET}")

    if not samples_window:
        lines.append(f"{YELLOW}No samples in window. Is net-watchdog.sh running?{RESET}")
        return "\n".join(lines)

    cur = samples_window[-1]

    def row(label, sub, cur_val, spark, stats):
        prefix = f"{BOLD}{label:<6}{RESET}{sub:<10}[{cur_val:>9}]  "
        return f"{prefix}{spark}  {stats}"

    # LINK section (adaptive)
    lines.extend(render_link_section(cur, agg, spark_w, link_type, row))

    # LAN
    gw_b, gw_stat = agg["gw"]
    lines.append(row(
        "LAN", "gw ping", fmt_current(cur, "gw_ms"),
        spark_line(gw_b, 0, 100, warn=10, bad=50),
        gw_stat,
    ))

    # WAN
    inet_b, inet_stat = agg["inet"]
    lines.append(row(
        "WAN", "1.1.1.1", fmt_current(cur, "inet_ms"),
        spark_line(inet_b, 0, 200, warn=30, bad=100),
        inet_stat,
    ))

    # DNS
    dns_b, dns_stat = agg["dns"]
    lines.append(row(
        "DNS", "resolve", fmt_current(cur, "dns_ms", fmt="{:.0f}"),
        spark_line(dns_b, 0, 500, warn=30, bad=200),
        dns_stat,
    ))

    # Tailscale daemon
    ts_pct = agg["ts_pct"]
    ts_cur = cur.get("ts", "—")
    ts_stats = (f"UP {GREEN}{ts_pct:.1f}%{RESET}" if ts_pct >= 99 else
                f"UP {YELLOW}{ts_pct:.1f}%{RESET}" if ts_pct >= 95 else
                f"UP {RED}{ts_pct:.1f}%{RESET}")
    lines.append(row(
        "TS", "daemon", ts_cur,
        " " * spark_w, ts_stats,
    ))

    # Tailscale peer
    peer_b, peer_stat = agg["peer"]
    lines.append(row(
        "TS", "peer", fmt_current(cur, "ts_peer_ms", fmt="{:.0f}"),
        spark_line(peer_b, 0, 1000, warn=100, bad=500),
        peer_stat,
    ))

    # Last sample verbatim
    lines.append("")
    last_parts = [
        f"{DIM}last:{RESET} {cur['time']:%H:%M:%S}",
        f"iface={cur.get('iface', '?')}",
    ]
    if link_type == "wifi":
        last_parts += [
            f"ssid={cur.get('ssid', '?')}",
            f"sig={cur.get('sig', '?')}",
        ]
    elif link_type == "eth":
        last_parts += [
            f"link={cur.get('link', '?')}",
            f"speed={cur.get('speed', '?')}",
        ]
    last_parts += [
        f"gw={cur.get('gw_ms', '?')}",
        f"inet={cur.get('inet_ms', '?')}",
        f"dns={cur.get('dns_ms', '?')}",
        f"ts={cur.get('ts', '?')}",
        f"peer={cur.get('ts_peer_ms', '?')}",
    ]
    lines.append("  ".join(last_parts))

    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser(description=__doc__.strip().split("\n")[0])
    p.add_argument("--hours", type=float, default=24,
                   help="Time window in hours (default 24)")
    p.add_argument("--refresh", type=float, default=5,
                   help="Refresh interval in seconds (default 5)")
    p.add_argument("--recompute", type=float, default=10,
                   help="Heavy aggregation recompute interval (default 10s)")
    p.add_argument("--once", action="store_true",
                   help="Render once and exit")
    p.add_argument("--log", type=Path, default=DEFAULT_LOG,
                   help=f"Log file path (default {DEFAULT_LOG})")
    p.add_argument("--buckets", type=int, default=0,
                   help="Number of sparkline buckets (default: auto from terminal width)")
    args = p.parse_args()

    def on_exit(*_):
        sys.stdout.write(SHOW)
        sys.stdout.flush()
        sys.exit(0)

    signal.signal(signal.SIGINT, on_exit)
    signal.signal(signal.SIGTERM, on_exit)

    reader = IncrementalLogReader(args.log)
    window = timedelta(hours=args.hours)

    samples = deque()
    total_seen = 0

    def refresh_window():
        nonlocal total_seen
        new = reader.poll()
        for s in new:
            samples.append(s)
        total_seen += len(new)
        cutoff = datetime.now().astimezone() - window
        while samples and samples[0]["time"] < cutoff:
            samples.popleft()

    def detect_link_type():
        # Use the most recent sample's link_type, fallback inferred from fields.
        if not samples:
            return "unknown"
        cur = samples[-1]
        lt = cur.get("link_type")
        if lt in ("wifi", "eth"):
            return lt
        # Fallback for legacy logs: bssid present means wifi
        if cur.get("bssid") and cur.get("bssid") != "-":
            return "wifi"
        return "unknown"

    bootstrap_from_rotated(args.log, window, samples)
    total_seen = len(samples)
    refresh_window()

    if args.once:
        w = shutil.get_terminal_size((100, 30)).columns
        n_buckets = args.buckets or max(20, w - 28 - 40 - 4)
        link_type = detect_link_type()
        agg = compute_aggregates(samples, n_buckets,
                                 datetime.now().astimezone(), window, link_type)
        print(render(samples, agg, args.hours, w, total_seen, link_type))
        return

    sys.stdout.write(HIDE)
    last_recompute = 0.0
    agg = None
    last_link_type = None
    try:
        while True:
            refresh_window()
            now_ts = time.monotonic()
            w = shutil.get_terminal_size((100, 30)).columns
            n_buckets = args.buckets or max(20, w - 28 - 40 - 4)
            link_type = detect_link_type()
            link_changed = (link_type != last_link_type)
            if agg is None or link_changed or (now_ts - last_recompute) >= args.recompute:
                agg = compute_aggregates(
                    samples, n_buckets,
                    datetime.now().astimezone(), window, link_type,
                )
                last_recompute = now_ts
                last_link_type = link_type
            else:
                agg = dict(agg)
                agg["samples_count"] = len(samples)

            out = render(samples, agg, args.hours, w, total_seen, link_type)
            sys.stdout.write(CLEAR + out +
                             f"\n\n{DIM}refresh {args.refresh}s · "
                             f"recompute {args.recompute}s · Ctrl-C to quit{RESET}\n")
            sys.stdout.flush()
            time.sleep(args.refresh)
    finally:
        sys.stdout.write(SHOW)
        sys.stdout.flush()


if __name__ == "__main__":
    main()
