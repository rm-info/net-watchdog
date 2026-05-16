#!/usr/bin/env python3
"""Generate net-watchdog web artifacts (status.json, index.html, widget.html).

Reads the watchdog log + rotated archives, aggregates over 4 time windows,
writes JSON + HTML files atomically to the configured output dir. Designed
to be invoked by a systemd timer every 30s.

Configuration (env vars):
    NETWATCH_LOGDIR        default ~/.local/share/net-watchdog/logs
    NETWATCH_OUTPUT_DIR    default /srv/static-apps/_netwatch
    NETWATCH_REVEAL_SSID   "1" to include the real SSID (default: masked)
"""
import argparse
import json
import os
import sys
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path

# Make ~/net-watchdog/ importable when invoked as a script
sys.path.insert(0, str(Path(__file__).parent.parent))

from net_watchdog_lib import (
    FAIL_MARKERS, parse_line, num, bucketize, level_for, bootstrap_from_rotated,
)

# --- Thresholds (mirrors net-watchdog-dash.py) ---

THRESHOLDS = {
    # field        (warn, bad, higher_is_worse)
    'sig':         (-65, -75, False),
    'gw_ms':       (10,   50,  True),
    'inet_ms':     (30,   100, True),
    'dns_ms':      (30,   200, True),
    'ts_peer_ms':  (100,  500, True),
}

# Per-window resolution
WINDOWS = {
    '1h':  (timedelta(hours=1),  120),
    '6h':  (timedelta(hours=6),  120),
    '24h': (timedelta(hours=24), 120),
    '7d':  (timedelta(days=7),   168),
}


def collect_samples(log_path, window, now=None):
    """Read all samples within `window` of `now` from the live log + rotated gz files."""
    if now is None:
        now = datetime.now().astimezone()
    samples = deque()
    bootstrap_from_rotated(log_path, window, samples)
    try:
        with open(log_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                s = parse_line(line)
                if s and s['time'] >= now - window:
                    samples.append(s)
    except FileNotFoundError:
        pass
    return list(samples)


def detect_link_type(samples):
    """Use the most recent sample's link_type. Same logic as the dash."""
    if not samples:
        return 'unknown'
    cur = samples[-1]
    lt = cur.get('link_type')
    if lt in ('wifi', 'eth'):
        return lt
    if cur.get('bssid') and cur.get('bssid') != '-':
        return 'wifi'
    return 'unknown'


def _stats(values):
    """Return min/avg/max ignoring None and fail markers."""
    nums = [num(v) for v in values]
    nums = [v for v in nums if v is not None]
    fails = sum(1 for v in values if v in FAIL_MARKERS)
    total = len(values)
    if not nums:
        return {'min': None, 'avg': None, 'max': None,
                'fail_pct': (100.0 * fails / total) if total else 0.0}
    return {
        'min': min(nums),
        'avg': sum(nums) / len(nums),
        'max': max(nums),
        'fail_pct': (100.0 * fails / total) if total else 0.0,
    }


def _bucket_metric(samples, field, n_buckets, now, window):
    """Bucketize one metric + compute levels per bucket."""
    if field not in THRESHOLDS:
        raise KeyError(f"no thresholds defined for {field}")
    warn, bad, higher_is_worse = THRESHOLDS[field]
    raw_buckets = bucketize(samples, field, n_buckets, now, window)
    values = []
    levels = []
    for mean_v, fail_ratio, count in raw_buckets:
        if count == 0:
            values.append(None)
            levels.append(None)
            continue
        values.append(mean_v)
        levels.append(level_for(mean_v, fail_ratio, warn, bad, higher_is_worse))
    all_vals = [s.get(field) for s in samples
                if s.get('time') >= now - window]
    return {'values': values, 'levels': levels, 'stats': _stats(all_vals)}


def _uptime_pct(samples, field, up_value, now, window):
    in_win = [s for s in samples if s.get('time') >= now - window]
    if not in_win:
        return 0.0
    ok = sum(1 for s in in_win if s.get(field) == up_value)
    return 100.0 * ok / len(in_win)


def _bssid_changes(samples, now, window):
    """Return list of [iso_time, prev_bssid, new_bssid] within window."""
    out = []
    prev = None
    for s in samples:
        if s.get('time') < now - window:
            continue
        b = s.get('bssid')
        if not b or b == '-':
            continue
        if prev and b != prev:
            out.append([s['time'].isoformat(), prev[-9:], b[-9:]])
        prev = b
    return out


def _current(samples, link_type, reveal_ssid=False, now=None):
    """Extract current snapshot from the most recent sample."""
    if not samples:
        return None
    s = samples[-1]
    if now is None:
        now = datetime.now().astimezone()
    sample_age_s = (now - s['time']).total_seconds()

    def _maybe_num(field):
        v = s.get(field)
        n = num(v)
        return n if n is not None else None

    cur = {
        'iface': s.get('iface', '-'),
        'sample_age_s': round(sample_age_s, 1),
        'gw_ms': _maybe_num('gw_ms'),
        'inet_ms': _maybe_num('inet_ms'),
        'dns_ms': _maybe_num('dns_ms'),
        'ts': s.get('ts', '-'),
        'ts_peer_ms': _maybe_num('ts_peer_ms'),
    }
    if link_type == 'wifi':
        ssid_raw = s.get('ssid', '-')
        cur['ssid'] = ssid_raw if reveal_ssid else '<masked>'
        bssid = s.get('bssid', '-')
        cur['bssid_last4'] = bssid[-9:] if len(bssid) >= 9 else bssid
        cur['sig_dbm'] = _maybe_num('sig')
        cur['rate_mbps'] = _maybe_num('rate')
    elif link_type == 'eth':
        cur['link'] = s.get('link', '-')
        cur['speed_mbps'] = _maybe_num('speed')
    return cur


def compute_status(samples, link_type, now=None, reveal_ssid=False):
    """Top-level: assemble the status dict matching the spec schema."""
    if now is None:
        now = datetime.now().astimezone()

    windows_out = {}
    for label, (window, n_buckets) in WINDOWS.items():
        in_win = [s for s in samples if s.get('time') >= now - window]
        metric_fields = ['gw_ms', 'inet_ms', 'dns_ms', 'ts_peer_ms']
        if link_type == 'wifi':
            metric_fields.append('sig')
        metrics = {f: _bucket_metric(in_win, f, n_buckets, now, window)
                   for f in metric_fields}
        w = {
            'samples_count': len(in_win),
            'bucket_count': n_buckets,
            'ts_uptime_pct': _uptime_pct(in_win, 'ts', 'UP', now, window),
            'metrics': metrics,
        }
        if link_type == 'wifi':
            w['roams'] = _bssid_changes(in_win, now, window)
        windows_out[label] = w

    return {
        'version': 1,
        'generated_at': now.isoformat(),
        'samples_seen': len(samples),
        'link_type': link_type,
        'current': _current(samples, link_type, reveal_ssid=reveal_ssid, now=now),
        'windows': windows_out,
    }
