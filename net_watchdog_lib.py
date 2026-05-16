"""Shared helpers for net-watchdog dashboard and web build.

Pure functions; no I/O side effects except `bootstrap_from_rotated` which
reads files. All consumers (dash TUI and web build) import from here.
"""
import gzip
import re
from datetime import date, datetime, timedelta
from pathlib import Path
from statistics import mean


FAIL_MARKERS = {"TIMEOUT", "FAIL", "NA", "NO_ROUTE", "UNREACHABLE", "DOWN", "-"}

ROTATED_RE = re.compile(r"\.(\d{4}-\d{2}-\d{2})\.gz$")


def parse_line(line):
    """Parse one logfmt-formatted watchdog line into a dict with `time` and string values."""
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
    """Convert a logged value to float, or None if it's a failure marker / unparseable."""
    if v is None or v in FAIL_MARKERS:
        return None
    try:
        return float(v)
    except ValueError:
        return None


def bucketize(samples, field, n_buckets, now, window):
    """Bucketize samples in `[now - window, now]` for one field.

    Returns a list of (mean_value, fail_ratio, total_count) tuples, length n_buckets.
    """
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
    """Map (mean, fail_ratio) → 0 (ok) / 1 (warn) / 2 (bad), per thresholds."""
    if fail_ratio >= 0.5:
        return 2
    if fail_ratio > 0:
        return 1
    if mean_v is None:
        return 2
    if higher_is_worse:
        return 2 if mean_v >= bad else 1 if mean_v >= warn else 0
    return 2 if mean_v <= bad else 1 if mean_v <= warn else 0


def bootstrap_from_rotated(log_path, window, samples):
    """Seed `samples` deque with rows from rotated `<log>.YYYY-MM-DD.gz` archives
    that fall inside the window. See the dash docstring for rationale.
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
