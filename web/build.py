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
import html as _html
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

# Dashboard display: field -> (label, unit, hover text explaining the metric).
METRIC_INFO = {
    'sig':        ('signal wifi', 'dBm',
                   "Puissance du signal wifi reçu. Plus proche de 0 = mieux."),
    'gw_ms':      ('passerelle', 'ms',
                   "Ping vers la box / le routeur (réseau local). Plus bas = mieux."),
    'inet_ms':    ('internet', 'ms',
                   "Ping vers 1.1.1.1 (Cloudflare). Plus bas = mieux."),
    'dns_ms':     ('dns', 'ms',
                   "Temps de résolution DNS de controlplane.tailscale.com. Plus bas = mieux."),
    'ts_peer_ms': ('pair tailscale', 'ms',
                   "Ping vers un pair à travers le tunnel Tailscale. Plus bas = mieux."),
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


WIDGET_STYLE = """\
.netwatch-widget { font-family: "JetBrains Mono", "SF Mono", Menlo, Consolas, monospace;
                   font-size: 11px; line-height: 1.5; padding: 6px 8px;
                   border: 1px solid var(--tile-border, #ddd);
                   background: var(--tile-bg, transparent);
                   color: var(--fg, #111); border-radius: 2px; }
.netwatch-widget .head { font-weight: 600; }
.netwatch-widget .dot.up   { color: var(--dot-up, #2a9d4a); }
.netwatch-widget .dot.warn { color: var(--dot-warn, #d4a017); }
.netwatch-widget .dot.down { color: var(--dot-down, #d63b3b); }
.netwatch-widget .dot.unknown { color: var(--fg-3, #999); }
.netwatch-widget .desc { color: var(--fg-2, #666); font-size: 10px; margin: 2px 0 4px; }
.netwatch-widget .sparkline { display: block; width: 100%; height: 12px;
                              color: var(--dot-up, #2a9d4a); }
"""


def _aggregate_health(status):
    """Roll up the 24h window's fail_pct across metrics → up/warn/down."""
    w = status.get('windows', {}).get('24h', {})
    metrics = w.get('metrics', {})
    if not metrics:
        return 'unknown'
    worst = 0
    for m in metrics.values():
        fail = m.get('stats', {}).get('fail_pct', 0) or 0
        if fail >= 10:
            worst = max(worst, 2)
        elif fail >= 1:
            worst = max(worst, 1)
    return ['up', 'warn', 'down'][worst]


def _sparkline_svg(values, levels=None, width=100, height=12):
    """Build an SVG polyline for a 1-D series. Missing values create gaps."""
    nums = [v for v in values or [] if v is not None]
    points = []
    if nums:
        vmin, vmax = min(nums), max(nums)
        span = vmax - vmin or 1
        step = width / max(len(values) - 1, 1)
        for i, v in enumerate(values):
            if v is None:
                continue
            x = i * step
            y = height - 1 - ((v - vmin) / span) * (height - 2)
            points.append(f"{x:.1f},{y:.1f}")
    # Always emit the polyline so the polling JS can fill it in later.
    return (f'<svg class="sparkline" viewBox="0 0 {width} {height}" '
            'preserveAspectRatio="none">'
            f'<polyline points="{" ".join(points)}" fill="none" '
            'stroke="currentColor" stroke-width="1" '
            'vector-effect="non-scaling-stroke"/></svg>')


def render_widget(status):
    """Return self-contained HTML fragment for embedding in any host page."""
    if status.get('samples_seen', 0) == 0 or status.get('current') is None:
        return ('<div class="netwatch-widget">'
                '<div class="head"><span class="dot unknown">●</span> <b>réseau</b></div>'
                '<div class="desc">no data — is the watcher running?</div>'
                f'</div><style>{WIDGET_STYLE}</style>')
    cur = status['current']
    health = _aggregate_health(status)
    link = status['link_type']
    if link == 'wifi':
        desc = (f"wifi {cur.get('sig_dbm', '?')} dBm · "
                f"gw {cur.get('gw_ms', '?')} ms · "
                f"{status['windows']['24h']['metrics']['gw_ms']['stats']['fail_pct']:.1f}% fails 24h")
    elif link == 'eth':
        desc = (f"eth {cur.get('speed_mbps', '?')} Mbps · "
                f"gw {cur.get('gw_ms', '?')} ms · "
                f"{status['windows']['24h']['metrics']['gw_ms']['stats']['fail_pct']:.1f}% fails 24h")
    else:
        desc = 'no link detected'
    spark_values = status['windows']['24h']['metrics']['gw_ms']['values']
    svg = _sparkline_svg(spark_values)
    return (
        '<div class="netwatch-widget">'
        f'<div class="head"><span class="dot {health}">●</span> <b>réseau</b></div>'
        f'<div class="desc">{desc}</div>'
        f'{svg}'
        '</div>'
        f'<style>{WIDGET_STYLE}</style>'
    )


PAGE_CSS = """\
:root {
  color-scheme: light dark;
  --bg: #fff; --fg: #111; --fg-2: #666; --fg-3: #999;
  --tile-bg: #fff; --tile-border: #e0e0e0; --tile-hover: #fafafa;
  --dot-up: #2a9d4a; --dot-warn: #d4a017; --dot-down: #d63b3b; --dot-unknown: #ccc;
  --section-h: #666;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #131313; --fg: #e8e8e8; --fg-2: #999; --fg-3: #777;
    --tile-bg: #1a1a1a; --tile-border: #2a2a2a; --tile-hover: #1f1f1f;
    --dot-up: #4ade80; --dot-warn: #facc15; --dot-down: #f87171; --dot-unknown: #555;
    --section-h: #aaa;
  }
}
body { font-family: "JetBrains Mono", "SF Mono", Menlo, Consolas, monospace;
       font-size: 12px; line-height: 1.55; background: var(--bg); color: var(--fg);
       max-width: 960px; margin: 24px auto; padding: 0 16px; }
h1 { font-size: 14px; font-weight: 600; margin: 0; display: inline; }
.topbar { display: flex; justify-content: space-between; align-items: baseline;
          flex-wrap: wrap; gap: 12px; margin-bottom: 16px;
          padding-bottom: 8px; border-bottom: 1px solid var(--tile-border); }
.controls { display: flex; gap: 16px; font-size: 11px; color: var(--fg-2); }
.controls .group { display: flex; gap: 4px; align-items: center; }
.controls button { font-family: inherit; font-size: 11px;
                   background: none; border: 0; cursor: pointer;
                   color: var(--fg-2); padding: 2px 4px; }
.controls button.active { color: var(--fg); font-weight: 600;
                          text-decoration: underline; text-underline-offset: 3px; }
.meta { color: var(--fg-3); font-size: 11px; }
.stale .stale-badge { display: inline !important; color: var(--dot-warn); font-weight: 600; }
.section-h { color: var(--section-h); margin: 16px 0 6px; font-size: 11px; font-weight: 600; }
.dot { font-size: 13px; display: inline-block; width: 12px; }
.dot.up   { color: var(--dot-up); }
.dot.warn { color: var(--dot-warn); }
.dot.down { color: var(--dot-down); }
.dot.unknown { color: var(--dot-unknown); }

/* Dense layout */
.layout-dense .row { display: grid;
                     grid-template-columns: 14px 110px 90px 1fr 300px;
                     gap: 8px; align-items: center; padding: 1px 0; }
.layout-dense .row .val { font-weight: 600; }
.layout-dense .row .stats { color: var(--fg-2); font-size: 11px; }

/* Tiles layout */
.layout-tiles .tiles { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }
.layout-tiles .tile { border: 1px solid var(--tile-border); padding: 6px 8px;
                       border-radius: 2px; background: var(--tile-bg); }
.layout-tiles .tile .head { display: flex; gap: 4px; align-items: center; }
.layout-tiles .tile .big { font-weight: 600; font-size: 13px; margin: 2px 0; }
.layout-tiles .tile .stats { color: var(--fg-2); font-size: 10px; }
.layout-tiles .tile.full { grid-column: 1 / -1; }

.sparkline { display: block; height: 18px; color: var(--dot-up); width: 100%; }
.spark { display: flex; gap: 4px; min-width: 0; }
.spark .plot { position: relative; flex: 1; min-width: 0; cursor: crosshair; }
.spark .cursor { position: absolute; top: 0; bottom: 0; width: 1px; display: none;
                 background: var(--fg-3); pointer-events: none; }
.spark .scale { display: flex; flex-direction: column; justify-content: space-between;
                min-width: 4ch; font-size: 9px; line-height: 9px;
                color: var(--fg-3); text-align: right; }
.label[title] { cursor: help; text-decoration: underline dotted var(--fg-3);
                text-underline-offset: 3px; }
.legend { color: var(--fg-3); font-size: 11px; margin: -8px 0 8px; }
.tip { position: fixed; z-index: 10; pointer-events: none; white-space: nowrap;
       background: var(--tile-bg); border: 1px solid var(--tile-border);
       padding: 2px 6px; font-size: 11px; }

html.view-dense .layout-tiles { display: none; }
html.view-tiles .layout-dense { display: none; }

@media (max-width: 640px) {
  body { margin: 12px auto; }
  .controls .view-toggle { display: none !important; }
  .layout-dense { display: none !important; }
  .layout-tiles { display: block !important; }
  .layout-tiles .tiles { grid-template-columns: 1fr; }
}

footer { margin-top: 32px; padding-top: 12px; border-top: 1px solid var(--tile-border);
         color: var(--fg-3); font-size: 10px; text-align: center; }
footer a { color: inherit; }
"""

PAGE_JS = """\
(function() {
  const state = { window: '24h', lastData: null, fails: 0 };

  function $(sel, root) { return (root || document).querySelector(sel); }
  function $$(sel, root) { return Array.from((root || document).querySelectorAll(sel)); }

  function buildPath(values, w, h) {
    const present = values.filter(v => v !== null);
    if (present.length === 0) return '';
    const vmin = Math.min.apply(null, present);
    const vmax = Math.max.apply(null, present);
    const span = (vmax - vmin) || 1;
    const step = w / Math.max(values.length - 1, 1);
    const pts = [];
    values.forEach((v, i) => {
      if (v === null) return;
      const x = (i * step).toFixed(1);
      const y = (h - 1 - ((v - vmin) / span) * (h - 2)).toFixed(1);
      pts.push(x + ',' + y);
    });
    return pts.join(' ');
  }

  // Keep in sync with _fmt / _fmt_duration in Python.
  function fmt(v) { return Math.abs(v) >= 100 ? v.toFixed(0) : v.toFixed(1); }
  function fmtDuration(s) {
    if (s < 60) return Math.round(s) + ' s';
    if (s < 3600) return Math.round(s / 60) + ' min';
    return Math.round(s / 3600) + ' h';
  }

  function updateSparkline(name, metric) {
    const present = metric.values.filter(v => v !== null);
    $$('[data-spark="' + name + '"]').forEach(wrap => {
      const svg = $('svg', wrap);
      const poly = $('polyline', wrap);
      if (!svg || !poly) return;
      const vb = svg.viewBox.baseVal;
      poly.setAttribute('points', buildPath(metric.values, vb.width, vb.height));
      $('[data-max]', wrap).textContent = present.length ? fmt(Math.max.apply(null, present)) : '';
      $('[data-min]', wrap).textContent = present.length ? fmt(Math.min.apply(null, present)) : '';
    });
  }

  const tip = $('[data-tip]');

  function timeLabel(d) {
    const opts = { hour: '2-digit', minute: '2-digit' };
    if (state.window === '1h') opts.second = '2-digit';
    if (state.window === '7d') opts.weekday = 'short';
    return d.toLocaleTimeString([], opts);
  }

  function hideTip(wrap) {
    tip.hidden = true;
    $('.cursor', wrap).style.display = 'none';
  }

  function showTip(wrap, ev) {
    const data = state.lastData;
    const w = data && data.windows[state.window];
    const m = w && w.metrics[wrap.dataset.spark];
    if (!m || !m.values.length || !w.window_seconds) return hideTip(wrap);
    const r = $('.plot', wrap).getBoundingClientRect();
    const n = m.values.length;
    const frac = Math.min(Math.max((ev.clientX - r.left) / r.width, 0), 1);
    const i = Math.round(frac * (n - 1));
    const cursor = $('.cursor', wrap);
    cursor.style.left = (i / Math.max(n - 1, 1) * r.width) + 'px';
    cursor.style.display = 'block';
    // Bucket i covers [start + i*step, start + (i+1)*step), cf. bucketize().
    const step = w.window_seconds * 1000 / n;
    const start = new Date(data.generated_at).getTime() - w.window_seconds * 1000;
    const v = m.values[i];
    tip.textContent = timeLabel(new Date(start + i * step)) + ' – ' +
      timeLabel(new Date(start + (i + 1) * step)) + ' · ' +
      (v === null ? 'pas de données' : 'moy ' + fmt(v) + ' ' + wrap.dataset.unit);
    tip.hidden = false;
    tip.style.left = Math.max(4, Math.min(ev.clientX + 12,
                                          innerWidth - tip.offsetWidth - 4)) + 'px';
    const top = r.top - tip.offsetHeight - 4;
    tip.style.top = (top < 4 ? r.bottom + 4 : top) + 'px';
  }

  $$('[data-spark]').forEach(wrap => {
    wrap.addEventListener('pointermove', ev => showTip(wrap, ev));
    wrap.addEventListener('pointerleave', () => hideTip(wrap));
  });

  function updateCell(name, current, metric) {
    $$('[data-current="' + name + '"]').forEach(el => {
      const v = current[name];
      el.textContent = (v === null || v === undefined) ? '—' : v;
    });
    $$('[data-stats="' + name + '"]').forEach(el => {
      const s = metric.stats;
      if (s.min === null) {
        el.textContent = 'pas de données';
      } else {
        el.textContent = ('min ' + fmt(s.min) + ' · moy ' + fmt(s.avg) +
                          ' · max ' + fmt(s.max) + ' ' + el.dataset.unit +
                          ' · ' + s.fail_pct.toFixed(1) + ' % échecs');
      }
    });
  }

  function render(data) {
    const w = data.windows[state.window];
    if (!w) return;
    for (const [name, m] of Object.entries(w.metrics)) {
      updateCell(name, data.current || {}, m);
      updateSparkline(name, m);
    }
    if (w.window_seconds) {
      $('[data-bucket]').textContent = fmtDuration(w.window_seconds / w.bucket_count);
    }
    $('[data-clock]').textContent = new Date(data.generated_at)
      .toLocaleTimeString();
    $('[data-samples]').textContent = (data.samples_seen || 0)
      .toLocaleString();
  }

  async function tick() {
    try {
      const r = await fetch('/status.json', { cache: 'no-store' });
      if (!r.ok) throw new Error(r.status);
      state.lastData = await r.json();
      state.fails = 0;
      document.body.classList.remove('stale');
      render(state.lastData);
    } catch (e) {
      state.fails += 1;
      if (state.fails >= 3) document.body.classList.add('stale');
    }
  }

  $$('[data-window-btn]').forEach(b => {
    b.addEventListener('click', () => {
      state.window = b.dataset.windowBtn;
      $$('[data-window-btn]').forEach(x =>
        x.classList.toggle('active', x === b));
      if (state.lastData) render(state.lastData);
    });
  });

  $('[data-view-toggle]').addEventListener('click', () => {
    const tiles = document.documentElement.classList.toggle('view-tiles');
    document.documentElement.classList.toggle('view-dense', !tiles);
    try { localStorage.netwatchView = tiles ? 'tiles' : 'dense'; } catch (e) {}
  });

  try {
    if (localStorage.netwatchView === 'tiles') {
      document.documentElement.classList.remove('view-dense');
      document.documentElement.classList.add('view-tiles');
    }
  } catch (e) {}

  setInterval(tick, 30000);
  tick();
})();
"""


def _escape(s):
    if s is None:
        return ''
    return _html.escape(str(s), quote=True)


def _fmt(v):
    """Compact number: one decimal below 100, integer above."""
    return f"{v:.0f}" if abs(v) >= 100 else f"{v:.1f}"


def _fmt_duration(seconds):
    if seconds < 60:
        return f"{seconds:.0f} s"
    if seconds < 3600:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.0f} h"


def _stats_text(metric, unit):
    s = metric.get('stats', {})
    if s.get('min') is None:
        return 'pas de données'
    return (f"min {_fmt(s['min'])} · moy {_fmt(s['avg'])} · max {_fmt(s['max'])} "
            f"{unit} · {s['fail_pct']:.1f} % échecs")


def _spark_block(name, metric, unit):
    """Sparkline + its min/max scale; hover target for the JS tooltip."""
    present = [v for v in metric['values'] if v is not None]
    vmax = _fmt(max(present)) if present else ''
    vmin = _fmt(min(present)) if present else ''
    spark = _sparkline_svg(metric['values'], width=200, height=14)
    return (
        f'<div class="spark" data-spark="{name}" data-unit="{unit}">'
        f'<span class="plot">{spark}<i class="cursor"></i></span>'
        f'<span class="scale"><span data-max>{vmax}</span>'
        f'<span data-min>{vmin}</span></span>'
        f'</div>'
    )


def _label(name):
    label, _, help_text = METRIC_INFO[name]
    return f'<span class="label" title="{_escape(help_text)}">{_escape(label)}</span>'


def _row_dense(name, current_text, metric):
    """Render one row of the dense layout."""
    unit = METRIC_INFO[name][1]
    return (
        f'<div class="row">'
        f'<span class="dot up">●</span>'
        f'{_label(name)}'
        f'<span class="val" data-current="{name}">{_escape(current_text)}</span>'
        f'{_spark_block(name, metric, unit)}'
        f'<span class="stats" data-stats="{name}" data-unit="{unit}">'
        f'{_escape(_stats_text(metric, unit))}</span>'
        f'</div>'
    )


def _tile(name, current_text, metric):
    """Render one tile of the tiles layout."""
    unit = METRIC_INFO[name][1]
    return (
        f'<div class="tile">'
        f'<div class="head"><span class="dot up">●</span> {_label(name)}</div>'
        f'<div class="big" data-current="{name}">{_escape(current_text)}</div>'
        f'{_spark_block(name, metric, unit)}'
        f'<div class="stats" data-stats="{name}" data-unit="{unit}">'
        f'{_escape(_stats_text(metric, unit))}</div>'
        f'</div>'
    )


def render_index(status):
    """Render the full dashboard page (both layouts in the DOM)."""
    cur = status.get('current') or {}
    link = status.get('link_type', 'unknown')
    samples = status.get('samples_seen', 0)
    win = status.get('windows', {}).get('24h', {})
    metrics = win.get('metrics', {})

    rows_dense = []
    tiles = []

    if link == 'wifi' and 'sig' in metrics:
        ssid_display = _escape(cur.get('ssid', ''))
        rows_dense.append(
            f'<div class="section-h">## link · wifi · {ssid_display}</div>')
        tiles.append(
            f'<div class="section-h">## link · wifi · {ssid_display}</div>'
            f'<div class="tiles">')
        sig_text = f"{cur.get('sig_dbm', '—')} dBm"
        rows_dense.append(_row_dense('sig', sig_text, metrics['sig']))
        tiles.append(_tile('sig', sig_text, metrics['sig']))
        tiles.append('</div>')

    rows_dense.append('<div class="section-h">## ip</div>')
    tiles.append('<div class="section-h">## ip</div><div class="tiles">')
    for name in ['gw_ms', 'inet_ms', 'dns_ms', 'ts_peer_ms']:
        v = cur.get(name)
        cur_text = f"{v} {METRIC_INFO[name][1]}" if v is not None else '—'
        if name in metrics:
            rows_dense.append(_row_dense(name, cur_text, metrics[name]))
            tiles.append(_tile(name, cur_text, metrics[name]))
    tiles.append('</div>')

    rows_dense.append('<div class="section-h">## tailscale</div>')
    tiles.append('<div class="section-h">## tailscale</div><div class="tiles">')
    ts_text = cur.get('ts', '—')
    ts_pct = win.get('ts_uptime_pct', 0)
    rows_dense.append(
        f'<div class="row">'
        f'<span class="dot up">●</span>'
        f'<span>daemon</span>'
        f'<span class="val" data-current="ts">{_escape(ts_text)}</span>'
        f'<span></span>'
        f'<span class="stats">UP {ts_pct:.1f}%</span>'
        f'</div>'
    )
    tiles.append(
        f'<div class="tile full">'
        f'<div class="head"><span class="dot up">●</span> '
        f'<b>daemon {_escape(ts_text)}</b> '
        f'<span class="stats">UP {ts_pct:.1f}% sur 24h</span>'
        f'</div></div>'
    )
    tiles.append('</div>')

    head_html = f"""<header class="topbar">
  <div>
    <h1># net-watchdog</h1>
    <span class="stale-badge" style="display:none">· ⚠ stale</span>
  </div>
  <div class="controls">
    <div class="group">
      <span>fenêtre:</span>
      <button data-window-btn="1h">1h</button>
      <button data-window-btn="6h">6h</button>
      <button data-window-btn="24h" class="active">24h</button>
      <button data-window-btn="7d">7d</button>
    </div>
    <div class="group view-toggle">
      <span>vue:</span>
      <button data-view-toggle>dense / tuiles</button>
    </div>
    <div class="meta">
      <span data-clock>—</span> · <span data-samples>{samples:,}</span> samples
    </div>
  </div>
</header>
"""

    bucket_s = win.get('window_seconds', 86400) / max(win.get('bucket_count', 1), 1)
    legend_html = (
        '<p class="legend">Courbes : moyenne par tranche de '
        f'<span data-bucket>{_fmt_duration(bucket_s)}</span> sur la fenêtre choisie. '
        'Chaque courbe a sa propre échelle (max en haut, min en bas, à droite). '
        'Survole une courbe pour le détail, un nom pour savoir ce qui est mesuré.</p>'
    )

    body_dense = '<div class="layout-dense">' + ''.join(rows_dense) + '</div>'
    body_tiles = '<div class="layout-tiles">' + ''.join(tiles) + '</div>'

    return f"""<!doctype html>
<html lang="fr" class="view-dense">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>net-watchdog — {_escape(link)}</title>
<style>{PAGE_CSS}</style>
</head>
<body>
{head_html}
{legend_html}
{body_dense}
{body_tiles}
<div class="tip" data-tip hidden></div>
<footer>
  net-watchdog · <a href="https://github.com/rm-info/net-watchdog">github</a>
</footer>
<script>{PAGE_JS}</script>
</body>
</html>
"""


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
            'window_seconds': int(window.total_seconds()),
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


def write_atomic(path, content):
    """Write content to path atomically: write to .tmp then os.replace."""
    path = Path(path)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(content)
    os.replace(tmp, path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true',
                        help='render to stdout, do not write files')
    parser.add_argument('--check', action='store_true',
                        help='verify log readable + output writable, exit 0/1')
    parser.add_argument('--log', type=Path, default=None,
                        help='override NETWATCH_LOGDIR/watchdog.log')
    parser.add_argument('--output-dir', type=Path, default=None,
                        help='override NETWATCH_OUTPUT_DIR')
    parser.add_argument('--reveal-ssid', action='store_true',
                        help='do not mask SSID in status.json')
    args = parser.parse_args(argv)

    log_path = args.log or (
        Path(os.environ.get('NETWATCH_LOGDIR',
                            Path.home() / '.local/share/net-watchdog/logs'))
        / 'watchdog.log'
    )
    output_dir = args.output_dir or Path(
        os.environ.get('NETWATCH_OUTPUT_DIR', '/srv/static-apps/_netwatch')
    )
    reveal = args.reveal_ssid or os.environ.get('NETWATCH_REVEAL_SSID') == '1'

    if args.check:
        problems = []
        if not log_path.exists() and log_path.parent.exists():
            problems.append(f'log file missing: {log_path} (parent OK)')
        elif not log_path.parent.exists():
            problems.append(f'logdir missing: {log_path.parent}')
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
            test = output_dir / '.netwatch-check-tmp'
            test.write_text('check')
            test.unlink()
        except OSError as e:
            problems.append(f'output dir not writable: {output_dir} ({e})')
        if problems:
            for p in problems:
                print(f'CHECK FAIL: {p}', file=sys.stderr)
            return 1
        print(f'CHECK OK: log={log_path} output={output_dir}', file=sys.stderr)
        return 0

    samples = collect_samples(log_path, window=timedelta(days=7))
    link_type = detect_link_type(samples)
    status = compute_status(samples, link_type=link_type, reveal_ssid=reveal)

    if args.dry_run:
        print(json.dumps(status, indent=2, default=str))
        print('---')
        print(render_widget(status))
        print('---')
        print(render_index(status))
        return 0

    output_dir.mkdir(parents=True, exist_ok=True)
    write_atomic(output_dir / 'status.json',
                 json.dumps(status, default=str))
    write_atomic(output_dir / 'widget.html', render_widget(status))
    write_atomic(output_dir / 'index.html', render_index(status))

    print(f'netwatch build OK · samples={status["samples_seen"]} · '
          f'link={status["link_type"]} · output={output_dir}', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
