# net-watchdog · web component

Static-generation web dashboard + integrable widget + JSON API for net-watchdog.

Three artifacts are produced from the watchdog log, refreshed by a systemd timer (default 30s):

- **`index.html`** — full dashboard page with `dense` and `tiles` layouts (CSS-toggled), window switcher (1h / 6h / 24h / 7d), JS polling for live updates without reload, light + dark themes via `prefers-color-scheme`.
- **`widget.html`** — self-contained HTML fragment (~3 KB) for embedding in any host page. CSS variables inherit from host with fallbacks; classes are namespaced to `.netwatch-widget` to avoid collision.
- **`status.json`** — the canonical API. Consumed by the page's JS poll and by external integrators (Home Assistant, your own portal, etc.).

## Quick start

```bash
# One-shot run, writes to ./out (creates if missing)
mkdir -p ./out
python3 web/build.py --log /path/to/watchdog.log --output-dir ./out

# Health check (verifies log readable + output writable)
python3 web/build.py --check --log /path/to/watchdog.log --output-dir ./out

# Dry run (writes nothing, prints status JSON + both HTML to stdout)
python3 web/build.py --dry-run --log /path/to/watchdog.log --output-dir ./out
```

## Configuration

CLI flags override env vars override defaults.

| Variable | Default | Notes |
|---|---|---|
| `NETWATCH_LOGDIR` | `~/.local/share/net-watchdog/logs` | directory containing `watchdog.log` + rotated `.gz` files |
| `NETWATCH_OUTPUT_DIR` | `/srv/static-apps/_netwatch` | where to write the 3 artifacts |
| `NETWATCH_REVEAL_SSID` | unset | set to `1` to include the real SSID in `status.json`. Default masks it to `<masked>`. |

CLI flags: `--log <path>`, `--output-dir <path>`, `--reveal-ssid`, `--dry-run`, `--check`.

## Deployment via systemd

The component ships with system systemd units (root-owned writes to `/srv/`).

**Default install path:** `/opt/net-watchdog/` (the unit hardcodes this for the public-repo default). If the repo lives elsewhere on your system, override `ExecStart` via a drop-in:

```bash
sudo mkdir -p /etc/systemd/system/net-watchdog-web.service.d
sudo tee /etc/systemd/system/net-watchdog-web.service.d/local.conf <<EOF
[Service]
ExecStart=
ExecStart=/path/to/your/clone/web/build.py
EOF
```

**Install the units:**

```bash
sudo ln -sf $PWD/systemd/system/net-watchdog-web.service /etc/systemd/system/
sudo ln -sf $PWD/systemd/system/net-watchdog-web.timer /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable --now net-watchdog-web.timer

# Manual rebuild (oneshot, returns in ~100ms)
sudo systemctl start net-watchdog-web.service

# Logs
journalctl -u net-watchdog-web -f
```

## Tests

```bash
# Run from the repo root (one level up from web/)
python3 -m unittest web.test_build -v
```

The suite has 50+ tests covering log parsing, bucketization, level thresholds, rotated-archive bootstrap, JSON shape (snapshot test), PII masking, no-data graceful path, widget + page rendering, HTML escaping, CLI behavior, and atomic write.

If the snapshot test fails because the JSON schema legitimately changed (not a regression), regenerate `web/tests/status_24h_wifi.expected.json` by hand using the snippet in the test docstring.

## `status.json` schema

Top level:
- `version` (int) — schema version, currently `1`
- `generated_at` (ISO 8601 string)
- `samples_seen` (int) — total samples read from log + rotated archives
- `link_type` (`"wifi"` / `"eth"` / `"unknown"`)
- `current` (object or null) — most recent sample snapshot; `null` if no data
- `windows` — 4 keys (`1h`, `6h`, `24h`, `7d`), each with the same shape

Per window:
- `samples_count`, `bucket_count` (int)
- `window_seconds` (int): window duration; bucket `i` covers `[generated_at - window_seconds + i*step, +step)` with `step = window_seconds / bucket_count`
- `ts_uptime_pct` (float, 0-100)
- `roams` (wifi only): list of `[iso_time, prev_bssid_short, new_bssid_short]`
- `metrics`: dict with one entry per metric (`gw_ms`, `inet_ms`, `dns_ms`, `ts_peer_ms`, optionally `sig` for wifi)
  - `values`: list of bucket means (length = bucket_count, `null` for empty buckets)
  - `levels`: list of `0`/`1`/`2`/`null` (ok/warn/bad)
  - `stats`: `{min, avg, max, fail_pct}` over the whole window

PII masking by default:
- `current.ssid` → `"<masked>"` unless `NETWATCH_REVEAL_SSID=1`
- `current.bssid_last4` → only the last 9 chars (`":28:BB:62"`)
- `roams` BSSIDs → also truncated

## Integrating the widget

The widget is a self-contained HTML fragment (~3 KB). Two integration patterns:

### Same-host server-side inline (recommended for portals)

Read the file from disk and inline into your own template:

```python
from pathlib import Path
widget_html = Path('/srv/static-apps/_netwatch/widget.html').read_text()
# inject widget_html into your template via your own renderer
```

### Cross-origin via iframe

Embed the URL directly — native browser isolation, no CSS leakage either way:

```html
<iframe src="https://netwatch.lab.rm-info.fr/widget.html"
        style="width: 100%; height: 80px; border: 0;"
        loading="lazy"></iframe>
```

The widget uses CSS variables (`--tile-bg`, `--fg`, `--dot-up`, etc.) with sensible fallbacks; same-origin server-side embedding inherits theming from the host page automatically.

## Architecture

```
net-watchdog.sh               (watcher, écrit le log)
       ↓
~/.local/share/net-watchdog/logs/watchdog.log + *.gz
       ↑
web/build.py                  (oneshot, lancé par systemd timer)
       ↓ (écrit atomiquement)
/srv/static-apps/_netwatch/{index.html, widget.html, status.json}
       ↑
       Caddy file_server → netwatch.example.com
                                ↓
                          browser polls /status.json toutes 30s
                          → render() update DOM (sparklines + valeurs)
```

The watcher (`net-watchdog.sh`) and the dashboard TUI (`net-watchdog-dash.py`) live one level up — see the root [README](../README.md). The web component reuses helpers (`parse_line`, `bucketize`, `level_for`, `bootstrap_from_rotated`) from `net_watchdog_lib.py` shared with the TUI.
