"""Unit tests for the net-watchdog web build script.

Run from ~/net-watchdog/:
    python3 -m unittest web.test_build -v
"""
import importlib.util
import json
import re
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Load helpers from net-watchdog-dash.py (file has a hyphen, can't `import` directly)
_DASH_PATH = Path(__file__).parent.parent / 'net-watchdog-dash.py'
spec = importlib.util.spec_from_file_location('_dash', _DASH_PATH)
_dash = importlib.util.module_from_spec(spec)
sys.modules['_dash'] = _dash
spec.loader.exec_module(_dash)
parse_line = _dash.parse_line
num = _dash.num
bucketize = _dash.bucketize
level_for = _dash.level_for
bootstrap_from_rotated = _dash.bootstrap_from_rotated


def make_log(now=None, hours=1, link_type='wifi', interval_s=5,
             fails=None, roams=None, ssid='TestNet'):
    """Generate a deterministic watchdog log string.

    Args:
        now: anchor datetime (tz-aware). Defaults to fixed 2026-05-16T14:00:00+0200.
        hours: how many hours BEFORE `now` to fill with samples.
        link_type: 'wifi' or 'eth'.
        interval_s: sample interval (mimics the watcher's INTERVAL).
        fails: list of (start_dt, end_dt, field) — samples in that range get FAIL on that field.
        roams: list of (at_dt, new_bssid) — wifi only, BSSID changes from default at this time.

    Returns:
        Multi-line string of logfmt-formatted samples, oldest first.
    """
    if now is None:
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
    fails = fails or []
    roams = roams or []
    default_bssid = '02:00:00:00:00:00'
    lines = []
    t = now - timedelta(hours=hours)
    end = now
    while t <= end:
        if link_type == 'wifi':
            bssid = default_bssid
            for at, new in sorted(roams):
                if t >= at:
                    bssid = new
            sample = (
                f"iface=wlp2s0 link_type=wifi ssid={ssid} bssid={bssid} "
                f"sig=-40 rate=866.7 gw=192.168.1.1 gw_ms=2.4 "
                f"inet_ms=10.5 dns_ms=8 ts=UP ts_peer_ms=50"
            )
        else:
            sample = (
                f"iface=enp0s25 link_type=eth link=up speed=1000 "
                f"gw=192.168.1.1 gw_ms=1.2 inet_ms=8.5 dns_ms=3 "
                f"ts=UP ts_peer_ms=42"
            )
        for start, stop, field in fails:
            if start <= t <= stop:
                sample = _replace_field(sample, field, 'TIMEOUT')
        lines.append(f"{t.isoformat()} {sample}")
        t += timedelta(seconds=interval_s)
    return '\n'.join(lines) + '\n'


def _replace_field(line, field, new_value):
    """Replace `field=...` with `field=new_value` in a logfmt line."""
    return re.sub(rf'\b{field}=\S+', f'{field}={new_value}', line)


class TestMakeLogFixture(unittest.TestCase):
    """Sanity check the fixture helper itself."""

    def test_wifi_log_has_expected_fields(self):
        log = make_log(hours=1, link_type='wifi')
        first_line = log.splitlines()[0]
        self.assertIn('link_type=wifi', first_line)
        self.assertIn('ssid=TestNet', first_line)
        self.assertIn('sig=-40', first_line)

    def test_eth_log_has_no_wifi_fields(self):
        log = make_log(hours=1, link_type='eth')
        first_line = log.splitlines()[0]
        self.assertIn('link_type=eth', first_line)
        self.assertNotIn('ssid=', first_line)
        self.assertNotIn('bssid=', first_line)

    def test_sample_count_matches_duration(self):
        log = make_log(hours=1, interval_s=5)
        # 1h / 5s = 720 samples
        self.assertEqual(len(log.splitlines()), 720 + 1)  # +1 because endpoint inclusive

    def test_fails_replace_field(self):
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        log = make_log(now=now, hours=1, fails=[
            (now - timedelta(minutes=5), now - timedelta(minutes=4), 'inet_ms')
        ])
        self.assertIn('inet_ms=TIMEOUT', log)


class TestParseLine(unittest.TestCase):
    def test_valid_wifi_line(self):
        line = ("2026-05-16T14:00:00+0200 iface=wlp2s0 link_type=wifi "
                "ssid=Test bssid=02:00:00:00:00:00 sig=-40 rate=866.7 "
                "gw=192.168.1.1 gw_ms=2.4 inet_ms=10.5 dns_ms=8 ts=UP ts_peer_ms=50")
        result = parse_line(line)
        self.assertEqual(result['iface'], 'wlp2s0')
        self.assertEqual(result['link_type'], 'wifi')
        self.assertEqual(result['ssid'], 'Test')
        self.assertEqual(result['sig'], '-40')
        self.assertEqual(result['gw_ms'], '2.4')
        self.assertEqual(result['time'].year, 2026)

    def test_empty_line_returns_none(self):
        self.assertIsNone(parse_line(''))
        self.assertIsNone(parse_line('\n'))

    def test_malformed_timestamp_returns_none(self):
        self.assertIsNone(parse_line('not-a-timestamp some=key'))

    def test_no_space_returns_none(self):
        self.assertIsNone(parse_line('2026-05-16T14:00:00+0200'))

    def test_fail_marker_preserved(self):
        line = "2026-05-16T14:00:00+0200 iface=wlp2s0 inet_ms=TIMEOUT"
        result = parse_line(line)
        self.assertEqual(result['inet_ms'], 'TIMEOUT')

    def test_quoted_ssid_with_space(self):
        # net-watchdog.sh uses %q which escapes spaces as backslash-space.
        # parse_line replaces "\\ " with "\x01" then back to " " after split.
        line = ("2026-05-16T14:00:00+0200 iface=wlp2s0 link_type=wifi "
                "ssid=My\\ Network bssid=02:00:00:00:00:00")
        result = parse_line(line)
        self.assertEqual(result['ssid'], 'My Network')


class TestNum(unittest.TestCase):
    def test_valid_float(self):
        self.assertEqual(num('2.4'), 2.4)
        self.assertEqual(num('100'), 100.0)
        self.assertEqual(num('-40'), -40.0)

    def test_fail_markers_return_none(self):
        for marker in ['TIMEOUT', 'FAIL', 'NA', 'NO_ROUTE', 'UNREACHABLE', 'DOWN', '-']:
            self.assertIsNone(num(marker), f"marker={marker}")

    def test_none_returns_none(self):
        self.assertIsNone(num(None))

    def test_garbage_returns_none(self):
        self.assertIsNone(num('not-a-number'))
        self.assertIsNone(num(''))


if __name__ == '__main__':
    unittest.main()
