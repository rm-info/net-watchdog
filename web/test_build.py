"""Unit tests for the net-watchdog web build script.

Run from ~/net-watchdog/:
    python3 -m unittest web.test_build -v
"""
import json
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path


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


if __name__ == '__main__':
    unittest.main()
