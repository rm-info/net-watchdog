"""Unit tests for the net-watchdog web build script.

Run from ~/net-watchdog/:
    python3 -m unittest web.test_build -v
"""
import gzip
import json
import re
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Make the repo root (one level up from web/) importable
sys.path.insert(0, str(Path(__file__).parent.parent))

from net_watchdog_lib import (
    parse_line, num, bucketize, level_for, bootstrap_from_rotated,
)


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


class TestBucketize(unittest.TestCase):
    def _samples_at(self, now, n, interval_s=60, field='gw_ms', value='5.0'):
        """Build n samples ending at `now`, spaced `interval_s` apart."""
        samples = []
        t = now - timedelta(seconds=interval_s * (n - 1))
        for i in range(n):
            samples.append({'time': t + timedelta(seconds=interval_s * i),
                            field: value})
        return samples

    def test_empty_samples_produces_empty_buckets(self):
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        result = bucketize([], 'gw_ms', n_buckets=10,
                           now=now, window=timedelta(hours=1))
        self.assertEqual(len(result), 10)
        for avg, fail_ratio, count in result:
            self.assertIsNone(avg)
            self.assertEqual(fail_ratio, 0.0)
            self.assertEqual(count, 0)

    def test_uniform_samples_produce_uniform_buckets(self):
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        samples = self._samples_at(now, 60, interval_s=60, value='10.0')
        result = bucketize(samples, 'gw_ms', n_buckets=6,
                           now=now, window=timedelta(hours=1))
        self.assertEqual(len(result), 6)
        for avg, fail_ratio, count in result:
            self.assertEqual(avg, 10.0)
            self.assertEqual(fail_ratio, 0.0)

    def test_failures_counted_in_fail_ratio(self):
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        samples = [
            {'time': now - timedelta(seconds=60), 'gw_ms': '10.0'},
            {'time': now - timedelta(seconds=30), 'gw_ms': 'TIMEOUT'},
        ]
        result = bucketize(samples, 'gw_ms', n_buckets=1,
                           now=now, window=timedelta(minutes=2))
        avg, fail_ratio, count = result[0]
        self.assertEqual(count, 2)
        self.assertEqual(fail_ratio, 0.5)
        self.assertEqual(avg, 10.0)  # avg over successes only

    def test_samples_outside_window_ignored(self):
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        samples = [
            {'time': now - timedelta(hours=2), 'gw_ms': '999'},  # outside 1h window
            {'time': now - timedelta(minutes=30), 'gw_ms': '5.0'},
        ]
        result = bucketize(samples, 'gw_ms', n_buckets=4,
                           now=now, window=timedelta(hours=1))
        all_count = sum(c for _, _, c in result)
        self.assertEqual(all_count, 1)


class TestLevelFor(unittest.TestCase):
    def test_zero_fails_below_warn_is_ok(self):
        self.assertEqual(level_for(5.0, 0.0, warn=10, bad=50), 0)

    def test_at_warn_threshold_is_warn(self):
        self.assertEqual(level_for(10.0, 0.0, warn=10, bad=50), 1)

    def test_at_bad_threshold_is_bad(self):
        self.assertEqual(level_for(50.0, 0.0, warn=10, bad=50), 2)

    def test_any_fail_bumps_to_warn(self):
        self.assertEqual(level_for(1.0, 0.01, warn=10, bad=50), 1)

    def test_half_fails_bumps_to_bad(self):
        self.assertEqual(level_for(1.0, 0.5, warn=10, bad=50), 2)

    def test_higher_is_better_inverts(self):
        # wifi signal: -36 dBm is GOOD, -75 is BAD
        self.assertEqual(level_for(-36, 0.0, warn=-65, bad=-75,
                                   higher_is_worse=False), 0)
        self.assertEqual(level_for(-65, 0.0, warn=-65, bad=-75,
                                   higher_is_worse=False), 1)
        self.assertEqual(level_for(-75, 0.0, warn=-65, bad=-75,
                                   higher_is_worse=False), 2)

    def test_no_value_with_no_fails_is_bad(self):
        self.assertEqual(level_for(None, 0.0, warn=10, bad=50), 2)


class TestBootstrapFromRotated(unittest.TestCase):
    def test_no_logdir_returns_empty(self):
        from collections import deque
        samples = deque()
        # nonexistent path
        bootstrap_from_rotated(Path('/nonexistent/path/watchdog.log'),
                                window=timedelta(hours=24),
                                samples=samples)
        self.assertEqual(len(samples), 0)

    def test_empty_logdir_returns_empty(self):
        from collections import deque
        with tempfile.TemporaryDirectory() as tmp:
            samples = deque()
            bootstrap_from_rotated(Path(tmp) / 'watchdog.log',
                                    window=timedelta(hours=24),
                                    samples=samples)
            self.assertEqual(len(samples), 0)

    def test_reads_rotated_gz_within_window(self):
        from collections import deque
        now = datetime.now().astimezone()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Yesterday's rotation: still inside 24h+ window
            yesterday = (now - timedelta(days=1)).date()
            log_content = make_log(now=now - timedelta(hours=12), hours=1)
            gz_path = tmp_path / f'watchdog.log.{yesterday.isoformat()}.gz'
            with gzip.open(gz_path, 'wt', encoding='utf-8') as f:
                f.write(log_content)
            samples = deque()
            bootstrap_from_rotated(tmp_path / 'watchdog.log',
                                    window=timedelta(hours=48),
                                    samples=samples)
            # 1 hour of samples at 5s intervals = 720; tolerate boundary +/-1
            self.assertGreater(len(samples), 700)

    def test_skips_gz_older_than_window(self):
        from collections import deque
        now = datetime.now().astimezone()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # 10 days ago: outside any reasonable retention window
            ancient = (now - timedelta(days=10)).date()
            log_content = make_log(
                now=now - timedelta(days=10, hours=12), hours=1
            )
            gz_path = tmp_path / f'watchdog.log.{ancient.isoformat()}.gz'
            with gzip.open(gz_path, 'wt', encoding='utf-8') as f:
                f.write(log_content)
            samples = deque()
            bootstrap_from_rotated(tmp_path / 'watchdog.log',
                                    window=timedelta(hours=24),
                                    samples=samples)
            self.assertEqual(len(samples), 0)


class TestComputeStatus(unittest.TestCase):
    """End-to-end test of compute_status() against a snapshot file."""

    def test_24h_wifi_log_matches_snapshot(self):
        from web.build import compute_status, collect_samples

        # Fixed "now" for determinism
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))

        # 24h of wifi samples, one TIMEOUT cluster, one roam mid-window
        samples_str = make_log(
            now=now,
            hours=24,
            link_type='wifi',
            fails=[(now - timedelta(hours=2),
                    now - timedelta(hours=2, minutes=-1),
                    'inet_ms')],
            roams=[(now - timedelta(hours=10),
                    '02:00:00:11:22:33')],
        )

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / 'watchdog.log'
            log_path.write_text(samples_str)
            samples = collect_samples(log_path, window=timedelta(days=7), now=now)
            status = compute_status(samples, link_type='wifi', now=now)

        snapshot_path = (Path(__file__).parent / 'tests'
                         / 'status_24h_wifi.expected.json')
        if not snapshot_path.exists():
            self.skipTest("Snapshot missing, generate via Step 3 of Task 8")
        expected = json.loads(snapshot_path.read_text())
        # Compare ignoring `generated_at` (changes per run)
        actual = dict(status)
        actual.pop('generated_at', None)
        expected.pop('generated_at', None)
        self.assertEqual(actual, expected)


class TestMasking(unittest.TestCase):
    def _build_status(self, reveal=False):
        from web.build import compute_status, collect_samples
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        log = make_log(now=now, hours=1, link_type='wifi', ssid='SecretWifi')
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'watchdog.log'
            p.write_text(log)
            samples = collect_samples(p, window=timedelta(days=7), now=now)
            return compute_status(samples, link_type='wifi', now=now,
                                  reveal_ssid=reveal)

    def test_ssid_masked_by_default(self):
        status = self._build_status(reveal=False)
        self.assertEqual(status['current']['ssid'], '<masked>')

    def test_ssid_revealed_when_explicitly_asked(self):
        status = self._build_status(reveal=True)
        self.assertEqual(status['current']['ssid'], 'SecretWifi')

    def test_bssid_truncated_to_last9(self):
        status = self._build_status(reveal=False)
        # bssid was '02:00:00:00:00:00' → last 9 chars = ':00:00:00'
        self.assertEqual(status['current']['bssid_last4'], ':00:00:00')

    def test_roams_have_truncated_bssids(self):
        from web.build import compute_status, collect_samples
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        log = make_log(
            now=now, hours=1, link_type='wifi',
            roams=[(now - timedelta(minutes=30), '02:AA:BB:CC:DD:EE')],
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'watchdog.log'
            p.write_text(log)
            samples = collect_samples(p, window=timedelta(days=7), now=now)
            status = compute_status(samples, link_type='wifi', now=now)
        roams = status['windows']['1h']['roams']
        self.assertEqual(len(roams), 1)
        # Each roam = [iso_time, prev_short, new_short]
        for entry in roams:
            self.assertLessEqual(len(entry[1]), 9)
            self.assertLessEqual(len(entry[2]), 9)


class TestNoData(unittest.TestCase):
    def test_empty_log_produces_zero_samples(self):
        from web.build import compute_status, collect_samples
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'watchdog.log'
            p.write_text('')
            samples = collect_samples(p, window=timedelta(days=7), now=now)
            status = compute_status(samples, link_type='unknown', now=now)
        self.assertEqual(status['samples_seen'], 0)
        self.assertIsNone(status['current'])
        # All windows present but empty
        for label in ('1h', '6h', '24h', '7d'):
            self.assertEqual(status['windows'][label]['samples_count'], 0)
            # all bucket values None
            for m in status['windows'][label]['metrics'].values():
                self.assertTrue(all(v is None for v in m['values']))

    def test_missing_log_file_produces_zero_samples(self):
        from web.build import collect_samples, compute_status
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        samples = collect_samples(Path('/nonexistent/dir/watchdog.log'),
                                   window=timedelta(days=7), now=now)
        status = compute_status(samples, link_type='unknown', now=now)
        self.assertEqual(status['samples_seen'], 0)


class TestRenderWidget(unittest.TestCase):
    def _build(self):
        from web.build import compute_status, collect_samples
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        log = make_log(now=now, hours=24, link_type='wifi')
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'watchdog.log'
            p.write_text(log)
            samples = collect_samples(p, window=timedelta(days=7), now=now)
            return compute_status(samples, link_type='wifi', now=now)

    def test_widget_contains_root_class(self):
        from web.build import render_widget
        html = render_widget(self._build())
        self.assertIn('class="netwatch-widget"', html)

    def test_widget_contains_status_dot(self):
        from web.build import render_widget
        html = render_widget(self._build())
        self.assertIn('class="dot', html)  # dot up/warn/down

    def test_widget_contains_sparkline_svg(self):
        from web.build import render_widget
        html = render_widget(self._build())
        self.assertIn('<svg', html)
        self.assertIn('<polyline', html)

    def test_widget_inlines_styles(self):
        from web.build import render_widget
        html = render_widget(self._build())
        self.assertIn('<style>', html)
        self.assertIn('var(--tile-border', html)
        self.assertIn('var(--fg', html)

    def test_widget_no_data_renders_placeholder(self):
        from web.build import render_widget
        empty_status = {
            'version': 1, 'generated_at': '2026-05-16T14:00:00+0200',
            'samples_seen': 0, 'link_type': 'unknown', 'current': None,
            'windows': {},
        }
        html = render_widget(empty_status)
        self.assertIn('no data', html.lower())


class TestRenderIndex(unittest.TestCase):
    def _status(self):
        from web.build import compute_status, collect_samples
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        log = make_log(now=now, hours=24, link_type='wifi')
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'watchdog.log'
            p.write_text(log)
            samples = collect_samples(p, window=timedelta(days=7), now=now)
            return compute_status(samples, link_type='wifi', now=now)

    def test_html_has_doctype_and_lang(self):
        from web.build import render_index
        html = render_index(self._status())
        self.assertTrue(html.startswith('<!doctype html>') or
                        html.startswith('<!DOCTYPE html>'))
        self.assertIn('<html', html)
        self.assertIn('lang=', html)

    def test_html_contains_both_layouts(self):
        from web.build import render_index
        html = render_index(self._status())
        self.assertIn('class="layout-dense"', html)
        self.assertIn('class="layout-tiles"', html)

    def test_html_has_window_switcher(self):
        from web.build import render_index
        html = render_index(self._status())
        for label in ('1h', '6h', '24h', '7d'):
            self.assertIn(f'data-window-btn="{label}"', html)

    def test_html_has_view_toggle(self):
        from web.build import render_index
        html = render_index(self._status())
        self.assertIn('data-view-toggle', html)

    def test_html_has_polling_js(self):
        from web.build import render_index
        html = render_index(self._status())
        self.assertIn("fetch('/status.json'", html)
        self.assertIn('setInterval(', html)

    def test_html_has_prefers_color_scheme_dark(self):
        from web.build import render_index
        html = render_index(self._status())
        self.assertIn('prefers-color-scheme: dark', html)

    def test_html_has_mobile_media_query(self):
        from web.build import render_index
        html = render_index(self._status())
        self.assertIn('max-width: 640px', html)

    def test_html_escapes_user_strings(self):
        from web.build import compute_status, collect_samples, render_index
        now = datetime(2026, 5, 16, 14, 0, 0,
                       tzinfo=timezone(timedelta(hours=2)))
        log = make_log(now=now, hours=1, link_type='wifi',
                       ssid='<script>alert(1)</script>')
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'watchdog.log'
            p.write_text(log)
            samples = collect_samples(p, window=timedelta(days=7), now=now)
            status = compute_status(samples, link_type='wifi', now=now,
                                    reveal_ssid=True)
        html = render_index(status)
        self.assertNotIn('<script>alert(1)</script>', html)
        self.assertIn('&lt;script&gt;', html)


class TestMain(unittest.TestCase):
    def test_main_dry_run_writes_nothing(self):
        from web.build import main
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / 'watchdog.log').write_text('')
            (tmp_path / 'output').mkdir()
            rc = main([
                '--dry-run',
                '--log', str(tmp_path / 'watchdog.log'),
                '--output-dir', str(tmp_path / 'output'),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(list((tmp_path / 'output').iterdir()), [])

    def test_main_default_writes_three_files(self):
        from web.build import main
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            now = datetime(2026, 5, 16, 14, 0, 0,
                           tzinfo=timezone(timedelta(hours=2)))
            (tmp_path / 'watchdog.log').write_text(
                make_log(now=now, hours=1, link_type='wifi'))
            (tmp_path / 'output').mkdir()
            rc = main([
                '--log', str(tmp_path / 'watchdog.log'),
                '--output-dir', str(tmp_path / 'output'),
            ])
            self.assertEqual(rc, 0)
            files = sorted(p.name for p in (tmp_path / 'output').iterdir())
            self.assertEqual(files, ['index.html', 'status.json', 'widget.html'])

    def test_main_check_succeeds_when_writable(self):
        from web.build import main
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / 'watchdog.log').write_text('')
            (tmp_path / 'output').mkdir()
            rc = main([
                '--check',
                '--log', str(tmp_path / 'watchdog.log'),
                '--output-dir', str(tmp_path / 'output'),
            ])
            self.assertEqual(rc, 0)

    def test_main_check_fails_when_output_not_writable(self):
        from web.build import main
        rc = main([
            '--check',
            '--log', '/tmp/nonexistent.log',
            '--output-dir', '/nonexistent-readonly-dir/foo',
        ])
        self.assertEqual(rc, 1)

    def test_atomic_write_creates_no_tmp_residue(self):
        from web.build import write_atomic
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'out.json'
            write_atomic(target, '{"hello": "world"}')
            self.assertTrue(target.exists())
            self.assertEqual(target.read_text(), '{"hello": "world"}')
            tmps = list(Path(tmp).glob('*.tmp'))
            self.assertEqual(tmps, [])


if __name__ == '__main__':
    unittest.main()
