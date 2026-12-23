"""INT-09 review 087b, findings F2, F3 and F4: what one odd line, or a very large file, does to the feed's line readers.

The files are signed by the producer, so these are robustness findings, not an attack by an outsider: a producer bug or a
stolen key must still not turn into a freshness gate that never closes, a section that fails for one line, or a pod that
unpacks without end.
"""
import io
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from services import content_index_package_service as cips
from services import cpe_artifact_service as release
from services import no_fix_outcome as outcome
from services import nvd_cve_service as nvd
from tests import test_adv_15_content_index_package as adv15
from tests.intel_feed_support import package_versions_file

FAR_FUTURE = '2099-01-01T00:00:00Z'
ODD_AS_OF = '0001-01-01T00:00:00+05:00'          # astimezone() of year 1 with a positive offset: OverflowError
DEEP = b'[' * 200000 + b'\n'                      # json.loads: RecursionError


def _line(package, as_of, versions=('1.0.0',)):
    return json.dumps({'package': package, 'versions': list(versions), 'as_of': as_of}).encode() + b'\n'


def test_F4_the_caps_are_module_constants_like_the_nvd_and_release_readers():
    assert cips.VERSIONS_MAX_LINES >= 3_000_000        # npm alone lists about three million packages
    assert 0 < cips.VERSIONS_MAX_DECOMPRESSED <= 8 * 1024 ** 3
    assert nvd.FEED_MAX_LINES and release.FEED_MAX_LINES


class ContentIndexVersionsTestCase(adv15._PackageCase):
    """The content index package's version lines (the administrator's upload) refuse a future `as_of` as the feed's
    section does (organizer answer Q3, 2026-10-10): 24 hours of clock skew are tolerated, more is a bad line."""

    def test_Q3_a_version_line_with_an_as_of_more_than_a_day_ahead_is_rejected(self):
        from models.native import NativePackageVersions
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        soon = (now + timedelta(hours=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
        stats = self._load(adv15._package({'npm': [
            {'package': 'far-ahead', 'versions': ['1.0.0'], 'as_of': FAR_FUTURE},
            {'package': 'two-days', 'versions': ['1.0.0'], 'as_of': (now + timedelta(days=2)).isoformat() + 'Z'},
            {'package': 'skewed', 'versions': ['1.0.0'], 'as_of': soon},
            {'package': 'no-stamp', 'versions': ['1.0.0']},
            {'package': 'fine', 'versions': ['1.0.0'], 'as_of': '2026-10-09T03:00:00Z'}]}))
        self.assertEqual((stats['versions'], stats['rejected']), (3, 2), stats)
        self.assertTrue(all('as_of is in the future' in r for r in stats['rejections']), stats['rejections'])
        stored = sorted(r.package for r in self.db.session.query(NativePackageVersions).filter_by(ecosystem='npm'))
        self.assertEqual(stored, ['fine', 'no-stamp', 'skewed'])


# -- No-Fix: a future read time is unknown ------------------------------------------------------------------------------

def _age(stamp, now):
    return outcome.registry_age_seconds(SimpleNamespace(fetched_at=stamp), now=now)


def test_F2_registry_age_treats_a_stamp_far_ahead_as_unknown_and_a_little_skew_as_now():
    now = datetime(2026, 10, 10, 12, 0, tzinfo=timezone.utc)
    assert _age(datetime(2099, 1, 1), now) is None
    assert _age(datetime(2026, 10, 12, 12, 0), now) is None                   # two days ahead
    assert _age(datetime(2026, 10, 10, 14, 0), now) == 0.0                    # two hours of clock skew
    assert _age(datetime(2026, 10, 9, 12, 0), now) == 24 * 3600               # an ordinary age is unchanged
    assert _age(None, now) is None


def test_F2_a_future_stamped_list_gives_no_automatic_decision():
    now = datetime(2026, 10, 10, 12, 0, tzinfo=timezone.utc)
    result = SimpleNamespace(ok=True, source='feed:1', fetched_at=datetime(2099, 1, 1), error=None, error_code=None,
                             exists=True, latest=None, versions=['1.0.0'])
    status, reason, evidence = outcome.classify(
        registry_result=result, advisory={'lookup_status': 'found'}, ecosystem='npm', package_name='left-pad',
        installed_version='1.0.0', now=now)
    assert status == outcome.UNKNOWN and 'no read time' in reason
    assert evidence['registry_age_seconds'] is None


# -- the NVD and release-digest readers --------------------------------------------------------------------------------

def _stream(*lines):
    return io.BytesIO(b''.join(lines))


def test_F3_the_nvd_reader_skips_a_deeply_nested_line_and_counts_it():
    cve = json.dumps({'cve': {'id': 'CVE-2026-0001'}, 'cna_packages': []}).encode() + b'\n'
    stats = {'lines': 0, 'skipped_lines': 0}
    got = list(nvd.iter_feed_lines(_stream(cve, DEEP, cve), stats))
    assert len(got) == 2 and stats['skipped_lines'] == 1


def test_F3_the_nvd_time_reader_reads_an_unrepresentable_time_as_missing():
    assert nvd._parse_time(ODD_AS_OF) is None
    assert nvd._parse_time('2026-03-17T02:33:02.123Z') == datetime(2026, 3, 17, 2, 33, 2, 123000)


def test_F3_the_release_reader_skips_a_deeply_nested_line_and_counts_it():
    ok = b'{"ecosystem": "maven"}\n'
    stats = {'lines': 0, 'skipped_lines': 0}
    got = list(release.iter_feed_lines(_stream(ok, DEEP, ok), stats))
    assert len(got) == 2 and stats['skipped_lines'] == 1


def test_F3_a_release_line_with_an_unrepresentable_read_time_is_not_a_row():
    line = {'ecosystem': 'maven', 'status': 'ok', 'artifact': 'org.example:lib', 'version': release.VERSION_LIST,
            'versions': ['1.0'], 'fetched_at': ODD_AS_OF}
    assert release.clean_feed_line(line) is None
    line['fetched_at'] = '2026-10-09T03:00:00Z'
    assert release.clean_feed_line(line) is not None
