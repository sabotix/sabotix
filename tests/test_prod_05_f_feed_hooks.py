"""PROD-05-F: the feed paths that keep the trusted time (services/intel_feed_client.py `_fetch`, services/intel_feed_service.py
`apply_feed`), on PostgreSQL with the local feed service.

A verified feed package's `created_at` is signed time. It is kept (only while SECOPS_LICENCE_REQUIRED is set) by
- `apply_feed`, whatever the apply then does with the package, so an uploaded package counts in an air-gapped installation;
- the download run for the `latest/` manifest it verified, even when nothing is applied (an installation that is up to date
  sees a new signed time every day).
A package refused before it verifies (a bad signature) names no time that can be trusted, and keeps none.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_client as client_module, intel_feed_service as feed, licence_service as ls
from tests import test_int_03_fetch as fetch_tests
from tests.intel_feed_support import FeedBuilder, FeedSigner, kev_catalog
from tests import test_int_02_feed_apply as int02

UTC = timezone.utc


def _stamp(moment):
    return moment.strftime('%Y-%m-%dT%H:%M:%SZ')


class FeedHooksCase(fetch_tests._FetchCase):

    def setUp(self):
        super().setUp()
        self.created_at = (datetime.now(UTC) - timedelta(hours=3)).replace(microsecond=0)
        self.clear_trusted()

    def tearDown(self):
        self.clear_trusted()
        super().tearDown()

    def clear_trusted(self):
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter_by(key=ls.TRUSTED_TIME_KEY).delete()
        self.db.session.commit()
        ls.invalidate_cache()

    def trusted(self):
        from models import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, ls.TRUSTED_TIME_KEY)
        return row.value if row is not None else None

    def package(self, sequence=1):
        builder = FeedBuilder(sequence=sequence, created_at=self.created_at)
        builder.kev(kev_catalog(int02.KEV_CVES[:2]))
        return builder

    def flag(self):
        os.environ[ls.REQUIRED_ENV] = 'true'

    def install_older(self):
        """A licence issued two days before the package: the install keeps its own time (lower than the package's), so
        what the package adds is visible."""
        from tests.intel_feed_support import LicenceBuilder
        self.licence_issued = self.created_at - timedelta(days=2)
        return self.install(LicenceBuilder(issued_at=self.licence_issued, not_before=self.licence_issued - timedelta(days=5),
                                           not_after=datetime.now(UTC) + timedelta(days=300)))


class ApplyTestCase(FeedHooksCase):

    def test_an_applied_package_keeps_its_created_at(self):
        self.flag()
        self.apply(self.package())
        self.assertEqual(self.trusted(), _stamp(self.created_at))

    def test_so_does_a_package_the_order_rules_refuse(self):
        """An older package after a newer one is refused (not_newer), but it verified: its time is signed."""
        self.flag()
        self.apply(self.package(sequence=2))
        older = self.package(sequence=1)
        older.created_at = self.created_at - timedelta(days=2)
        older.not_after = older.created_at + timedelta(days=60)
        with self.assertRaises(feed.FeedRejected):
            self.apply(older)
        self.assertEqual(self.trusted(), _stamp(self.created_at))                # the higher one stays

    def test_the_time_only_moves_up_across_packages(self):
        self.flag()
        self.apply(self.package(sequence=1))
        newer = self.package(sequence=2)
        newer.created_at = self.created_at + timedelta(hours=2)
        newer.not_after = newer.created_at + timedelta(days=60)
        self.apply(newer)
        self.assertEqual(self.trusted(), _stamp(self.created_at + timedelta(hours=2)))

    def test_nothing_is_kept_without_the_flag(self):
        self.apply(self.package())
        self.assertIsNone(self.trusted())

    def test_a_write_that_fails_does_not_stop_the_apply(self):
        from unittest import mock
        self.flag()
        with mock.patch.object(ls, '_NOTE_TRUSTED_TIME_SQL', 'this is not sql'), \
                self.assertLogs('services.licence_service', level='WARNING'):
            result = self.apply(self.package())
        self.assertIn(result.status, ('success', 'partial'))
        self.assertIsNone(self.trusted())


class DownloadTestCase(FeedHooksCase):

    def test_an_up_to_date_run_keeps_the_manifests_time(self):
        builder = self.package()
        self.apply(builder)                              # applied with the flag off: nothing was kept
        self.assertIsNone(self.trusted())
        self.flag()
        self.install_older()
        self.publish(builder)
        result = self.run_fetch()
        self.assertRun(result, client_module.UP_TO_DATE)
        self.assertEqual(self.apply_rows()[-1].sequence, 1)                      # no new apply row: nothing applied
        self.assertEqual(self.trusted(), _stamp(self.created_at))

    def test_a_run_that_applies_keeps_it_too(self):
        self.flag()
        self.install_older()
        self.publish(self.package())
        self.assertRun(self.run_fetch(), client_module.APPLIED)
        self.assertEqual(self.trusted(), _stamp(self.created_at))

    def test_the_run_without_the_flag_keeps_nothing(self):
        self.publish(self.package())
        self.assertRun(self.run_fetch(), client_module.APPLIED)
        self.assertIsNone(self.trusted())

    def test_a_manifest_that_does_not_verify_keeps_nothing(self):
        self.flag()
        self.install_older()
        builder = self.package()
        self.server.publish(builder, FeedSigner())                              # signed by a key the release does not trust
        result = self.run_fetch()
        self.assertRun(result, client_module.FAILED, client_module.REJECTED)
        self.assertEqual(self.trusted(), _stamp(self.licence_issued))           # the licence's time, not the package's

    def test_a_package_that_claims_a_day_ahead_is_kept_as_signed_and_does_not_lock_an_honest_clock(self):
        """`created_at` may be ahead of the server's clock by a day (verify_manifest); the rollback tolerance is the same
        day, so an honest clock is not behind it."""
        self.flag()
        self.install()
        ahead = self.package()
        ahead.created_at = datetime.now(UTC).replace(microsecond=0) + feed.CLOCK_SKEW - timedelta(minutes=5)
        ahead.not_after = ahead.created_at + timedelta(days=60)
        self.publish(ahead)
        self.assertRun(self.run_fetch(), client_module.APPLIED)
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.ACTIVE)


if __name__ == '__main__':
    unittest.main()
