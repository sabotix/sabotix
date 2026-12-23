"""Shared setup for the PROD-05 tests: an application on a migrated schema, a licence key of the test's own, licences in
every state, people with a role, and the flag.

The licence states are made the way production reaches them: an installed licence (`active`), a stored licence whose
dates or signature no longer hold (`expired`, `not_yet_valid`, `invalid`), a 402 from the feed service (`inactive`),
nothing at all (`not_installed`). `SECOPS_LICENCE_REQUIRED` is never read from the shell running the tests.
"""
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_client as client_module, licence_gate, licence_keys, licence_service as ls
from tests import pg_support
from tests.intel_feed_support import FeedSigner, LicenceBuilder

UTC = timezone.utc
ROLES = ('admin', 'sec_admin', 'po', 'user')
MANAGERS = ('admin', 'sec_admin')
ORDINARY_PAGE = '/profile/'

STATES = ('not_installed', 'expired', 'not_yet_valid', 'invalid', 'inactive')

#: A licence that ended in 2025, and one that starts in 2030: fixed dates.
EXPIRED = dict(issued_at=datetime(2025, 1, 1, 9, tzinfo=UTC), not_before=datetime(2025, 1, 1, tzinfo=UTC),
               not_after=datetime(2025, 12, 1, tzinfo=UTC))
NOT_YET_VALID = dict(issued_at=datetime(2025, 1, 1, 9, tzinfo=UTC), not_before=datetime(2030, 1, 1, tzinfo=UTC),
                     not_after=datetime(2031, 1, 1, tzinfo=UTC))


def now():
    return datetime.now(UTC).replace(microsecond=0)


class Prod05Case(unittest.TestCase):
    """An application per class; per test: an app context, a licence key, the flag off, no licence."""

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.licence_signer = FeedSigner()
        keys = mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.licence_signer.key,))
        keys.start()
        self.addCleanup(keys.stop)
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop(ls.REQUIRED_ENV, None)
        self.addCleanup(self._tear_down_context)
        self.clean()

    def _tear_down_context(self):
        self.clean()
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- state ---------------------------------------------------------------------------------------------------------

    def clean(self):
        from models import AuditLog, SystemSetting
        from models.licence import LicenceProjectSlot, LicenceUsage
        from models.native import NativeIntelFeedFetch
        self.db.session.rollback()
        for model in (NativeIntelFeedFetch, LicenceProjectSlot, LicenceUsage, AuditLog):
            self.db.session.query(model).delete()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_((ls.SETTING_KEY, ls.LAST_SEEN_KEY))).delete(
            synchronize_session=False)
        self.db.session.commit()
        ls.invalidate_cache()
        ls._last_seen_retry_at = 0.0
        client_module.invalidate_client_cache()
        licence_gate._NO_KEYS_LOGGED = False
        self.drop_cap_cache()

    @staticmethod
    def drop_cap_cache():
        from services import licence_usage_service
        cache = licence_usage_service._cache()
        if cache:
            cache.delete(licence_usage_service.CAP_CACHE_KEY)

    def flag(self, value='true'):
        os.environ[ls.REQUIRED_ENV] = value

    def install(self, builder=None, **kwargs):
        """Install a licence through the real path (verification, audit row). `kwargs` go to LicenceBuilder."""
        from utils.audit import system_actor
        builder = builder or LicenceBuilder(**kwargs)
        result = ls.install_licence(builder.file(self.licence_signer), source='upload',
                                    actor=system_actor('prod05-tests'))
        self.drop_cap_cache()
        return result

    def store(self, builder, *, signer=None):
        """A licence row as an install left it, for a state install_licence refuses to reach."""
        from models import SystemSetting
        record = {'file': builder.file(signer or self.licence_signer).decode('utf-8'),
                  'installed_at': '2025-01-01T10:00:00+00:00', 'source': 'upload', 'installed_by': 'Licence Admin'}
        self.db.session.query(SystemSetting).filter_by(key=ls.SETTING_KEY).delete()
        self.db.session.add(SystemSetting(key=ls.SETTING_KEY, value=json.dumps(record), description='test',
                                          is_secret=False))
        self.db.session.commit()
        ls.invalidate_cache()

    def unpaid(self):
        """A download run the feed service answered with a 402: the licence is `inactive` until a newer 200."""
        from models.native import NativeIntelFeedFetch
        started = now().replace(tzinfo=None) - timedelta(hours=2)
        self.db.session.add(NativeIntelFeedFetch(
            trigger='schedule', started_at=started, finished_at=started + timedelta(seconds=3),
            status=client_module.LICENCE_INACTIVE, reason=client_module.PAYMENT_REQUIRED, http_status=402,
            service_verdict={'reason': 'unpaid', 'since': (now() - timedelta(days=10)).date().isoformat()}))
        self.db.session.commit()
        client_module.invalidate_client_cache()
        ls.invalidate_cache()

    def put_in_state(self, state, **kwargs):
        """Bring the installation to `state` (one of STATES or 'active')."""
        self.clean()
        if state == 'active':
            self.install(**kwargs)
        elif state == 'expired':
            self.store(LicenceBuilder(**EXPIRED))
        elif state == 'not_yet_valid':
            self.store(LicenceBuilder(**NOT_YET_VALID))
        elif state == 'invalid':
            self.store(LicenceBuilder(), signer=FeedSigner())        # signed by a key this version does not trust
        elif state == 'inactive':
            self.install()
            self.unpaid()
        elif state != 'not_installed':
            raise AssertionError(state)
        self.assertEqual(ls.licence_status(self.db.session)['status'], state)

    # -- people and requests -------------------------------------------------------------------------------------------

    def client_for(self, role):
        from flask_babel import refresh
        from models import User
        uid = f'prod05-{role}'
        if self.db.session.get(User, uid) is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.db.session.commit()
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def anonymous(self):
        return self.app.test_client()

    def audits(self, action):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()
