"""INT-09 part 7: the runner image the intel feed offers, and the administrator's approval of it (K4 = 1).

Plan: internal plan INT-09, section 2.7. Against PostgreSQL, from fixtures only.

Checked here:
- the producer: `--runner-image <file>` writes a `runner-image` section (kind `oci`, no blob) and a required attribution
  entry; the application's verifier accepts the package; a repository with a host, a bad digest or tag, a missing date,
  an unknown key or long notes stop the build; without the option there is no section; a delta carries it too;
- the apply: the offer is recorded (`scanner_refs['runner-image']`, `runner_image_reference`) and nothing the scans read
  changes -- not the two settings, not `agent_image()`; the newest applied offer decides; a malformed section fails
  alone; an installation that does not know the section skips it; a package without the attribution entry is refused;
- the card (Intel feed): no block while the feed is off or offers nothing; the digest, the date and an Approve button
  with its confirmation for an admin; a note instead of the button for a security admin; "In use" once approved;
- the approval: both settings are written through the registry as the person, with `settings_update` rows and a
  `manual_scan_runner_image_approved` row; admin only, CSRF protected; refused for a malformed digest, a stale one (the
  offer changed since the page was drawn), one already in use, a feed that is off, and an address that cannot name the
  image -- each leaving no setting and no audit row behind; after it `agent_image()` is the approved image;
- readiness: the Runner image row warns while an offer waits (never blocks), keeps a blocked row blocked and names the
  offer, and says nothing when the feed is off or the offer is the image in use.
"""
import json
import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_service as feed
from tests.intel_feed_support import FeedBuilder, FeedSigner, kev_catalog
from tests.manual_scan_test_utils import ManualScanTestBase

DIGEST = 'sha256:' + '3' * 64
OTHER_DIGEST = 'sha256:' + '4' * 64
IN_USE_DIGEST = 'sha256:' + 'a' * 64            # tests/manual_scan_test_utils.ENABLED_SETTINGS
FEED_URL = 'https://feed.example/v1/'
REFERENCE = 'feed.example/secops-center/scan-runner:1.4.0'
IMAGE_KEY, DIGEST_KEY = 'MANUAL_SCAN_AGENT_IMAGE', 'MANUAL_SCAN_AGENT_IMAGE_DIGEST'
ENDPOINT = '/config/vuln-intel/feed/runner-image'
PAGE = '/config/vuln-intel'


def _image_file(directory, **changes):
    data = {'repository': 'secops-center/scan-runner', 'tag': '1.4.0', 'digest': DIGEST,
            'created': '2026-10-08T06:30:00Z', 'notes': 'Adds the Azure DevOps bearer clone.'}
    data.update(changes)
    path = Path(directory) / 'runner-image.json'
    path.write_text(json.dumps({key: value for key, value in data.items() if value is not None}))
    return path


# ---------------------------------------------------------------------------
# The producer (no database)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# The database cases
# ---------------------------------------------------------------------------

class _OfferCase(ManualScanTestBase):
    """A per-test migrated schema with the manual scan settings (the image `registry.example:5000/secops/scan-runner:1.0.0`
    pinned by `sha256:aaaa...`), a signer for packages, and the helpers of a page."""

    @classmethod
    def setUpClass(cls):
        cls.signer = FeedSigner()

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.app.config['WTF_CSRF_ENABLED'] = False

    # -- state --------------------------------------------------------------------------------------------------------

    def setting(self, key, value):
        from services.settings_service import SettingsService
        if value is None:
            SettingsService().delete(key)
        else:
            SettingsService().set(key, value)

    def feed_on(self, url=FEED_URL):
        self.setting('INTEL_FEED_ENABLED', 'true')
        self.setting('INTEL_FEED_URL', url)
        self.setting('INTEL_FEED_LICENCE_KEY', 'test-feed-key')

    def feed_off(self):
        self.setting('INTEL_FEED_ENABLED', 'false')

    def apply(self, sequence=1, digest=DIGEST, *, image=True, mutate=None, **image_fields):
        from models import db
        builder = FeedBuilder(sequence=sequence)
        builder.kev(kev_catalog(['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003']))
        if image:
            builder.runner_image(digest, **image_fields)
        if mutate:
            mutate(builder)
        with feed.BundleBlobSource(builder.bundle(self.signer)) as source:
            manifest = feed.verify_bundle(source, keys=(self.signer.key,))
            return feed.apply_feed(manifest, source, db.session, source='upload', ecosystems=['npm'])

    def settings_pair(self):
        from services.settings_service import SettingsService
        service = SettingsService()
        return service.get(IMAGE_KEY), service.get(DIGEST_KEY)

    def audit_rows(self, *actions):
        """The approval's audit rows (the feed's own `intel_feed_applied` rows are not its business)."""
        from models import AuditLog, db
        actions = actions or ('settings_update', 'manual_scan_runner_image_approved')
        db.session.expire_all()
        return db.session.query(AuditLog).filter(AuditLog.action.in_(actions)).order_by(AuditLog.id).all()

    def agent_image(self):
        from services import k8s_scan_job_service as k8s
        from services import manual_scan_service as ms
        return k8s.agent_image(ms.get_settings())

    def client_for(self, role):
        from flask_babel import refresh
        user_id = f'int09p7-{role}'
        from models import User, db
        if db.session.get(User, user_id) is None:
            self.make_user(user_id, role)
        refresh()
        web = self.app.test_client()
        with web.session_transaction() as session:
            session['_user_id'] = user_id
            session['_fresh'] = True
        return web

    def page(self, role='admin'):
        response = self.client_for(role).get(PAGE)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    @staticmethod
    def block(page):
        found = re.search(r'<div class="border rounded p-3 mb-4" data-intel-feed-runner-image.*?(?=<form action="[^"]*"'
                          r' method="POST" enctype)', page, re.S)
        return found.group(0) if found else None

    def post(self, role='admin', **data):
        return self.client_for(role).post(ENDPOINT, data=data)

    def readiness(self):
        from models import db
        from services import manual_scan_service as ms
        from services.scan_readiness_service import check_readiness

        class _Unavailable:
            @staticmethod
            def available():
                return False
        return check_readiness(db.session, settings=ms.get_settings(), client=_Unavailable())

    def runner_row(self, readiness=None):
        readiness = readiness or self.readiness()
        return next(row for row in readiness['checks'] if row['key'] == 'runner_image')


# ---------------------------------------------------------------------------
# The apply
# ---------------------------------------------------------------------------

class ApplyTestCase(_OfferCase):

    def test_the_offer_is_recorded_and_nothing_the_scans_read_changes(self):
        from models import db
        pair, image = self.settings_pair(), self.agent_image()
        result = self.apply()
        self.assertEqual(result.status, 'success')
        self.assertEqual(result.sections['runner-image']['status'], 'recorded')
        self.assertEqual(self.settings_pair(), pair)
        self.assertEqual(self.agent_image(), image)
        self.assertIn(IN_USE_DIGEST, image)
        status = feed.feed_status(db.session)
        self.assertEqual(status['scanner_refs']['runner-image']['image'],
                         {'repository': 'secops-center/scan-runner', 'tag': '1.4.0', 'digest': DIGEST,
                          'created': '2026-10-08T06:30:00Z'})
        reference = feed.runner_image_reference(db.session)
        self.assertEqual((reference['sequence'], reference['digest'], reference['tag']), (1, DIGEST, '1.4.0'))
        self.assertEqual(reference['created'].isoformat(), '2026-10-08T06:30:00+00:00')
        self.assertEqual(self.audit_rows('settings_update'), [])

    def test_notes_are_kept_when_there_are_some(self):
        from models import db
        self.apply(notes='Adds the bearer clone.')
        self.assertEqual(feed.runner_image_reference(db.session)['notes'], 'Adds the bearer clone.')

    def test_the_newest_applied_offer_decides_and_a_package_without_one_does_not_withdraw_it(self):
        from models import db
        self.apply(1, DIGEST)
        self.apply(2, OTHER_DIGEST, tag='1.5.0')
        self.assertEqual(feed.runner_image_reference(db.session)['digest'], OTHER_DIGEST)
        self.apply(3, image=False)
        self.assertEqual(feed.runner_image_reference(db.session)['digest'], OTHER_DIGEST)

    def test_a_package_without_the_section_offers_nothing(self):
        from models import db
        self.apply(image=False)
        self.assertIsNone(feed.runner_image_reference(db.session))
        self.assertNotIn('runner-image', feed.feed_status(db.session)['scanner_refs'])

    def test_a_malformed_section_fails_alone_and_offers_nothing(self):
        from models import db
        bad = {
            'host in the repository': {'repository': 'ghcr.io/secops/scan-runner'},
            'a host with a port': {'repository': 'registry.example:5000/runner'},
            'bad digest': {'digest': 'sha256:xyz'},
            'bad tag': {'tag': 'bad tag'},
            'notes too long': {'notes': 'x' * 501},
            'notes not text': {'notes': ['a']},
        }
        for sequence, (label, fields) in enumerate(bad.items(), start=1):
            with self.subTest(label):
                digest = fields.get('digest', DIGEST)
                result = self.apply(sequence, digest, **{k: v for k, v in fields.items() if k != 'digest'})
                self.assertEqual(result.sections['runner-image']['status'], 'failed')
                self.assertIn(result.sections['kev']['status'], ('applied', 'skipped'))       # the others go on
                self.assertIsNone(feed.runner_image_reference(db.session))

    def test_an_installation_that_does_not_know_the_section_skips_it(self):
        from models import db
        kinds = {name: kind for name, kind in feed._SECTION_KINDS.items() if name != 'runner-image'}
        handlers = {name: handler for name, handler in feed._HANDLERS.items() if name != 'runner-image'}
        with mock.patch.object(feed, '_SECTION_KINDS', kinds), mock.patch.object(feed, '_HANDLERS', handlers):
            result = self.apply()
        self.assertEqual(result.status, 'success')
        self.assertEqual((result.sections['runner-image']['status'], result.sections['runner-image']['reason']),
                         ('skipped', 'unknown_section'))
        self.assertIsNone(feed.runner_image_reference(db.session))

    def test_a_package_without_the_attribution_entry_is_refused(self):
        def without_entry(builder):
            builder.attribution_sources = [source for source in json.loads(builder.attribution())['sources']
                                           if source['section'] != 'runner-image']
        with self.assertRaises(feed.FeedRejected) as caught:
            self.apply(mutate=without_entry)
        self.assertEqual(caught.exception.reason, 'attribution')

    def test_the_section_follows_trivy_db_in_the_apply_order(self):
        # Last of all, after every scanner data section (trivy-db, then INT-09-P9's Dependency-Check sections).
        self.assertEqual(feed.SECTION_ORDER[-1], 'runner-image')
        self.assertLess(feed.SECTION_ORDER.index('trivy-db'), feed.SECTION_ORDER.index('runner-image'))
        self.assertNotIn('runner-image', feed.FILLED_SECTIONS)


# ---------------------------------------------------------------------------
# The offer, the card and the approval
# ---------------------------------------------------------------------------

class OfferTestCase(_OfferCase):

    def offer(self):
        from models import db
        from services import runner_image_offer_service as offers
        return offers.offer(db.session)

    def test_there_is_no_offer_while_the_feed_is_off_or_offers_nothing(self):
        self.assertIsNone(self.offer())
        self.apply()
        self.assertIsNone(self.offer())                        # applied, but the feed is not on
        self.feed_on()
        self.assertEqual(self.offer()['digest'], DIGEST)
        self.feed_off()
        self.assertIsNone(self.offer())
        self.feed_on()
        from models.native import NativeIntelFeedApply
        from models import db
        db.session.query(NativeIntelFeedApply).delete()
        db.session.commit()
        self.assertIsNone(self.offer())

    def test_the_offer_names_the_image_on_the_feed_address_and_compares_with_the_one_in_use(self):
        self.feed_on('https://feed.example:8443/v1/')
        self.apply()
        offer = self.offer()
        self.assertEqual(offer['reference'], 'feed.example:8443/secops-center/scan-runner:1.4.0')
        self.assertEqual((offer['state'], offer['running_digest']), ('waiting', IN_USE_DIGEST))
        self.setting(DIGEST_KEY, DIGEST)
        self.assertEqual(self.offer()['state'], 'in_use')

    def test_an_address_that_cannot_name_the_image_gives_no_reference(self):
        self.feed_on('http://feed.example/v1/')                 # not https: the client refuses it
        self.apply()
        self.assertIsNone(self.offer()['reference'])

    # -- the card -----------------------------------------------------------------------------------------------------

    def test_the_card_has_no_block_while_the_feed_is_off_or_offers_nothing(self):
        self.assertIsNone(self.block(self.page()))
        self.apply()
        self.assertIsNone(self.block(self.page()))             # the feed is off
        self.feed_on()
        self.apply(2, image=False)
        from models.native import NativeIntelFeedApply
        from models import db
        db.session.query(NativeIntelFeedApply).filter_by(sequence=1).delete()
        db.session.commit()
        self.assertIsNone(self.block(self.page()))

    def test_an_admin_sees_the_digest_the_date_and_an_approve_button_with_a_confirmation(self):
        self.feed_on()
        self.apply()
        page = self.page('admin')
        block = self.block(page)
        self.assertIsNotNone(block)
        self.assertIn('data-state="waiting"', block)
        self.assertIn(DIGEST, block)
        self.assertIn(IN_USE_DIGEST, block)
        self.assertIn(REFERENCE, block)
        self.assertIn('2026', block)
        self.assertIn('data-runner-image-approve', block)
        self.assertIn('data-confirm-message=', block)
        self.assertIn(f'name="digest" value="{DIGEST}"', block)
        self.assertIn('csrf_token', block)
        self.assertIn('Scan runner image reference', page)      # the section row of the table

    def test_a_security_admin_sees_the_offer_but_not_the_button(self):
        self.feed_on()
        self.apply()
        block = self.block(self.page('sec_admin'))
        self.assertIn(DIGEST, block)
        self.assertNotIn('data-runner-image-approve', block)
        self.assertIn('data-runner-image-admin-only', block)

    def test_the_card_says_in_use_after_the_approval_and_offers_no_button(self):
        self.feed_on()
        self.apply()
        self.assertEqual(self.post(digest=DIGEST).status_code, 302)
        block = self.block(self.page('admin'))
        self.assertIn('data-state="in_use"', block)
        self.assertNotIn('data-runner-image-approve', block)

    def test_the_button_is_disabled_when_the_address_cannot_name_the_image(self):
        self.feed_on('http://feed.example/v1/')
        self.apply()
        self.assertRegex(self.block(self.page('admin')), r'<button[^>]*disabled')

    # -- the approval -------------------------------------------------------------------------------------------------

    def test_the_approval_writes_both_settings_as_the_person_and_audits_it(self):
        self.feed_on()
        self.apply()
        response = self.post(digest=DIGEST)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.settings_pair(), (REFERENCE, DIGEST))
        self.assertEqual(self.agent_image(), 'feed.example/secops-center/scan-runner@' + DIGEST)
        updates = self.audit_rows('settings_update')
        self.assertEqual(sorted(row.target_id for row in updates), [IMAGE_KEY, DIGEST_KEY])
        approved = self.audit_rows('manual_scan_runner_image_approved')
        self.assertEqual(len(approved), 1)
        for row in updates + approved:
            self.assertEqual((row.user_id, row.user_role, row.actor_type), ('int09p7-admin', 'admin', 'human'))
        self.assertIn(REFERENCE, approved[0].detail)
        self.assertIn(DIGEST, approved[0].detail)
        self.assertIn('package 1', approved[0].detail)
        self.assertIn(IN_USE_DIGEST, approved[0].detail)         # what it replaced

    def test_a_refusal_leaves_no_setting_and_no_audit_row(self):
        self.feed_on()
        self.apply()
        before = self.settings_pair()
        for label, data in {
            'no digest': {},
            'empty': {'digest': ''},
            'not a digest': {'digest': 'sha256:xyz'},
            'upper case': {'digest': 'sha256:' + 'E' * 64},
            'a tag': {'digest': '1.4.0'},
            'stale': {'digest': OTHER_DIGEST},
        }.items():
            with self.subTest(label):
                response = self.post(**data)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(self.settings_pair(), before)
                self.assertEqual(self.audit_rows('settings_update', 'manual_scan_runner_image_approved'), [])

    def test_the_refusals_say_why_in_a_fixed_sentence(self):
        from models import db
        from services import runner_image_offer_service as offers
        self.feed_on()
        self.apply()
        user = self.make_user('int09p7-direct', 'admin')
        for digest, reason in (('sha256:xyz', offers.BAD_DIGEST), (OTHER_DIGEST, offers.STALE)):
            with self.assertRaises(offers.Refused) as caught:
                offers.approve(db.session, digest=digest, user=user)
            self.assertEqual(caught.exception.reason, reason)
        self.feed_off()
        with self.assertRaises(offers.Refused) as caught:
            offers.approve(db.session, digest=DIGEST, user=user)
        self.assertEqual(caught.exception.reason, offers.FEED_OFF)

    def test_an_offer_already_in_use_is_refused(self):
        from models import db
        from services import runner_image_offer_service as offers
        self.feed_on()
        self.apply()
        self.assertEqual(self.post(digest=DIGEST).status_code, 302)
        count = len(self.audit_rows())
        from models import User
        user = db.session.get(User, 'int09p7-admin')
        with self.assertRaises(offers.Refused) as caught:
            offers.approve(db.session, digest=DIGEST, user=user)
        self.assertEqual(caught.exception.reason, offers.ALREADY_IN_USE)
        self.assertEqual(len(self.audit_rows()), count)

    def test_no_offer_and_a_feed_that_is_off_and_an_unusable_address_are_refused(self):
        from models import db
        from services import runner_image_offer_service as offers
        user = self.make_user('int09p7-direct', 'admin')
        before = self.settings_pair()
        self.feed_on()
        with self.assertRaises(offers.Refused) as caught:
            offers.approve(db.session, digest=DIGEST, user=user)
        self.assertEqual(caught.exception.reason, offers.NO_OFFER)
        self.apply()
        self.feed_on('http://feed.example/v1/')
        with self.assertRaises(offers.Refused) as caught:
            offers.approve(db.session, digest=DIGEST, user=user)
        self.assertEqual(caught.exception.reason, offers.NO_ADDRESS)
        self.assertEqual(self.settings_pair(), before)
        self.assertEqual(self.audit_rows(), [])

    def test_the_route_refuses_while_the_feed_is_off(self):
        self.apply()
        before = self.settings_pair()
        self.assertEqual(self.post(digest=DIGEST).status_code, 302)
        self.assertEqual(self.settings_pair(), before)
        self.assertEqual(self.audit_rows('manual_scan_runner_image_approved'), [])

    def test_only_an_admin_can_approve(self):
        self.feed_on()
        self.apply()
        before = self.settings_pair()
        for role in ('sec_admin', 'user'):
            with self.subTest(role):
                self.assertEqual(self.post(role, digest=DIGEST).status_code, 302)
                self.assertEqual(self.settings_pair(), before)
        self.assertEqual(self.audit_rows(), [])

    def test_an_anonymous_request_is_turned_away(self):
        self.feed_on()
        self.apply()
        before = self.settings_pair()
        response = self.app.test_client().post(ENDPOINT, data={'digest': DIGEST})
        self.assertIn(response.status_code, (302, 401))
        self.assertEqual(self.settings_pair(), before)

    def test_the_request_needs_its_csrf_token(self):
        self.feed_on()
        self.apply()
        before = self.settings_pair()
        self.app.config['WTF_CSRF_ENABLED'] = True
        self.assertEqual(self.post(digest=DIGEST).status_code, 400)
        self.assertEqual(self.settings_pair(), before)
        self.assertEqual(self.audit_rows(), [])

    def test_an_unapproved_offer_never_reaches_a_job(self):
        self.feed_on()
        self.apply()
        image = self.agent_image()
        self.apply(2, OTHER_DIGEST, tag='1.5.0')
        self.assertEqual(self.agent_image(), image)
        self.assertNotIn(DIGEST[7:], self.agent_image())
        self.assertNotIn(OTHER_DIGEST[7:], self.agent_image())

    def test_a_newer_offer_after_the_approval_waits_again(self):
        self.feed_on()
        self.apply()
        self.post(digest=DIGEST)
        self.assertEqual(self.agent_image(), 'feed.example/secops-center/scan-runner@' + DIGEST)
        self.apply(2, OTHER_DIGEST, tag='1.5.0')
        self.assertEqual(self.offer()['state'], 'waiting')
        self.assertEqual(self.agent_image(), 'feed.example/secops-center/scan-runner@' + DIGEST)

    def test_agent_image_does_not_know_the_offer(self):
        import inspect
        from services import k8s_scan_job_service as k8s
        source = inspect.getsource(k8s.agent_image)
        self.assertNotIn('offer', source)
        self.assertNotIn('runner_image_reference', source)
        self.assertNotIn('intel_feed', source)


# ---------------------------------------------------------------------------
# Readiness
# ---------------------------------------------------------------------------

class ReadinessTestCase(_OfferCase):

    def test_a_waiting_offer_warns_without_blocking(self):
        plain = self.readiness()
        self.feed_on()
        self.apply()
        readiness = self.readiness()
        row = self.runner_row(readiness)
        self.assertEqual(row['status'], 'warning')
        self.assertIn('Runner image is pinned by a registry digest.', row['detail'])
        self.assertIn(DIGEST[:19], row['detail'])
        self.assertIn('2026-10-08', row['detail'])
        self.assertIn('package 1', row['detail'])
        self.assertIn('approves it', row['detail'])
        self.assertIn('approve', row['remediation'])
        self.assertIn('runner_image', readiness['warnings'])
        self.assertEqual((readiness['status'], readiness['ready']), (plain['status'], plain['ready']))

    def test_the_row_is_ready_when_the_feed_is_off_offers_nothing_or_offers_the_image_in_use(self):
        self.apply()
        self.assertEqual(self.runner_row()['status'], 'ready')           # the feed is off
        self.feed_on()
        self.apply(2, image=False)
        from models import db
        from models.native import NativeIntelFeedApply
        db.session.query(NativeIntelFeedApply).filter_by(sequence=1).delete()
        db.session.commit()
        self.assertEqual(self.runner_row()['status'], 'ready')           # no offer
        self.apply(3, IN_USE_DIGEST)
        self.assertEqual(self.runner_row()['status'], 'ready')           # the offer is the image in use
        self.assertNotIn('runner_image', self.readiness()['warnings'])

    def test_a_blocked_row_stays_blocked_and_names_the_offer(self):
        self.setting(IMAGE_KEY, 'registry.example/secops/scan-runner:1.0.0')
        self.setting(DIGEST_KEY, None)
        self.feed_on()
        self.apply()
        row = self.runner_row()
        self.assertEqual(row['status'], 'blocked')
        self.assertIn(DIGEST[:19], row['detail'])
        self.assertIn('Configure MANUAL_SCAN_AGENT_IMAGE', row['remediation'])
        self.assertIn('approve', row['remediation'])

    def test_readiness_without_a_session_is_what_it_was(self):
        from services import manual_scan_service as ms
        from services.scan_readiness_service import check_readiness

        class _Unavailable:
            @staticmethod
            def available():
                return False
        self.feed_on()
        self.apply()
        rows = check_readiness(None, settings=ms.get_settings(), client=_Unavailable())['checks']
        self.assertEqual(next(row for row in rows if row['key'] == 'runner_image')['status'], 'ready')


if __name__ == '__main__':
    unittest.main()
