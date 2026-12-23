"""INT-03 part 8 (K20 = B): a delta's apply fills, from its base snapshot, the sections this installation lacks
(services/intel_feed_service.apply_feed(fill_from=) and `fill_needed`; the download run's rule in
services/intel_feed_client._fetch). Plan: internal plan INT-03, section 7 and part 8.

Checked here, against the local feed service (tests/intel_feed_http_support.FeedServer) and PostgreSQL:
- npm dropped from the snapshot (its blob could not be downloaded) is not tried again in the run that applied the
  snapshot; the next day the delta's apply fills it from the snapshot's blob: the snapshot's manifest is fetched
  again (with no transaction open) and verified, no other snapshot blob is asked for, the delta's is the only new row
  and only the filled section is marked `filled_from`; the day after nothing is missing and the snapshot is not
  asked for;
- the snapshot's dump goes in before the delta's own: a record the delta withdraws stays withdrawn;
- an ecosystem selected after the snapshot was applied is filled on the next run, and not before;
- a fill that fails leaves the section failed, with neither the snapshot's dump nor the delta's own applied, and the
  next day's delta fills it;
- the applied state never goes back: after a fill the delta is the applied package and no row was added for the
  snapshot; KEV and EPSS, which the delta carries whole, are never filled from the older snapshot; an installation
  up to date asks for nothing more;
- the base snapshot cannot be had: a 404 or a refused manifest leaves the delta applied and the run partial with the
  reason (partial in Job Health too), and the next run fills; a 402 there ends the run;
- the rule itself (what holds a section whole, which sections are filled) and apply_feed's check that `fill_from`
  is the delta's base snapshot;
- the card says the section was filled from the snapshot, in Turkish too.

Every key is made by the test (tests/intel_feed_support.py).
"""
import html
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_client as client_module
from services import intel_feed_service as feed
from tests import test_int_02_feed_apply as int02
from tests.intel_feed_support import FeedSigner, osv_record, osv_zip
from tests.test_int_03_fetch import _FetchCase, _delta, _snapshot

NPM = 'osv/npm/all.zip'
KEV = 'kev/known_exploited_vulnerabilities.json'
EPSS = 'epss/epss_scores.csv.gz'
#: The snapshot's files a fill of npm alone must not ask for again.
WHOLE = (KEV, 'osv/Maven/all.zip', 'ghsa/github-reviewed.zip', 'content-index/content-index.zip', EPSS)
NPM_ADVISORY = 'GHSA-npm1-aaaa-bbbb'          # the snapshot's npm record (tests/test_int_02_feed_apply._snapshot)
PAGE = '/config/vuln-intel'


def _npm_record(advisory_id, cve, package, fixed, **fields):
    record = osv_record(advisory_id, cve, 'npm', package, fixed, modified='2026-09-30T12:00:00Z')
    record.update(fields)
    return record


#: An npm record the deltas bring, modified after the snapshot.
ADDED = _npm_record('GHSA-npm2-aaaa-bbbb', 'CVE-2026-1005', 'is-odd', '3.0.1')


def _npm_delta(sequence, base, records):
    """`_delta` (KEV, a Maven delta, EPSS) with an npm delta of `records`."""
    builder = _delta(sequence, base)
    builder.osv('npm', osv_zip(records), records=len(records))
    return builder


def _digest(builder, path):
    return next(entry['sha256'] for entry in builder.files if entry['path'] == path)


class _FillCase(_FetchCase):
    """_FetchCase (the server, the keys, the address and key, Maven and npm synced, the limits shrunk), with the days
    told apart and the advisories read back."""

    def mark(self):
        return len(self.server.paths())

    def asked_since(self, mark):
        return self.server.paths()[mark:]

    def next_day(self):
        """Tomorrow: whatever the server was told to do wrong is over. Returns the mark of the day's requests."""
        with self.server._lock:
            self.server._rules.clear()
        return self.mark()

    def fail_blob(self, builder, path, status=503):
        self.server.answer(self.server.blob_of(builder, path), status, times=None)

    def advisories(self):
        from models.native import NativeAdvisoryIntel
        self.db.session.expire_all()
        return {row.advisory_id for row in self.query(NativeAdvisoryIntel)}

    def npm_dropped(self, delta=None):
        """Day one: a fresh installation catches up with snapshot 1 and delta 2 (`delta`, default one without npm),
        and the snapshot's npm dump cannot be downloaded. Returns the snapshot's builder and the run's result."""
        snapshot = _snapshot(1)
        self.publish(snapshot, latest=False)
        self.publish(delta or _delta(2, base=1))
        self.fail_blob(snapshot, NPM)
        first = self.run_fetch()
        self.assertRun(first, 'partial')
        self.assertEqual([(a.sequence, a.status) for a in first.applies], [(1, 'partial'), (2, 'success')])
        self.assertEqual(first.applies[0].sections['osv/npm']['status'], 'failed')
        return snapshot, first


# ---------------------------------------------------------------------------
# The fill (section 7, K20 = B)
# ---------------------------------------------------------------------------

class FillTestCase(_FillCase):

    def test_npm_dropped_from_the_snapshot_is_filled_the_next_day(self):
        snapshot, first = self.npm_dropped(_npm_delta(2, 1, [ADDED]))
        # The run that applied the snapshot does not try again: that failure is minutes old. The delta's own npm
        # records go in; they are only what changed since the snapshot, so npm is still not whole.
        self.assertIsNone(first.applies[1].filled_from)
        entry = first.applies[1].sections['osv/npm']
        self.assertEqual((entry['status'], entry['kind'], entry.get('filled_from')), ('applied', 'delta', None))
        self.assertEqual(self.server.paths().count('snapshots/1/manifest.json'), 1)       # the catch-up's own fetch
        self.assertEqual(self.advisories() & {NPM_ADVISORY, ADDED['id']}, {ADDED['id']})

        day = self.next_day()
        delta = _npm_delta(3, 1, [ADDED])
        self.publish(delta)
        real = client_module.FeedHttpClient.fetch_manifest
        open_at_fetch = []

        def fetch_manifest(client, prefix):
            if prefix.startswith('snapshots/'):
                open_at_fetch.append(self.db.session().in_transaction())
            return real(client, prefix)

        with mock.patch.object(client_module.FeedHttpClient, 'fetch_manifest', fetch_manifest):
            second = self.run_fetch()
        row = self.assertRun(second, 'applied')
        self.assertEqual(open_at_fetch, [False])
        [apply] = second.applies
        self.assertEqual((apply.sequence, apply.kind, apply.status, apply.filled_from), (3, 'delta', 'success', 1))
        entry = apply.sections['osv/npm']
        self.assertEqual((entry['status'], entry['filled_from'], entry['sequence'], entry['kind'], entry['sha256']),
                         ('applied', 1, 3, 'delta', [_digest(snapshot, NPM),
                                                     _digest(delta, 'osv/npm/modified-since-1.zip')]))
        self.assertEqual({name for name, value in apply.sections.items() if 'filled_from' in value}, {'osv/npm'})
        self.assertLessEqual({NPM_ADVISORY, ADDED['id']}, self.advisories())
        asked = self.asked_since(day)
        self.assertEqual(asked[:5], ['licence', 'latest/manifest.json', 'latest/manifest.json.minisig',
                                     'snapshots/1/manifest.json', 'snapshots/1/manifest.json.minisig'])
        self.assertEqual(asked.count(self.server.blob_of(snapshot, NPM)), 1)
        for path in WHOLE:
            self.assertNotIn(self.server.blob_of(snapshot, path), asked, path)
        # One new row, the delta's; the fetch row names the fill.
        self.assertEqual([(r.sequence, r.kind, r.source, r.status) for r in self.apply_rows()],
                         [(1, 'snapshot', 'download', 'partial'), (2, 'delta', 'download', 'success'),
                          (3, 'delta', 'download', 'success')])
        self.assertEqual(row.applies, [{'apply_id': apply.apply_id, 'sequence': 3, 'kind': 'delta',
                                        'status': 'success', 'filled_from': 1}])
        self.assertIn('osv/npm applied (fill from snapshot 1)', self.audits('intel_feed_applied')[-1].detail)
        state = feed.feed_status(self.db.session)['sections']['osv/npm']
        self.assertEqual((state['applied']['sequence'], state['applied']['filled_from']), (3, 1))

        # The day after, nothing is missing: the snapshot is not asked for, and nothing is filled.
        day = self.next_day()
        self.publish(_npm_delta(4, 1, [ADDED]))
        third = self.run_fetch()
        row = self.assertRun(third, 'applied')
        self.assertIsNone(third.applies[0].filled_from)
        self.assertEqual(row.applies[0].get('filled_from', 'absent'), 'absent')
        self.assertFalse([path for path in self.asked_since(day) if path.startswith('snapshots/')])

    def test_the_snapshots_dump_goes_in_before_the_deltas_own(self):
        snapshot, _first = self.npm_dropped()
        self.next_day()
        # The delta withdraws the snapshot's npm advisory and adds one: in that order the withdrawal stands.
        withdrawn = _npm_record(NPM_ADVISORY, 'CVE-2026-1002', 'left-pad', '2.0.0', withdrawn='2026-09-30T12:00:00Z')
        delta = _npm_delta(3, 1, [withdrawn, ADDED])
        self.publish(delta)
        result = self.run_fetch()
        self.assertRun(result, 'applied')
        entry = result.applies[0].sections['osv/npm']
        self.assertEqual((entry['status'], entry['filled_from'], entry['kind'], entry['withdrawn_deleted']),
                         ('applied', 1, 'delta', 1))
        self.assertEqual(entry['sha256'], [_digest(snapshot, NPM), _digest(delta, 'osv/npm/modified-since-1.zip')])
        advisories = self.advisories()
        self.assertNotIn(NPM_ADVISORY, advisories)
        self.assertIn(ADDED['id'], advisories)

    def test_an_ecosystem_selected_later_is_filled_on_the_next_run(self):
        self.settings('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'Maven')
        snapshot = _snapshot(1)
        self.publish(snapshot, latest=False)
        self.publish(_delta(2, base=1))
        first = self.run_fetch()
        self.assertRun(first, 'applied')
        self.assertEqual(first.applies[0].sections['osv/npm']['reason'], 'not_selected')
        # Not selected, nothing is missing: the next delta asks for no snapshot.
        day = self.next_day()
        self.publish(_delta(3, base=1))
        self.assertRun(self.run_fetch(), 'applied')
        self.assertFalse([path for path in self.asked_since(day) if path.startswith('snapshots/')])
        self.assertNotIn(self.server.blob_of(snapshot, NPM), self.blobs_asked())

        # The admin selects npm: the next run fills it from the snapshot (this delta carries no npm of its own).
        self.settings('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'Maven,npm')
        day = self.next_day()
        self.publish(_delta(4, base=1))
        result = self.run_fetch()
        self.assertRun(result, 'applied')
        entry = result.applies[0].sections['osv/npm']
        self.assertEqual((entry['status'], entry['filled_from'], entry['sequence'], entry['kind']),
                         ('applied', 1, 4, 'full'))
        self.assertIn(NPM_ADVISORY, self.advisories())
        asked = self.asked_since(day)
        self.assertIn(self.server.blob_of(snapshot, NPM), asked)
        for path in WHOLE:
            self.assertNotIn(self.server.blob_of(snapshot, path), asked, path)

    def test_a_fill_that_fails_leaves_the_section_failed_and_is_tried_again_the_next_day(self):
        snapshot, _first = self.npm_dropped()
        # The next day the snapshot's npm blob still cannot be downloaded: the section fails, marked with the
        # snapshot, and the delta's own npm records wait with it (a section applies whole or not at all).
        self.next_day()
        self.fail_blob(snapshot, NPM)
        self.publish(_npm_delta(3, 1, [ADDED]))
        second = self.run_fetch()
        row = self.assertRun(second, 'partial')
        [apply] = second.applies
        entry = apply.sections['osv/npm']
        self.assertEqual((apply.status, entry['status'], entry['filled_from'], entry['sequence']),
                         ('partial', 'failed', 1, 3))
        self.assertTrue(entry['error'].startswith('osv/npm/all.zip could not be downloaded (HTTP 503'), entry['error'])
        self.assertEqual(apply.sections['osv/Maven']['status'], 'applied')
        self.assertTrue({NPM_ADVISORY, ADDED['id']}.isdisjoint(self.advisories()))
        self.assertEqual((second.failed, row.error), (1, None))
        state = feed.feed_status(self.db.session)['sections']['osv/npm']
        self.assertEqual((state['last']['status'], state['last']['filled_from'], state['applied']), ('failed', 1, None))
        self.assertIn('osv/npm failed (fill from snapshot 1)', self.audits('intel_feed_applied')[-1].detail)

        # The day after the blob comes: the section is filled, and the delta's own records follow.
        day = self.next_day()
        self.publish(_npm_delta(4, 1, [ADDED]))
        third = self.run_fetch()
        self.assertRun(third, 'applied')
        entry = third.applies[0].sections['osv/npm']
        self.assertEqual((entry['status'], entry['filled_from']), ('applied', 1))
        self.assertLessEqual({NPM_ADVISORY, ADDED['id']}, self.advisories())
        self.assertIn('snapshots/1/manifest.json', self.asked_since(day))


# ---------------------------------------------------------------------------
# The applied state never goes back
# ---------------------------------------------------------------------------

class AppliedStateTestCase(_FillCase):

    def test_the_applied_state_never_goes_back(self):
        snapshot = _snapshot(1)
        self.publish(snapshot, latest=False)
        self.publish(_delta(2, base=1))
        for path in (KEV, EPSS, NPM):                  # three of the snapshot's files cannot be downloaded
            self.fail_blob(snapshot, path)
        self.assertRun(self.run_fetch(), 'partial')

        day = self.next_day()
        self.publish(_delta(3, base=1))
        result = self.run_fetch()
        self.assertRun(result, 'applied')
        # The delta is the applied package: the fill added no row of its own and applied no snapshot again.
        [apply] = result.applies
        applied = feed.feed_status(self.db.session)['applied']
        self.assertEqual((applied['id'], applied['sequence'], applied['kind'], applied['snapshot_sequence']),
                         (apply.apply_id, 3, 'delta', 1))
        self.assertEqual([r.sequence for r in self.apply_rows()], [1, 2, 3])
        # KEV and EPSS came whole with delta 2, as with every package: never filled from the older snapshot.
        self.assertEqual({name for name, value in apply.sections.items() if 'filled_from' in value}, {'osv/npm'})
        asked = self.asked_since(day)
        for path in (KEV, EPSS):
            self.assertNotIn(self.server.blob_of(snapshot, path), asked, path)
        self.assertEqual(self.listed(), set(int02.KEV_CVES[:4]))          # the delta's catalog, not the snapshot's

        # Up to date: only the licence and latest/ are asked for, and nothing is filled.
        day = self.next_day()
        self.assertRun(self.run_fetch(), 'up_to_date')
        self.assertEqual(self.asked_since(day), ['licence', 'latest/manifest.json', 'latest/manifest.json.minisig'])
        self.assertEqual(len(self.apply_rows()), 3)

    def test_what_the_delta_carries_whole_is_never_filled(self):
        """KEV and EPSS failed in the snapshot and in the delta the same morning: the next delta carries them whole,
        so the older snapshot's are neither applied nor asked for."""
        snapshot, first_delta = _snapshot(1), _delta(2, base=1)
        self.publish(snapshot, latest=False)
        self.publish(first_delta)
        for builder in (snapshot, first_delta):
            for path in (KEV, EPSS):
                self.fail_blob(builder, path)
        first = self.run_fetch()
        self.assertRun(first, 'partial')
        self.assertEqual({(a.sequence, name): a.sections[name]['status'] for a in first.applies for name in ('kev',
                          'epss')}, {(1, 'kev'): 'failed', (1, 'epss'): 'failed', (2, 'kev'): 'failed',
                                     (2, 'epss'): 'failed'})

        day = self.next_day()
        self.publish(_delta(3, base=1))
        result = self.run_fetch()
        self.assertRun(result, 'applied')
        [apply] = result.applies
        self.assertEqual((apply.sections['kev']['status'], apply.sections['epss']['status'], apply.filled_from),
                         ('applied', 'applied', None))
        self.assertFalse([path for path in self.asked_since(day) if path.startswith('snapshots/')])
        for path in (KEV, EPSS):
            self.assertNotIn(self.server.blob_of(snapshot, path), self.asked_since(day), path)
        self.assertEqual(self.listed(), set(int02.KEV_CVES[:4]))


# ---------------------------------------------------------------------------
# The base snapshot cannot be had
# ---------------------------------------------------------------------------

class BaseUnavailableTestCase(_FillCase):

    def test_a_base_the_service_no_longer_serves_leaves_the_delta_applied_and_the_run_partial(self):
        from services.job_health_service import JobOutcome
        snapshot, _first = self.npm_dropped()
        day = self.next_day()
        self.server.answer('snapshots/1/manifest.json', 404)
        self.publish(_delta(3, base=1))
        result = self.run_fetch()
        row = self.assertRun(result, 'partial', 'snapshot_missing')
        self.assertEqual(str(result.error), 'Delta 3 was applied, but the missing sections could not be filled from '
                                            'snapshot 1: the feed service no longer serves it.')
        self.assertEqual((row.error, row.error_i18n['params']), (str(result.error), {'sequence': 3, 'base': 1}))
        [apply] = result.applies
        self.assertEqual((apply.sequence, apply.status, apply.filled_from), (3, 'success', None))
        self.assertNotIn(self.server.blob_of(snapshot, NPM), self.asked_since(day))
        self.assertTrue(result.ok)
        outcome = JobOutcome()
        client_module._report(result, outcome)               # what the fill left undone counts as one failure
        self.assertEqual((outcome.status(False), outcome.failed), ('partial', 1))
        # The next day it is served again, and the section is filled.
        self.next_day()
        self.publish(_delta(4, base=1))
        result = self.run_fetch()
        self.assertRun(result, 'applied')
        self.assertEqual(result.applies[0].sections['osv/npm']['filled_from'], 1)

    def test_a_base_that_does_not_verify_is_recorded_and_the_delta_still_applied(self):
        self.npm_dropped()
        self.next_day()
        _other, other_signature = _snapshot(9).signed(self.signer)
        self.server.answer('snapshots/1/manifest.json.minisig', 200, body=other_signature)
        self.publish(_delta(3, base=1))
        result = self.run_fetch()
        row = self.assertRun(result, 'partial', 'rejected')
        self.assertEqual(result.error.reason, 'bad_signature')
        self.assertEqual(row.error, str(result.error))
        [refused] = [r for r in self.apply_rows() if r.status == 'failed']
        self.assertEqual((refused.source, refused.sequence, refused.key_id), ('download', None, self.signer.key_id))
        self.assertEqual(len(self.audits('intel_feed_rejected')), 1)
        self.assertEqual([(a.sequence, a.status, a.filled_from) for a in result.applies], [(3, 'success', None)])

    def test_a_402_on_the_base_ends_the_run(self):
        self.npm_dropped()
        self.next_day()
        self.server.licence_inactive(path='snapshots/1/manifest.json')
        self.publish(_delta(3, base=1))
        result = self.run_fetch()
        row = self.assertRun(result, 'licence_inactive', 'payment_required')
        self.assertEqual((result.applies, row.http_status), ((), 402))
        self.assertEqual(self.server.paths()[-1], 'snapshots/1/manifest.json')
        self.assertEqual(feed.feed_status(self.db.session)['applied']['sequence'], 2)


# ---------------------------------------------------------------------------
# The card
# ---------------------------------------------------------------------------

class CardTestCase(_FillCase):

    def client_for(self, *, locale=None):
        from flask_babel import refresh
        from models import User
        uid = 'int03-fill-admin' + (f'-{locale}' if locale else '')
        if self.db.session.get(User, uid) is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = 'admin'
            user.locale = locale
            self.db.session.add(user)
            self.db.session.commit()
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def card_row(self, client, name):
        response = client.get(PAGE)
        self.assertEqual(response.status_code, 200)
        card = response.get_data(as_text=True).split('id="intel-feed"', 1)[1]
        match = re.search(r'<tr data-intel-feed-section="%s" data-status="(\w*)">(.*?)</tr>' % re.escape(name), card,
                          re.S)
        self.assertIsNotNone(match, name)
        return match.group(1), match.group(2), html.unescape(re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ',
                                                                                         match.group(2))))

    def test_the_card_says_the_section_was_filled_from_the_snapshot(self):
        self.npm_dropped()
        self.next_day()
        self.publish(_delta(3, base=1))
        self.assertRun(self.run_fetch(), 'applied')
        client = self.client_for()
        status, markup, text = self.card_row(client, 'osv/npm')
        self.assertEqual(status, 'applied')
        self.assertIn('data-filled-from="1"', markup)
        self.assertIn('filled from snapshot 1', text)
        self.assertIn('#3', text)
        self.assertNotIn('filled from', self.card_row(client, 'osv/Maven')[2])     # the delta applied it itself
        _status, _markup, text = self.card_row(self.client_for(locale='tr'), 'osv/npm')
        self.assertIn("1 numaralı snapshot'tan dolduruldu", text)
        self.assertNotIn('filled from snapshot', text)


# ---------------------------------------------------------------------------
# The rule
# ---------------------------------------------------------------------------

class FillRuleTestCase(unittest.TestCase):

    def test_what_holds_a_section_whole(self):
        whole = feed._holds_whole
        self.assertTrue(whole({'status': 'applied', 'kind': 'full', 'sequence': 1}, 1))
        self.assertTrue(whole({'status': 'skipped', 'reason': 'unchanged', 'kind': 'full'}, 1))  # the same file
        self.assertTrue(whole({'status': 'applied', 'kind': 'delta', 'filled_from': 1}, 1))
        self.assertFalse(whole({'status': 'applied', 'kind': 'delta', 'sequence': 2}, 1))   # only what changed
        self.assertFalse(whole({'status': 'applied', 'kind': 'delta', 'filled_from': 1}, 5))  # an older snapshot's
        self.assertFalse(whole({'status': 'skipped', 'reason': 'not_selected', 'kind': 'full'}, 1))
        self.assertFalse(whole({'status': 'failed', 'kind': 'full', 'filled_from': 1}, 1))
        self.assertFalse(whole({'status': 'recorded', 'kind': 'ref'}, 1))
        self.assertFalse(whole('applied', 1))

    def test_which_sections_a_delta_fills(self):
        # FEED-ENRICH-01: `advisory-enrichment` is a data section, filled from the base snapshot like the others.
        self.assertEqual(feed.FILLED_SECTIONS, ('kev', 'osv', 'ghsa', 'content-index', 'package-versions',
                                                'advisory-enrichment', 'epss', 'nvd-cve', 'release-digest'))
        ecosystem = {'files': ['osv/x/all.zip']}
        snapshot = {'kev': {'kind': 'full'}, 'osv': {'kind': 'full', 'ecosystems': {
                        'Maven': dict(ecosystem), 'npm': dict(ecosystem), 'PyPI': dict(ecosystem)}},
                    'ghsa': {'kind': 'full'}, 'content-index': {'kind': 'full'}, 'epss': {'kind': 'full'},
                    'osv-scanner': {'kind': 'ref'}, 'trivy-db': {'kind': 'oci'}, 'future-thing': {'kind': 'full'}}
        delta = {'kev': {'kind': 'full'}, 'epss': {'kind': 'full'}, 'ghsa': {'kind': 'delta'},
                 'osv': {'kind': 'delta', 'ecosystems': {'Maven': {}}}}
        synced = frozenset({'maven', 'npm'})
        plan = feed._fill_plan
        # KEV and EPSS come whole with the delta; PyPI is not synced here; the references and unknown sections carry
        # no data to fill; the order is the apply order.
        self.assertEqual(list(plan(snapshot, delta, set(), synced)), ['osv/Maven', 'osv/npm', 'ghsa', 'content-index'])
        self.assertIs(plan(snapshot, delta, set(), synced)['osv/npm'], snapshot['osv']['ecosystems']['npm'])
        # What is held whole is not filled.
        self.assertEqual(list(plan(snapshot, delta, {'osv/Maven', 'ghsa', 'content-index'}, synced)), ['osv/npm'])
        # A section the delta carries in full restores itself.
        full = dict(delta, ghsa={'kind': 'full'}, osv={'kind': 'full', 'ecosystems': {'Maven': {}}})
        self.assertEqual(list(plan(snapshot, full, set(), synced)), ['osv/npm', 'content-index'])
        # A delta without KEV or EPSS has them filled too.
        self.assertEqual(list(plan(snapshot, {}, set(), frozenset({'npm'}))),
                         ['kev', 'osv/npm', 'ghsa', 'content-index', 'epss'])
        self.assertEqual(plan(snapshot, {}, set(feed.FILLED_SECTIONS) | {'osv/npm'}, frozenset({'npm'})), {})

    def test_fill_from_is_the_base_snapshot_of_the_delta(self):
        signer = FeedSigner()

        def verified(builder):
            raw, signature = builder.signed(signer)
            return feed.verify_manifest(raw, signature, keys=(signer.key,))

        snapshot, other, delta = verified(_snapshot(1)), verified(_snapshot(2)), verified(_delta(3, base=1))
        for manifest, fill_from in ((delta, other), (delta, delta), (snapshot, snapshot)):
            with self.subTest(manifest=manifest.sequence, fill_from=fill_from.sequence), \
                    self.assertRaises(ValueError):
                feed.apply_feed(manifest, None, None, source='download', fill_from=fill_from)


if __name__ == '__main__':
    unittest.main()
