"""INV-03 part 3: a CVE linked to an internal advisory later, and the merge rule (no second finding).

Plan: internal plan INV-03, section 3. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_03_cve_merge.py tests/test_inv_03_internal_advisory_service.py
tests/test_retro_inventory_matches.py -q -n 2`.

- a CVE-less internal finding is re-keyed when the CVE is linked (`relink_cve`): its `cve`, uid, hash and title; the
  advisory's `n_advisory_intel` rows take the CVE; one audit row, one lifecycle event; a later feed row of the CVE is
  `already_derived` and opens nothing;
- a feed finding that came first makes the internal one its duplicate when the CVE is linked: one open finding;
- an advisory published with the CVE beside a feed finding opens nothing (one target);
- a closed internal finding (a person's false positive) is re-keyed with its decision: the CVE target opens nothing;
- the internal advisory withdrawn while a feed row remains keeps the finding open; the feed withdrawn while the
  internal advisory remains keeps it open too, and it closes once both are gone;
- once a CVE is linked K11 verifies the finding (a scanner reporting the CVE) and K12 counts unconfirmed runs, from
  the feed rows' first-known time only (an internal row starts no scanner's clock);
- refusals: a draft, an advisory that already names a CVE, a malformed CVE;
- the route links the CVE (staff, POST);
- the CVE page labels an internal row "Internal advisory", never "OSV".
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import DC, now
from tests.test_inv_03_internal_advisory_service import CVE, _Base


class _Merge(_Base):

    def setUp(self):
        super().setUp()
        self.admin.locale = 'en'
        self.db.session.commit()

    def _link(self, advisory, cve=CVE):
        return self.ias.relink_cve(self.db.session, advisory.id, self.admin, cve=cve)

    def _events(self, finding_id, event_type):
        from models.native import NativeFindingLifecycleEvent
        return self.db.session.query(NativeFindingLifecycleEvent).filter_by(
            finding_id=finding_id, event_type=event_type).count()

    def _open_findings(self):
        return [f for f in self._findings() if self._open(f)]

    def _feed_first(self):
        """left-pad 1.0.0 listed in env1, a GitHub row of CVE for it, and the Inventory Watch finding it opened."""
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-feed-0001', CVE, 'npm', 'left-pad', rng='< 1.4.2', fixed='1.4.2',
                      source='github_advisory')
        self._switch(True)
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 1)
        return self._findings()[0]


class RelinkTest(_Merge):

    def test_linking_rekeys_the_finding_and_a_later_feed_row_opens_no_second_one(self):
        from services.derived_finding_service import derived_hash
        advisory, finding = self._published_with_finding()
        key = advisory.advisory_id.upper()
        stored = self._link(advisory)
        self.assertEqual(stored.relinked['rekeyed'], [finding.id])
        finding = self._findings()[0]
        uid = f'derived:advisory|{CVE}|npm|left-pad|1.0.0'
        self.assertEqual((finding.cve, finding.unique_id_from_tool, finding.hash_code),
                         (CVE, uid, derived_hash(uid)))
        self.assertTrue(finding.title.startswith(f'{CVE}: left-pad 1.0.0'), finding.title)
        self.assertEqual(finding.advisory_id, key, 'the finding still names the internal advisory it came from')
        self.assertTrue(self._open(finding))
        self.assertEqual([r.cve for r in self._intel_rows(advisory.advisory_id)], [CVE])
        self.assertEqual(len(self._audits('internal_advisory_cve_link')), 1)
        self.assertEqual(self._events(finding.id, self.ias.EVENT_CVE_LINKED), 1)
        # Two days later the feed brings the CVE: the same target, already derived.
        self.advisory('GHSA-feed-0001', CVE, 'npm', 'left-pad', rng='< 1.4.2', fixed='1.4.2',
                      source='github_advisory')
        target = self.only()
        self.assertEqual((target['cve'], target['reason'], target['existing_id']),
                         (CVE, self.inv.REASON_EXISTS, finding.id))
        self.assertEqual(sorted(target['advisory_ids']), sorted(['GHSA-feed-0001', key]))
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 0)
        self.assertEqual(len(self._findings()), 1)

    def test_a_feed_finding_that_came_first_makes_the_internal_one_its_duplicate(self):
        feed_finding = self._feed_first()
        advisory = self._draft()
        published = self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        # Before the link nothing says INT-n and the CVE are one risk: two findings, as the plan accepts (the switch
        # is on, so publishing opened the internal one at once, K2 a).
        self.assertEqual(published.opened_now['created'], 1)
        self.assertEqual(len(self._findings()), 2)
        internal = next(f for f in self._findings() if f.id != feed_finding.id)
        stored = self._link(advisory)
        self.assertEqual((stored.relinked['merged'], stored.relinked['rekeyed']), ([internal.id], []))
        self.db.session.expire_all()
        internal = self.db.session.get(type(internal), internal.id)
        self.assertTrue(internal.duplicate)
        self.assertEqual(internal.duplicate_of_id, feed_finding.id)
        self.assertEqual(internal.cve, CVE)
        self.assertEqual([f.id for f in self._open_findings()], [feed_finding.id])
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 0)
        self.assertEqual([f.id for f in self._open_findings()], [feed_finding.id])

    def test_an_advisory_published_with_the_cve_beside_a_feed_finding_opens_none(self):
        feed_finding = self._feed_first()
        advisory = self._draft(cve=CVE)
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        target = self.only()
        self.assertEqual((target['reason'], target['existing_id']), (self.inv.REASON_EXISTS, feed_finding.id))
        self.assertEqual([f.id for f in self._findings()], [feed_finding.id])

    def test_a_closed_internal_finding_keeps_its_decision_under_the_cve(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        advisory, finding = self._published_with_finding()
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', True,
                                              actor=human_actor(self.admin), reason='not reachable')
        self.assertTrue(ok, error)
        self._link(advisory)
        finding = self._findings()[0]
        self.assertTrue(finding.false_p)
        self.assertTrue(finding.unique_id_from_tool.startswith(f'derived:advisory|{CVE}|'))
        self.assertEqual(self.only()['reason'], self.inv.REASON_EXISTS)
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 0)

    def test_refusals(self):
        advisory = self._draft()
        with self.assertRaises(self.ias.AdminInputError):
            self._link(advisory)                       # a draft takes its CVE in the form
        self.ias.publish(self.db.session, advisory.id, self.admin)
        with self.assertRaises(self.ias.AdminInputError):
            self._link(advisory, cve='CVE-26-1')
        self._link(advisory, cve=' cve-2026-12345 ')
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(type(advisory), advisory.id).cve, CVE)
        with self.assertRaises(self.ias.AdminInputError):
            self._link(advisory, cve='CVE-2026-99999')   # a linked CVE is not changed
        self.assertEqual(len(self._audits('internal_advisory_cve_link')), 1)


class WithdrawalTest(_Merge):

    def _other_feed_row(self):
        """A feed row of another CVE in npm: the ecosystem still holds feed data (a withdrawal may close)."""
        self.advisory('GHSA-other-0001', 'CVE-2026-00002', 'npm', 'other-pkg', source='github_advisory')

    def test_the_internal_advisory_withdrawn_while_a_feed_row_remains_keeps_the_finding(self):
        advisory, finding = self._published_with_finding()
        self._link(advisory)
        self.advisory('GHSA-feed-0001', CVE, 'npm', 'left-pad', rng='< 1.4.2', source='github_advisory')
        self._other_feed_row()
        with patch.object(self.inv, '_advisory_fresh', return_value=True):
            self.ias.withdraw(self.db.session, advisory.id, self.admin, reason='The feed carries it now')
        self.assertEqual(self._intel_rows(advisory.advisory_id), [])
        self.assertTrue(self._open(self._findings()[0]), 'the feed row still affects the version')

    def test_the_feed_withdrawn_while_the_internal_advisory_remains_keeps_the_finding(self):
        from services.vuln_intel_service import _delete_withdrawn_advisories
        feed_finding = self._feed_first()
        advisory = self._draft(cve=CVE)
        self.ias.publish(self.db.session, advisory.id, self.admin)
        self._other_feed_row()
        _delete_withdrawn_advisories(self.db.session, {'GHSA-feed-0001'})
        self.db.session.commit()
        with patch.object(self.inv, '_advisory_fresh', return_value=True):
            self.inv.lifecycle_pass(self.db.session, settings=self.settings)
            self.assertTrue(self._open(self._findings()[0]), 'the internal advisory still affects the version')
            # Both gone: the finding closes as withdrawn.
            self.ias.withdraw(self.db.session, advisory.id, self.admin, reason='Fixed upstream')
        finding = self._findings()[0]
        self.assertEqual(finding.id, feed_finding.id)
        self.assertTrue(finding.out_of_scope)


class ScannerTest(_Merge):

    def test_k11_a_scanner_reporting_the_linked_cve_verifies_the_finding(self):
        advisory, finding = self._published_with_finding()
        scanner = self.scanner_finding(CVE, 'left-pad', '1.0.0')
        self.inv.lifecycle_pass(self.db.session, settings=self.settings)
        self.assertTrue(self._open(self._findings()[0]), 'no scanner can report an INT- key')
        self._link(advisory)
        finding = self._findings()[0]
        self.assertTrue(finding.duplicate)
        self.assertEqual(finding.duplicate_of_id, scanner.id)

    def test_k12_counts_once_a_cve_is_linked_from_the_feed_rows_time(self):
        advisory, finding = self._published_with_finding()
        self.db.session.execute(text("UPDATE n_advisory_intel SET published_at = :t WHERE source = 'internal'"),
                                {'t': now() - timedelta(days=30)})
        self.db.session.commit()
        self._link(advisory)
        self.scan([('npm', '', 'left-pad', '1.0.0')], tool=DC, title='stream')
        self.scan([('npm', '', 'left-pad', '1.0.0')], tool=DC, title='second stream')
        self.inv.lifecycle_pass(self.db.session, settings=self.settings)
        self.assertEqual(self._events(finding.id, self.inv.EVENT_UNCONFIRMED), 0,
                         'an internal row starts no scanner clock, a CVE linked to it or not')
        self.advisory('GHSA-feed-0001', CVE, 'npm', 'left-pad', rng='< 1.4.2', source='github_advisory',
                      created_at=now() - timedelta(days=10))
        self.inv.lifecycle_pass(self.db.session, settings=self.settings)
        self.assertGreater(self._events(finding.id, self.inv.EVENT_UNCONFIRMED), 0)

    def test_k12_a_scan_before_the_feed_knew_the_cve_is_no_unconfirmed_run(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')], scan_date=date.today() - timedelta(days=5))
        advisory = self._draft(cve=CVE)
        self.ias.publish(self.db.session, advisory.id, self.admin)
        self.db.session.execute(text("UPDATE n_advisory_intel SET published_at = :t WHERE source = 'internal'"),
                                {'t': now() - timedelta(days=30)})
        self.db.session.commit()
        self.assertFalse(self.only()['scanner_ran_after_advisory'])
        self.advisory('GHSA-feed-0001', CVE, 'npm', 'left-pad', rng='< 1.4.2', source='github_advisory',
                      created_at=now() - timedelta(days=10))
        self.assertTrue(self.only()['scanner_ran_after_advisory'])


class RouteAndPageTest(_Merge):

    def test_the_route_links_the_cve(self):
        advisory, finding = self._published_with_finding()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True
        response = client.get(f'/advisories/internal/{advisory.id}')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'data-link-cve-form', response.data)
        response = client.post(f'/advisories/internal/{advisory.id}/link-cve', data={'cve': CVE})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._findings()[0].cve, CVE)
        response = client.get(f'/advisories/internal/{advisory.id}')
        self.assertNotIn(b'data-link-cve-form', response.data)

    def test_the_cve_page_labels_an_internal_row_as_an_internal_advisory(self):
        from services.cve_page_service import build_cve_page
        advisory = self._draft(cve=CVE)
        self.ias.publish(self.db.session, advisory.id, self.admin)
        with self.app.test_request_context('/'):
            page = build_cve_page(self.db.session, CVE, product_ids=None)
            self.assertEqual((page.title, page.title_source), ('Left-pad RCE (internal notice)', 'Internal advisory'))
            self.assertEqual([(r.url, r.source) for r in page.references if r.url == 'https://example.test/notice'],
                             [('https://example.test/notice', 'Internal advisory')])
            self.assertIn('Internal advisory', page.packages_source)
            self.assertNotIn('OSV', [r.source for r in page.references])
        self.advisory('GHSA-feed-0001', CVE, 'npm', 'left-pad', rng='< 1.4.2', summary='Feed title')
        with self.app.test_request_context('/'):
            page = build_cve_page(self.db.session, CVE, product_ids=None)
            self.assertEqual((page.title, page.title_source), ('Feed title', 'OSV'), 'a feed title goes first')


if __name__ == '__main__':
    unittest.main()
