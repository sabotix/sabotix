"""FP-DECISION-CARD-01 part 2 — `POST /finding/<id>/decision`.

Plan: internal plan FP-DECISION-CARD-01 §3.4, §3.8 and part 2. The route asks the same two capability
decisions the card was drawn with, resolves the artifact scope on the server (the form only says "finding" or
"artifact"), commits the decision and its audit row together (one decision row per finding), queues the AI's review of
the person's decision once, never per finding, and redirects to the card. A viewer gets 403; a KEV finding is closable
by a person.
"""
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_fpdc_01_service import GO_PKG, REASON, FpdcCase  # noqa: E402


class RouteTestCase(FpdcCase):

    def post(self, finding_id, uid='cpe8-dev', **form):
        return self.login(uid).post(f'/finding/{finding_id}/decision', data=form)

    def nothing_written(self, *findings):
        for f in findings:
            self.assertEqual(self.state(f.id), (False, True), f.cve)
            row = self.verdict(f.id)
            self.assertIsNone(row.cpe_human_action, f.cve)
            self.assertIsNone(row.human_action, f.cve)
        self.assertEqual(self.audits('mark_false_positive'), [])
        self.assertEqual(self.audits('finding_kept_valid'), [])

    def test_the_artifact_scope_closes_exactly_the_set_the_card_listed(self):
        a, b, c, d = self.jar()
        html = self.page(a.id, uid='cpe8-dev')
        listed = set(re.findall(r'CVE-\d{4}-\d+', re.search(r'data-fpdc-included>(.*?)data-fpdc-excluded', html,
                                                             re.S).group(1)))
        # Anything else in the form is ignored: the set is read from the stored rows.
        response = self.post(a.id, decision='false_positive', scope='artifact', reason=REASON,
                             ids=str(d.id), finding_ids=f'{d.id}', included=f'{d.id}')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'/finding/{a.id}#fpDecisionCard'))
        closed = {f.cve for f in (a, b, c, d) if self.state(f.id) == (True, False)}
        self.assertEqual(closed, listed)
        self.assertEqual(closed, {a.cve, b.cve, c.cve})
        for f in (a, b, c):
            self.assert_one_decision_row(f.id, 'mark_false_positive')
        self.assertEqual(self.state(d.id), (False, True))

    def test_a_sibling_blocked_by_adv09_is_listed_as_not_included_and_stays_open(self):
        a, b, c, d = self.jar()
        self.candidate(b, state='affected_untracked',
                       packages=[{'ecosystem': 'Go', 'name': GO_PKG, 'version': '8.0.0', 'affected': True}])
        html = self.page(a.id, uid='cpe8-dev')
        included = re.search(r'data-fpdc-included>(.*?)data-fpdc-excluded', html, re.S).group(1)
        self.assertNotIn(b.cve, included)
        self.assertEqual(set(re.findall(r'CVE-\d{4}-\d+', included)), {a.cve, c.cve})
        self.assertIn(f'data-fpdc-excluded-item="{b.id}" data-fpdc-excluded-reason="only_record"', html)
        self.assertIn('only record in this test', html)
        self.assertIn('Mark 2 findings false positive?', html)
        self.post(a.id, decision='false_positive', scope='artifact', reason=REASON)
        self.assertEqual({f.cve for f in (a, b, c, d) if self.state(f.id) == (True, False)}, {a.cve, c.cve})
        self.assertEqual(self.state(b.id), (False, True))
        self.assertIsNone(self.verdict(b.id).cpe_human_action)
        self.assertEqual(self.audits('mark_false_positive', b.id), [])

    def test_valid_keeps_the_finding_open_with_one_kept_valid_row(self):
        a, b, *_ = self.jar()
        response = self.post(a.id, decision='valid', scope='finding', reason='The client bundles the server.')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.state(a.id), (False, True))
        self.assert_one_decision_row(a.id, 'finding_kept_valid')
        self.assertEqual(self.verdict(a.id).cpe_human_action, 'disagree')
        self.assertIsNone(self.verdict(b.id).cpe_human_action)
        audit = self.audits('finding_kept_valid', a.id)[0]
        self.assertEqual((audit.actor_type, audit.user_id), ('human', 'cpe8-dev'))

    def test_a_reason_is_required_and_an_unknown_decision_or_scope_changes_nothing(self):
        a, b, c, d = self.jar()
        self.post(a.id, decision='false_positive', scope='finding', reason='   ')
        self.post(a.id, decision='close_everything', scope='finding', reason=REASON)
        self.post(a.id, decision='false_positive', scope='everything', reason=REASON)
        self.nothing_written(a, b, c, d)

    def test_a_forged_artifact_scope_is_refused(self):
        lone = self.finding('CVE-2026-93001', component='lone-lib')
        self.candidate(lone)
        self.post(lone.id, decision='false_positive', scope='artifact', reason=REASON)
        self.nothing_written(lone)

    def test_a_viewer_gets_no_actions_and_a_403(self):
        a, b, c, d = self.jar()
        html = self.page(a.id, uid='fpdc-viewer')
        self.assertIn('data-fp-decision-card', html)
        self.assertNotIn('id="fpDecisionForm"', html)
        self.assertIn('Developer access is required to decide.', html)
        for decision in ('false_positive', 'valid'):
            response = self.post(a.id, uid='fpdc-viewer', decision=decision, scope='finding', reason=REASON)
            self.assertEqual(response.status_code, 403)
        self.nothing_written(a, b, c, d)

    def test_a_user_without_access_is_turned_away(self):
        a, b, c, d = self.jar()
        response = self.post(a.id, uid='cpe8-out', decision='false_positive', scope='finding', reason=REASON)
        self.assertIn(response.status_code, (302, 403, 404))
        self.nothing_written(a, b, c, d)

    def test_an_excluded_project_shows_the_checks_and_takes_no_decision(self):
        a, b, c, d = self.jar()
        self.settings.set('EXCLUDED_TYPES', 'cpe8-portfolio')
        html = self.page(a.id, uid='cpe8-dev')
        self.assertIn('data-fp-decision-card', html)
        self.assertNotIn('id="fpDecisionForm"', html)
        self.assertIn('Project is excluded by policy.', html)
        response = self.post(a.id, decision='false_positive', scope='finding', reason=REASON)
        self.assertEqual(response.status_code, 302)
        self.nothing_written(a, b, c, d)

    def test_a_kev_and_urgent_finding_is_closed_by_a_developer(self):
        from models.native import NativeFinding, NativeVulnIntel
        a, *_ = self.jar()
        self.db.session.add(NativeVulnIntel(cve=a.cve, kev_listed=True))
        self.db.session.query(NativeFinding).filter_by(id=a.id).update({'risk_level': 'Urgent'})
        self.db.session.commit()
        html = self.page(a.id, uid='cpe8-dev')
        self.assertIn('KEV · Urgent — nothing closes this finding automatically; a person decides.', html)
        self.post(a.id, decision='false_positive', scope='finding', reason=REASON)
        self.assertEqual(self.state(a.id), (True, False))
        self.assert_one_decision_row(a.id, 'mark_false_positive')

    def test_the_adv09_case_refuses_the_false_positive_and_keeps_the_agreement(self):
        a = self.finding('CVE-2026-93100', component='adv09-lib')
        self.candidate(a, state='affected_untracked',
                       packages=[{'ecosystem': 'Go', 'name': GO_PKG, 'version': '8.0.0', 'affected': True}])
        html = self.page(a.id, uid='cpe8-dev')
        self.assertNotIn('data-fpdc-mark', html)
        self.assertIn('data-fpdc-blocker', html)
        self.post(a.id, decision='false_positive', scope='finding', reason=REASON)
        self.nothing_written(a)
        self.post(a.id, decision='valid', scope='finding', reason=REASON)
        self.assertEqual(self.verdict(a.id).human_action, 'cross_ecosystem_agree_keep_open')
        self.assertEqual(self.state(a.id), (False, True))

    def test_the_ai_review_of_the_decision_is_queued_once_for_the_closed_set(self):
        import routes.projects as projects_routes
        from services import ai_review_service
        a, b, c, _ = self.jar()
        with mock.patch.object(ai_review_service, 'queue_reviews_for_bulk_false_positives', return_value=0) as queue, \
                mock.patch.object(projects_routes, 'trigger_ai_review') as single:
            self.post(a.id, decision='false_positive', scope='artifact', reason=REASON)
        self.assertEqual(queue.call_count, 1)
        self.assertEqual(set(queue.call_args.args[2]), {a.id, b.id, c.id})
        self.assertEqual(set(queue.call_args.args[2].values()), {REASON})
        single.assert_not_called()

    def test_the_card_posts_with_its_csrf_token_and_not_without_it(self):
        a, *_ = self.jar()
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            html = self.page(a.id, uid='cpe8-dev')
            form = re.search(r'<form action="([^"]+)" method="POST"[^>]*id="fpDecisionForm".*?</form>', html, re.S)
            self.assertEqual(form.group(1), f'/finding/{a.id}/decision')
            token = re.search(r'name="csrf_token" value="([^"]+)"', form.group(0)).group(1)
            refused = self.client.post(form.group(1), data={'decision': 'valid', 'scope': 'finding', 'reason': REASON})
            self.assertEqual(refused.status_code, 400)
            self.assertEqual(self.audits('finding_kept_valid'), [])
            accepted = self.client.post(form.group(1), data={'decision': 'valid', 'scope': 'finding',
                                                             'reason': REASON, 'csrf_token': token})
            self.assertEqual(accepted.status_code, 302)
            self.assert_one_decision_row(a.id, 'finding_kept_valid')
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False

    def test_this_check_is_wrong_posts_the_cards_reason_to_the_checks_own_route(self):
        a, b, *_ = self.jar()
        response = self.login('cpe8-dev').post(f'/finding/{a.id}/cpe-check/feedback',
                                               data={'action': 'disagree', 'reason': 'The client is affected.',
                                                     'decision': '', 'scope': 'finding'})
        self.assertEqual(response.status_code, 302)
        row = self.verdict(a.id)
        self.assertEqual((row.cpe_human_action, row.cpe_human_action_notes), ('disagree', 'The client is affected.'))
        self.assertIsNone(row.human_action)            # the identity check is still open
        self.assertEqual(self.state(a.id), (False, True))
        html = self.page(a.id, uid='cpe8-dev')
        self.assertIn('data-fpdc-decided="cpe"', html)
        self.assertIn('id="fpDecisionForm"', html)     # the identity check still waits for a decision


if __name__ == '__main__':
    unittest.main()
