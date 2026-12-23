"""CPE-02 part 8 — a person's answer on the CPE card, and the same-jar set one decision applies to.

Plan: internal plan CPE-02, §4 ("Geri bildirim ve aynı jar triage'ı") and K1 = (a): the
card offers "Agree — mark false positive" for a refuted or likely refuted result and closes only on that click,
through the shared `mark_false_positive` path. A sibling of the same test, package and version whose own result is
anything else (`supported` above all) is never marked false positive with it: it is listed as "not included" and asks
for its own decision. Access (developer and up), CSRF and the audit row are checked; other false-positive paths record
the same agreement as a label.
"""
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_cpe_02_finding_card import CASES, CpeUiCase, evidence  # noqa: E402


def _url(finding_id):
    return f'/finding/{finding_id}/cpe-check/feedback'


class _JarCase(CpeUiCase):
    """One jar, five open CVEs and a closed one: A and B refuted on elastic:elasticsearch (A is clicked), C supported
    by an OSS Index claim, D blind, E refuted on another product; F refuted but already closed."""

    def setUp(self):
        super().setUp()
        self.a = self.finding('CVE-2026-94398')
        self.b = self.finding('CVE-2026-82294')
        self.c = self.finding('CVE-2026-82300', result='supported')
        self.d = self.finding('CVE-2026-94397', result='blind')
        self.e = self.finding('CVE-2026-94399', evidence_=evidence('elastic:kibana'), basis=['fix_invariant'])
        self.f = self.finding('CVE-2026-94396', open_=False)
        self.other_test = self.finding('CVE-2026-94401', test_id=self.test2_id)

    def post(self, finding_id, uid='cpe8-dev', **form):
        return self.login(uid).post(_url(finding_id), data=form)

    def audit(self, action='cpe_check_feedback'):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()


class SameJarTestCase(_JarCase):

    def test_the_set_includes_only_same_product_refutations_and_lists_every_other_sibling(self):
        from services.cpe_check_service import same_jar_set
        jar = same_jar_set(self.db.session, self.a, self.verdict(self.a.id))
        # In CVE order: CVE-2026-82294 (B), then CVE-2026-94398 (A, the clicked one).
        self.assertEqual([(i['id'], i['this']) for i in jar['included']], [(self.b.id, False), (self.a.id, True)])
        excluded = {i['id']: (i['result'], i['reason']) for i in jar['excluded']}
        self.assertEqual(excluded, {self.c.id: ('supported', 'own_result'), self.d.id: ('blind', 'own_result'),
                                    self.e.id: ('refuted', 'other_product')})
        self.assertNotIn(self.f.id, excluded)            # closed: not in the set at all
        self.assertNotIn(self.other_test.id, excluded)   # another test: another artifact

    def test_a_refutation_with_a_package_level_claim_is_never_included(self):
        from services.cpe_check_service import same_jar_set
        claimed = self.finding('CVE-2026-94402', evidence_=evidence(supporting=('package_scanner_confirms',)),
                               basis=['fix_invariant'])
        jar = same_jar_set(self.db.session, self.a, self.verdict(self.a.id))
        self.assertIn((claimed.id, 'package_confirmed'), [(i['id'], i['reason']) for i in jar['excluded']])

    def test_the_page_lists_the_set_in_the_confirmation(self):
        # FP-DECISION-CARD-01: the set is the decision card's "This artifact" scope, listed before its confirmation.
        html = self.page(self.a.id, uid='cpe8-dev')
        self.assertNotIn('id="cpeFpModal"', html)
        card = re.search(r'id="fpDecisionForm".*?</form>', html, re.S).group(0)
        included = re.search(r'data-fpdc-included>(.*?)data-fpdc-excluded', card, re.S).group(1)
        self.assertIn('CVE-2026-94398', included)
        self.assertIn('CVE-2026-82294', included)
        excluded = re.search(r'data-fpdc-excluded>(.*?)</div>', card, re.S).group(1)
        self.assertIn('CVE-2026-82300', excluded)
        self.assertIn('(own result: Confirmed at package level)', excluded)
        self.assertIn('(own result: Cannot check)', excluded)
        self.assertIn('Mark 2 findings false positive?', card)


class AgreeFalsePositiveTestCase(_JarCase):

    def test_agreeing_closes_the_included_set_only_and_labels_it(self):
        response = self.post(self.a.id, action='agree_fp', notes='same jar, server CVEs')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.state(self.a.id), (True, False))
        self.assertEqual(self.state(self.b.id), (True, False))
        for sibling in (self.c, self.d, self.e):
            with self.subTest(sibling=sibling.cve):
                self.assertEqual(self.state(sibling.id), (False, True))
                self.assertIsNone(self.verdict(sibling.id).cpe_human_action)
        for closed in (self.a, self.b):
            row = self.verdict(closed.id)
            self.assertEqual((row.cpe_human_action, row.cpe_human_action_by_id), ('agree_fp', 'cpe8-dev'))
            self.assertEqual(row.cpe_human_action_notes, 'same jar, server CVEs')

    def test_a_supported_sibling_is_never_marked_false_positive(self):
        self.post(self.a.id, action='agree_fp')
        self.assertEqual(self.state(self.c.id), (False, True))
        from models.native import NativeFindingLifecycleEvent
        self.assertEqual(self.db.session.query(NativeFindingLifecycleEvent)
                         .filter_by(finding_id=self.c.id, new_state='false_positive').count(), 0)

    def test_the_audit_row_names_what_was_closed_and_what_was_left_out(self):
        self.post(self.a.id, action='agree_fp', notes='n')
        rows = self.audit()
        self.assertEqual(len(rows), 1)
        detail = rows[0].detail
        self.assertIn('CPE check agree_fp', detail)
        self.assertIn(f'closed #{self.a.id}', detail.replace(f'#{self.b.id}, ', '').replace(f', #{self.b.id}', ''))
        self.assertIn(f'#{self.c.id} CVE-2026-82300 (supported: own_result)', detail)
        self.assertEqual(rows[0].target_id, str(self.a.id))
        # The sibling closed with it has its own false-positive audit row.
        self.assertIn(str(self.b.id), [r.target_id for r in self.audit('mark_false_positive')])

    def test_the_fp_goes_through_the_shared_path(self):
        from services import false_positive_service
        with mock.patch.object(false_positive_service, 'mark_false_positive',
                               wraps=false_positive_service.mark_false_positive) as spy:
            self.post(self.a.id, action='agree_fp')
        self.assertEqual(sorted(call.args[0] for call in spy.call_args_list), sorted([self.a.id, self.b.id]))
        self.assertTrue(all(call.kwargs['commit'] is False for call in spy.call_args_list))

    def test_clicking_a_sibling_outside_the_offer_is_refused(self):
        for finding in (self.c, self.d):
            with self.subTest(finding=finding.cve):
                self.post(finding.id, action='agree_fp')
                self.assertEqual(self.state(finding.id), (False, True))
        self.assertEqual(self.audit(), [])


class K1AndSwitchTestCase(_JarCase):

    def test_no_fp_button_while_k1s_switch_is_off(self):
        from services import cpe_check_service as ccs
        with mock.patch.object(ccs, 'MANUAL_FP_SUGGESTION', False):
            html = self.page(self.a.id, uid='cpe8-dev')
            self.assertIn('id="cpeCheckCard"', html)
            self.assertNotIn('cpeFpModal', html)
            self.assertNotIn('Agree — mark false positive', self.card_html(html) + html[html.find('cpeFeedbackForm'):])
            self.assertIn('value="agree_keep_open"', html)
            self.post(self.a.id, action='agree_fp')
            self.assertEqual(self.state(self.a.id), (False, True))
            self.post(self.a.id, action='agree_keep_open')
        self.assertEqual(self.verdict(self.a.id).cpe_human_action, 'agree_keep_open')

    def test_with_the_check_off_there_is_no_card_and_no_answer(self):
        self.settings.set('CPE_CHECK_ENABLED', 'false')
        self.assertNotIn('cpeCheckCard', self.page(self.a.id, uid='cpe8-dev'))
        self.post(self.a.id, action='agree_fp')
        self.post(self.a.id, action='disagree', notes='x')
        self.assertEqual(self.state(self.a.id), (False, True))
        self.assertIsNone(self.verdict(self.a.id).cpe_human_action)


class AccessAndCsrfTestCase(_JarCase):

    def test_a_user_without_access_changes_nothing(self):
        response = self.post(self.a.id, uid='cpe8-out', action='agree_fp')
        self.assertIn(response.status_code, (302, 403, 404))
        self.assertEqual(self.state(self.a.id), (False, True))
        self.assertIsNone(self.verdict(self.a.id).cpe_human_action)
        self.assertNotIn('cpeFeedbackForm', self.login('cpe8-out').get(f'/finding/{self.a.id}').get_data(as_text=True))

    def test_the_form_posts_with_its_csrf_token_and_not_without_it(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            html = self.page(self.a.id, uid='cpe8-dev')
            # FP-DECISION-CARD-01: the CPE answer is the decision card's "This check is wrong" button, which posts the
            # card's form (and its token) to this route.
            form = re.search(r'<form action="([^"]+)" method="POST"[^>]*id="fpDecisionForm".*?</form>', html, re.S)
            self.assertEqual(form.group(1), f'/finding/{self.a.id}/decision')
            self.assertIn(f'formaction="{_url(self.a.id)}"', form.group(0))
            token = re.search(r'name="csrf_token" value="([^"]+)"', form.group(0)).group(1)
            refused = self.client.post(_url(self.a.id), data={'action': 'agree_keep_open'})
            self.assertEqual(refused.status_code, 400)
            self.assertIsNone(self.verdict(self.a.id).cpe_human_action)
            accepted = self.client.post(_url(self.a.id), data={'action': 'agree_keep_open', 'csrf_token': token})
            self.assertEqual(accepted.status_code, 302)
            self.assertEqual(self.verdict(self.a.id).cpe_human_action, 'agree_keep_open')
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False


class KeepOpenAndDisagreeTestCase(_JarCase):

    def test_keep_open_labels_the_set_and_closes_nothing(self):
        self.post(self.a.id, action='agree_keep_open')
        for finding in (self.a, self.b):
            self.assertEqual(self.state(finding.id), (False, True))
            self.assertEqual(self.verdict(finding.id).cpe_human_action, 'agree_keep_open')
        self.assertIsNone(self.verdict(self.c.id).cpe_human_action)
        self.assertEqual(len(self.audit()), 1)

    def test_disagreeing_needs_a_note(self):
        self.post(self.a.id, action='disagree')
        self.assertIsNone(self.verdict(self.a.id).cpe_human_action)
        self.post(self.a.id, action='disagree', notes='the client really is affected')
        row = self.verdict(self.a.id)
        self.assertEqual((row.cpe_human_action, row.cpe_human_action_notes),
                         ('disagree', 'the client really is affected'))
        self.assertEqual(self.state(self.a.id), (False, True))

    def test_a_second_answer_never_replaces_the_first(self):
        self.post(self.a.id, action='disagree', notes='no')
        self.post(self.a.id, action='agree_fp')
        self.assertEqual(self.verdict(self.a.id).cpe_human_action, 'disagree')
        self.assertEqual(self.state(self.a.id), (False, True))
        html = self.page(self.a.id, uid='cpe8-dev')
        self.assertIn('data-cpe-human="disagree"', html)
        self.assertNotIn('cpeFeedbackForm', html)

    def test_an_unknown_action_changes_nothing(self):
        self.post(self.a.id, action='close_everything')
        self.assertIsNone(self.verdict(self.a.id).cpe_human_action)
        self.assertEqual(self.audit(), [])


class OtherPathsLabelTestCase(_JarCase):

    def test_the_status_toggle_records_the_agreement_on_a_refuted_row_only(self):
        client = self.login('cpe8-dev')
        client.post(f'/finding/{self.a.id}/status', data={'type': 'false_p', 'value': 'true', 'note': 'by hand'})
        client.post(f'/finding/{self.c.id}/status', data={'type': 'false_p', 'value': 'true', 'note': 'by hand'})
        self.assertEqual(self.state(self.a.id)[0], True)
        self.assertEqual(self.verdict(self.a.id).cpe_human_action, 'agree_fp')
        self.assertEqual(self.state(self.c.id)[0], True)
        self.assertIsNone(self.verdict(self.c.id).cpe_human_action)   # supported: nothing to agree with

    def test_a_bulk_false_positive_records_it_too(self):
        client = self.login('cpe8-dev')
        response = client.post('/projects/bulk', data={
            'action': 'false_p', 'finding_ids': f'[{self.b.id}]', 'note': 'bulk', 'return_url': '/findings'})
        self.assertIn(response.status_code, (302, 303))
        self.assertEqual(self.state(self.b.id)[0], True)
        self.assertEqual(self.verdict(self.b.id).cpe_human_action, 'agree_fp')


if __name__ == '__main__':
    unittest.main()
