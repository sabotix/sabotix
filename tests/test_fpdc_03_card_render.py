"""FP-DECISION-CARD-01 part 3 — the decision card's markup on the finding page.

Plan: internal plan FP-DECISION-CARD-01 §3 (one card, two actions, collapsed Details), §3.5 ("This check
is wrong" on the check's own route), §3.6 (blocker, disagreement), §3.8 (read only) and §3.9 (keyboard and screen
reader: a section labelled by its title, a list of verdicts, native disclosures, a radiogroup that is not a fieldset,
a labelled and required reason, nothing auto-focused, an inline confirmation instead of a modal or confirm()). The old
forms (identity, CPE, AI apply) are not drawn while the card is.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_fpdc_01_service import GO_PKG, FpdcCase  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD_FORMS = ('id="crossEcosystemForm"', 'id="cpeFeedbackForm"', 'id="cpeFpModal"', 'id="advisoryTriageForm"',
             'apply-false-positive', 'Agree — mark false positive', 'Review &amp; apply AI recommendation')


def card_of(html):
    match = re.search(r'<section id="fpDecisionCard".*?</section>\s*(?=<!-- Assessment Section)', html, re.S)
    return match.group(0) if match else ''


class CardRenderTestCase(FpdcCase):

    def test_one_card_with_three_lines_two_actions_and_no_old_form(self):
        a, *_ = self.jar()
        self.ai(a)
        html = self.page(a.id, uid='cpe8-dev')
        self.assertEqual(html.count('id="fpDecisionCard"'), 1)
        card = card_of(html)
        self.assertTrue(card)
        self.assertIn('aria-labelledby="fpDecisionTitle"', card)
        self.assertIn('id="fpDecisionTitle"', card)
        self.assertEqual(re.findall(r'data-fpdc-check="(\w+)"', card), ['identity', 'cpe', 'ai'])
        self.assertIn('<ul class="fpdc-checks"', card)
        self.assertIn('All 3 checks point to a false positive.', card)
        self.assertIn('Three checks, one decision.', card)
        # Two actions, in this order, both submit buttons named "decision"; the accent primary and an outline, no yellow.
        actions = re.search(r'data-fpdc-actions>(.*?)</div>', card, re.S).group(1)
        self.assertEqual(re.findall(r'name="decision" value="(\w+)"', actions), ['false_positive', 'valid'])
        self.assertIn('btn-primary', actions)
        self.assertIn('btn-outline-secondary', actions)
        self.assertNotIn('btn-warning', card)
        for needle in OLD_FORMS:
            self.assertNotIn(needle, html, needle)

    def test_details_are_collapsed_and_each_carries_this_check_is_wrong(self):
        a, *_ = self.jar()
        self.ai(a)
        card = card_of(self.page(a.id, uid='cpe8-admin'))
        details = re.findall(r'<details class="fpdc-details"[^>]*>', card)
        self.assertEqual(len(details), 3)
        self.assertFalse(any(' open' in d for d in details))
        self.assertIn(f'formaction="/finding/{a.id}/advisory-verdict/cross-ecosystem"', card)
        self.assertIn(f'formaction="/finding/{a.id}/cpe-check/feedback"', card)
        # The AI's "wrong" posts to the assessment route: admin and sec_admin only, as today.
        self.assertIn(f'formaction="/finding/{a.id}/ai-review/assess"', card)
        self.assertIn('name="human_assessment" value="incorrect"', card)
        self.assertIn('name="review_id"', card)
        developer = card_of(self.page(a.id, uid='cpe8-dev'))
        self.assertNotIn('/ai-review/assess', developer)
        # The checks' own bodies are in the Details, and drawn once on the page.
        html = self.page(a.id, uid='cpe8-dev')
        self.assertEqual(html.count('id="crossEcosystemCard"'), 1)
        self.assertEqual(html.count('id="cpeCheckCard"'), 1)
        self.assertIn('id="crossEcosystemCard"', card)
        self.assertIn('id="cpeCheckCard"', card)

    def test_reason_scope_and_confirmation_markup(self):
        a, *_ = self.jar()
        card = card_of(self.page(a.id, uid='cpe8-dev'))
        reason = re.search(r'<textarea[^>]*id="fpDecisionReason"[^>]*>', card).group(0)
        for attr in ('name="reason"', 'required', 'aria-required="true"', 'aria-describedby="fpDecisionReasonHint"',
                     'maxlength="2000"'):
            self.assertIn(attr, reason)
        self.assertIn('<label for="fpDecisionReason"', card)
        self.assertIn('Prefilled from the checks — edit freely.', card)
        self.assertIn('Package identity: the advisories name', card)
        self.assertIn('role="radiogroup" aria-labelledby="fpScopeLabel"', card)
        self.assertNotIn('<fieldset', card)
        radios = re.findall(r'<input type="radio" name="scope" value="(\w+)"( checked)?', card)
        self.assertEqual(radios, [('finding', ' checked'), ('artifact', '')])
        self.assertIn('This artifact: every open finding of elasticsearch-rest-client 8.18.8 in this test with the same '
                      'CPE result (3 CVEs)', card)
        self.assertIn('aria-live="polite"', card)
        confirm = re.search(r'<div class="fpdc-confirm"[^>]*>', card).group(0)
        self.assertIn('role="group"', confirm)
        self.assertIn('hidden', confirm)
        self.assertIn('Mark 3 findings false positive?', card)
        self.assertIn('Mark this finding false positive?', card)
        self.assertNotIn('autofocus', card)
        self.assertNotIn('onclick', card)
        self.assertNotIn('data-confirm-message', card)
        self.assertNotIn('<script', card)

    def test_a_single_check_has_no_scope_and_counts_one(self):
        lone = self.finding('CVE-2026-95001', component='lone-lib', result=None)
        self.ai(lone)
        card = card_of(self.page(lone.id, uid='cpe8-dev'))
        self.assertEqual(re.findall(r'data-fpdc-check="(\w+)"', card), ['ai'])
        self.assertIn('1 check points to a false positive.', card)
        self.assertNotIn('role="radiogroup"', card)
        self.assertIn('<input type="hidden" name="scope" value="finding">', card)
        self.assertNotIn('Three checks, one decision.', card)

    def test_the_checks_disagree(self):
        a, *_ = self.jar()
        self.ai(a, lean='valid', confidence=0.72)
        card = card_of(self.page(a.id, uid='cpe8-dev'))
        self.assertIn('data-fpdc-summary="warn"', card)
        self.assertIn('The checks disagree: 2 point to a false positive, the AI says the finding is valid.', card)
        self.assertIn('fpdc-chip-valid', card)
        self.assertIn('AI review: valid at 72%:', card)

    def test_the_adv09_blocker_variant(self):
        a = self.finding('CVE-2026-95100', component='adv09-lib')
        self.candidate(a, state='affected_untracked',
                       packages=[{'ecosystem': 'Go', 'name': GO_PKG, 'version': '8.0.0', 'affected': True}])
        card = card_of(self.page(a.id, uid='cpe8-dev'))
        self.assertNotIn('data-fpdc-mark', card)
        self.assertNotIn('data-fpdc-confirm', card)
        self.assertIn('value="valid"', card)
        self.assertIn('data-fpdc-blocker', card)
        self.assertIn(GO_PKG, re.search(r'data-fpdc-blocker>(.*?)</p>', card, re.S).group(1))
        self.assertNotIn('role="radiogroup"', card)

    def test_the_read_only_viewer_variant(self):
        a, *_ = self.jar()
        card = card_of(self.page(a.id, uid='fpdc-viewer'))
        self.assertTrue(card)
        self.assertNotIn('<form', card)
        self.assertNotIn('<textarea', card)
        self.assertNotIn('name="decision"', card)
        self.assertNotIn('data-fpdc-wrong', card)
        self.assertIn('Developer access is required to decide.', card)
        self.assertEqual(re.findall(r'data-fpdc-check="(\w+)"', card), ['identity', 'cpe'])

    def test_kev_and_urgent_head(self):
        from models.native import NativeFinding, NativeVulnIntel
        a, *_ = self.jar()
        self.db.session.add(NativeVulnIntel(cve=a.cve, kev_listed=True))
        self.db.session.query(NativeFinding).filter_by(id=a.id).update({'risk_level': 'Urgent'})
        self.db.session.commit()
        card = card_of(self.page(a.id, uid='cpe8-dev'))
        self.assertIn('data-fpdc-kev', card)
        self.assertIn('KEV · Urgent — nothing closes this finding automatically; a person decides.', card)
        self.assertIn('lang="en">KEV</span>', card)

    def test_no_card_without_a_check_or_once_closed_and_the_old_layout_returns(self):
        plain = self.finding('CVE-2026-95200', component='plain-lib', result='suspect')
        self.assertNotIn('id="fpDecisionCard"', self.page(plain.id, uid='cpe8-dev'))
        closed = self.finding('CVE-2026-95201', component='closed-lib', open_=False)
        html = self.page(closed.id, uid='cpe8-dev')
        self.assertNotIn('id="fpDecisionCard"', html)
        self.assertIn('id="cpeCheckCard"', html)

    def test_turkish(self):
        a, *_ = self.jar()
        card = card_of(self.page(a.id, uid='cpe8-dev', locale='tr'))
        for text in ('Karar', 'Paket kimliği', 'Yanlış pozitif olarak işaretle', 'Geçerli — açık tut', 'Gerekçe',
                     'Yalnız bu bulgu', 'Denetimlerden önceden dolduruldu — serbestçe düzenleyin.'):
            self.assertIn(text, card, text)

    def test_the_partial_uses_tokens_and_no_inline_script(self):
        with open(os.path.join(ROOT, 'templates', 'partials', 'fp_decision_card.html'), encoding='utf-8') as fh:
            source = fh.read()
        self.assertIsNone(re.search(r'#[0-9a-fA-F]{3,8}\b', source.replace('#fpDecisionCard', '')
                                    .replace('#advisoryIdentityCard', '').replace('#ai-assessment', '')))
        self.assertNotIn('<script', source)
        self.assertNotIn('style="', source)
        with open(os.path.join(ROOT, 'static', 'css', 'components.css'), encoding='utf-8') as fh:
            css = fh.read()
        block = css[css.index('FP-DECISION-CARD-01'):]
        self.assertIsNone(re.search(r'#[0-9a-fA-F]{3,8}\b', block))
        self.assertIn('@media (max-width: 480px)', block)
        with open(os.path.join(ROOT, 'static', 'js', 'secops.js'), encoding='utf-8') as fh:
            js = fh.read()
        self.assertIn('function initFpDecisionCard(section)', js)
        script = js[js.index('function initFpDecisionCard'):]
        self.assertNotIn('confirm(', script.split('window.initFpDecisionCard')[0])
        self.assertNotIn('alert(', script.split('window.initFpDecisionCard')[0])


if __name__ == '__main__':
    unittest.main()
