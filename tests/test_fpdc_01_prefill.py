"""FP-DECISION-CARD-01 part 1 — the decision card's prefilled reason and its summary line, per check mix, EN and TR.

Plan: internal plan FP-DECISION-CARD-01 §3.2 (the prefill: one clause per check that leans false positive,
built with eager gettext in the viewer's language, never cached) and §3.1/§3.6 (the summary: all agree, n of m, the
checks disagree). The checks are given as the dicts `fp_decision_service.checks_for` builds.
"""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_cpe_02_finding_card import CpeUiCase, evidence  # noqa: E402

FINDING = SimpleNamespace(id=1, cve='CVE-2023-28434', component_name='minio', component_version='7.2.20')
EV = evidence('minio:minio', refuting=(), corroborating=('repo_differs',),
              repo_package=[{'repo': 'github.com/minio/minio-py', 'basis': 'pypi'}],
              repo_cve=[{'repo': 'github.com/minio/minio', 'basis': 'nvd', 'anchored': True}], relation='differs')


def identity(lean='fp', **over):
    check = {'kind': 'identity', 'flavour': 'cross_ecosystem', 'lean': lean, 'decided': None, 'disagreed': False,
             'packages': ['Go:github.com/minio/minio'], 'ecosystem': 'PyPI', 'own_package': 'PyPI:minio'}
    check.update(over)
    return check


def cpe(lean='fp', result='likely_refuted', basis=('payload_clean', 'repo_anchored_differs'), ev=EV, **over):
    check = {'kind': 'cpe', 'lean': lean, 'result': result, 'basis': list(basis), 'evidence': ev, 'decided': None,
             'disagreed': False}
    check.update(over)
    return check


def ai(lean='fp', pct=90, reason_code='cpe_match_refuted', **over):
    review = SimpleNamespace(reasoning='The model reads the client as affected: the code path is shared. More text.')
    check = {'kind': 'ai', 'lean': lean, 'pct': pct, 'reason_code': reason_code, 'review': review, 'decided': None,
             'disagreed': False}
    check.update(over)
    return check


class PrefillTestCase(CpeUiCase):

    def prefill(self, checks, locale='en'):
        from flask_babel import force_locale
        from services.fp_decision_service import reason_prefill
        with self.app.test_request_context('/'), force_locale(locale):
            return reason_prefill(FINDING, checks)

    def summary(self, checks, locale='en'):
        from flask_babel import force_locale
        from services.fp_decision_service import summary
        with self.app.test_request_context('/'), force_locale(locale):
            return summary(checks)

    def test_three_checks_that_agree(self):
        text = self.prefill([identity(), cpe(), ai()])
        self.assertTrue(text.startswith('CVE-2023-28434 is a minio vulnerability; minio 7.2.20 does not carry the '
                                        'affected code.'), text)
        self.assertIn('Package identity: the advisories name Go:github.com/minio/minio only.', text)
        self.assertIn('CPE check: likely a different product, the fix is in another repository.', text)
        self.assertIn('AI review: CPE Match Refuted (90%).', text)
        self.assertLessEqual(len(text), 2000)

    def test_one_clause_per_check_that_leans_false_positive(self):
        only_ai = self.prefill([ai()])
        self.assertEqual(only_ai, 'AI review: CPE Match Refuted (90%).')
        only_cpe = self.prefill([cpe(result='refuted', basis=('fix_invariant',), ev=evidence('minio:minio'))])
        self.assertIn('CPE check: refuted, the matched product is not this package.', only_cpe)
        self.assertNotIn('AI review', only_cpe)
        no_identity = self.prefill([cpe(), ai(pct=None)])
        self.assertNotIn('Package identity', no_identity)
        self.assertIn('AI review: CPE Match Refuted.', no_identity)

    def test_a_check_a_person_answered_adds_nothing(self):
        text = self.prefill([identity(decided='cross_ecosystem_disagree', disagreed=True), cpe(), ai(disagreed=True)])
        self.assertNotIn('Package identity', text)
        self.assertNotIn('AI review', text)
        self.assertIn('CPE check', text)

    def test_the_disagreeing_ai_is_quoted_by_its_first_sentence(self):
        text = self.prefill([identity(), cpe(), ai(lean='valid', pct=72, reason_code='insufficient_evidence')])
        self.assertIn('AI review: valid at 72%: The model reads the client as affected: the code path is shared.',
                      text)
        self.assertNotIn('More text', text)

    def test_turkish(self):
        text = self.prefill([identity(), cpe(), ai()], locale='tr')
        self.assertIn('CVE-2023-28434 bir minio zafiyeti; minio 7.2.20 etkilenen kodu taşımıyor.', text)
        self.assertIn('Paket kimliği: güvenlik duyuruları yalnız Go:github.com/minio/minio paketini adlandırıyor.',
                      text)
        self.assertIn('CPE denetimi: muhtemelen başka ürün, düzeltme başka bir depoda.', text)
        self.assertIn('AI incelemesi:', text)
        self.assertIn('(%90).', text)
        valid = self.prefill([cpe(), ai(lean='valid', pct=72)], locale='tr')
        self.assertIn('AI incelemesi: %72 ile geçerli:', valid)


class SummaryTestCase(CpeUiCase):

    def summary(self, checks, locale='en'):
        from flask_babel import force_locale
        from services.fp_decision_service import summary
        with self.app.test_request_context('/'), force_locale(locale):
            return summary(checks)

    def test_the_summary_per_mix(self):
        self.assertEqual(self.summary([identity(), cpe(), ai()]),
                         {'tone': 'ok', 'text': 'All 3 checks point to a false positive.'})
        self.assertEqual(self.summary([ai()]), {'tone': 'ok', 'text': '1 check points to a false positive.'})
        self.assertEqual(self.summary([identity(), cpe(lean='none', result='suspect'), ai()]),
                         {'tone': 'ok', 'text': '2 of 3 checks point to a false positive.'})
        self.assertEqual(self.summary([identity(), cpe(), ai(lean='valid', pct=72)]),
                         {'tone': 'warn',
                          'text': 'The checks disagree: 2 point to a false positive, the AI says the finding is valid.'})
        self.assertEqual(self.summary([cpe(lean='valid', result='supported'), ai()]),
                         {'tone': 'warn',
                          'text': 'The checks disagree: 1 point to a false positive, 1 to a valid finding.'})
        # A check a person answered is not counted.
        self.assertEqual(self.summary([identity(decided='cross_ecosystem_disagree', disagreed=True), ai()]),
                         {'tone': 'ok', 'text': '1 check points to a false positive.'})
        self.assertIsNone(self.summary([identity(decided='cross_ecosystem_disagree', disagreed=True)]))

    def test_turkish(self):
        self.assertEqual(self.summary([identity(), cpe(), ai()], locale='tr')['text'],
                         '3 denetimin tümü yanlış pozitife işaret ediyor.')
        self.assertEqual(self.summary([identity(), cpe(), ai(lean='valid')], locale='tr')['text'],
                         'Denetimler uyuşmuyor: 2 tanesi yanlış pozitife işaret ediyor, AI bulguyu geçerli sayıyor.')


if __name__ == '__main__':
    unittest.main()
