"""The finding page's assessment panel, decluttered (owner feedback 2026-10-18, production finding 242408).

* The mismatch candidate named the advisory's package once per `n_advisory_intel` row (one row per advisory and per
  affected range), so one Go package printed five times. The card now lists each distinct package once, compared
  without case; the advisory ids stay as chips. The stored `advisory_packages` keep one entry per row (the content
  check and the derived findings read their ranges), so only the display collapses.
* The CPE check card shows its verdict chip and its lead reason; the other reasons and the evidence lines sit in one
  closed `<details>`. The one-sentence explanation of the candidate sits under "Why?". The chips, the reason box and
  the agree / disagree buttons stay where they were.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_adv_19_cross_ecosystem_candidate import Adv19Case  # noqa: E402
from tests.test_cpe_02_finding_card import (CARD, CASES, FINDING, VERDICT, CpeUiCase, _card,  # noqa: E402
                                            evidence)

GO_TAG = 'github.com/dhowden/tag'
GHSA_IDS = ('GHSA-27mh-3343-6hg5', 'GHSA-9wm7-rc47-g56m', 'GHSA-9xm8-8qvc-vw3p', 'GHSA-wg79-2cgp-qrjm')


def _details(html, marker):
    """The inner HTML of the `<details>` that carries `marker`, and the HTML around it."""
    match = re.search(r'<details[^>]*' + re.escape(marker) + r'[^>]*>(.*?)</details>', html, re.S)
    assert match, f'no <details> with {marker}'
    return match.group(1), html[:match.start()] + html[match.end():]


class CandidatePackagesOnceTestCase(Adv19Case):
    """Finding 242408's shape: a PyPI package, four GHSA advisories that all name one Go package (one of them twice,
    for two ranges, and one spelled in another case)."""

    def setUp(self):
        super().setUp()
        for advisory_id, version_range in (('GHSA-27mh-3343-6hg5', '< 0.0.0-2024'), ('GHSA-9wm7-rc47-g56m', None),
                                           ('GHSA-9xm8-8qvc-vw3p', None), ('GHSA-wg79-2cgp-qrjm', None),
                                           ('GHSA-wg79-2cgp-qrjm', '>= 1.0')):
            self.advisory('Go', GO_TAG if version_range != '>= 1.0' else GO_TAG.upper(), cve='CVE-2026-94398',
                          advisory_id=advisory_id, version_range=version_range)
        self.pypi = self.finding('CVE-2026-94398', component='pyyaml-env-tag', version='0.1')
        self.store(self.pypi)

    def test_each_package_is_named_once_and_each_advisory_keeps_its_chip(self):
        row = self.verdict(self.pypi.id)
        self.assertEqual(len(row.advisory_packages), 5)          # the stored list is one entry per row
        html = self.page(self.pypi.id)
        # FP-DECISION-CARD-01: the candidate's lead sentence is the decision card's identity line; the candidate's body
        # (its advisory chips) is that line's Details.
        line = re.search(r'data-fpdc-check="identity".*?<details', html, re.S).group(0)
        self.assertEqual(line.lower().count(GO_TAG), 1)
        card = re.search(r'id="crossEcosystemCard".*?data-cross-ecosystem-named', html, re.S).group(0)
        self.assertNotIn('data-cross-ecosystem-package', card)
        for advisory_id in GHSA_IDS:
            self.assertEqual(len(re.findall(re.escape(advisory_id) + r'\s*</a>', card)), 1, advisory_id)

    def test_the_explanation_is_under_why_and_the_decision_stays_open(self):
        html = self.page(self.pypi.id)
        inside, outside = _details(html, 'data-cross-ecosystem-why')
        self.assertIn('Nothing closes automatically', inside)
        self.assertNotIn('Nothing closes automatically', outside)
        self.assertIn('Why?', html)
        self.assertNotRegex(html, r'<details[^>]*data-cross-ecosystem-why[^>]*\bopen\b')
        # The decision itself is outside the disclosure and unchanged.
        # FP-DECISION-CARD-01: the decision is the decision card's form now.
        for needle in ('id="fpDecisionForm"', 'id="fpDecisionReason"', 'value="false_positive"', 'value="disagree"',
                       'Mismatch candidate'):
            self.assertIn(needle, outside)

    def test_the_form_still_posts(self):
        response = self.post(self.pypi.id, action='disagree', notes='The Python package bundles the Go library.')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.verdict(self.pypi.id).human_action, 'cross_ecosystem_disagree')
        self.assertIn('data-cross-ecosystem-human="cross_ecosystem_disagree"', self.page(self.pypi.id))


class CpeDisclosureTestCase(CpeUiCase):
    """The CPE check card: chip and lead reason outside the disclosure, evidence inside."""

    def render(self, cpe):
        from flask_babel import force_locale
        with self.app.test_request_context('/'), force_locale('en'):
            return self.app.jinja_env.from_string(CARD).render(finding=FINDING, v=VERDICT, cpe=cpe)

    def suspect(self, **extra):
        # Finding 242408. The stored basis is sorted by code (`scheme_incomparable` first in the order given here);
        # `repo_differs` is the lead because it is stronger than the version-scheme hint, whatever the order.
        ev = evidence(refuting=(), corroborating=('repo_differs', 'scheme_incomparable'), relation='differs',
                      repo_package=[{'repo': 'github.com/waylan/pyyaml-env-tag', 'basis': 'pom_scm'}],
                      repo_cve=[{'repo': GO_TAG, 'basis': 'nvd', 'anchored': False}])
        return _card('suspect', ['scheme_incomparable', 'repo_differs'], ev, **extra)

    def test_the_summary_is_outside_and_the_evidence_inside(self):
        html = self.render(self.suspect())
        inside, outside = _details(html, 'data-cpe-details')
        self.assertNotRegex(html, r'<details[^>]*data-cpe-details[^>]*\bopen\b')
        # Outside: the verdict chip, the lead reason, the observe-only line.
        self.assertIn('data-cpe-result="suspect"', outside)
        self.assertIn('Suspect', outside)
        self.assertRegex(outside, r'data-cpe-summary data-cpe-code="repo_differs"')
        self.assertIn('repository differs from the CVE', outside)
        self.assertIn('Observe only: this result changes nothing.', outside)
        # Inside: every evidence line, the other reasons and the never-by-name sentence; none of them outside.
        for needle in ('data-cpe-source="nvd"', 'data-cpe-source="scanner"', 'data-cpe-source="repos"',
                       'data-cpe-source="schemes"', 'data-cpe-source="nvd-as-of"', 'data-cpe-code="scheme_incomparable"',
                       'A different package name is never treated as evidence.'):
            self.assertIn(needle, inside, needle)
            self.assertNotIn(needle, outside, needle)
        self.assertNotIn('data-cpe-code="repo_differs"', inside)

    def test_every_result_keeps_all_of_its_reasons_and_sources(self):
        for result, (basis, ev) in CASES.items():
            with self.subTest(result=result):
                html = self.render(_card(result, basis, ev))
                inside, outside = _details(html, 'data-cpe-details')
                for code in basis:
                    self.assertEqual(html.count(f'data-cpe-code="{code}"'), 1, code)
                self.assertIn('data-cpe-summary', outside)
                if ev:
                    self.assertIn('data-cpe-source="nvd"', inside)
                    self.assertNotIn('data-cpe-sources', outside)

    def test_the_decision_and_the_same_result_link_stay_outside(self):
        cpe = self.suspect(can_feedback=True, can_agree_fp=False, feedback_url='/finding/1/cpe-check/feedback',
                           same_result={'count': 3, 'url': '/findings?x=1'})
        html = self.render(cpe)
        inside, outside = _details(html, 'data-cpe-details')
        for needle in ('id="cpeFeedbackForm"', 'id="cpeFeedbackNotes"', 'value="disagree"', 'value="agree_keep_open"',
                       'data-cpe-same-result="3"'):
            self.assertIn(needle, outside, needle)
            self.assertNotIn(needle, inside, needle)


if __name__ == '__main__':
    unittest.main()
