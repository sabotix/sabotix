"""ADV-26 -- the finding page shows the advisory on every verdict, and an undecided card no longer contradicts
the content check.

Reported on finding 240181 (Dependency-Check, spring-security-core 6.5.10, CVE-2026-41694): the verdict is `undecided`
(same Maven group as the advisory's package), the content check found none of that package's code and ADV-13 closed
it, yet the card said "No false positive is suggested", named no advisory, and the AI card said the advisory data
did not confirm the mismatch.

Plan: internal plan ADV-26. Template-only: no service, gate or migration changes.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

GHSA = 'GHSA-ww38-37g9-m3q3'
SIBLING = 'org.springframework.security:spring-security-saml2-service-provider'
OWN = 'org.springframework.security:spring-security-core'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _AppCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def render(self, source, **context):
        with self.app.test_request_context('/'):
            return self.app.jinja_env.from_string(source).render(**context)


def _verdict(verdict='undecided', **more):
    base = {'verdict': verdict, 'package_name': OWN, 'advisory_ids': [GHSA],
            'advisory_packages': [{'name': SIBLING, 'ecosystem': 'Maven'}], 'advisory_data_as_of': None,
            'named_package_status': None, 'human_action': None, 'human_action_at': None,
            'content_result': None, 'content_evidence': None, 'auto_action': None, 'auto_action_at': None}
    base.update(more)
    return base


FINDING = SimpleNamespace(id=240181, component_name='spring-security-core', component_version='6.5.10',
                          cve='CVE-2026-41694', file_path='pom.xml')
CARD = "{% import 'partials/components.html' as ui %}{{ ui.identity_block(finding, 'package', advisory_verdict=v) }}"
AI_CARD = ("{% import 'partials/components.html' as ui %}"
           "{{ ui.ai_block(finding, classification='package', completed_review=review, completed_assessment=assessment,"
           " advisory_verdict=v) }}")


def _sentence(html):
    return re.search(r'<p[^>]*id="advisoryUndecided"[^>]*>(.*?)</p>', html, re.S).group(1)


def _plain(fragment):
    return ' '.join(re.sub(r'<[^>]+>', '', fragment).split())


class AdvisoryOnEveryVerdictTestCase(_AppCase):

    def test_the_undecided_card_names_the_advisory_its_link_and_the_package(self):
        html = self.render(CARD, finding=FINDING, v=_verdict(content_result='absent', auto_action='dismissed_fp',
                                                             auto_action_at=_now()))
        chips = re.search(r'<div[^>]*id="advisoryIds"[^>]*>.*?</div>', html, re.S)
        self.assertIsNotNone(chips)
        self.assertEqual(chips.group(0).count('<a '), 1)
        self.assertEqual(chips.group(0).count('data-advisory-id="%s"' % GHSA), 1)
        self.assertRegex(chips.group(0), rf'href="(/cve/[^"]+|https://github.com/advisories/{GHSA})"')
        text = _plain(_sentence(html))
        self.assertIn(GHSA, text)
        self.assertIn(SIBLING, text)
        self.assertIn('another module of the same group', text)

    def test_the_chip_is_drawn_under_the_header_before_the_verdict_text(self):
        html = self.render(CARD, finding=FINDING, v=_verdict())
        self.assertLess(html.index('Advisory Package Identity'), html.index('id="advisoryIds"'))
        self.assertLess(html.index('id="advisoryIds"'), html.index('id="advisoryUndecided"'))

    def test_the_sentence_follows_the_content_result_and_the_automatic_action(self):
        cases = [
            (dict(content_result='absent', auto_action='dismissed_fp'),
             'the content check below does.', 'No false positive is suggested'),
            (dict(content_result='carries_code'), 'the content check below does.', 'No false positive is suggested'),
            (dict(content_result='partial'), 'so a person decides.', 'No false positive is suggested'),
            (dict(content_result='undecided'), 'so a person decides.', 'No false positive is suggested'),
            (dict(auto_action='reopened'), 'see the content check below.', 'No false positive is suggested'),
            (dict(), 'No false positive is suggested.', 'the content check below'),
        ]
        for more, present, absent in cases:
            with self.subTest(more=more):
                text = _plain(_sentence(self.render(CARD, finding=FINDING, v=_verdict(**more))))
                self.assertIn(present, text)
                self.assertNotIn(absent, text)

    def test_a_dismissed_undecided_card_no_longer_says_no_false_positive_is_suggested(self):
        html = self.render(CARD, finding=FINDING, v=_verdict(content_result='absent', auto_action='dismissed_fp'))
        self.assertNotIn('No false positive is suggested', html)
        self.assertIn('Marked false positive automatically on this result.', html)

    def test_another_group_is_not_called_the_same_group(self):
        # Defensive: `undecided` is only produced for a shared Maven groupId, but the wording is drawn from the
        # names, so a verdict whose advisory package has another groupId says nothing about a group.
        v = _verdict(advisory_packages=[{'name': 'io.netty:netty-codec', 'ecosystem': 'Maven'}])
        text = _plain(_sentence(self.render(CARD, finding=FINDING, v=v)))
        self.assertNotIn('same group', text)
        self.assertIn('io.netty:netty-codec', text)
        self.assertIn(GHSA, text)

    def test_no_package_name_on_the_verdict_does_not_claim_a_group(self):
        v = _verdict()
        del v['package_name']
        text = _plain(_sentence(self.render(CARD, finding=FINDING, v=v)))
        self.assertNotIn('same group', text)
        self.assertIn(SIBLING, text)

    def test_no_named_package_keeps_the_old_sentence_only_when_nothing_was_checked(self):
        bare = dict(advisory_ids=[], advisory_packages=[])
        html = self.render(CARD, finding=FINDING, v=_verdict(**bare))
        self.assertIn('No false positive is suggested.', _plain(_sentence(html)))
        self.assertNotIn('id="advisoryIds"', html)
        checked = _plain(_sentence(self.render(CARD, finding=FINDING, v=_verdict(content_result='absent', **bare))))
        self.assertNotIn('No false positive is suggested', checked)
        self.assertIn('the content check below does.', checked)

    def test_a_mismatch_card_shows_its_chip_exactly_once(self):
        html = self.render(CARD, finding=FINDING, v=_verdict('mismatch', advisory_packages=[{'name': 'io.netty:netty-x'}]))
        self.assertEqual(html.count('data-advisory-id="%s"' % GHSA), 1)
        self.assertEqual(html.count('id="advisoryIds"'), 1)
        self.assertIn('names', _plain(html))
        self.assertNotIn('id="advisoryUndecided"', html)

    def test_a_match_card_shows_its_chip_exactly_once_and_now_links_inside(self):
        html = self.render(CARD, finding=FINDING, v=_verdict('match', advisory_packages=[{'name': OWN}]))
        self.assertEqual(html.count('data-advisory-id="%s"' % GHSA), 1)
        self.assertEqual(html.count('id="advisoryIds"'), 1)
        self.assertRegex(html, rf'data-advisory-id="{GHSA}"')

    def test_a_ghsa_without_a_cve_page_links_out_once(self):
        html = self.render(CARD, finding=FINDING, v=_verdict('mismatch', advisory_ids=['GHSA-zzzz-zzzz-zzzz']))
        if '/cve/GHSA-zzzz-zzzz-zzzz' not in html:
            self.assertEqual(html.count('href="https://github.com/advisories/GHSA-zzzz-zzzz-zzzz"'), 1)

    def test_verdicts_without_an_advisory_draw_no_chip_row(self):
        for verdict in ('no_local_advisory', 'no_advisory_source', 'insufficient_identity'):
            with self.subTest(verdict=verdict):
                html = self.render(CARD, finding=FINDING, v=_verdict(verdict, advisory_ids=[], advisory_packages=[]))
                self.assertNotIn('id="advisoryIds"', html)
                self.assertNotIn('id="advisoryUndecided"', html)


class AiCardLineTestCase(_AppCase):

    REVIEW = SimpleNamespace(id=1, confidence=1.0, human_assessment=None, assessed_by_email=None,
                             reason_code='advisory_package_mismatch', machine_verified=False,
                             reasoning='The advisory names a sibling module.', created_at=_now())
    ASSESSMENT = SimpleNamespace(tone='caution', label='false_positive')
    FINDING = SimpleNamespace(id=240181, component_name='spring-security-core', component_version='6.5.10',
                              cve='CVE-2026-41694', file_path='pom.xml', false_p=True, active=False)

    def ai(self, **more):
        return self.render(AI_CARD, finding=self.FINDING, review=self.REVIEW, assessment=self.ASSESSMENT,
                           v=_verdict(**more))

    def test_undecided_and_absent_prints_the_content_check_line(self):
        html = self.ai(content_result='absent', auto_action='dismissed_fp')
        self.assertIn('The name verdict is undecided (same Maven group); the content check found none of the '
                      "advisory package's code.", html)
        self.assertNotIn('the advisory data did not confirm it', html)

    def test_other_verdicts_and_results_keep_the_model_s_own_inference_line(self):
        for verdict, result in (('mismatch', 'absent'), ('undecided', None), ('undecided', 'partial'),
                                ('undecided', 'carries_code')):
            with self.subTest(verdict=verdict, result=result):
                html = self.ai(verdict=verdict, content_result=result)
                self.assertIn('the advisory data did not confirm it', html)
                self.assertNotIn('The name verdict is undecided', html)

    def test_without_a_verdict_the_old_line_stays(self):
        html = self.render(AI_CARD, finding=self.FINDING, review=self.REVIEW, assessment=self.ASSESSMENT, v=None)
        self.assertIn('the advisory data did not confirm it', html)


if __name__ == '__main__':
    unittest.main()
