"""ADV-11: the AI false-positive card shows the advisory evidence itself and links to our own CVE page.

The card drew one "Reviewed advisory" chip per GitHub advisory URL and nothing else: the packages the AI compared were
stored in AIReview.evidence_json['advisory'] but never shown, and the link left the app (the user: "advisory linki
github'a gönderiyor, bizde yok mu bu veri"). The card now shows the finding's package and version, the packages the
advisory affects (range, fixed version; at most three, then "+N more"), the source and "as recorded at review time",
and one in-app link to /cve/<id>#packages. Only when the evidence has no valid CVE does a GitHub link stay, marked as
external. The CVE page's packages section gets id="packages", and its heading names the sources its rows come from.
"""
import json
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

CVE = 'CVE-2025-15649'


def _evidence(**overrides):
    evidence = {
        'source': 'local_advisory_database', 'lookup_status': 'found', 'cve': CVE, 'ecosystem': 'cpan',
        'finding_package': 'IO-Compress',
        'affected_packages': [
            {'ecosystem': 'cpan', 'name': 'IO-Uncompress-Unzip', 'vulnerable_version_range': '< 2.214',
             'first_patched_version': '2.214'},
        ],
        'advisory_ids': ['GHSA-aaaa-bbbb-cccc'],
        'advisory_urls': ['https://github.com/advisories/GHSA-aaaa-bbbb-cccc'],
        'package_match': False, 'machine_verified_package_mismatch': True,
        'fetched_at': '2026-09-29T05:17:00+00:00',
    }
    evidence.update(overrides)
    return evidence


class DescribeForCardTest(unittest.TestCase):
    """The service prepares what the card shows; the route only passes it on."""

    def _card(self, evidence, version='2.206'):
        from services.advisory_evidence_service import describe_for_card
        return describe_for_card(evidence, version)

    def test_found_evidence_gives_the_packages_the_source_and_the_cve_link(self):
        card = self._card(_evidence())
        self.assertEqual((card['finding_package'], card['finding_version']), ('IO-Compress', '2.206'))
        self.assertEqual(card['affected'], [{'name': 'IO-Uncompress-Unzip', 'ecosystem': 'cpan',
                                             'range': '< 2.214', 'fixed': '2.214'}])
        self.assertEqual(card['more'], 0)
        self.assertEqual(card['source_label'], 'GitHub Advisory')
        self.assertEqual(card['recorded_at'], datetime(2026, 9, 29, 5, 17))
        self.assertEqual(card['cve_page_id'], CVE)
        self.assertIsNone(card['external_url'])

    def test_at_most_three_packages_then_a_count(self):
        packages = [{'ecosystem': 'npm', 'name': f'pkg-{i}', 'vulnerable_version_range': '<1',
                     'first_patched_version': '1'} for i in range(5)]
        card = self._card(_evidence(affected_packages=packages))
        self.assertEqual([p['name'] for p in card['affected']], ['pkg-0', 'pkg-1', 'pkg-2'])
        self.assertEqual(card['more'], 2)

    def test_the_source_follows_the_advisory_ids(self):
        self.assertEqual(self._card(_evidence(advisory_ids=['PYSEC-2026-1']))['source_label'], 'OSV')
        self.assertEqual(self._card(_evidence(advisory_ids=['GHSA-x', 'GO-2026-1']))['source_label'],
                         'GitHub Advisory, OSV')

    def test_without_a_valid_cve_only_a_github_link_stays(self):
        for bad in (None, 'GHSA-aaaa-bbbb-cccc', 'CVE-../../x'):
            card = self._card(_evidence(cve=bad, advisory_urls=['https://evil.example/x',
                                                                 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc']))
            self.assertIsNone(card['cve_page_id'], bad)
            self.assertEqual(card['external_url'], 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', bad)
        card = self._card(_evidence(cve=None, advisory_urls=['https://evil.example/x']))
        self.assertIsNone(card['external_url'])

    def test_evidence_that_was_not_found_or_is_not_a_dict_gives_nothing(self):
        self.assertIsNone(self._card(_evidence(lookup_status='not_found')))
        self.assertIsNone(self._card(None))
        self.assertIsNone(self._card('not a dict'))


class FindingCardTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest
        self.db = db
        db.create_all()
        admin = User(id='admin_adv11', name='Admin ADV11', email='admin_adv11@test.com')
        admin.role = 'admin'
        db.session.add(admin)
        product = NativeProduct(name='ADV11 portfolio')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name='adv11-service', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='prod', product_id=project.id, status='active')
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, title='Trivy Scan')
        db.session.add(test)
        db.session.flush()
        self.finding = NativeFinding(test_id=test.id, title=f'{CVE} in IO::Uncompress::Unzip', severity='High',
                                     date=date.today() - timedelta(days=1), active=True, verified=True,
                                     false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                                     component_name='IO-Compress', component_version='2.206', cve=CVE)
        db.session.add(self.finding)
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_adv11'
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _review(self, evidence_json):
        from models.dashboard import AIReview
        self.db.session.add(AIReview(
            finding_id=self.finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict='flagged', assessment='false_positive', confidence=0.98,
            evidence_quality='authoritative', reason_code='advisory_package_mismatch',
            evidence_json=evidence_json, missing_evidence_json='[]', prompt_version='structured-v1',
            parse_mode='strict_json', machine_verified=True, reasoning='The advisory names another package.',
            created_at=datetime.now(timezone.utc)))
        self.db.session.commit()

    def _page(self):
        response = self.client.get(f'/finding/{self.finding.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def _evidence_block(self, html):
        match = re.search(r'<div[^>]*data-advisory-evidence[^>]*>.*?<!-- /advisory-evidence -->', html, re.S)
        return match.group(0) if match else None

    def test_the_card_shows_the_evidence_and_links_to_our_cve_page(self):
        self._review(json.dumps({'advisory': _evidence()}))
        html = self._page()
        block = self._evidence_block(html)
        self.assertIsNotNone(block, 'no evidence block on the card')
        for text in ('IO-Compress', '2.206', 'IO-Uncompress-Unzip', '&lt; 2.214', '2.214', 'GitHub Advisory',
                     'As recorded at review time'):
            self.assertIn(text, block)
        self.assertIn(f'href="/cve/{CVE}#packages"', block)
        self.assertNotIn('github.com/advisories', html)
        self.assertNotIn('Reviewed advisory', html)

    def test_five_packages_show_three_and_a_count(self):
        packages = [{'ecosystem': 'cpan', 'name': f'Pkg-{i}', 'vulnerable_version_range': '<1',
                     'first_patched_version': '1'} for i in range(5)]
        self._review(json.dumps({'advisory': _evidence(affected_packages=packages)}))
        block = self._evidence_block(self._page())
        self.assertIn('Pkg-2', block)
        self.assertNotIn('Pkg-3', block)
        self.assertIn('+2 more', block)

    def test_without_a_valid_cve_the_github_link_stays_external(self):
        self._review(json.dumps({'advisory': _evidence(cve='GHSA-aaaa-bbbb-cccc')}))
        block = self._evidence_block(self._page())
        self.assertNotIn('href="/cve/', block)
        link = re.search(r'<a[^>]*href="https://github.com/advisories/GHSA-aaaa-bbbb-cccc"[^>]*>', block)
        self.assertIsNotNone(link)
        self.assertIn('target="_blank"', link.group(0))
        self.assertIn('rel="noopener noreferrer"', link.group(0))

    def test_package_names_and_ranges_are_escaped(self):
        hostile = [{'ecosystem': 'npm', 'name': '<script>alert(1)</script>', 'vulnerable_version_range': '<b>1</b>',
                    'first_patched_version': '"2"'}]
        self._review(json.dumps({'advisory': _evidence(affected_packages=hostile,
                                                       finding_package='<img src=x>')}))
        block = self._evidence_block(self._page())
        self.assertNotIn('<script>alert(1)</script>', block)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', block)
        self.assertNotIn('<img src=x>', block)
        self.assertNotIn('<b>1</b>', block)

    def test_broken_evidence_json_leaves_the_card_without_evidence(self):
        self._review('{not json')
        html = self._page()
        # FP-DECISION-CARD-01 (69ab15a3): the recommendation is the decision card's AI check
        self.assertIn('data-fpdc-check="ai"', html)
        self.assertIsNone(self._evidence_block(html))

    def test_a_legacy_review_without_evidence_is_unchanged(self):
        self._review('{}')
        html = self._page()
        # FP-DECISION-CARD-01 (69ab15a3): the recommendation is the decision card's AI check
        self.assertIn('data-fpdc-check="ai"', html)
        self.assertIsNone(self._evidence_block(html))

    def test_turkish_locale_translates_the_new_text(self):
        from models import User
        self.db.session.get(User, 'admin_adv11').locale = 'tr'
        self.db.session.commit()
        self._review(json.dumps({'advisory': _evidence()}))
        block = self._evidence_block(self._page())
        # The glossary's term: Advisory -> "Güvenlik duyurusu" (as the rest of the card already says).
        for text in ('Bu bulgu', 'Güvenlik duyurusunun etkilediği', 'İnceleme anındaki kayıt',
                     'Güvenlik duyurusu ayrıntıları'):
            self.assertIn(text, block.replace('&#39;', "'"))


class CvePagePackagesTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        from models.native import NativeAdvisoryIntel
        self.db = db
        db.create_all()
        admin = User(id='admin_adv11c', name='Admin', email='admin_adv11c@test.com')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.add(NativeAdvisoryIntel(advisory_id='GHSA-aaaa-bbbb-cccc', cve=CVE, ecosystem='npm',
                                           package_name='left-pad', vulnerable_version_range='< 1.3.0',
                                           first_patched_version='1.3.0', source='github_advisory'))
        db.session.commit()
        if self.app.config.get('CACHE') is not None:
            self.app.config['CACHE'].clear()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_adv11c'
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_the_packages_section_is_addressable_and_names_its_real_source(self):
        html = self.client.get(f'/cve/{CVE}').get_data(as_text=True)
        section = re.search(r'<section[^>]*id="packages"[^>]*>.*?</section>', html, re.S)
        self.assertIsNotNone(section, 'no section with id="packages"')
        self.assertIn('left-pad', section.group(0))
        self.assertIn('GitHub Advisory', section.group(0))
        self.assertNotIn('>OSV', section.group(0))


if __name__ == '__main__':
    unittest.main()
