"""CPE-02 part 8 — the CPE check's card on the finding page.

Plan: internal plan CPE-02, §4 ("Bulgu sayfası") and the Parça 8 row. Every result draws
its chip, the lines that say where each fact came from and the sentence "A different package name is never treated as
evidence"; strings from the evidence (CPE criteria, repositories, package names, versions) are escaped; every icon is
in the sprite; a finding without a result (or with the check off) draws nothing.

`CpeUiCase` is shared with the feedback, filter, precision and readiness tests; it has no tests of its own.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = 'org.elasticsearch.client:elasticsearch-rest-client'
PRODUCT = 'elastic:elasticsearch'
ES_CPE = 'cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*'
RESULTS = ('refuted', 'likely_refuted', 'suspect', 'supported', 'unknown', 'blind')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def evidence(product=PRODUCT, *, supporting=(), corroborating=(), refuting=('fix_invariant',), shown=(), missing=(),
             control=None, elsewhere=(), repo_package=None, repo_cve=None, relation=None, cpe=ES_CPE,
             version='8.18.8', source='NVD', basis='nvd', independent=3, payload_clean=True, nvd_status='Analyzed'):
    """A stored `cpe_evidence` in the shape `cpe_check_service._evidence` writes."""
    def read(v):
        return {'version': v, 'status': 'ok', 'source': 'public', 'sha256': None, 'read_at': '2026-10-03T05:15:00'}
    return {
        'rule_version': 1, 'checked_product': product, 'checked_products': [product], 'product_choice': 'scanner_matched',
        'version': version,
        'nvd': {'basis': basis, 'source': 'api' if basis == 'nvd' else 'scanner:dependency-check', 'status': nvd_status,
                'last_modified': '2026-06-01T10:00:00', 'products': [product],
                'ranges': [{'start': '8.12.0', 'start_inclusive': True, 'end': '8.19.22', 'end_kind': 'excluding',
                            'exact': None}]},
        'version_in_ranges': [True],
        'fix_boundary': {'observable': independent, 'independent': independent,
                         'boundaries': [{'product': product, 'from': '8.19.21', 'to': '8.19.22', 'state': 'invariant',
                                         'reason': None, 'code_identical': True, 'resources_identical': True,
                                         'deps_identical': True, 'code_changed': 0,
                                         'read': [read('8.19.21'), read('8.19.22')]}],
                         'control': control, 'not_applied': []},
        'repo': {'package': repo_package or [], 'cve': repo_cve or [], 'relation': relation, 'anchored': False},
        'scheme': {'boundary': ['small_major'], 'package': ['small_major'], 'incomparable': False},
        'payload': {'clean': payload_clean}, 'payload_clean': payload_clean, 'digest_check': 'match',
        'dc': {'matched': [{'cpe': cpe, 'product': product, 'synthetic': False}],
               'cpes': [{'cpe': cpe.replace(':*:*:*:*:*:*:*:*', ':8.18.8:*:*:*:*:*:*:*'), 'product': product,
                         'confidence': 'HIGHEST'}], 'source': source, 'ossindex_claim': None},
        'd4': {'tied_here': [], 'elsewhere': [{'package': p, 'cves': ['CVE-2026-82294']} for p in elsewhere]},
        'b2': None, 'supporting': sorted(supporting), 'corroborating': sorted(corroborating),
        'refuting': sorted(refuting), 'shown': sorted(shown), 'missing': sorted(missing),
    }


#: (basis, evidence) per result, as the evaluator stores them.
CASES = {
    'refuted': (['fix_invariant'], evidence()),
    'likely_refuted': (['payload_clean', 'repo_anchored_differs', 'scheme_incomparable'],
                       evidence('facebook:thrift', refuting=(), corroborating=('repo_differs', 'scheme_incomparable'),
                                repo_package=[{'repo': 'github.com/apache/thrift', 'basis': 'pom_scm'}],
                                repo_cve=[{'repo': 'github.com/facebook/fbthrift', 'basis': 'nvd', 'anchored': True}],
                                relation='differs')),
    'suspect': (['dc_low_confidence', 'repo_differs'],
                evidence(refuting=(), corroborating=('dc_low_confidence', 'repo_differs'))),
    'supported': (['ossindex_claim'], evidence(refuting=(), supporting=('ossindex_claim',))),
    'unknown': (['no_observable_boundary'], evidence(refuting=(), shown=('repo_shared',), relation='shared',
                                                     repo_package=[{'repo': 'github.com/elastic/elasticsearch',
                                                                    'basis': 'pom_scm'}],
                                                     repo_cve=[{'repo': 'github.com/elastic/elasticsearch',
                                                                'basis': 'nvd', 'anchored': False}])),
    'blind': (['nvd_unanalyzed'], {}),
}


class CpeUiCase(unittest.TestCase):
    """One schema per class: three users (an admin, a developer on the project, a user with no access), one project
    with one Dependency-Check test, and helpers that write findings with their verdict rows and CPE columns."""

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            run_migrations(cls.app)
            from models import NativeAppUser, User, db
            from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember,
                                       NativeScanTool, NativeTest)
            for uid, role in (('cpe8-admin', 'admin'), ('cpe8-dev', 'user'), ('cpe8-out', 'user'),
                              ('cpe8-dev2', 'user')):
                user = User(id=uid, name=uid, email=f'{uid}@example.com')
                user.role = role
                db.session.add(user)
                db.session.add(NativeAppUser(email=user.email, first_name=uid, last_name='', username=uid))
            portfolio = NativeProduct(name='cpe8-portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='cpe8-project', prod_type_id=portfolio.id)
            other = NativeProject(name='cpe8-other', prod_type_id=portfolio.id)
            db.session.add_all([project, other])
            db.session.flush()
            for uid in ('cpe8-dev', 'cpe8-dev2'):
                db.session.add(NativeProjectMember(product_id=project.id, user_id=uid, access_level='developer'))
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            other_env = NativeEnvironment(name='Tag Release', product_id=other.id)
            tool = NativeScanTool(name='Dependency Check CPE8')
            db.session.add_all([env, other_env, tool])
            db.session.flush()
            test = NativeTest(title='DC', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            test2 = NativeTest(title='DC 2', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            other_test = NativeTest(title='DC', environment_id=other_env.id, scan_tool_id=tool.id,
                                    scan_date=date.today())
            db.session.add_all([test, test2, other_test])
            db.session.commit()
            cls.project_id, cls.env_id, cls.test_id = project.id, env.id, test.id
            cls.test2_id, cls.other_project_id, cls.other_test_id = test2.id, other.id, other_test.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        self.client = self.app.test_client()

    def tearDown(self):
        from sqlalchemy import text
        self.db.session.rollback()
        self.db.session.execute(text('TRUNCATE n_finding, audit_log, n_advisory_content_run, n_nvd_cve, '
                                     'n_artifact_release_digest, n_vuln_intel_ingest_log, scheduled_job_claim CASCADE'))
        self.db.session.commit()
        self.settings.set('CPE_CHECK_ENABLED', 'false')
        self.db.session.remove()
        self.ctx.pop()

    # -- rows --
    def finding(self, cve, *, result='refuted', basis=None, evidence_=None, test_id=None, component='elasticsearch-rest-client',
                version='8.18.8', package=PACKAGE, verdict='no_local_advisory', open_=True, severity='Medium',
                human=None, human_by=None, checked_at=None, tags=('dependency-check', 'sca', 'ecosystem:maven'),
                advisory_packages=None):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        if result is not None and basis is None:
            basis, default_ev = CASES[result]
            evidence_ = default_ev if evidence_ is None else evidence_
        finding = NativeFinding(title=f'{component}:{version} - {cve}', severity=severity, active=open_,
                                false_p=not open_, duplicate=False, out_of_scope=False, risk_accepted=False, cve=cve,
                                component_name=component, component_version=version,
                                test_id=test_id or self.test_id, tags=list(tags), date=date.today(),
                                file_path='app/lib/x.jar')
        self.db.session.add(finding)
        self.db.session.flush()
        row = NativeFindingAdvisoryVerdict(finding_id=finding.id, cve=cve, verdict=verdict, ecosystem='maven',
                                           package_name=package, advisory_ids=[],
                                           advisory_packages=advisory_packages or [])
        self.db.session.add(row)
        self.db.session.flush()
        if result is not None:
            self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding.id).update({
                'cpe_result': result, 'cpe_basis': list(basis), 'cpe_evidence': evidence_,
                'cpe_checked_at': checked_at or _now() - timedelta(hours=1), 'cpe_inputs_fingerprint': 'f' * 64,
                'cpe_nvd_as_of': _now() - timedelta(hours=2), 'cpe_human_action': human,
                'cpe_human_action_by_id': human_by, 'cpe_human_action_at': _now() if human else None})
        self.db.session.commit()
        return finding

    def verdict(self, finding_id):
        from sqlalchemy.orm import undefer_group
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.expire_all()
        return (self.db.session.query(NativeFindingAdvisoryVerdict).options(undefer_group('cpe_check'))
                .filter_by(finding_id=finding_id).one())

    def state(self, finding_id):
        from models.native import NativeFinding
        self.db.session.expire_all()
        f = self.db.session.get(NativeFinding, finding_id)
        return f.false_p, f.active

    # -- requests --
    def login(self, uid='cpe8-admin', locale='en'):
        from flask_babel import refresh
        from models import User
        user = self.db.session.get(User, uid)
        user.locale = locale
        self.db.session.commit()
        refresh()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return self.client

    def page(self, finding_id, uid='cpe8-admin', locale='en'):
        response = self.login(uid, locale).get(f'/finding/{finding_id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    @staticmethod
    def card_html(html):
        match = re.search(r'<div class="mt-2 pt-2 border-top d-flex flex-column gap-2"[^>]*id="cpeCheckCard".*?'
                          r'data-cpe-never-by-name', html, re.S)
        return match.group(0) if match else ''


def _card(result, basis, ev, **extra):
    card = {'result': result, 'basis': basis, 'checked_at': _now(), 'nvd_as_of': _now(), 'evidence': ev,
            'observe_only': True, 'human_action': None, 'auto_action': None, 'fp_suggested': False, 'jar': None,
            'same_result': {'count': 0, 'args': None}, 'project_note': [], 'can_feedback': False,
            'can_agree_fp': False, 'feedback_url': '/finding/1/cpe-check/feedback'}
    card.update(extra)
    return card


FINDING = SimpleNamespace(id=1, component_name='elasticsearch-rest-client', component_version='8.18.8',
                          cve='CVE-2026-94398', file_path='app/lib/x.jar', tags=['dependency-check'])
VERDICT = {'verdict': 'no_local_advisory', 'advisory_ids': [], 'advisory_packages': [], 'advisory_data_as_of': None,
           'named_package_status': None, 'human_action': None, 'human_action_at': None, 'content_result': None,
           'content_evidence': None, 'auto_action': None, 'auto_action_at': None}
CARD = ("{% import 'partials/components.html' as ui %}"
        "{{ ui.identity_block(finding, 'package', advisory_verdict=v, csrf_token_value='tok', cpe_check=cpe) }}")
MODAL = "{% import 'partials/components.html' as ui %}{{ ui.cpe_fp_modal(cpe, 'tok') }}"


class CardMacroTestCase(CpeUiCase):

    def render(self, source, locale='en', **context):
        from flask_babel import force_locale
        with self.app.test_request_context('/'), force_locale(locale):
            return self.app.jinja_env.from_string(source).render(**context)

    def test_no_result_draws_nothing(self):
        html = self.render(CARD, finding=FINDING, v=VERDICT, cpe=None)
        self.assertNotIn('cpeCheckCard', html)
        self.assertNotIn('never treated as evidence', html)
        self.assertIn('No record for this CVE in the local advisory database', html)

    def test_each_result_draws_its_chip_its_sources_and_the_never_by_name_sentence(self):
        chips = {'refuted': 'Refuted by code', 'likely_refuted': 'Likely a different product', 'suspect': 'Suspect',
                 'supported': 'Confirmed at package level', 'unknown': 'No evidence either way',
                 'blind': 'Cannot check: NVD has not analysed this CVE yet'}
        for result, (basis, ev) in CASES.items():
            with self.subTest(result=result):
                html = self.render(CARD, finding=FINDING, v=VERDICT, cpe=_card(result, basis, ev))
                self.assertIn(f'data-cpe-result="{result}"', html)
                self.assertIn(chips[result], html)
                self.assertIn('A different package name is never treated as evidence.', html)
                self.assertIn('Observe only: this result changes nothing.', html)
                self.assertIn('Checked ', html)
                for code in basis:
                    self.assertIn(f'data-cpe-code="{code}"', html)
                if ev:
                    # Where each fact came from: NVD with its status and date, the scanner's match with its source,
                    # the releases compared and where they were read.
                    self.assertIn('data-cpe-source="nvd"', html)
                    self.assertIn('NVD: Analyzed, last modified 2026-06-01.', html)
                    self.assertIn('data-cpe-source="scanner"', html)
                    self.assertIn('Dependency-Check matched cpe:2.3:a:', html)
                    self.assertIn('source NVD.', html)
                    self.assertIn('data-cpe-source="releases"', html)
                    self.assertIn('<code>8.19.21 → 8.19.22</code>', html)
                    self.assertIn('public · 2026-10-03', html)
                    self.assertIn('[8.12.0, 8.19.22)', html)
                    self.assertIn('version 8.18.8 is inside a range', html)
                else:
                    self.assertNotIn('data-cpe-source="nvd"', html)

    def test_the_repository_lines_say_a_shared_repository_proves_nothing(self):
        basis, ev = CASES['unknown']
        html = self.render(CARD, finding=FINDING, v=VERDICT, cpe=_card('unknown', basis, ev))
        self.assertIn('data-cpe-source="repos"', html)
        self.assertIn('A shared repository proves nothing.', html)
        basis, ev = CASES['likely_refuted']
        html = self.render(CARD, finding=FINDING, v=VERDICT, cpe=_card('likely_refuted', basis, ev))
        self.assertIn('<code>github.com/apache/thrift</code> (package, pom_scm)', html)
        self.assertIn('<code>github.com/facebook/fbthrift</code> (CVE, nvd)', html)
        self.assertNotIn('A shared repository proves nothing.', html)

    def test_the_scanner_copy_of_nvd_says_it_never_closes_anything(self):
        ev = evidence(basis='scanner')
        html = self.render(CARD, finding=FINDING, v=VERDICT, cpe=_card('refuted', ['fix_invariant'], ev))
        self.assertIn("Dependency-Check report's copy of the NVD entries", html)
        self.assertNotIn('NVD: Analyzed', html)

    def test_untrusted_strings_are_escaped(self):
        evil = '<script>alert(1)</script>'
        ev = evidence(cpe=f'cpe:2.3:a:{evil}:x:*', product=f'el{evil}', version=f'8{evil}',
                      repo_package=[{'repo': f'github.com/{evil}', 'basis': f'pom{evil}'}],
                      repo_cve=[{'repo': f'gitlab.com/{evil}', 'basis': 'nvd', 'anchored': True}],
                      control={'package': f'org.x:{evil}', 'state': f'changed{evil}'}, elsewhere=(f'q{evil}',))
        ev['nvd']['status'] = evil
        ev['nvd']['ranges'][0]['end'] = evil
        ev['scheme']['package'] = [evil]
        ev['fix_boundary']['boundaries'][0]['read'][1]['source'] = evil
        cpe = _card('refuted', ['fix_invariant', evil], ev, project_note=[f'org.y:{evil}'],
                    jar={'included': [{'id': 1, 'cve': evil, 'result': 'refuted', 'reason': None, 'this': True}],
                         'excluded': [{'id': 2, 'cve': evil, 'result': 'supported', 'reason': 'package_confirmed',
                                       'this': False}]},
                    can_feedback=True, can_agree_fp=True, fp_suggested=True)
        html = self.render(CARD, finding=FINDING, v=VERDICT, cpe=cpe) + self.render(MODAL, cpe=cpe)
        self.assertNotIn('<script>', html)
        self.assertIn('&lt;script&gt;', html)
        # Escaped inside the parameterised (gettext) sentences too, in Turkish as well.
        html_tr = self.render(CARD, locale='tr', finding=FINDING, v=VERDICT, cpe=cpe)
        self.assertNotIn('<script>', html_tr)

    # -- part 14b: reviewed mappings --
    @staticmethod
    def mapped(*, in_nvd=False, url='https://tracker.example/THRIFT-1234#c5', pattern='org.apache.thrift:libfb303',
               vendor='apache', product='thrift', mapping_id=7):
        return {'id': mapping_id, 'pattern': pattern, 'vendor': vendor, 'product': product, 'evidence_url': url,
                'in_nvd': in_nvd}

    def mapping_card(self, *, result='refuted', basis=('reviewed_mapping_disjoint',), mappings=None, shown=(),
                     supporting=(), corroborating=(), locale='en', **kw):
        ev = evidence('apache:thrift', refuting=('reviewed_mapping_disjoint',) if result == 'refuted' else (),
                      shown=shown, supporting=supporting, corroborating=corroborating)
        ev['mappings'] = [self.mapped()] if mappings is None else mappings
        return self.render(CARD, locale=locale, finding=FINDING, v=VERDICT,
                           cpe=_card(result, list(basis), ev, **kw))

    def test_the_mapping_chip_is_for_a_refutation_whose_basis_is_the_mapping_only(self):
        html = self.mapping_card()
        self.assertIn('Refuted by reviewed mapping', html)
        self.assertNotIn('Refuted by code', html)
        self.assertIn('data-cpe-code="reviewed_mapping_disjoint"', html)
        self.assertIn('a reviewed mapping ties this package to another product', html)
        for basis in (['fix_invariant'], ['cna_content_absent']):
            with self.subTest(basis=basis):
                html = self.mapping_card(basis=basis)
                self.assertIn('Refuted by code', html)
                self.assertNotIn('Refuted by reviewed mapping', html)
        # A refutation with some other basis claims neither source.
        html = self.mapping_card(basis=['something_else'])
        self.assertNotIn('Refuted by reviewed mapping', html)
        self.assertNotIn('Refuted by code', html)
        # No other result draws the chip, whatever its basis lists.
        for result in ('likely_refuted', 'suspect', 'supported', 'unknown'):
            with self.subTest(result=result):
                self.assertNotIn('Refuted by reviewed mapping',
                                 self.mapping_card(result=result, basis=['reviewed_mapping_disjoint']))

    def test_each_mapping_that_applied_is_a_source_line_with_its_pattern_product_and_evidence_link(self):
        html = self.mapping_card(mappings=[self.mapped(), self.mapped(in_nvd=True, mapping_id=8, pattern='org.x:*',
                                                                      vendor='x', product='y',
                                                                      url='http://tracker.example/y')])
        self.assertEqual(len(re.findall(r'data-cpe-source="mapping"', html)), 2)
        self.assertIn('data-cpe-mapping="7"', html)
        self.assertIn('data-cpe-mapping="8"', html)
        self.assertIn('<code>org.apache.thrift:libfb303</code> is <code>apache:thrift</code>, which NVD does not '
                      'name for this CVE.', html)
        self.assertIn('<code>org.x:*</code> is <code>x:y</code>, which NVD names for this CVE.', html)
        self.assertIn("an administrator's claim, not code evidence", html)
        self.assertIn('<a href="https://tracker.example/THRIFT-1234#c5" target="_blank" '
                      'rel="noopener noreferrer nofollow" data-cpe-mapping-evidence>'
                      'https://tracker.example/THRIFT-1234#c5</a>', html)
        self.assertIn('<a href="http://tracker.example/y"', html)

    def test_only_an_http_or_https_evidence_address_becomes_a_link(self):
        for url in ('javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,x', 'ftp://tracker.example/x',
                    'mailto:a@example.test', '/config/mappings', '//evil.example/x', 'tracker.example/x'):
            with self.subTest(url=url):
                html = self.mapping_card(mappings=[self.mapped(url=url)])
                self.assertNotIn('data-cpe-mapping-evidence', html)
                self.assertNotIn(f'href="{url}"', html)
                self.assertIn('data-cpe-mapping="7"', html)
        for url in (None, '', '   '):
            with self.subTest(url=url):
                html = self.mapping_card(mappings=[self.mapped(url=url)])
                self.assertIn('data-cpe-mapping="7"', html)
                self.assertNotIn('Evidence:', html)
        self.assertIn('HTTPS://tracker.example/x',
                      self.mapping_card(mappings=[self.mapped(url='HTTPS://tracker.example/x')]))

    def test_a_result_with_no_mapping_draws_no_mapping_line(self):
        for mappings in ([], None):
            html = self.render(CARD, finding=FINDING, v=VERDICT, cpe=_card('refuted', ['fix_invariant'], dict(
                evidence(), **({} if mappings is None else {'mappings': mappings}))))
            self.assertNotIn('data-cpe-source="mapping"', html)
            self.assertNotIn('Reviewed mapping', html)
        # A stored row from before the evidence URL was kept still draws.
        old = self.mapped()
        del old['evidence_url']
        html = self.mapping_card(mappings=[old])
        self.assertIn('data-cpe-mapping="7"', html)
        self.assertNotIn('Evidence:', html)

    def test_the_consistent_and_not_in_nvd_codes_are_drawn_in_words(self):
        html = self.mapping_card(result='supported', basis=['reviewed_mapping_consistent'],
                                 supporting=['reviewed_mapping_consistent'], mappings=[self.mapped(in_nvd=True)])
        self.assertIn('data-cpe-code="reviewed_mapping_consistent"', html)
        self.assertIn('a reviewed mapping ties this package to a product NVD names for this CVE', html)
        self.assertIn('Confirmed at package level', html)
        self.assertRegex(html, r'data-cpe-signals="supporting">For the match: a reviewed mapping ties this package '
                               r'to a product NVD names for this CVE')
        self.assertNotIn('Refuted by reviewed mapping', html)
        html = self.mapping_card(result='unknown', basis=['no_evidence'], shown=['mapping_product_not_in_nvd'])
        self.assertRegex(html, r'data-cpe-signals="shown">Also seen: a reviewed mapping ties this package to a '
                               r'product NVD does not name for this CVE')
        html = self.mapping_card(result='suspect', basis=['repo_differs', 'reviewed_mapping_disjoint_unsourced'],
                                 corroborating=['reviewed_mapping_disjoint_unsourced'])
        self.assertIn('a reviewed mapping ties this package to another product, but the match source is unknown',
                      html)
        for code in ('reviewed_mapping_consistent', 'reviewed_mapping_disjoint_unsourced',
                     'mapping_product_not_in_nvd'):
            self.assertNotIn(f'<span>{code}</span>', html)

    def test_mapping_strings_are_escaped(self):
        evil = '<script>alert(1)</script>'
        evil_url = 'https://tracker.example/x"><script>alert(2)</script>'
        for locale in ('en', 'tr'):
            with self.subTest(locale=locale):
                html = self.mapping_card(locale=locale, mappings=[self.mapped(
                    pattern=f'org.x:{evil}', vendor=f'v{evil}', product=f'p{evil}', url=evil_url)])
                self.assertNotIn('<script>', html)
                self.assertIn('&lt;script&gt;', html)
                self.assertNotIn('"><script', html)
                self.assertEqual(len(re.findall(r'data-cpe-mapping-evidence', html)), 1)
        # Not http(s): shown as escaped text, never an attribute.
        html = self.mapping_card(mappings=[self.mapped(url='javascript:"><script>alert(3)</script>')])
        self.assertNotIn('<script>', html)

    def test_the_mapping_lines_render_in_turkish(self):
        html = self.mapping_card(locale='tr', mappings=[self.mapped(), self.mapped(in_nvd=True, mapping_id=8)])
        self.assertNotIn('Reviewed mapping', html)
        self.assertNotIn('Refuted by reviewed mapping', html)
        self.assertNotIn('Evidence:', html)
        self.assertIn('data-cpe-mapping-evidence', html)
        html = self.mapping_card(result='supported', basis=['reviewed_mapping_consistent'], locale='tr',
                                 supporting=['reviewed_mapping_consistent'], shown=['mapping_product_not_in_nvd'])
        self.assertNotIn('a reviewed mapping ties', html)

    def test_the_mapping_lines_draw_only_icons_in_the_sprite(self):
        sprite = open(os.path.join(ROOT, 'static/icons/lucide.svg'), encoding='utf-8').read()
        html = self.mapping_card()
        names = set(re.findall(r'<use href="[^"]*#([a-z0-9-]+)"', html))
        self.assertIn('link', names)
        for name in sorted(names):
            self.assertIn(f'id="{name}"', sprite)

    def test_every_icon_drawn_is_in_the_sprite(self):
        sprite = open(os.path.join(ROOT, 'static/icons/lucide.svg'), encoding='utf-8').read()
        names = set()
        for result, (basis, ev) in CASES.items():
            cpe = _card(result, basis, ev, can_feedback=True, can_agree_fp=result in ('refuted', 'likely_refuted'),
                        project_note=['org.x:y'], same_result={'count': 2, 'args': {}, 'url': '/findings'},
                        jar={'included': [{'id': 1, 'cve': 'CVE-2026-1', 'result': result, 'reason': None,
                                           'this': True}], 'excluded': []})
            html = self.render(CARD, finding=FINDING, v=VERDICT, cpe=cpe) + self.render(MODAL, cpe=cpe)
            names |= set(re.findall(r'<use href="[^"]*#([a-z0-9-]+)"', html))
        for human in ('agree_fp', 'agree_keep_open', 'disagree'):
            html = self.render(CARD, finding=FINDING, v=VERDICT, cpe=_card('refuted', ['fix_invariant'], evidence(),
                                                                          human_action=human))
            names |= set(re.findall(r'<use href="[^"]*#([a-z0-9-]+)"', html))
        self.assertGreater(len(names), 8)
        for name in sorted(names):
            with self.subTest(icon=name):
                self.assertIn(f'id="{name}"', sprite)

    def test_the_card_offers_the_false_positive_only_with_the_decision(self):
        basis, ev = CASES['refuted']
        jar = {'included': [{'id': 1, 'cve': 'CVE-2026-94398', 'result': 'refuted', 'reason': None, 'this': True}],
               'excluded': []}
        offered = self.render(CARD, finding=FINDING, v=VERDICT, cpe=_card('refuted', basis, ev, can_feedback=True,
                                                                         can_agree_fp=True, jar=jar))
        self.assertIn('data-bs-target="#cpeFpModal"', offered)
        self.assertIn('data-note-required-for="disagree"', offered)
        held = self.render(CARD, finding=FINDING, v=VERDICT, cpe=_card('refuted', basis, ev, can_feedback=True,
                                                                      can_agree_fp=False, jar=jar))
        self.assertNotIn('cpeFpModal', held)
        self.assertIn('value="agree_keep_open"', held)
        self.assertEqual(self.render(MODAL, cpe=_card('refuted', basis, ev, can_agree_fp=False, jar=jar)).strip(), '')

    def test_the_other_ecosystem_case_names_the_packages(self):
        v = dict(VERDICT, advisory_ids=['GHSA-xxxx-yyyy-zzzz'],
                 advisory_packages=[{'ecosystem': 'Go', 'name': 'github.com/minio/minio'}])
        html = self.render(CARD, finding=FINDING, v=v, cpe=None)
        self.assertIn('data-no-local-advisory="other_ecosystems"', html)
        self.assertIn('<code>Go:github.com/minio/minio</code>', html)
        self.assertNotIn('No record for this CVE', html)

    def test_the_card_renders_in_turkish(self):
        basis, ev = CASES['refuted']
        html = self.render(CARD, locale='tr', finding=FINDING, v=VERDICT, cpe=_card('refuted', basis, ev))
        self.assertNotIn('A different package name is never treated as evidence.', html)
        self.assertNotIn('Observe only: this result changes nothing.', html)


def history(reading, **over):
    """A stored product history summary (`cpe_product_history.summarize`'s shape), `reading` and the fields it uses."""
    base = {'product': PRODUCT, 'reading': reading, 'other_cves': 5, 'hub_excluded': 0, 'with_advisory': 4,
            'ecosystems': [{'ecosystem': 'go', 'cves': 4, 'packages': ['github.com/minio/minio']}],
            'own_ecosystem_cves': 0, 'own_package_cves': 0, 'cna_ecosystems': {}, 'as_of': '2026-10-09',
            'map_source': 'feed'}
    if reading == 'history_unavailable':
        base = {'product': PRODUCT, 'reading': reading}
    base.update(over)
    return base


HISTORY_LINE = re.compile(r'<li data-cpe-source="history".*?</li>', re.S)
HISTORY_CASES = {
    'history_unavailable': ('Product history could not be read: there is no NVD product map.', {}),
    'no_history': ('Product history: NVD ties this product to no other CVE.', {'other_cves': 0, 'with_advisory': 0,
                                                                                  'ecosystems': []}),
    'unreviewed_history': ('other CVEs NVD ties to this product: 5; none has an advisory that names a package.',
                           {'with_advisory': 0, 'ecosystems': []}),
    'too_few': ('4 with an advisory that names a package (<code>Go</code>: <code>github.com/minio/minio</code>). '
                'Too few to read.', {}),
    'foreign_ecosystem': ('The advisories of 4 of them name only these packages: <code>Go</code>: '
                          '<code>github.com/minio/minio</code>. None is a <code>PyPI</code> package.', {}),
    'own_ecosystem': ('name packages of one ecosystem only (<code>Maven</code>: '
                      '<code>org.elasticsearch:elasticsearch</code>); 1 of them name this package.',
                      {'ecosystems': [{'ecosystem': 'maven', 'cves': 4,
                                       'packages': ['org.elasticsearch:elasticsearch']}],
                       'own_ecosystem_cves': 4, 'own_package_cves': 1}),
    'mixed': ('It is published in more than one ecosystem (<code>Go</code>: <code>github.com/minio/minio</code>; '
              '<code>PyPI</code>), so the history says nothing about this package.',
              {'cna_ecosystems': {'pypi': 1}}),
}
SENTENCE = 'Product history is context about the product, not evidence about this CVE; it never changes the result.'


class HistoryLineTestCase(CpeUiCase):
    """CPE-02-F4 part 3: the card's product history line. Context, not a signal: it is one more source line with the
    fixed sentence, it changes no chip, no basis and no signal group, and a row without a history draws nothing."""

    def render(self, cpe, locale='en'):
        from flask_babel import force_locale
        with self.app.test_request_context('/'), force_locale(locale):
            return self.app.jinja_env.from_string(CARD).render(finding=FINDING, v=VERDICT, cpe=cpe)

    def card(self, summary, *, result='likely_refuted', **extra):
        basis, ev = CASES[result]
        ev = dict(ev)
        if summary is not None:
            ev['history'] = [summary]
        return _card(result, basis, ev, ecosystem='pypi', **extra)

    def test_each_reading_draws_its_line_and_the_fixed_sentence(self):
        for reading, (text, over) in HISTORY_CASES.items():
            with self.subTest(reading=reading):
                html = self.render(self.card(history(reading, **over)))
                self.assertIn(f'data-cpe-source="history" data-cpe-history="{reading}"', html)
                self.assertIn(text, html)
                self.assertIn(SENTENCE, html)
                self.assertIn('data-cpe-history-note', html)
                self.assertIn('#history', HISTORY_LINE.search(html).group(0))
                self.assertNotIn('text-warning', HISTORY_LINE.search(html).group(0))

    def test_the_line_changes_nothing_else_on_the_card(self):
        for result, (basis, ev) in CASES.items():
            without = self.render(_card(result, basis, ev, ecosystem='pypi'))
            for reading, (_text, over) in HISTORY_CASES.items():
                with self.subTest(result=result, reading=reading):
                    ev_with = dict(ev, history=[history(reading, **over)])
                    html = self.render(_card(result, basis, ev_with, ecosystem='pypi'))
                    self.assertEqual(re.sub(r'\s+', ' ', HISTORY_LINE.sub('', html)).strip(),
                                     re.sub(r'\s+', ' ', without).strip())

    def test_a_row_without_a_history_draws_no_line(self):
        for stored in (None, []):
            basis, ev = CASES['refuted']
            ev = dict(ev) if stored is None else dict(ev, history=stored)
            html = self.render(_card('refuted', basis, ev))
            self.assertNotIn('data-cpe-source="history"', html)
            self.assertNotIn(SENTENCE, html)

    def test_only_an_administrator_is_told_where_the_map_is_filled(self):
        summary = history('history_unavailable')
        admin = self.render(self.card(summary, history_admin=True))
        self.assertIn('Settings → Advisory → CPE', admin)
        self.assertIn('NVD JSON 2.0 upload', admin)
        self.assertNotIn('Settings → Advisory → CPE', self.render(self.card(summary, history_admin=False)))
        self.assertNotIn('Settings → Advisory → CPE', self.render(self.card(summary)))

    def test_the_foreign_line_without_the_findings_ecosystem_still_reads(self):
        card = self.card(history('foreign_ecosystem'))
        del card['ecosystem']
        html = self.render(card)
        self.assertIn("None is in this package's ecosystem.", html)

    def test_untrusted_names_are_escaped_in_both_languages(self):
        evil = '<script>alert(1)</script>'
        summary = history('foreign_ecosystem', ecosystems=[{'ecosystem': f'go{evil}', 'cves': 4,
                                                            'packages': [f'github.com/{evil}']}],
                          cna_ecosystems={f'x{evil}': 1})
        for locale in ('en', 'tr'):
            with self.subTest(locale=locale):
                html = self.render(self.card(summary, history_admin=True), locale)
                self.assertNotIn('<script>', html)
                self.assertIn('&lt;script&gt;', html)
        mixed = history('mixed', ecosystems=summary['ecosystems'], cna_ecosystems={f'x{evil}': 1})
        self.assertNotIn('<script>', self.render(self.card(mixed)))

    def test_the_line_renders_in_turkish_and_draws_only_icons_in_the_sprite(self):
        sprite = open(os.path.join(ROOT, 'static/icons/lucide.svg'), encoding='utf-8').read()
        for reading, (_text, over) in HISTORY_CASES.items():
            with self.subTest(reading=reading):
                html = self.render(self.card(history(reading, **over), history_admin=True), 'tr')
                line = HISTORY_LINE.search(html).group(0)
                self.assertNotIn('Product history', line)
                self.assertNotIn('NVD ties', line)
                self.assertIn('Ürün geçmişi', line)
                for name in set(re.findall(r'<use href="[^"]*#([a-z0-9-]+)"', line)):
                    self.assertIn(f'id="{name}"', sprite)


class CardViewTestCase(CpeUiCase):
    """`card_view` and the finding page: the route builds the card, the template runs no query of its own."""

    def test_a_null_result_or_the_check_off_draws_nothing(self):
        from services.cpe_check_service import card_view
        bare = self.finding('CVE-2026-90001', result=None)
        self.assertIsNone(card_view(self.db.session, bare, self.verdict(bare.id)))
        self.assertNotIn('cpeCheckCard', self.page(bare.id))
        checked = self.finding('CVE-2026-90002')
        self.assertIsNotNone(card_view(self.db.session, checked, self.verdict(checked.id)))
        self.assertIn('id="cpeCheckCard"', self.page(checked.id))
        self.settings.set('CPE_CHECK_ENABLED', 'false')
        self.assertIsNone(card_view(self.db.session, checked, self.verdict(checked.id)))
        self.assertNotIn('cpeCheckCard', self.page(checked.id))

    def test_a_finding_that_is_not_dependency_check_or_has_another_verdict_has_no_card(self):
        trivy = self.finding('CVE-2026-90003', tags=('trivy', 'sca'))
        moved = self.finding('CVE-2026-90004', verdict='match')
        for finding in (trivy, moved):
            with self.subTest(finding=finding.cve):
                self.assertNotIn('cpeCheckCard', self.page(finding.id))

    def test_the_page_draws_every_result(self):
        for result in RESULTS:
            with self.subTest(result=result):
                finding = self.finding(f'CVE-2026-9{RESULTS.index(result) + 1:04d}', result=result)
                card = self.card_html(self.page(finding.id))
                self.assertIn(f'data-cpe-result="{result}"', card)
                self.assertIn('A different package name is never treated as evidence.', self.page(finding.id))

    def test_the_page_draws_a_refutation_by_reviewed_mapping(self):
        ev = evidence('apache:thrift', refuting=('reviewed_mapping_disjoint',),
                      corroborating=('dc_low_confidence',))
        ev['mappings'] = [{'id': 3, 'pattern': PACKAGE, 'vendor': 'apache', 'product': 'thrift',
                           'evidence_url': 'https://tracker.example/THRIFT-1234', 'in_nvd': False}]
        finding = self.finding('CVE-2026-90010', basis=['reviewed_mapping_disjoint'], evidence_=ev)
        card = self.card_html(self.page(finding.id))
        self.assertIn('Refuted by reviewed mapping', card)
        self.assertIn('data-cpe-mapping="3"', card)
        self.assertIn('href="https://tracker.example/THRIFT-1234"', card)
        self.assertIn('data-cpe-signals="corroborating"', card)

    def test_the_same_result_count_is_what_its_link_lists(self):
        first = self.finding('CVE-2026-82294')
        for cve in ('CVE-2026-82300', 'CVE-2026-94397'):
            self.finding(cve)
        self.finding('CVE-2026-94399', result='supported')
        self.finding('CVE-2026-94400', open_=False)
        html = self.page(first.id)
        link = re.search(r'<a href="([^"]+)" class="text-decoration-none" data-cpe-same-result="(\d+)"', html)
        self.assertIsNotNone(link, self.card_html(html))
        self.assertEqual(link.group(2), '2')
        listed = self.login().get(link.group(1).replace('&amp;', '&')).get_data(as_text=True)
        shown = set(re.findall(r'CVE-2026-\d{5}', listed))
        self.assertEqual(shown, {'CVE-2026-82294', 'CVE-2026-82300', 'CVE-2026-94397'})

    def test_a_package_of_the_product_in_this_project_is_named_as_possible_misattribution(self):
        ev = evidence(elsewhere=('org.elasticsearch:elasticsearch',))
        finding = self.finding('CVE-2026-94398', evidence_=ev, basis=['fix_invariant'])
        self.finding('CVE-2021-22145', result=None, component='elasticsearch', version='8.18.8',
                     package='org.elasticsearch:elasticsearch', verdict='match', test_id=self.test2_id)
        html = self.page(finding.id)
        self.assertIn('data-cpe-project-note', html)
        self.assertIn('<code>org.elasticsearch:elasticsearch</code> is in this project', html)

    def test_the_page_draws_the_product_history_for_the_roles_that_can_open_it(self):
        ev = dict(CASES['likely_refuted'][1], history=[history('history_unavailable')])
        finding = self.finding('CVE-2026-90021', result='likely_refuted', evidence_=ev)
        admin = self.page(finding.id)
        self.assertIn('data-cpe-history="history_unavailable"', admin)
        self.assertIn('Settings → Advisory → CPE', admin)
        developer = self.page(finding.id, uid='cpe8-dev')
        self.assertIn('data-cpe-history="history_unavailable"', developer)
        self.assertNotIn('Settings → Advisory → CPE', developer)
        ev = dict(CASES['likely_refuted'][1], history=[history('foreign_ecosystem')])
        foreign = self.finding('CVE-2026-90022', result='likely_refuted', evidence_=ev)
        self.assertIn('None is a <code>Maven</code> package.', self.page(foreign.id))
        self.assertIn('data-cpe-result="likely_refuted"', self.card_html(self.page(foreign.id)))

    def test_the_card_comes_from_real_evidence(self):
        """The evaluator's own evidence for 236207 (part 7's canary) renders, with its three fix releases."""
        from services import cpe_check_service as ccs
        from tests.test_cpe_02_evaluator import CpeCase
        helper = CpeCase('run')
        helper.db, helper.settings = self.db, self.settings
        from services import cpe_artifact_service as cas
        helper.store = cas.ReleaseStore(self.db.session)
        finding = helper.rest_client(test_id=self.test_id)
        ccs.run_cpe_check(self.db.session, [finding.id], settings=self.settings, fetch=False)
        self.assertEqual(self.verdict(finding.id).cpe_result, 'refuted')
        card = self.card_html(self.page(finding.id))
        self.assertIn('Refuted by code', card)
        self.assertEqual(len(re.findall(r'data-cpe-boundary="invariant"', card)), 3)
        self.assertIn('elastic:elasticsearch', card)


if __name__ == '__main__':
    unittest.main()
