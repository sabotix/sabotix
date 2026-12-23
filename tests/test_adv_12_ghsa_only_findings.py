"""ADV-12: findings that carry only a GHSA id.

Trivy and Dependency-Check report an advisory without a CVE under its GitHub id (`GHSA-…`) and leave `cve` empty; in
production 3,274 findings (1,022 open) did, so they had no EPSS/KEV, no advisory evidence and no CVE page. Our own
`n_advisory_intel` knows the CVE of most of those advisories.

User decision (b): the scanner's `cve` stays as the scanner said. The advisory id goes to `n_finding.advisory_id`, the
CVE we resolve from our table to `n_finding.resolved_cve`, and every read that means "the CVE this finding is about"
goes through one helper (`services.advisory_identity`). A GHSA resolves only to exactly one CVE.

Pinned here: the identity rules (validation, extraction, the effective CVE); import (Trivy, Dependency-Check) fills
both columns and scores EPSS/KEV from the resolved CVE; bulk rescoring, the list filter and the CVE page count the
resolved finding; the AI evidence is found without the network; `/cve/<GHSA>` redirects to the CVE page, draws a
CVE-less advisory from the table, says "no record" for an unknown one and 404s an invalid id, all viewer-scoped; the
advisory sync re-resolves an advisory that got its CVE later; migration 163 backfills, recomputes only what it set,
sends nothing and can run twice.
"""
import io
import json
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402

G_ONE = 'GHSA-35jp-ww65-95wh'        # one CVE in the table
CVE_ONE = 'CVE-2026-25639'
G_NOCVE = 'GHSA-2345-6789-cfgh'      # in the table, no CVE
G_TWO = 'GHSA-jmpq-rvwx-2345'        # two CVEs: ambiguous
CVE_TWO_A, CVE_TWO_B = 'CVE-2026-11111', 'CVE-2026-22222'
G_UNKNOWN = 'GHSA-mmmm-qqqq-rrrr'    # not in the table
G_LATE = 'GHSA-3pv8-6f4r-ffg2'       # no CVE until a later sync
CVE_LATE = 'CVE-2026-33333'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _refuse_network():
    import socket

    def refuse(*a, **k):
        raise AssertionError("outbound network call")
    return (patch("requests.sessions.Session.request", side_effect=refuse),
            patch("urllib.request.urlopen", side_effect=refuse),
            patch.object(socket, "create_connection", side_effect=refuse))


def _seed_advisories(db):
    from models.native import NativeAdvisoryIntel, NativeVulnIntel

    def row(advisory_id, cve, name, rng='< 1.13.6', fixed='1.13.6', summary=None):
        db.session.add(NativeAdvisoryIntel(
            advisory_id=advisory_id, cve=cve, ecosystem='npm', package_name=name, vulnerable_version_range=rng,
            first_patched_version=fixed, summary=summary, advisory_url=f'https://github.com/advisories/{advisory_id}',
            source='github_advisory', updated_at=datetime(2026, 9, 20, 4, 0)))
    row(G_ONE, CVE_ONE, 'axios', summary='Axios is vulnerable to SSRF')
    row(G_NOCVE, '', 'left-pad', rng='>= 1.0.0, < 1.3.0', fixed='1.3.0', summary='left-pad pads the wrong side')
    row(G_TWO, CVE_TWO_A, 'lodash')
    row(G_TWO, CVE_TWO_B, 'lodash')
    row(G_LATE, '', 'tar', rng='< 7.5.2', fixed='7.5.2', summary='tar path traversal')
    db.session.add(NativeVulnIntel(cve=CVE_ONE, epss_score=0.5, kev_listed=True, updated_at=_now()))
    db.session.add(NativeVulnIntel(cve=CVE_LATE, epss_score=0.2, kev_listed=True, updated_at=_now()))
    db.session.commit()


def _trivy(*ids, pkg='axios'):
    return io.BytesIO(json.dumps({
        "SchemaVersion": 2, "ArtifactName": "app:v1",
        "Results": [{"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm",
                     "Vulnerabilities": [{"VulnerabilityID": vid, "PkgName": f"{pkg}-{i}" if i else pkg,
                                          "InstalledVersion": "1.13.5", "Severity": "MEDIUM",
                                          "Description": f"advisory {vid}"} for i, vid in enumerate(ids)]}],
    }).encode())


def _dependency_check(name):
    return io.BytesIO(json.dumps({
        "reportSchema": "1.1", "scanInfo": {"engineVersion": "12.1.0"},
        "dependencies": [{
            "fileName": "axios:1.13.5", "filePath": "/src/package-lock.json?axios",
            "packages": [{"id": "pkg:npm/axios@1.13.5"}],
            "vulnerabilities": [{"name": name, "severity": "MEDIUM", "description": "SSRF"}],
        }],
    }).encode())


class IdentityTest(unittest.TestCase):
    """No database: the id rules and the one effective-CVE rule."""

    def test_a_ghsa_id_is_validated_and_written_the_way_github_does(self):
        from services.advisory_identity import normalize_ghsa_id
        self.assertEqual(normalize_ghsa_id(' ghsa-35JP-WW65-95WH '), G_ONE)
        for bad in (None, 123, '', 'GHSA-../..', 'GHSA-aaaa-bbbb-cccc', f'{G_ONE}/x', f'x{G_ONE}', 'GHSA-35jp-ww65'):
            with self.subTest(bad=bad):
                self.assertIsNone(normalize_ghsa_id(bad))

    def test_the_stored_id_comes_from_the_uid_segment_else_the_title(self):
        from services.advisory_identity import ghsa_from_stored_fields as extract
        self.assertEqual(extract(f'package-lock.json|{G_ONE}|axios', 'whatever'), G_ONE)
        self.assertEqual(extract('/src/lock.json|something', f'axios:1.13.5 - {G_ONE}'), G_ONE)
        self.assertEqual(extract(None, f'axios - {G_ONE.lower()}'), G_ONE)
        self.assertIsNone(extract(None, f'{G_ONE} and {G_TWO}'), 'two advisories are not one identity')
        self.assertIsNone(extract('a|b', 'axios - no advisory'))
        self.assertIsNone(extract(None, f'NOT{G_ONE}'))

    def test_the_effective_cve_is_the_scanners_else_the_resolved_one(self):
        from services.advisory_identity import effective_cve
        self.assertEqual(effective_cve(SimpleNamespace(cve='CVE-2020-0001', resolved_cve=CVE_ONE)), 'CVE-2020-0001')
        self.assertEqual(effective_cve(SimpleNamespace(cve='', resolved_cve=CVE_ONE)), CVE_ONE)
        self.assertEqual(effective_cve(SimpleNamespace(cve='  ', resolved_cve=CVE_ONE)), CVE_ONE)
        self.assertEqual(effective_cve({'cve': None, 'resolved_cve': CVE_ONE}), CVE_ONE)
        self.assertIsNone(effective_cve({'cve': ''}))
        self.assertIsNone(effective_cve(SimpleNamespace()))

    def test_the_page_id_accepts_a_cve_or_a_ghsa_and_nothing_else(self):
        from services.cve_page_service import normalize_page_id
        self.assertEqual(normalize_page_id(CVE_ONE.lower()), CVE_ONE)
        self.assertEqual(normalize_page_id(G_ONE.upper()), G_ONE)
        for bad in ('GHSA-../..', 'CVE-../../x', 'PYSEC-26-1', 'PYSEC-2026-1/../x', None):
            self.assertIsNone(normalize_page_id(bad))

    def test_the_card_links_a_cve_less_advisory_to_our_own_page(self):
        from services.advisory_evidence_service import describe_for_card
        evidence = {'lookup_status': 'found', 'cve': None, 'finding_package': 'left-pad',
                    'affected_packages': [{'name': 'left-pad', 'ecosystem': 'npm'}],
                    'advisory_ids': [G_NOCVE], 'advisory_urls': [f'https://github.com/advisories/{G_NOCVE}']}
        card = describe_for_card(evidence)
        self.assertEqual(card['cve_page_id'], G_NOCVE)
        self.assertIsNone(card['external_url'])
        # An id that is not a valid GHSA never becomes an in-app link.
        card = describe_for_card(dict(evidence, advisory_ids=['GHSA-../..'], advisory_urls=[]))
        self.assertIsNone(card['cve_page_id'])
        self.assertIsNone(card['external_url'])


class _DbCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db, User
        from models.native import NativeAppUser
        self.db = db
        self.addCleanup(db.session.remove)
        admin = User(id='admin_adv12', name='Admin', email='admin_adv12@test.com')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.add(NativeAppUser(email='admin_adv12@test.com', first_name='Admin', last_name='',
                                     username='admin_adv12'))
        db.session.commit()
        _seed_advisories(db)
        if self.app.config.get('CACHE') is not None:
            self.app.config['CACHE'].clear()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_adv12'
            sess['_fresh'] = True

    def _import(self, file_obj, scan_type='Trivy Scan', build_id='1'):
        from services.import_service import ImportService
        with patch('services.notification_service.NotificationService.schedule_scan_notification'), \
                patch('services.ai_review_service.trigger_batch_ai_review'):
            return ImportService(self.db.session).import_scan(
                product_name='ADV12', project_name='adv12-web', environment_name='main', scan_type=scan_type,
                branch_tag='main', build_id=build_id, commit_hash=build_id * 40, file_obj=file_obj,
                filename='report.json')

    def _by_advisory(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return {f.advisory_id: f for f in self.db.session.query(NativeFinding).all()}


class ImportAndScoringTest(_DbCase):

    def test_a_trivy_import_keeps_the_scanner_cve_and_resolves_ours(self):
        with _refuse_network()[0]:
            self._import(_trivy(G_ONE, G_NOCVE, G_TWO, G_UNKNOWN))
        found = self._by_advisory()
        self.assertEqual(set(found), {G_ONE, G_NOCVE, G_TWO, G_UNKNOWN})
        self.assertTrue(all((f.cve or '') == '' for f in found.values()), "the scanner's cve stays empty")
        self.assertEqual(found[G_ONE].resolved_cve, CVE_ONE)
        for ghsa in (G_NOCVE, G_TWO, G_UNKNOWN):
            self.assertIsNone(found[ghsa].resolved_cve, ghsa)

        # EPSS/KEV come from the resolved CVE: KEV forces 'urgent', the first-found EPSS is anchored.
        from services.threat_intel_service import resolve_intel
        one = found[G_ONE]
        self.assertEqual(one.risk_level, 'urgent')
        self.assertAlmostEqual(one.epss_score, 0.5)
        intel = resolve_intel(one, session=self.db.session)
        self.assertTrue(intel.kev)
        self.assertTrue(intel.has_intel_row)
        self.assertNotEqual(found[G_NOCVE].risk_level, 'urgent')

    def test_a_dependency_check_import_gives_the_same_identity(self):
        self._import(_dependency_check(G_ONE), scan_type='Dependency Check Scan')
        [finding] = self._by_advisory().values()
        self.assertEqual((finding.cve or '', finding.advisory_id, finding.resolved_cve), ('', G_ONE, CVE_ONE))

    def test_a_reimport_fills_the_identity_of_an_older_finding(self):
        self._import(_trivy(G_ONE))
        from models.native import NativeFinding
        finding = self.db.session.query(NativeFinding).one()
        finding.advisory_id = None
        finding.resolved_cve = None
        self.db.session.commit()
        self._import(_trivy(G_ONE), build_id='2')
        self.assertEqual(self._by_advisory()[G_ONE].resolved_cve, CVE_ONE)

    def test_bulk_rescoring_reads_the_resolved_cve(self):
        self._import(_trivy(G_ONE))
        from models.native import NativeFinding, NativeTest, NativeEnvironment
        from services.priority_service import recompute_findings_for_product
        finding = self.db.session.query(NativeFinding).one()
        finding.risk_level, finding.priority = 'low', 1
        self.db.session.commit()
        product_id = (self.db.session.query(NativeEnvironment.product_id)
                      .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
                      .filter(NativeTest.id == finding.test_id).scalar())
        recompute_findings_for_product(product_id, session=self.db.session)
        self.db.session.commit()
        self.assertEqual(self._by_advisory()[G_ONE].risk_level, 'urgent')

    def test_the_list_filter_and_the_cve_page_count_the_resolved_finding(self):
        self._import(_trivy(G_ONE, G_NOCVE))
        finding = self._by_advisory()[G_ONE]
        html = self.client.get(f'/findings?cve={CVE_ONE}').get_data(as_text=True)
        self.assertIn(f'/finding/{finding.id}', html)
        self.assertNotIn(f'/finding/{self._by_advisory()[G_NOCVE].id}', html)
        page = self.client.get(f'/cve/{CVE_ONE}').get_data(as_text=True)
        self.assertIn('data-env-findings="1"', page)

    def test_the_finding_page_shows_where_the_cve_came_from(self):
        self._import(_trivy(G_ONE, G_TWO, G_NOCVE))
        found = self._by_advisory()
        html = self.client.get(f'/finding/{found[G_ONE].id}').get_data(as_text=True)
        block = re.search(r'<span[^>]*data-advisory-identity[^>]*>.*?</span><!-- /advisory-identity -->', html, re.S)
        self.assertIsNotNone(block, 'no advisory identity on the finding page')
        self.assertIn(f'href="/cve/{CVE_ONE}"', block.group(0))
        self.assertIn(f'Resolved from {G_ONE}', block.group(0))

        html = self.client.get(f'/finding/{found[G_TWO].id}').get_data(as_text=True)
        block = re.search(r'<span[^>]*data-advisory-identity[^>]*>.*?</span><!-- /advisory-identity -->', html, re.S)
        self.assertIn(f'href="/cve/{G_TWO}"', block.group(0))
        self.assertIn('names several CVEs', block.group(0))

        html = self.client.get(f'/finding/{found[G_NOCVE].id}').get_data(as_text=True)
        block = re.search(r'<span[^>]*data-advisory-identity[^>]*>.*?</span><!-- /advisory-identity -->', html, re.S)
        self.assertIn(f'href="/cve/{G_NOCVE}"', block.group(0))

    def test_the_ai_evidence_is_found_by_the_resolved_cve_or_the_ghsa_without_network(self):
        self._import(_trivy(G_ONE, G_NOCVE))
        found = self._by_advisory()
        from services.ai_review_service import _dependency_identity_and_evidence
        requests_patch, urlopen_patch, socket_patch = _refuse_network()
        with requests_patch, urlopen_patch, socket_patch:
            one = _dependency_identity_and_evidence(found[G_ONE])
            nocve = _dependency_identity_and_evidence(found[G_NOCVE])
        self.assertEqual((one['lookup_status'], one['cve']), ('found', CVE_ONE))
        self.assertIn(G_ONE, one['advisory_ids'])
        self.assertEqual((nocve['lookup_status'], nocve['cve']), ('found', None))
        self.assertEqual(nocve['advisory_ids'], [G_NOCVE])
        self.assertEqual([p['name'] for p in nocve['affected_packages']], ['left-pad'])

    def test_an_intel_change_of_the_resolved_cve_rescores_the_ghsa_only_finding(self):
        from models.native import NativeVulnIntel
        from services.vuln_intel_service import _recompute_findings_for_cves
        self._import(_trivy(G_ONE))
        row = self.db.session.get(NativeVulnIntel, CVE_ONE)
        row.kev_listed, row.epss_score = False, 0.0
        self.db.session.commit()
        summary = _recompute_findings_for_cves([CVE_ONE], self.db.session)
        self.assertEqual(summary['recomputed'], 1)
        self.assertNotEqual(self._by_advisory()[G_ONE].risk_level, 'urgent', 'KEV was withdrawn for the resolved CVE')

    def test_the_prompt_names_where_the_cve_came_from(self):
        from services.ai_review_service import _prompt_cve_line
        self.assertEqual(_prompt_cve_line(SimpleNamespace(cve='CVE-2020-0001', advisory_id=G_ONE,
                                                          resolved_cve=None)), 'CVE-2020-0001')
        line = _prompt_cve_line(SimpleNamespace(cve='', advisory_id=G_ONE, resolved_cve=CVE_ONE))
        self.assertTrue(line.startswith(CVE_ONE) and G_ONE in line, line)
        self.assertIn(G_NOCVE, _prompt_cve_line(SimpleNamespace(cve=None, advisory_id=G_NOCVE, resolved_cve=None)))

    def test_the_advisory_sync_resolves_an_advisory_that_got_its_cve_later(self):
        self._import(_trivy(G_LATE, G_NOCVE, pkg='tar'))
        before = self._by_advisory()
        self.assertIsNone(before[G_LATE].resolved_cve)
        self.assertNotEqual(before[G_LATE].risk_level, 'urgent')
        untouched_scored_at = before[G_NOCVE].intel_scored_at

        from services.vuln_intel_service import ingest_advisory_file
        record = {'id': G_LATE, 'aliases': [CVE_LATE], 'summary': 'tar path traversal',
                  'affected': [{'package': {'ecosystem': 'npm', 'name': 'tar'},
                                'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '7.5.2'}]}]}]}
        ingest_advisory_file(json.dumps(record).encode(), self.db.session)

        after = self._by_advisory()
        self.assertEqual(after[G_LATE].resolved_cve, CVE_LATE)
        self.assertEqual(after[G_LATE].cve or '', '')
        self.assertEqual(after[G_LATE].risk_level, 'urgent', 'recomputed against the newly resolved KEV CVE')
        self.assertIsNone(after[G_NOCVE].resolved_cve)
        self.assertEqual(after[G_NOCVE].intel_scored_at, untouched_scored_at, 'an untouched advisory is not rescored')


class Migration163Test(_DbCase):

    def _finding(self, title, uid='', cve='', is_manual=False):
        from models.native import (NativeFinding, NativeEnvironment, NativeProduct, NativeProject, NativeTest)
        if not hasattr(self, '_test_id'):
            product = NativeProduct(name='ADV12 mig')
            self.db.session.add(product)
            self.db.session.flush()
            project = NativeProject(name='adv12-mig', prod_type_id=product.id)
            self.db.session.add(project)
            self.db.session.flush()
            env = NativeEnvironment(name='main', product_id=project.id, status='active')
            self.db.session.add(env)
            self.db.session.flush()
            test = NativeTest(environment_id=env.id, title='Trivy Scan')
            self.db.session.add(test)
            self.db.session.flush()
            self._test_id = test.id
        finding = NativeFinding(test_id=self._test_id, title=title, severity='Medium', date=date.today(),
                                active=True, verified=False, false_p=False, duplicate=False, out_of_scope=False,
                                risk_accepted=False, component_name='axios', component_version='1.13.5', cve=cve,
                                unique_id_from_tool=uid, is_manual=is_manual, priority=10, risk_level='low',
                                intel_scored_at=datetime(2026, 1, 1))
        self.db.session.add(finding)
        self.db.session.commit()
        return finding.id

    def _get(self, finding_id):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.get(NativeFinding, finding_id)

    def test_the_backfill_fills_what_it_can_recomputes_only_that_and_can_run_twice(self):
        from models.native import NativeLifecycleOutbox
        from services.migration_service import _migrate_163_backfill_finding_advisory_identity as migrate
        title_only = self._finding(f'axios:1.13.5 - {G_ONE}', uid='/src/lock.json|x')
        in_uid = self._finding('axios - advisory', uid=f'package-lock.json|{G_NOCVE}|left-pad')
        ambiguous = self._finding(f'lodash - {G_TWO}')
        manual = self._finding(f'typed by hand {G_ONE}', is_manual=True)
        with_cve = self._finding(f'x - {G_ONE}', cve='CVE-2020-0001')
        outbox_before = self.db.session.query(NativeLifecycleOutbox).count()

        with patch('services.notification_service.NotificationService.schedule_scan_notification') as notify:
            migrate(self.app)
            notify.assert_not_called()

        resolved = self._get(title_only)
        self.assertEqual((resolved.advisory_id, resolved.resolved_cve, resolved.cve), (G_ONE, CVE_ONE, ''))
        self.assertEqual(resolved.risk_level, 'urgent')
        scored_at = resolved.intel_scored_at
        self.assertNotEqual(scored_at, datetime(2026, 1, 1))
        self.assertEqual((self._get(in_uid).advisory_id, self._get(in_uid).resolved_cve), (G_NOCVE, None))
        self.assertEqual(self._get(in_uid).intel_scored_at, datetime(2026, 1, 1), 'nothing resolved, no rescore')
        self.assertEqual((self._get(ambiguous).advisory_id, self._get(ambiguous).resolved_cve), (G_TWO, None))
        self.assertIsNone(self._get(manual).advisory_id, 'a manual title is free text')
        self.assertIsNone(self._get(with_cve).advisory_id, "a finding with the scanner's CVE is not touched")
        self.assertEqual(self.db.session.query(NativeLifecycleOutbox).count(), outbox_before)

        migrate(self.app)
        again = self._get(title_only)
        self.assertEqual(again.intel_scored_at, scored_at, 'a second run rescores nothing')
        self.assertEqual(again.resolved_cve, CVE_ONE)

    def test_the_schema_migration_can_run_twice(self):
        from services.migration_service import _migrate_162_add_finding_advisory_identity as migrate
        migrate(self.app)
        migrate(self.app)
        from sqlalchemy import inspect
        columns = {c['name'] for c in inspect(self.db.engine).get_columns('n_finding')}
        self.assertTrue({'advisory_id', 'resolved_cve'} <= columns)


class AdvisoryPageTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest)
            admin = User(id='admin_adv12p', name='Admin', email='admin_adv12p@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            _seed_advisories(db)
            product = NativeProduct(name='ADV12 page')
            db.session.add(product)
            db.session.flush()
            cls.project_ids = []
            for name in ('adv12-visible', 'adv12-hidden'):
                project = NativeProject(name=name, prod_type_id=product.id)
                db.session.add(project)
                db.session.flush()
                env = NativeEnvironment(name='main', product_id=project.id, status='active')
                db.session.add(env)
                db.session.flush()
                test = NativeTest(environment_id=env.id, title='Trivy Scan')
                db.session.add(test)
                db.session.flush()
                for ghsa, resolved in ((G_NOCVE, None), (G_ONE, CVE_ONE)):
                    db.session.add(NativeFinding(
                        test_id=test.id, title=f'{name}-component - {ghsa}', severity='Medium',
                        date=date.today() - timedelta(days=3), active=True, verified=False, false_p=False,
                        duplicate=False, out_of_scope=False, risk_accepted=False, component_name=f'{name}-component',
                        component_version='1.0.0', cve='', advisory_id=ghsa, resolved_cve=resolved))
                cls.project_ids.append(project.id)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_adv12p'
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, page_id, scope='unset'):
        if scope == 'unset':
            resp = self.client.get(f'/cve/{page_id}')
        else:
            with patch('services.portfolio_reach_service.viewer_scope', return_value=scope):
                resp = self.client.get(f'/cve/{page_id}')
        return resp, resp.get_data(as_text=True)

    def test_a_ghsa_with_one_cve_goes_to_the_cve_page(self):
        resp, _ = self._get(G_ONE)
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers['Location'].endswith(f'/cve/{CVE_ONE}#packages'))

    def test_a_lowercase_ghsa_redirects_to_the_canonical_id(self):
        resp, _ = self._get(G_NOCVE.upper())
        self.assertEqual(resp.status_code, 301)
        self.assertTrue(resp.headers['Location'].endswith(f'/cve/{G_NOCVE}'))

    def test_a_cve_less_advisory_is_drawn_from_our_table_without_network(self):
        requests_patch, urlopen_patch, socket_patch = _refuse_network()
        with requests_patch, urlopen_patch, socket_patch:
            resp, html = self._get(G_NOCVE)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(f'data-advisory-page="{G_NOCVE}"', html)
        section = re.search(r'<section[^>]*id="packages"[^>]*>.*?</section>', html, re.S)
        self.assertIsNotNone(section)
        for text in ('left-pad', '&gt;= 1.0.0, &lt; 1.3.0', '1.3.0', 'GitHub Advisory'):
            self.assertIn(text, section.group(0))
        self.assertIn('left-pad pads the wrong side', html)
        self.assertIn('No CVE has been assigned to this advisory', html)
        # The upstream record is shown as the source, as an external link.
        self.assertRegex(html, rf'<a[^>]*href="https://github.com/advisories/{G_NOCVE}"[^>]*rel="noopener noreferrer"')

    def test_an_ambiguous_advisory_lists_its_cves(self):
        resp, html = self._get(G_TWO)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(f'href="/cve/{CVE_TWO_A}"', html)
        self.assertIn(f'href="/cve/{CVE_TWO_B}"', html)

    def test_an_unknown_advisory_says_so_and_links_out(self):
        resp, html = self._get(G_UNKNOWN)
        self.assertEqual(resp.status_code, 404)           # CVP-12: nothing here mentions it: 404 with the empty state
        self.assertIn('No record of this advisory in this install', html)
        self.assertIn(f'https://github.com/advisories/{G_UNKNOWN}', html)

    def test_an_invalid_id_is_404(self):
        for bad in ('GHSA-aaaa-bbbb-cccc', 'GHSA-35jp-ww65', 'GHSA-..%2F..'):
            with self.subTest(bad=bad):
                self.assertEqual(self.client.get(f'/cve/{bad}').status_code, 404)

    def test_the_environment_box_is_scoped_to_the_viewer(self):
        _, html = self._get(G_NOCVE, scope=None)
        self.assertIn('data-env-findings="2"', html)
        _, html = self._get(G_NOCVE, scope=[self.project_ids[0]])
        self.assertIn('data-env-findings="1"', html)
        self.assertIn('adv12-visible', html)
        self.assertNotIn('adv12-hidden', html)
        _, html = self._get(G_NOCVE, scope=[])
        self.assertIn('data-env-findings="0"', html)
        self.assertNotIn('adv12-visible', html)
        self.assertNotIn('adv12-hidden', html)

    def test_the_list_filter_takes_a_ghsa_id_as_the_page_counts_it(self):
        html = self.client.get(f'/findings?cve={G_NOCVE.upper()}').get_data(as_text=True)
        for name in ('adv12-visible', 'adv12-hidden'):
            self.assertIn(f'{name}-component - {G_NOCVE}', html)
            self.assertNotIn(f'{name}-component - {G_ONE}', html)

    def test_turkish_locale_translates_the_page(self):
        from models import User
        self.db.session.get(User, 'admin_adv12p').locale = 'tr'
        self.db.session.commit()
        try:
            _, html = self._get(G_NOCVE)
        finally:
            self.db.session.get(User, 'admin_adv12p').locale = None
            self.db.session.commit()
        for text in ('Güvenlik duyurusu', 'Etkilenen paketler', 'Ortamımızda',
                     'Bu kurulumdaki veride bu güvenlik duyurusuna atanmış bir CVE yok.'):
            self.assertIn(text, html.replace('&#39;', "'"))

    def test_the_cve_page_counts_resolved_findings_in_scope(self):
        _, html = self._get(CVE_ONE, scope=None)
        self.assertIn('data-env-findings="2"', html)
        _, html = self._get(CVE_ONE, scope=[self.project_ids[1]])
        self.assertIn('data-env-findings="1"', html)
        self.assertNotIn('adv12-visible', html)


if __name__ == '__main__':
    unittest.main()
