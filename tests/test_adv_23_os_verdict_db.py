"""ADV-23 (option A) — the database half: the verdict sweep's new class, the import and reimport of the OS facts,
migration 197, the suppression export and AI evidence staying out, and what the finding card and dry-run panel show.

Plan: internal plan ADV-23. Pure parts: test_adv_23_os_identity.py.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, datetime, timezone
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_verdict_service as avs  # noqa: E402


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _DbCase(unittest.TestCase):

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
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        product = NativeProduct(name=f'adv23-{self._testMethodName}')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name=f'adv23-project-{self._testMethodName}', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        self.project_id = project.id
        env = NativeEnvironment(name='Production', product_id=project.id)
        tool = NativeScanTool(name=f'trivy-{self._testMethodName}')
        db.session.add_all([env, tool])
        db.session.flush()
        self.test = NativeTest(title='Trivy Scan', environment_id=env.id, scan_tool_id=tool.id)
        db.session.add(self.test)
        db.session.commit()

    def tearDown(self):
        from models.native import NativeAdvisoryIntel, NativeFinding, NativeFindingAdvisoryVerdict
        self.db.session.rollback()
        self.db.session.query(NativeFindingAdvisoryVerdict).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.query(NativeAdvisoryIntel).delete()
        self.db.session.commit()
        self.db.session.remove()
        self.ctx.pop()

    def _os_finding(self, name='libssl3', *, cve='CVE-2026-0001', family='debian', release='12.4', status=None,
                    file_path='reg/app:1 (debian 12.4)', description='', tags=('trivy', 'os-package')):
        from models.native import NativeFinding
        f = NativeFinding(title=f'{name} - {cve}', severity='High', active=True, false_p=False, duplicate=False,
                          out_of_scope=False, risk_accepted=False, component_name=name,
                          component_version='3.0.11-1~deb12u2', cve=cve, test_id=self.test.id, file_path=file_path,
                          description=description, tags=list(tags), os_family=family, os_release=release,
                          vendor_fix_status=status, risk_level='needs_action')
        self.db.session.add(f)
        self.db.session.flush()
        return f

    def _library(self, name='lodash', cve='CVE-2026-0002'):
        from models.native import NativeFinding
        f = NativeFinding(title=f'{name} - {cve}', severity='High', active=True, false_p=False, duplicate=False,
                          out_of_scope=False, risk_accepted=False, component_name=name, component_version='4.17.20',
                          cve=cve, test_id=self.test.id, file_path='package-lock.json',
                          tags=['trivy', 'sca', 'ecosystem:npm'], risk_level='needs_action')
        self.db.session.add(f)
        self.db.session.flush()
        return f

    def _verdict(self, finding):
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.expire_all()
        return self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)


class VerdictTestCase(_DbCase):

    def test_the_sweep_gives_os_packages_their_own_class(self):
        os_pkg = self._os_finding()
        unknown_system = self._os_finding('bash', cve='CVE-2026-0003', family=None, release=None, file_path='rootfs')
        no_cve = self._os_finding('apt', cve=None)
        lib = self._library()
        self.db.session.commit()
        stats = avs.recompute_advisory_verdicts(session=self.db.session)
        row = self._verdict(os_pkg)
        self.assertEqual((row.verdict, row.ecosystem, row.package_name), ('no_advisory_source', 'debian:12', 'libssl3'))
        self.assertEqual(self._verdict(unknown_system).verdict, 'no_advisory_source')
        self.assertIsNone(self._verdict(unknown_system).ecosystem)
        self.assertIsNone(self._verdict(no_cve), 'a finding with no CVE or advisory id is not swept, as before')
        self.assertEqual(avs.evaluate_single_finding(no_cve, self.db.session)['verdict'], 'insufficient_identity')
        self.assertEqual(self._verdict(lib).verdict, 'no_local_advisory', 'a library is judged as before')
        self.assertEqual(stats['no_advisory_source'], 2)
        self.assertEqual(stats['insufficient_identity'], 0)

    def test_a_stored_sca_trivy_finding_on_an_os_target_is_an_os_package_too(self):
        """ADV-23-F2: stored before the parser wrote `os-package`, `os_family` NULL: it was `insufficient_identity`."""
        from models.native import NativeAdvisoryIntel
        target = 'reg/app:1 (amazon 2023.12.20260727 (Amazon Linux))'
        legacy = self._os_finding('glibc', cve='CVE-2026-0010', family=None, release=None, file_path=target,
                                  tags=('sca', 'trivy'))
        # A row that would make a language package a mismatch; an OS package is never compared with it.
        self.db.session.add(NativeAdvisoryIntel(advisory_id='GHSA-aaaa-bbbb-cccd', cve='CVE-2026-0010',
                                                ecosystem='pypi', package_name='glibc-py', source='osv'))
        library = self._os_finding('lodash', cve='CVE-2026-0011', family=None, release=None,
                                   file_path='package-lock.json', tags=('sca', 'trivy', 'ecosystem:npm'))
        self.db.session.commit()
        stats = avs.recompute_advisory_verdicts(session=self.db.session)
        row = self._verdict(legacy)
        self.assertEqual((row.verdict, row.ecosystem, row.package_name), ('no_advisory_source', 'amazon:2023', 'glibc'))
        self.assertEqual(row.advisory_ids, [])
        self.assertEqual(self._verdict(library).verdict, 'no_local_advisory', 'a library path is judged as before')
        self.assertEqual((stats['no_advisory_source'], stats['insufficient_identity'], stats['mismatch']), (1, 0, 0))
        from services import advisory_content_service as acs
        self.assertNotIn(row.verdict, acs.CHECKED_VERDICTS)

    def test_never_a_mismatch_even_with_a_row_in_the_table(self):
        from models.native import NativeAdvisoryIntel
        finding = self._os_finding()
        # A row a future sync might write, naming the source package: binary vs source is not a mismatch.
        self.db.session.add(NativeAdvisoryIntel(advisory_id='DEBIAN-CVE-2026-0001', cve='CVE-2026-0001',
                                                ecosystem='debian:12', package_name='openssl', source='osv'))
        self.db.session.commit()
        result = avs.evaluate_single_finding(finding, self.db.session)
        self.assertEqual(result['verdict'], 'no_advisory_source')
        self.assertEqual(result['advisory_ids'], [])

    def test_the_dry_run_counts_the_class_and_changes_nothing_else(self):
        from services import advisory_content_service as acs
        before = acs.dry_run_summary(self.db.session)
        self._os_finding()
        closed = self._os_finding('bash', cve='CVE-2026-0004')
        closed.active = False
        self.db.session.commit()
        avs.recompute_advisory_verdicts(session=self.db.session, finding_ids=[f.id for f in
                                                                              self._all_findings()])
        after = acs.dry_run_summary(self.db.session)
        self.assertEqual(after.pop('no_advisory_source'), 1, 'open findings only')
        before.pop('no_advisory_source')
        self.assertEqual(after, before)

    def _all_findings(self):
        from models.native import NativeFinding
        return self.db.session.query(NativeFinding).all()


class SuppressionExportTestCase(_DbCase):

    def test_an_os_package_never_becomes_a_rule(self):
        from models.native import NativeAdvisoryIntel, NativeFindingAdvisoryVerdict
        from services.suppression_service import get_pypi_mismatch_rules_for_project
        finding = self._os_finding('python3-requests', cve='CVE-2026-0005')
        self.db.session.add(NativeAdvisoryIntel(advisory_id='GHSA-aaaa-bbbb-cccc', cve='CVE-2026-0005',
                                                ecosystem='pypi', package_name='requests', source='osv'))
        # A forged pypi mismatch row on it: the export re-resolves the finding and finds an OS package.
        self.db.session.add(NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem='pypi', package_name='python3-requests', cve='CVE-2026-0005',
            verdict='mismatch', advisory_ids=['GHSA-aaaa-bbbb-cccc'],
            advisory_packages=[{'ecosystem': 'pypi', 'name': 'requests'}]))
        self.db.session.commit()
        self.assertEqual(get_pypi_mismatch_rules_for_project(self.project_id), [])


class AiEvidenceTestCase(_DbCase):

    def test_no_probe_no_lookup_and_the_siblings_are_kept(self):
        from services import ai_review_service as ars
        finding = self._os_finding(status='will_not_fix')
        sibling = self._os_finding('libssl3', cve='CVE-2026-0001', release='12.5')
        self.db.session.commit()
        with mock.patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem',
                        side_effect=AssertionError('registry probe')), \
                mock.patch('services.advisory_evidence_service.collect_advisory_evidence',
                           side_effect=AssertionError('advisory lookup')):
            evidence = ars._dependency_identity_and_evidence(finding)
        self.assertEqual(evidence['lookup_status'], 'no_advisory_source')
        self.assertIn('No advisory source for operating-system packages is loaded', evidence['note'])
        self.assertEqual(evidence['vendor_fix_status'], 'will_not_fix')
        self.assertEqual([s['finding_id'] for s in evidence['same_cve_findings']], [sibling.id])
        self.assertFalse(any(str(t).startswith('ecosystem:') for t in finding.tags))


class Migration197TestCase(_DbCase):

    def test_backfill_from_the_stored_text_and_safe_to_run_again(self):
        from sqlalchemy import text
        from services.migration_service import _migrate_197_finding_os_identity, _migration_list
        image = self._os_finding('libssl3', family=None, release=None, status=None)
        k8s = self._os_finding('bash', family=None, release=None, file_path='shop/Deployment/api',
                               description='x\n\nKubernetes resource: shop/Deployment/api.\n'
                                           'Scanned target (type: alpine): reg/api:2 (alpine 3.19.1).')
        gitlab = self._os_finding('tar', family=None, release=None, file_path='reg/app:3',
                                  description='d\nImage: reg/app:3\nOperating system: ubuntu 24.04\nPackage: tar 1')
        nothing = self._os_finding('zlib1g', family=None, release=None, file_path='rootfs')
        lib = self._library()
        lib.file_path = 'reg/app:1 (debian 12.4)'
        kept = self._os_finding('curl', family='alpine', release='3.20')
        self.db.session.commit()

        _migrate_197_finding_os_identity(self.app)

        def rows():
            self.db.session.expire_all()
            return {f.component_name: (f.os_family, f.os_release, f.vendor_fix_status)
                    for f in (image, k8s, gitlab, nothing, lib, kept)
                    for f in [self.db.session.get(type(f), f.id)]}
        first = rows()
        self.assertEqual(first, {'libssl3': ('debian', '12.4', None), 'bash': ('alpine', '3.19.1', None),
                                 'tar': ('ubuntu', '24.04', None), 'zlib1g': (None, None, None),
                                 'lodash': (None, None, None), 'curl': ('alpine', '3.20', None)})

        self.db.session.commit()        # no transaction of this test's left open on n_finding
        _migrate_197_finding_os_identity(self.app)
        self.assertEqual(rows(), first)
        names = [name for name, _ in _migration_list()]
        self.assertGreater(names.index('197_finding_os_identity'), names.index('196_widen_advisory_ecosystems_default'))
        recorded = self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                           {'n': '197_finding_os_identity'}).scalar()
        self.assertEqual(recorded, 1)
        columns = {row[0]: row[1] for row in self.db.session.execute(text(
            "SELECT column_name, is_nullable FROM information_schema.columns WHERE table_name = 'n_finding' "
            "AND table_schema = current_schema() AND column_name IN ('os_family', 'os_release', "
            "'vendor_fix_status')"))}
        self.assertEqual(columns, {'os_family': 'YES', 'os_release': 'YES', 'vendor_fix_status': 'YES'})


class Migration197SchemaTestCase(_DbCase):

    def test_a_missing_column_is_added_nullable_without_a_default(self):
        from sqlalchemy import text
        from services.migration_service import _migrate_197_finding_os_identity
        self.db.session.commit()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_finding DROP COLUMN vendor_fix_status'))
            conn.execute(text('ALTER TABLE n_finding DROP COLUMN os_release'))
        _migrate_197_finding_os_identity(self.app)
        rows = {row[0]: (row[1], row[2]) for row in self.db.session.execute(text(
            "SELECT column_name, is_nullable, column_default FROM information_schema.columns "
            "WHERE table_name = 'n_finding' AND table_schema = current_schema() "
            "AND column_name IN ('os_family', 'os_release', 'vendor_fix_status')"))}
        self.assertEqual(rows, {'os_family': ('YES', None), 'os_release': ('YES', None),
                                'vendor_fix_status': ('YES', None)})


class ViewTestCase(_DbCase):

    CARD = "{% import 'partials/components.html' as ui %}{{ ui.identity_block(finding, 'os', advisory_verdict=v) }}"
    PANEL = ("{% import 'partials/workbench.html' as wb %}"
             "{{ wb.advisory_content_panel(run, False, 'dashboard.all_findings') }}")

    def render(self, source, **context):
        with self.app.test_request_context('/'):
            return self.app.jinja_env.from_string(source).render(**context)

    def _v(self, verdict):
        return {'verdict': verdict, 'advisory_ids': [], 'advisory_packages': [], 'advisory_data_as_of': None,
                'named_package_status': None, 'human_action': None, 'human_action_at': None}

    def test_the_card_says_what_the_distribution_said(self):
        finding = SimpleNamespace(id=1, component_name='libssl3', component_version='3.0.11', cve='CVE-2026-1',
                                  file_path='app (debian 12.4)', os_family='debian', os_release='12.4',
                                  vendor_fix_status='will_not_fix')
        html = self.render(self.CARD, finding=finding, v=self._v('no_advisory_source'))
        for text in ('No Advisory Source', 'Debian 12.4', 'The distribution will not fix this',
                     'No advisory source for operating-system packages is loaded', 'data-vendor-fix-status="will_not_fix"'):
            with self.subTest(text=text):
                self.assertIn(text, html)
        self.assertNotIn('Ecosystem Unknown', html)

    def test_plain_words_for_every_status(self):
        for status, text in (('not_affected', 'Not affected, says the distribution'),
                             ('fix_deferred', 'The distribution has deferred the fix'),
                             ('end_of_life', 'This release is end of life'),
                             ('under_investigation', 'The distribution is still investigating')):
            finding = SimpleNamespace(id=1, component_name='bash', component_version='5', cve='CVE-2026-1',
                                      file_path='', os_family='redhat', os_release='8.9', vendor_fix_status=status)
            with self.subTest(status=status):
                html = self.render(self.CARD, finding=finding, v=None)
                self.assertIn(text, html)
                self.assertIn('Red Hat 8.9', html)

    def test_a_finding_without_the_columns_draws_no_os_section(self):
        finding = SimpleNamespace(id=1, component_name='lodash', component_version='4', cve='CVE-2026-1',
                                  file_path='package-lock.json')
        self.assertNotIn('osPackageFacts', self.render(self.CARD, finding=finding, v=self._v('no_local_advisory')))

    def test_the_dry_run_panel_counts_the_class(self):
        run = SimpleNamespace(computed_at=datetime(2026, 10, 4, 9, 30), summary={
            'would_close': 0, 'held_by_full_blocker': 0, 'left_to_people': {}, 'carries_code': 0, 'partial': 0,
            'undecided': 0, 'not_checked': 0, 'auto_dismissed': 0, 'no_advisory_source': 5193})
        html = self.render(self.PANEL, run=run)
        self.assertIn('data-no-advisory-source="5193"', html)
        self.assertIn('advisory_verdict=no_advisory_source', html)
        old = SimpleNamespace(computed_at=run.computed_at, summary={k: v for k, v in run.summary.items()
                                                                    if k != 'no_advisory_source'})
        self.assertNotIn('data-no-advisory-source', self.render(self.PANEL, run=old))



def _trivy_report(statuses, os_name='12.4'):
    vulns = []
    for index, status in enumerate(statuses):
        vuln = {'VulnerabilityID': f'CVE-2026-100{index}', 'PkgName': f'pkg{index}', 'InstalledVersion': '1.0-1',
                'Severity': 'HIGH'}
        if status is not None:
            vuln['Status'] = status
        vulns.append(vuln)
    report = {'SchemaVersion': 2, 'ArtifactName': 'reg/app:1', 'ArtifactType': 'container_image',
              'Results': [{'Target': 'reg/app:1 (debian 12.4)', 'Class': 'os-pkgs', 'Type': 'debian',
                           'Vulnerabilities': vulns}]}
    if os_name:
        report['Metadata'] = {'OS': {'Family': 'debian', 'Name': os_name}}
    return json.dumps(report).encode()


class ImportTestCase(_DbCase):
    """Last in the file: an import writes rows (observations, import records) that point at its findings, so this
    class leaves them in place rather than deleting findings under them."""

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    @mock.patch('services.advisory_verdict_service.trigger_advisory_verdict_evaluation')
    @mock.patch('services.notification_service.NotificationService.schedule_scan_notification')
    @mock.patch('services.ai_review_service.trigger_batch_ai_review')
    def test_import_stores_and_reimport_updates(self, *_):
        from models.native import NativeFinding
        from services.import_service import ImportService

        def run(payload, build, reimport):
            svc = ImportService(self.db.session)
            call = svc.reimport_scan if reimport else svc.import_scan
            return call(product_name='Adv23', project_name='adv23-import', environment_name='main',
                        scan_type='Trivy Scan', file_obj=io.BytesIO(payload), filename='trivy.json',
                        branch_tag='main', commit_hash=build * 40, build_id=build, scan_date=date.today())

        def stored():
            self.db.session.expire_all()
            rows = self.db.session.query(NativeFinding).filter(NativeFinding.component_name.in_(
                ['pkg0', 'pkg1', 'pkg2'])).order_by(NativeFinding.component_name).all()
            return [(f.component_name, f.os_family, f.os_release, f.vendor_fix_status) for f in rows]

        run(_trivy_report(['will_not_fix', 'affected', None]), '1', False)
        self.assertEqual(stored(), [('pkg0', 'debian', '12.4', 'will_not_fix'), ('pkg1', 'debian', '12.4', 'affected'),
                                    ('pkg2', 'debian', '12.4', None)])
        ids = {f.id for f in self.db.session.query(NativeFinding).all()}

        # The distribution changed its mind, the release moved, and one status is no longer stated.
        run(_trivy_report(['fixed', None, 'fix_deferred'], os_name='12.5'), '2', True)
        self.assertEqual(stored(), [('pkg0', 'debian', '12.5', 'fixed'), ('pkg1', 'debian', '12.5', None),
                                    ('pkg2', 'debian', '12.5', 'fix_deferred')])
        self.assertEqual({f.id for f in self.db.session.query(NativeFinding).all()}, ids, 'the same findings')

    def test_a_report_that_names_no_system_keeps_the_stored_one(self):
        from services.import_service import _apply_os_state
        finding = self._os_finding(status='will_not_fix')
        _apply_os_state(finding, SimpleNamespace(os_family='', os_release='', vendor_fix_status=None))
        self.assertEqual((finding.os_family, finding.os_release, finding.vendor_fix_status),
                         ('debian', '12.4', 'will_not_fix'), 'a parser that states no status leaves it alone')

if __name__ == '__main__':
    unittest.main()
