"""ADV-13 follow-ups (2026-09-29).

1. The artifact size cap is a constant again: `ContentContext.build` reads no setting, `ADV_CONTENT_MAX_ARTIFACT_MB`
   is gone from the settings page, and migration 168 deletes its stored row.
2. The AI automatic false-positive gate reads the content check: an artifact that carries the advisory package's
   code (all or part of it) is never dismissed automatically. `absent`, `undecided` and no content row leave the
   decision to the gate's other conditions.
3. Untracked risk: the content check does not close a finding when the advisory's own package is in the finding's
   project (any environment or test), in its vulnerable range (or with a version that cannot be compared), and
   nothing in that project reports this CVE for it. The two shapes: the scanner reports the CVE only for add-on
   packages (`x-enterprise`, `x-extras`) while the package the advisory names, `x`, is in the project at a version in
   the range; and the advisory of a spring-core finding names spring-expression, which the project carries in another
   stream at a vulnerable version with no finding of that CVE.
"""
import os
import sys
import unittest
from datetime import date, datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support
from tests import sql_counter

KEY = 'ADV_CONTENT_MAX_ARTIFACT_MB'


class _RecordingSettings:
    def __init__(self, values):
        self.values = values
        self.read = []

    def get(self, key, default=None):
        self.read.append(key)
        return self.values.get(key, default)

    def get_list(self, key, default=None):
        self.read.append(key)
        return default or []


class _DbCase(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        run_migrations(self.app)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)


class ArtifactCapTest(_DbCase):

    def test_build_reads_no_size_setting(self):
        from services import advisory_content_service as acs
        settings = _RecordingSettings({KEY: '1'})
        context = acs.ContentContext.build(self.db.session, settings)
        self.assertEqual(context.max_bytes, acs.DEFAULT_MAX_ARTIFACT_MB * 1024 * 1024)
        self.assertNotIn(KEY, settings.read)

    def test_not_on_the_settings_page(self):
        from routes.config import SETTINGS_META
        self.assertNotIn(KEY, [row[0] for row in SETTINGS_META])

    def test_migration_168_deletes_only_that_row_and_runs_again_safely(self):
        from models import SystemSetting
        from services.migration_service import _migrate_168_drop_adv_content_max_artifact_mb
        self.db.session.add(SystemSetting(key=KEY, value='100', description='x', is_secret=False))
        self.db.session.commit()
        kept = {k: self.db.session.get(SystemSetting, k).value
                for k in ('ADV_CONTENT_CHECK_ENABLED', 'ADV_CONTENT_AUTO_DISMISS_ENABLED')}

        _migrate_168_drop_adv_content_max_artifact_mb(self.app)
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(SystemSetting, KEY))
        self.assertEqual({k: self.db.session.get(SystemSetting, k).value for k in kept}, kept)

        _migrate_168_drop_adv_content_max_artifact_mb(self.app)   # nothing left to delete: no error
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(SystemSetting, KEY))

    def test_a_fresh_database_never_has_the_row(self):
        from models import SystemSetting
        self.assertIsNone(self.db.session.get(SystemSetting, KEY))


class AutoFpGateContentTest(_DbCase):

    def setUp(self):
        super().setUp()
        from models.dashboard import AIReview
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        db = self.db
        product = NativeProduct(name='adv13f-product')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name='adv13f-project', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id)
        tool = NativeScanTool(name='adv13f-tool')
        db.session.add_all([env, tool])
        db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        self.finding = NativeFinding(test_id=test.id, title='CVE in lib', severity='High', date=date.today(),
                                     active=True, risk_level='medium')
        db.session.add(self.finding)
        db.session.flush()
        self.review = AIReview(
            finding_id=self.finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            verdict='flagged', assessment='false_positive', confidence=0.98, evidence_quality='authoritative',
            reason_code='advisory_package_mismatch', missing_evidence_json='[]', parse_mode='strict_json',
            machine_verified=True)
        db.session.add(self.review)
        db.session.commit()
        self.settings = self.app.config['SETTINGS_SERVICE']
        for key, value in {'AI_FP_AUTO_APPLY_ENABLED': '1', 'AI_FP_CONFIDENCE_THRESHOLD': '0.95',
                           'AI_FP_MIN_ASSESSED_SAMPLES': '0', 'AI_FP_MIN_PRECISION': '0'}.items():
            self.settings.set(key, value)

    def _gate_with(self, content_result):
        from models.native import NativeFindingAdvisoryVerdict
        from services.ai_review_service import get_auto_fp_gate_status
        row = self.db.session.get(NativeFindingAdvisoryVerdict, self.finding.id)
        if content_result is None:
            if row is not None:
                self.db.session.delete(row)
        else:
            if row is None:
                row = NativeFindingAdvisoryVerdict(finding_id=self.finding.id, verdict='mismatch')
                self.db.session.add(row)
            row.content_result = content_result
        self.db.session.commit()
        return get_auto_fp_gate_status(self.review, self.finding, self.settings)

    def test_carries_code_and_partial_are_refused(self):
        from services import advisory_content_service as acs
        for result in (acs.CARRIES_CODE, acs.PARTIAL_RESULT):
            with self.subTest(result):
                gate = self._gate_with(result)
                self.assertFalse(gate['eligible'])
                self.assertEqual(gate['reason_code'], 'advisory_content_carries_code')
                self.assertIn(result, gate['reason'])

    def test_absent_and_undecided_leave_it_to_the_other_conditions(self):
        from services import advisory_content_service as acs
        for result in (acs.ABSENT, acs.UNDECIDED):
            with self.subTest(result):
                gate = self._gate_with(result)
                self.assertTrue(gate['eligible'], gate)
        # And the other conditions still apply to them.
        self.finding.severity = 'Critical'
        gate = self._gate_with(acs.ABSENT)
        self.assertFalse(gate['eligible'])
        self.assertIn('Critical', gate['reason'])

    def test_no_verdict_row_is_refused_since_adv_22(self):
        """ADV-22: without today's verdict row nothing backs the review's stored stamp."""
        gate = self._gate_with(None)
        self.assertFalse(gate['eligible'])
        self.assertEqual(gate['reason_code'], 'advisory_verdict_changed')

    def test_a_package_level_confirmation_is_refused_after_the_content_check(self):
        """CPE-02 part 11: a Dependency-Check finding whose report carries an OSS Index claim for its own package is
        not dismissed by the AI, with the content absent; `carries_code` keeps its own, earlier reason."""
        from services import advisory_content_service as acs
        self.finding.tags = ['dependency-check', 'ecosystem:maven', 'purl-namespace:org.example']
        self.finding.component_name = 'lib'
        self.finding.scanner_evidence = {'v': 1, 'ossindex_claim': {'type': 'maven', 'name': 'org.example/lib'}}
        gate = self._gate_with(acs.ABSENT)
        self.assertEqual((gate['eligible'], gate['reason_code']), (False, 'package_confirmed'))
        self.assertEqual(self._gate_with(acs.CARRIES_CODE)['reason_code'], 'advisory_content_carries_code')



CVE = 'CVE-2026-12773'


class RiskUntrackedTest(_DbCase):

    def setUp(self):
        super().setUp()
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        db = self.db
        product = NativeProduct(name='fabrikam')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name='fabrikam-backend', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id)
        other_env = NativeEnvironment(name='Dev', product_id=project.id)
        tool = NativeScanTool(name='trivy-untracked')
        db.session.add_all([env, other_env, tool])
        db.session.flush()
        self.test = NativeTest(title='Trivy', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.other_test = NativeTest(title='Trivy image', environment_id=other_env.id, scan_tool_id=tool.id,
                                     scan_date=date.today())
        # Another project with the same package: never this project's evidence.
        stranger = NativeProject(name='someone-else', prod_type_id=product.id)
        db.session.add_all([self.test, self.other_test, stranger])
        db.session.flush()
        stranger_env = NativeEnvironment(name='Tag Release', product_id=stranger.id)
        db.session.add(stranger_env)
        db.session.flush()
        self.stranger_test = NativeTest(title='Trivy', environment_id=stranger_env.id, scan_tool_id=tool.id,
                                        scan_date=date.today())
        db.session.add(self.stranger_test)
        db.session.commit()

    def _finding(self, name, version, *, cve=None, resolved_cve=None, ecosystem='pypi', tags=None, active=True,
                 test=None):
        from models.native import NativeFinding
        f = NativeFinding(title=f'{name} {cve or ""}', severity='High', active=active, false_p=False, duplicate=False,
                          out_of_scope=False, risk_accepted=False, component_name=name, component_version=version,
                          cve=cve, resolved_cve=resolved_cve, test_id=(test or self.test).id, date=date.today(),
                          risk_level='medium', tags=tags or [f'ecosystem:{ecosystem}'],
                          mitigated=None if active else datetime(2026, 9, 1))
        self.db.session.add(f)
        self.db.session.flush()
        return f

    def _flagged(self, advisories, *, name='litellm-enterprise', version='0.1.20', ecosystem='pypi', tags=None):
        """The finding the content check would close: its package is not the advisory's, its artifact holds none
        of the advisory's code."""
        from models.native import NativeFindingAdvisoryVerdict
        from services import advisory_content_service as acs
        finding = self._finding(name, version, cve=CVE, ecosystem=ecosystem, tags=tags)
        verdict = NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem=ecosystem, package_name=name, cve=CVE, verdict='mismatch',
            advisory_ids=['GHSA-untracked'], advisory_data_as_of=datetime.now(timezone.utc).replace(tzinfo=None),
            content_result=acs.ABSENT,
            advisory_packages=[{'ecosystem': ecosystem, 'canonical_ecosystem': ecosystem, 'name': pkg,
                                'vulnerable_version_range': rng} for pkg, rng in advisories])
        self.db.session.add(verdict)
        self.db.session.commit()
        return finding, verdict

    def _blocker(self, finding, verdict):
        from services import advisory_content_service as acs
        return acs.dismissal_blocker(self.db.session, finding, verdict)

    def test_1_the_litellm_case_is_held(self):
        from services import advisory_content_service as acs
        self._finding('litellm', '1.61.15')
        finding, verdict = self._flagged([('litellm', '< 1.84.0')])
        self.assertEqual(self._blocker(finding, verdict), acs.BLOCK_RISK_UNTRACKED)
        self.assertEqual(acs.untracked_advisory_risk(self.db.session, finding, verdict),
                         [{'package': 'litellm', 'version': '1.61.15', 'in_range': True}])

    def test_2_a_finding_of_this_cve_for_the_package_lets_it_close(self):
        for kw in ({'cve': CVE}, {'resolved_cve': CVE}, {'cve': CVE, 'active': False},
                   {'cve': CVE, 'test': 'other'}):
            with self.subTest(kw):
                self.db.session.rollback()
                if kw.get('test') == 'other':
                    kw = {**kw, 'test': self.other_test}   # tracked in another environment of the project
                self._finding('litellm', '1.61.15')
                self._finding('litellm', '1.61.15', **kw)
                finding, verdict = self._flagged([('litellm', '< 1.84.0')])
                self.assertIsNone(self._blocker(finding, verdict))
                self._reset_test()

    def test_3_out_of_range_lets_it_close(self):
        self._finding('litellm', '1.85.0')
        finding, verdict = self._flagged([('litellm', '< 1.84.0')])
        self.assertIsNone(self._blocker(finding, verdict))

    def test_4_the_package_not_in_the_scan_lets_it_close(self):
        self._finding('requests', '2.31.0')
        finding, verdict = self._flagged([('litellm', '< 1.84.0')])
        self.assertIsNone(self._blocker(finding, verdict))

    def test_5_a_version_that_cannot_be_compared_is_held(self):
        from services import advisory_content_service as acs
        self._finding('litellm', 'main-build-7')
        finding, verdict = self._flagged([('litellm', '< 1.84.0')])
        self.assertEqual(self._blocker(finding, verdict), acs.BLOCK_RISK_UNTRACKED)
        self.assertEqual(acs.untracked_advisory_risk(self.db.session, finding, verdict)[0]['in_range'], None)

    def test_6_pypi_names_are_compared_as_pep_503_names(self):
        from services import advisory_content_service as acs
        self._finding('LiteLLM', '1.61.15')
        self._finding('Proxy.Extras_Lib', '0.9')
        finding, verdict = self._flagged([('litellm', '< 1.84.0')])
        self.assertEqual(self._blocker(finding, verdict), acs.BLOCK_RISK_UNTRACKED)
        self.assertEqual(acs._names_package('pypi', 'proxy-extras-lib', ['Proxy.Extras_Lib']), True)
        self.assertEqual(acs._names_package('pypi', 'proxy-extras', ['proxy-extras-lib']), False)

    def test_7_the_package_in_another_environment_of_the_project_is_held(self):
        from services import advisory_content_service as acs
        self._finding('spring-expression', '6.2.18', ecosystem='maven', test=self.other_test)
        finding, verdict = self._flagged([('org.springframework:spring-expression', '< 6.2.19')],
                                         name='spring-core', version='6.2.18', ecosystem='maven',
                                         tags=['ecosystem:maven', 'purl-namespace:org.springframework'])
        self.assertEqual(self._blocker(finding, verdict), acs.BLOCK_RISK_UNTRACKED)
        self.assertEqual(acs.untracked_advisory_risk(self.db.session, finding, verdict),
                         [{'package': 'org.springframework:spring-expression', 'version': '6.2.18', 'in_range': True}])

    def test_package_confirmed_is_the_last_reason(self):
        """CPE-02 part 11: a package-level confirmation holds a Dependency-Check finding the check would close, and
        is asked last: a finding already held as risk_untracked keeps that reason."""
        from services import advisory_content_service as acs
        claim = {'v': 1, 'ossindex_claim': {'type': 'pypi', 'name': 'litellm-enterprise'}}
        finding, verdict = self._flagged([('litellm', '< 1.84.0')], tags=['dependency-check', 'ecosystem:pypi'])
        finding.scanner_evidence = claim
        self.assertEqual(self._blocker(finding, verdict), 'package_confirmed')
        self._finding('litellm', '1.61.15')
        self.assertEqual(self._blocker(finding, verdict), acs.BLOCK_RISK_UNTRACKED)

    def test_another_projects_package_does_not_count(self):
        self._finding('litellm', '1.61.15', test=self.stranger_test)
        finding, verdict = self._flagged([('litellm', '< 1.84.0')])
        self.assertIsNone(self._blocker(finding, verdict))

    def test_one_project_query_per_pass(self):
        from services import advisory_content_service as acs
        self._finding('litellm', '1.61.15')
        first, first_verdict = self._flagged([('litellm', '< 1.84.0')])
        second, second_verdict = self._flagged([('litellm', '< 1.84.0')], name='litellm-proxy-extras')
        with sql_counter.statements(self.db.engine, where=lambda s, p: 'n_finding.component_name' in s
                                    and 'n_environment.product_id' in s) as statements:
            cache = {}
            self.assertTrue(acs.untracked_advisory_risk(self.db.session, first, first_verdict, cache))
            self.assertTrue(acs.untracked_advisory_risk(self.db.session, second, second_verdict, cache))
        self.assertEqual(len(statements), 1)

    def test_maven_names_and_ranges(self):
        from services import advisory_content_service as acs
        self._finding('commons-beanutils', '1.9.3', ecosystem='maven')
        finding, verdict = self._flagged([('commons-beanutils:commons-beanutils', '< 1.11.0')],
                                         name='tomcat-embed-core', version='9.0.80', ecosystem='maven',
                                         tags=['ecosystem:maven', 'purl-namespace:org.apache.tomcat.embed'])
        self.assertEqual(self._blocker(finding, verdict), acs.BLOCK_RISK_UNTRACKED)
        self.assertTrue(acs._names_package('maven', 'g:a', ['x.y:a']))
        self.assertTrue(acs._names_package('maven', 'g:a', ['a']))
        self.assertTrue(acs._names_package('maven', 'g:spring_expression', ['Spring.Expression']))
        self.assertFalse(acs._names_package('maven', 'g:a', ['a-extra']))
        self.assertIsNone(acs.version_in_ranges('maven', '1.0', ['>= banana']))
        self.assertTrue(acs.version_in_ranges('npm', '1.0.0-beta.1', ['< 2.0.0']), 'a pre-release is in range')

    def test_the_dry_run_counts_it_and_the_card_says_where_the_risk_is(self):
        from services import advisory_content_service as acs
        from models.dashboard import User
        self._finding('litellm', '1.61.15')
        finding, verdict = self._flagged([('litellm', '< 1.84.0')])
        summary = acs.dry_run_summary(self.db.session)
        self.assertEqual(summary['left_to_people'].get(acs.BLOCK_RISK_UNTRACKED), 1)
        self.assertEqual(summary['would_close'], 0)

        admin = User(id='untracked-admin', name='Admin', email='untracked-admin@example.com')
        admin.role = 'admin'
        self.db.session.add(admin)
        self.db.session.commit()
        finding_id = finding.id
        self.db.session.remove()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'untracked-admin'
            sess['_fresh'] = True
        page = client.get(f'/finding/{finding_id}')
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        self.assertIn('data-untracked-risk="litellm"', html)
        self.assertIn('The risk is in litellm 1.61.15: this CVE is not reported for it.', html)

    def _reset_test(self):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        ids = [i for (i,) in self.db.session.query(NativeFinding.id).filter(
            NativeFinding.test_id.in_([self.test.id, self.other_test.id]))]
        self.db.session.query(NativeFindingAdvisoryVerdict).filter(
            NativeFindingAdvisoryVerdict.finding_id.in_(ids)).delete(synchronize_session=False)
        self.db.session.query(NativeFinding).filter(NativeFinding.id.in_(ids)).delete(synchronize_session=False)
        self.db.session.commit()


class DryRunTriggerTest(_DbCase):
    """CPE-02 part 10: `n_advisory_content_run` keeps the CPE check's runs too (`cpe_sweep`, `cpe_manual`,
    `cpe_measure`). The content check's newest dry run is read from its own triggers (`sweep`, `manual`) only: a newer
    CPE run, whose summary has other keys, must not stand in for it on the Advisory tab, the mismatch view or the
    auto-dismiss confirmation."""

    def _run(self, trigger, minutes_ago, summary):
        from datetime import timedelta
        from models.native import NativeAdvisoryContentRun
        row = NativeAdvisoryContentRun(computed_at=datetime.now(timezone.utc).replace(tzinfo=None)
                                       - timedelta(minutes=minutes_ago), trigger=trigger, summary=summary)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def test_a_newer_cpe_run_is_never_the_content_checks_dry_run(self):
        from services.advisory_content_service import auto_dismiss_confirmation, latest_dry_run_summary
        self.assertIsNone(latest_dry_run_summary(self.db.session))
        self._run('cpe_sweep', 1, {'would_close': 99, 'results': {}})
        self.assertIsNone(latest_dry_run_summary(self.db.session))
        own = self._run('sweep', 30, {'would_close': 3})
        for trigger in ('cpe_sweep', 'cpe_manual', 'cpe_measure'):
            self._run(trigger, 0, {'would_close': 99})
        self.assertEqual(latest_dry_run_summary(self.db.session).id, own.id)
        manual = self._run('manual', 10, {'would_close': 4})
        self.assertEqual(latest_dry_run_summary(self.db.session).id, manual.id)
        with self.app.test_request_context('/'):
            self.assertIn('About 4 findings', auto_dismiss_confirmation('true'))

    def test_the_cpe_check_reads_its_own_triggers(self):
        from services import cpe_check_service as ccs
        self._run('sweep', 0, {'would_close': 3})
        self.assertIsNone(ccs.latest_dry_run_summary(self.db.session))
        cpe = self._run('cpe_manual', 5, {'would_close': 0})
        self._run('cpe_measure', 0, {'in_scope': 0})
        self.assertEqual(ccs.latest_dry_run_summary(self.db.session).id, cpe.id)


class PackageNameExtrasTest(unittest.TestCase):
    """PEP 508 extras (`name[extra]`) are not part of a package's identity (production finding 239336:
    `googleapis-common-protos[grpc]`). No database: `_names_package` and `normalized_package_name` are pure."""

    def test_a_component_with_extras_names_the_advisory_package(self):
        from services import advisory_content_service as acs
        self.assertEqual(acs.normalized_package_name('googleapis-common-protos[grpc]'), 'googleapis-common-protos')
        self.assertEqual(acs.normalized_package_name('Examplepkg[smb,s3,azure-blob] '), 'examplepkg')
        self.assertTrue(acs._names_package('pypi', 'googleapis-common-protos', ['googleapis-common-protos[grpc]']))
        self.assertFalse(acs._names_package('pypi', 'googleapis-common-protos', ['googleapis-common-protos-grpc']))
        # Nothing else changes: a Maven artifact id, PEP 503 folding.
        self.assertEqual(acs.normalized_package_name('org.example:Some_Artifact'), 'org-example:some-artifact')


if __name__ == '__main__':
    unittest.main()
