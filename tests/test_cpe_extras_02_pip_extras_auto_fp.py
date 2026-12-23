"""CPE-EXTRAS-02: a Dependency-Check PyPI finding whose CVE came only from a CPE made up from a pip extras name, closed
as a false positive by a rule behind a switch that is off.

Plan: internal plan CPE-EXTRAS-02 (owner decision 2026-10-19).

- one rule (`pip_extras_fp_service.decide`) with a reason code for every refusal, used by the nightly pass and by the
  RETRO-01 kind `pip_extras_fp`; the CPE check result is stored by the real check (`run_cpe_check(fetch=False)`) and
  evaluated again live by the rule;
- closing goes through `mark_false_positive` as the rule's system actor, with a justification naming the extras and the
  CPE Dependency-Check made up, and its audit row in the same transaction; the verdict row is not written;
- the condition going away, an OSS Index claim, KEV and the switch turned off reopen; a person's reopen is sticky;
- nothing changes while the switch is off and nothing is closed; the nightly step claims its day and records job_run.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

KIND = 'pip_extras_fp'
KEY = 'CPE_EXTRAS_AUTO_FP_ENABLED'
PACKAGE = 'examplepkg'
VERSION = '0.2.25'
EXTRAS_NAME = f'{PACKAGE}[smb,s3,google-drive,elasticsearch]'
ES_CPE = 'cpe:2.3:a:elasticsearch:elasticsearch:*:*:*:*:*:*:*:*'
MADE_UP_CPE = f'cpe:2.3:a:elasticsearch:elasticsearch:{VERSION}:*:*:*:*:*:*:*'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def dep_cpe(vendor, product, version=VERSION, confidence='LOW'):
    return {'cpe': f'cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*', 'vendor': vendor, 'product': product,
            'version': version, 'part': 'a', 'confidence': confidence}


def extras_evidence(*, name=EXTRAS_NAME, matched=(('elasticsearch', 'elasticsearch'),), source='NVD', ossindex=None,
                    cpes=None):
    """The scanner evidence Dependency-Check's parser writes for the production shape (2026-10-16, CPE-EXTRAS-01)."""
    cpes = cpes if cpes is not None else [dep_cpe('elasticsearch', 'elasticsearch'), dep_cpe('google', 'drive')]
    out = {'v': 1, 'vuln_source': source, 'repo_hints': [], 'dependency_cpes': cpes,
           'purls': [{'id': f'pkg:pypi/{name.replace("[", "%5B").replace("]", "%5D")}@{VERSION}',
                      'confidence': 'HIGHEST'}],
           'matched': [{'cpe': f'cpe:2.3:a:{v}:{p}:*:*:*:*:*:*:*:*', 'part': 'a', 'vendor': v, 'product': p,
                        'version': '*', 'versionEndIncluding': '1.6.0'} for v, p in matched],
           'matched_known': True}
    if ossindex:
        out['ossindex_claim'] = ossindex
    return out


def nvd_record(cve, matches):
    return {'id': cve, 'published': '2015-08-17T10:00:00.000', 'lastModified': '2026-06-01T10:00:00.000',
            'vulnStatus': 'Analyzed', 'references': [],
            'configurations': [{'nodes': [{'operator': 'OR', 'negate': False, 'cpeMatch': list(matches)}]}]}


def _match(criteria, **bounds):
    return {'vulnerable': True, 'criteria': criteria, 'matchCriteriaId': '00000000-0000-0000-0000-000000000000', **bounds}


class _Base(unittest.TestCase):
    """One schema per class: an admin, a second person and a Turkish admin; one project with two environments, a
    Dependency-Check test and a Trivy test in the first and a Dependency-Check test in the second."""

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember,
                                       NativeScanTool, NativeTest)
            for uid, locale in (('px_admin', None), ('px_person', None), ('px_tr', 'tr')):
                user = User(id=uid, name=uid, email=f'{uid}@test.com')
                user.role = 'admin'
                user.locale = locale
                db.session.add(user)
            portfolio = NativeProduct(name='PxPortfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='px-project', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            env2 = NativeEnvironment(name='Branch', product_id=project.id)
            dc_tool = NativeScanTool(name='Dependency Check PX')
            trivy = NativeScanTool(name='Trivy PX')
            db.session.add_all([env, env2, dc_tool, trivy])
            db.session.flush()
            tests = {}
            for name, environment, tool in (('dc', env, dc_tool), ('trivy', env, trivy), ('dc2', env2, dc_tool)):
                test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, scan_date=date.today())
                db.session.add(test)
                db.session.flush()
                tests[name] = test.id
            for uid in ('px_admin', 'px_person', 'px_tr'):
                db.session.add(NativeProjectMember(product_id=project.id, user_id=uid, access_level='admin'))
            db.session.commit()
            cls.tests = tests
            db.session.remove()

    def setUp(self):
        from models import db, User
        from models.native import NativeAdvisoryIntel, NativeVulnIntelIngestLog
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'ai_review', 'n_finding_advisory_verdict',
                          'n_false_positive_finding', 'n_false_positive', 'n_finding_lifecycle_event', 'n_note',
                          'n_finding', 'n_vuln_intel', 'n_advisory_intel', 'n_nvd_cve', 'n_vuln_intel_ingest_log'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM system_setting WHERE key IN (:k, 'CPE_CHECK_ENABLED', "
                              "'VULN_INTEL_ADVISORY_ECOSYSTEMS')"), {'k': KEY})
            conn.execute(text("DELETE FROM audit_log WHERE target_id = :k OR action LIKE 'pip_extras%'"), {'k': KEY})
            conn.execute(text("DELETE FROM scheduled_job_claim WHERE job_name = 'pip_extras_auto_fp_job'"))
            conn.execute(text("DELETE FROM scheduled_job_run WHERE job_name LIKE '%pip_extras%'"))
        self.settings = self.app.config['SETTINGS_SERVICE']
        # The CPE check is on, the advisory sync ran today and the table carries PyPI: the data the rule rests on is
        # current. Each refusal test takes one of these away.
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        db.session.add(NativeVulnIntelIngestLog(source='advisory', mode='auto', record_count=1, created_at=_now()))
        db.session.add(NativeAdvisoryIntel(advisory_id='GHSA-seed-pypi', cve='CVE-1999-0001', ecosystem='PyPI',
                                           package_name='seed-lib', source='osv', updated_at=_now()))
        db.session.commit()
        self.admin = db.session.get(User, 'px_admin')
        self.person = db.session.get(User, 'px_person')
        from services import pip_extras_fp_service as rule
        from services import retro_service
        self.rule = rule
        self.retro = retro_service
        self._cve_number = 0
        self._nvd_written = set()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ---------------------------------------------------------------------------------------------------

    def _cve(self):
        self._cve_number += 1
        return f'CVE-2015-{5530 + self._cve_number}'

    def _nvd(self, cve, *extra_matches):
        """NVD's record of an Elasticsearch server CVE: the product Dependency-Check matched to the made-up CPE."""
        from services import nvd_cve_service as nvd
        if cve in self._nvd_written:
            return
        self._nvd_written.add(cve)
        row = nvd.reduce_nvd_record(nvd_record(cve, [_match(ES_CPE, versionEndIncluding='1.6.0'), *extra_matches]))
        nvd.write_rows(self.db.session, [row], source=nvd.SOURCE_API)
        self.db.session.commit()

    def _finding(self, cve, *, test='dc', component=EXTRAS_NAME, version=VERSION, tags=None, severity='High',
                 risk_level='medium', evidence=None, open_=True, **extra):
        from models.native import NativeFinding
        values = dict(test_id=self.tests[test], title=f'{component}:{version} - {cve}', severity=severity,
                      date=date.today(), active=open_, false_p=not open_, duplicate=False, out_of_scope=False,
                      risk_accepted=False, risk_level=risk_level, component_name=component, component_version=version,
                      cve=cve, file_path=f'/builds/g/p/requirements.txt:{component}/{version}',
                      tags=list(tags if tags is not None else ['dependency-check', 'sca', 'ecosystem:pypi']),
                      scanner_evidence=evidence if evidence is not None else extras_evidence(name=component))
        values.update(extra)
        finding = NativeFinding(**values)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _store(self, *findings):
        """The verdict rows, then the CPE check, as the nightly sweeps write them (local data only)."""
        from services import cpe_check_service as ccs
        from services.advisory_verdict_service import recompute_advisory_verdicts
        self.db.session.commit()
        ids = [f.id for f in findings]
        recompute_advisory_verdicts(session=self.db.session, finding_ids=ids)
        ccs.run_cpe_check(self.db.session, ids, settings=self.settings, fetch=False)
        self.db.session.expire_all()

    def _candidate(self, *, cve=None, store=True, nvd_extra=(), **finding):
        cve = cve or self._cve()
        self._nvd(cve, *nvd_extra)
        found = self._finding(cve, **finding)
        if store:
            self._store(found)
        return found

    def _row(self, finding):
        from sqlalchemy.orm import undefer_group
        from models.native import NativeFindingAdvisoryVerdict
        from services.cpe_check_service import CPE_COLUMN_GROUP
        self.db.session.expire_all()
        return (self.db.session.query(NativeFindingAdvisoryVerdict).options(undefer_group(CPE_COLUMN_GROUP))
                .filter_by(finding_id=finding.id).first())

    def _fresh(self, finding):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.get(NativeFinding, finding.id)

    def _is_open(self, finding):
        return self.rule._is_open(self.db.session, finding.id)

    def _kev(self, cve):
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve=cve, kev_listed=True, epss_score=0.5))
        self.db.session.commit()

    def _switch(self, on):
        self.settings.set(KEY, 'true' if on else 'false')

    def _pass(self, ids=None):
        return self.rule.run_pip_extras_pass(self.db.session, ids, settings=self.settings)

    def _decide(self, finding):
        return self.rule.decide(self.db.session, self._fresh(finding), {})

    def _person_reopens(self, finding):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', False,
                                              actor=human_actor(self.person), actor_email=self.person.email,
                                              actor_name=self.person.name, reason='Not convinced.', commit=True)
        self.assertTrue(ok, error)

    def _apply(self, run):
        from models.retro import RetroRun
        self.retro.start_apply(run.id, self.admin, confirm_count=run.eligible_count)
        self.retro.execute_apply(self.app, run.id)
        self.db.session.expire_all()
        return self.db.session.get(RetroRun, run.id)

    def _audits(self, action):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()

    def _written_rows(self):
        from models import NativeAppUser
        from models.dashboard import AuditLog
        from models.native import NativeFindingLifecycleEvent, NativeNote
        session = self.db.session
        session.expire_all()
        return (session.query(NativeFindingLifecycleEvent).count(),
                session.query(AuditLog).filter(AuditLog.action.like('pip_extras%')).count(),
                session.query(NativeNote).count(),
                session.query(NativeAppUser).filter_by(email=self.rule.SYSTEM_ACTOR_EMAIL).count())


# -- the rule ---------------------------------------------------------------------------------------------------------

class DecideTest(_Base):

    def test_the_production_shape_is_eligible(self):
        """The CPE check stores `unknown` on `['pip_extras_match']` for it, and the rule closes on that alone."""
        finding = self._candidate()
        row = self._row(finding)
        self.assertEqual((row.verdict, row.ecosystem), ('no_local_advisory', 'pypi'))
        self.assertEqual((row.cpe_result, row.cpe_basis), ('unknown', ['pip_extras_match']), row.cpe_evidence)
        self.assertEqual(self.rule.candidate_ids(self.db.session), [finding.id])
        self.assertEqual(self._decide(finding), (True, None))
        made = self.rule.made_up(self._fresh(finding))
        self.assertEqual((made['extras'], made['products']), (['elasticsearch'], ['elasticsearch:elasticsearch']))
        self.assertEqual(made['cpes'], [MADE_UP_CPE])

    def test_every_refusal_has_its_reason_code(self):
        from models.dashboard import AIReview
        from models.native import NativeFindingLifecycleEvent, NativeVulnIntel
        from models.retro import ITEM_UNDONE, RetroRun, RetroRunItem
        rule = self.rule
        cases = {}

        cases[rule.REASON_NOT_OPEN] = self._candidate(open_=False, active=False, mitigated=_now())
        cases[rule.REASON_NOT_CPE_SCANNER] = self._candidate(tags=['trivy', 'ecosystem:pypi'])
        cases[rule.REASON_NO_VERDICT_ROW] = self._candidate(store=False)
        maven = self._candidate()
        self._row(maven).ecosystem = 'maven'
        self.db.session.commit()
        cases[rule.REASON_NOT_PYPI] = maven
        cases[rule.REASON_CRITICAL] = self._candidate(severity='Critical')

        kev = self._cve()
        self._kev(kev)
        cases[rule.REASON_KEV_OR_URGENT] = self._candidate(cve=kev)
        urgent = self._candidate(risk_level='urgent')
        cases[rule.REASON_UNSCORED] = self._candidate(risk_level=None)
        stale_score = self._cve()
        self.db.session.add(NativeVulnIntel(cve=stale_score, kev_listed=False, epss_score=0.01))
        self.db.session.commit()
        cases[rule.REASON_STALE_SCORE] = self._candidate(cve=stale_score)

        # OSS Index: a claim that it names this package, stored by the parser and carried into the CPE evidence.
        cases[rule.REASON_OSSINDEX_CLAIM] = self._candidate(
            evidence=extras_evidence(ossindex={'type': 'pypi', 'name': PACKAGE}))
        # An unknown source (a merge of two report rows that disagree) may hide one.
        cases[rule.REASON_SOURCE_NOT_NVD] = self._candidate(evidence=extras_evidence(source=None))
        acted = self._candidate()
        self._row(acted).auto_action = 'human_reopened'
        cases[rule.REASON_ALREADY_ACTED] = acted
        # The live CPE check does not give the stored answer: here NVD's record went away (the result is `blind`).
        not_current = self._candidate()
        self.db.session.execute(text('DELETE FROM n_nvd_cve WHERE cve = :c'), {'c': not_current.cve})
        cases[rule.REASON_CPE_NOT_CURRENT] = not_current
        # A package-matching scanner reports the same CVE on the same package in the project: the CPE check's own
        # `supporting` claim, which its `pip_extras_match` branch never reads.
        supported = self._candidate()
        trivy = self._finding(supported.cve, test='trivy', component=PACKAGE, tags=['trivy', 'ecosystem:pypi'],
                              evidence={})
        self._store(trivy)
        cases[rule.REASON_MATCH_SUPPORTED] = supported
        untracked = self._candidate()
        self._row(untracked).named_package_status = {'state': 'affected_untracked', 'packages': []}
        cases[rule.REASON_RISK_WOULD_BE_UNTRACKED] = untracked
        acted_human = self._candidate()
        self._row(acted_human).human_action = 'disagree'
        cases[rule.REASON_HUMAN_ACTION] = acted_human
        assessed = self._candidate()
        self.db.session.add(AIReview(finding_id=assessed.id, status_type='AUTO_TRIAGE', user_email='x@test.com',
                                     verdict='flagged', human_assessment='correct'))
        cases[rule.REASON_HUMAN_ASSESSMENT] = assessed
        withdrawn = self._candidate()
        self.db.session.add(NativeFindingLifecycleEvent(
            finding_id=withdrawn.id, event_type='reopened', old_state='false_positive', new_state='active',
            actor_email='someone@test.com', created_at=_now()))
        cases[rule.REASON_FP_WITHDRAWN] = withdrawn
        undone = self._candidate()
        run = RetroRun(kind=KIND, status='undone', settings_fingerprint='x')
        self.db.session.add(run)
        self.db.session.flush()
        self.db.session.add(RetroRunItem(run_id=run.id, finding_id=undone.id, state=ITEM_UNDONE))
        cases[rule.REASON_RUN_UNDONE] = undone
        self.db.session.commit()

        for reason, finding in cases.items():
            with self.subTest(reason):
                self.assertEqual(self._decide(finding), (False, reason))
        self.assertEqual(self._decide(urgent), (False, rule.REASON_KEV_OR_URGENT))
        self.assertEqual(self.rule.decide(self.db.session, None), (False, rule.REASON_GONE))

        # The CPE check's answer on another person's answer: also a person's decision.
        cpe_answered = self._candidate()
        self._row(cpe_answered).cpe_human_action = 'agree'
        self.db.session.commit()
        self.assertEqual(self._decide(cpe_answered), (False, rule.REASON_HUMAN_ACTION))

        # The data the rule rests on, taken away one at a time from an eligible finding.
        eligible = self._candidate()
        self.assertEqual(self._decide(eligible), (True, None))
        with patch('services.threat_intel_service._lookup_intel_row', return_value=(None, True)):
            self.assertEqual(self._decide(eligible), (False, rule.REASON_INTEL_UNAVAILABLE))
        with patch('services.cpe_package_confirmation.package_confirmation',
                   return_value=['advisory_enrichment_names_package']):
            self.assertEqual(self._decide(eligible), (False, rule.REASON_PACKAGE_CONFIRMED))
        self.settings.set('CPE_CHECK_ENABLED', 'false')
        self.assertEqual(self._decide(eligible), (False, rule.REASON_CPE_CHECK_OFF))
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        self.db.session.execute(text("UPDATE n_vuln_intel_ingest_log SET created_at = :old"),
                                {'old': _now() - timedelta(days=8)})
        self.db.session.commit()
        self.assertEqual(self._decide(eligible), (False, rule.REASON_ADVISORY_STALE))
        self.db.session.execute(text("UPDATE n_vuln_intel_ingest_log SET created_at = :now"), {'now': _now()})
        self.db.session.execute(text("UPDATE n_advisory_intel SET updated_at = :old WHERE ecosystem = 'PyPI'"),
                                {'old': _now() - timedelta(days=8)})
        self.db.session.commit()
        self.assertEqual(self._decide(eligible), (False, rule.REASON_ECOSYSTEM_NO_FRESH_ROWS))
        self.db.session.execute(text("UPDATE n_advisory_intel SET updated_at = :now WHERE ecosystem = 'PyPI'"),
                                {'now': _now()})
        self.db.session.commit()
        self.settings.set('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'npm,Maven')
        self.assertEqual(self._decide(eligible), (False, rule.REASON_ECOSYSTEM_NO_FRESH_ROWS))
        self.settings.delete('VULN_INTEL_ADVISORY_ECOSYSTEMS')
        self.assertEqual(self._decide(eligible), (True, None))

    def test_a_basis_other_than_exactly_pip_extras_match_is_not_the_rules(self):
        """The basis is the whole answer: `pip_extras_match` beside another code, or another code alone, refuses; so
        does an OSS Index source, which the CPE check does not evaluate at all."""
        finding = self._candidate()
        for basis, result in ((['conflict', 'pip_extras_match'], 'unknown'), (['product_not_in_nvd'], 'unknown'),
                              (['pip_extras_match'], 'suspect'), (None, None)):
            with self.subTest(basis=basis, result=result):
                row = self._row(finding)
                row.cpe_basis, row.cpe_result = basis, result
                self.db.session.commit()
                self.assertEqual(self._decide(finding), (False, self.rule.REASON_NOT_PIP_EXTRAS))
        ossindex = self._candidate(evidence=extras_evidence(source='OSSINDEX'))
        self.assertIsNone(self._row(ossindex).cpe_result, 'outside the CPE check')
        self.assertEqual(self._decide(ossindex), (False, self.rule.REASON_NOT_PIP_EXTRAS))
        self.assertNotIn(ossindex.id, self.rule.candidate_ids(self.db.session))

    def test_the_same_match_on_a_name_without_extras_is_not_the_rules(self):
        plain = self._candidate(component=PACKAGE, evidence=extras_evidence(name=PACKAGE))
        self.assertNotIn('pip_extras_match', self._row(plain).cpe_basis or [])
        self.assertEqual(self._decide(plain), (False, self.rule.REASON_NOT_PIP_EXTRAS))

    def test_a_risk_the_project_does_not_track_holds_it(self):
        """An advisory of the CVE names a Maven package that is in another environment of the project at an affected
        version, with no finding of the CVE on it: `untracked_risk_in_ecosystems` (ADV-29's helper) holds."""
        from models.native import NativeAdvisoryIntel
        cve = self._cve()
        self.db.session.add(NativeAdvisoryIntel(advisory_id='GHSA-pxpx-maven-0001', cve=cve, ecosystem='Maven',
                                                package_name='org.example:server', first_patched_version='2.0',
                                                vulnerable_version_range='< 2.0', source='osv', updated_at=_now()))
        self.db.session.commit()
        finding = self._candidate(cve=cve, store=False)
        self._finding('CVE-2000-0001', test='dc2', component='org.example:server', version='1.0',
                      tags=['dependency-check', 'sca', 'ecosystem:maven'], evidence={}, file_path='pom.xml')
        self._store(finding)
        self.assertEqual(self._row(finding).cpe_basis, ['pip_extras_match'])
        self.assertEqual(self._decide(finding), (False, self.rule.REASON_RISK_UNTRACKED_IN_PROJECT))


# -- closing ------------------------------------------------------------------------------------------------------------

class CloseTest(_Base):

    def test_a_closure_is_one_bundle_with_its_note_and_audit_row(self):
        from models.native import (NativeFalsePositive, NativeFalsePositiveFinding, NativeFindingLifecycleEvent,
                                   NativeNote)
        self._switch(True)
        finding = self._candidate()
        stats = self._pass()
        self.assertEqual((stats['closed'], stats['failed']), (1, 0))
        closed = self._fresh(finding)
        self.assertTrue(closed.false_p)
        self.assertFalse(closed.active)

        bundle = (self.db.session.query(NativeFalsePositive)
                  .join(NativeFalsePositiveFinding, NativeFalsePositiveFinding.false_positive_id == NativeFalsePositive.id)
                  .filter(NativeFalsePositiveFinding.finding_id == finding.id).one())
        self.assertEqual(bundle.name, f'{self.rule.FP_NAME_PREFIX}, finding #{finding.id}')
        self.assertTrue(bundle.justification.startswith(self.rule.NOTE_PREFIX + ': CVE matched through a CPE made up'))
        for part in (finding.cve, EXTRAS_NAME, 'names the extras elasticsearch', MADE_UP_CPE, ES_CPE,
                     f'optional dependencies of {PACKAGE}', 'no OSS Index claim', 'KEV, urgent, unscored and Critical',
                     f'/cve/{finding.cve}'):
            self.assertIn(part, bundle.justification)
        self.assertEqual(bundle.created_by.email, self.rule.SYSTEM_ACTOR_EMAIL)
        event = (self.db.session.query(NativeFindingLifecycleEvent)
                 .filter_by(finding_id=finding.id, event_type='false_positive').one())
        self.assertEqual((event.actor_email, event.decision_ref), (self.rule.SYSTEM_ACTOR_EMAIL, f'fp:{bundle.id}'))
        note = self.db.session.query(NativeNote).filter_by(finding_id=finding.id).one()
        self.assertIn('names the extras elasticsearch', note.entry)
        self.assertIn(MADE_UP_CPE, note.entry)
        audits = self._audits('pip_extras_auto_fp')
        self.assertEqual(len(audits), 1)
        self.assertEqual((audits[0].target_id, audits[0].user_name, audits[0].actor_type),
                         (str(finding.id), self.rule.SYSTEM_ACTOR_NAME, 'system'))
        self.assertIn(MADE_UP_CPE, audits[0].detail)
        self.assertIn('pip extras name(s) elasticsearch', audits[0].detail)
        self.assertEqual(set(self.rule.rule_closures(self.db.session)), {finding.id})

        # The verdict row is not written: neither of the columns other readers trust.
        row = self._row(finding)
        self.assertEqual((row.verdict, row.cpe_basis), ('no_local_advisory', ['pip_extras_match']))
        self.assertIsNone(row.human_action)
        self.assertIsNone(row.auto_action)
        self.assertIsNone(row.cpe_auto_action)

    def test_the_audit_row_commits_with_the_closure_or_not_at_all(self):
        """`log_action(..., session=..., commit=False)`: a closure rolled back leaves no audit row behind."""
        finding = self._candidate()
        self.rule.ensure_system_user(self.db.session)
        closed = self.rule.close_finding(self.db.session, self._fresh(finding))
        self.assertIsNotNone(closed)
        self.db.session.rollback()
        self.assertEqual(self._audits('pip_extras_auto_fp'), [])
        self.assertTrue(self._is_open(finding))

    def test_the_decision_is_asked_again_under_the_locks_before_it_closes(self):
        self._switch(True)
        finding = self._candidate()
        self._row(finding).human_action = 'disagree'
        self.db.session.commit()
        _locked, eligible, reason = self.rule.lock_and_decide(self.db.session, finding.id, {})
        self.db.session.rollback()
        self.assertEqual((eligible, reason), (False, self.rule.REASON_HUMAN_ACTION))
        self.assertTrue(self._is_open(finding))

    def test_a_pass_closes_only_what_decide_allows(self):
        self._switch(True)
        yes = self._candidate()
        critical = self._candidate(severity='Critical')
        kev = self._cve()
        self._kev(kev)
        listed = self._candidate(cve=kev)
        stats = self._pass()
        self.assertEqual(stats['closed'], 1)
        self.assertEqual(stats['refused'], {self.rule.REASON_CRITICAL: 1, self.rule.REASON_KEV_OR_URGENT: 1})
        self.assertTrue(self._fresh(yes).false_p)
        for kept in (critical, listed):
            self.assertTrue(self._is_open(kept))


class ReopenTest(_Base):

    def _closed(self, **kwargs):
        self._switch(True)
        finding = self._candidate(**kwargs)
        self.assertEqual(self._pass()['closed'], 1)
        self.assertTrue(self._fresh(finding).false_p)
        return finding

    def test_a_match_that_no_longer_comes_from_an_extras_name_reopens(self):
        """The CPE check does not evaluate a closed finding; the rule judges it live. The scanner now matched a real
        product of the requirement: the check examines it and the basis is no longer `pip_extras_match`."""
        finding = self._closed()
        fresh = self._fresh(finding)
        fresh.scanner_evidence = extras_evidence(matched=(('minio', 'minio'),),
                                                 cpes=[dep_cpe('minio', 'minio'), dep_cpe('elasticsearch',
                                                                                          'elasticsearch')])
        self.db.session.commit()
        stats = self._pass()
        self.assertEqual(stats['reopened'], {self.rule.REOPEN_NO_LONGER_HOLDS: 1})
        self.assertTrue(self._is_open(finding))
        self.assertEqual(len(self._audits('pip_extras_auto_fp_reopened')), 1)

    def test_an_oss_index_claim_reopens(self):
        finding = self._closed()
        fresh = self._fresh(finding)
        fresh.scanner_evidence = extras_evidence(ossindex={'type': 'pypi', 'name': PACKAGE})
        self.db.session.commit()
        self.assertEqual(self._pass()['reopened'], {self.rule.REOPEN_PACKAGE_CONFIRMED: 1})
        self.assertTrue(self._is_open(finding))

    def test_missing_nvd_data_is_no_change_and_reopens_nothing(self):
        finding = self._closed()
        self.db.session.execute(text('DELETE FROM n_nvd_cve WHERE cve = :c'), {'c': finding.cve})
        self.db.session.commit()
        self.assertEqual(self._pass()['reopened'], {})
        self.assertTrue(self._fresh(finding).false_p)

    def test_a_cve_that_enters_kev_reopens(self):
        finding = self._closed()
        self._kev(finding.cve)
        self.assertEqual(self._pass()['reopened'], {self.rule.REOPEN_KEV_OR_URGENT: 1})
        self.assertTrue(self._is_open(finding))

    def test_turning_the_switch_off_reopens_what_it_closed(self):
        finding = self._closed()
        self._switch(False)
        self.assertTrue(self.rule.pass_needed(self.db.session, self.settings))
        stats = self._pass()
        self.assertEqual(stats['reopened'], {self.rule.REOPEN_SWITCHED_OFF: 1})
        self.assertEqual(stats['closed'], 0)
        self.assertTrue(self._is_open(finding))
        # Not sticky: the rule's own reopening is not a person's decision.
        self.assertEqual(self._decide(finding), (True, None))

    def test_closures_made_after_the_switch_went_off_stay(self):
        self._switch(True)
        self._switch(False)
        finding = self._candidate()
        self._apply(self.retro.preview(KIND, self.admin))
        self.assertTrue(self._fresh(finding).false_p)
        self.assertEqual(self._pass()['reopened'], {})
        self.assertTrue(self._fresh(finding).false_p)

    def test_a_person_who_reopens_it_wins(self):
        finding = self._closed()
        self._person_reopens(finding)
        self.assertEqual(self._decide(finding), (False, self.rule.REASON_FP_WITHDRAWN))
        stats = self._pass()
        self.assertEqual((stats['closed'], stats['refused']), (0, {self.rule.REASON_FP_WITHDRAWN: 1}))
        self.assertTrue(self._is_open(finding))
        self.assertIsNone(self._row(finding).human_action, 'the verdict row is not written on a reopen either')

    def test_nothing_changes_while_off_and_nothing_is_closed(self):
        self.db.session.execute(text('DELETE FROM n_app_user WHERE email = :e'), {'e': self.rule.SYSTEM_ACTOR_EMAIL})
        self.db.session.commit()
        finding = self._candidate()
        self.assertFalse(self.rule.pass_needed(self.db.session, self.settings))
        before = self._written_rows()
        stats = self._pass()
        self.assertEqual((stats['closed'], stats['reopened'], stats['refused']), (0, {}, {}))
        self.assertTrue(self._is_open(finding))
        self.assertEqual(self._written_rows(), before, 'no lifecycle event, audit row, note or system user')
        self.assertEqual(before[3], 0, 'the rule creates its system user only when it is going to close')


# -- the retroactive run ----------------------------------------------------------------------------------------------

class RetroRunTest(_Base):

    def test_the_preview_counts_every_reason_and_changes_nothing(self):
        rule = self.rule
        eligible = self._candidate()
        second = self._candidate()
        self._candidate(severity='Critical')
        kev = self._cve()
        self._kev(kev)
        self._candidate(cve=kev)
        self._candidate(evidence=extras_evidence(ossindex={'type': 'pypi', 'name': PACKAGE}))
        self._candidate(component=PACKAGE, evidence=extras_evidence(name=PACKAGE))   # not a candidate

        run = self.retro.preview(KIND, self.admin)
        self.assertEqual(run.candidate_count, 5)
        self.assertEqual(run.eligible_count, 2)
        self.assertEqual(json.loads(run.reasons_json),
                         {rule.REASON_CRITICAL: 1, rule.REASON_KEV_OR_URGENT: 1, rule.REASON_OSSINDEX_CLAIM: 1})
        sample = json.loads(run.sample_json)
        self.assertEqual({row['id'] for row in sample}, {eligible.id, second.id})
        first = next(row for row in sample if row['id'] == eligible.id)
        self.assertEqual((first['package'], first['version'], first['cve'], first['extras'], first['made_up']),
                         (EXTRAS_NAME, VERSION, eligible.cve, ['elasticsearch'], ['elasticsearch:elasticsearch']))
        self.assertTrue(self._is_open(eligible), 'a preview changes nothing')

        metrics = json.loads(run.metrics_json)
        self.assertEqual(metrics['by_severity'], {'High': 2})
        self.assertEqual(metrics['by_product'], {'elasticsearch:elasticsearch': 2})
        self.assertEqual(metrics['signatures'], 2, 'two (package, CVE) pairs')
        with self.app.test_request_context('/'):
            lines = self.retro.get_kind(KIND).metric_lines(metrics)
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith('By severity: High: 2'))

    def test_apply_closes_the_previewed_count_and_undo_reopens_for_good(self):
        first, second = self._candidate(), self._candidate()
        run = self.retro.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 2)
        run = self._apply(run)
        self.assertEqual((run.applied_count, run.skipped_count, run.failed_count), (2, 0, 0))
        for finding in (first, second):
            self.assertTrue(self._fresh(finding).false_p)
        audits = self._audits('pip_extras_auto_fp')
        self.assertEqual(len(audits), 2)
        self.assertEqual((audits[0].user_name, audits[0].actor_type), (self.rule.SYSTEM_ACTOR_NAME, 'system'))
        self.assertIn(f'retroactive run #{run.id}', audits[0].detail)
        self.assertIn(self.admin.email, audits[0].detail)
        self.assertIsNone(self._row(first).human_action)
        self.assertIsNone(self._row(first).auto_action)

        self.retro.start_undo(run.id, self.admin)
        self.retro.execute_undo(self.app, run.id)
        self.db.session.expire_all()
        from models.retro import RetroRun
        self.assertEqual(self.db.session.get(RetroRun, run.id).undone_count, 2)
        for finding in (first, second):
            self.assertTrue(self._is_open(finding), 'undo puts the finding back among the open ones')
        self.assertEqual(self.rule.rule_closures(self.db.session), {})
        self.assertEqual(len(self._audits('pip_extras_auto_fp_undone')), 2)
        self.assertEqual(self._decide(first), (False, self.rule.REASON_RUN_UNDONE))
        # With the switch on, the nightly pass does not close them again.
        self._switch(True)
        stats = self._pass()
        self.assertEqual((stats['closed'], stats['refused']), (0, {self.rule.REASON_RUN_UNDONE: 2}))

    def test_the_apply_skips_what_a_person_decided_since_the_preview(self):
        kept, closed = self._candidate(), self._candidate()
        run = self.retro.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 2)
        self._row(kept).human_action = 'disagree'
        self.db.session.commit()
        run = self._apply(run)
        self.assertEqual((run.applied_count, run.skipped_count, run.failed_count), (1, 1, 0))
        self.assertTrue(self._is_open(kept))
        self.assertTrue(self._fresh(closed).false_p)

    def test_the_apply_needs_the_typed_count_and_the_same_settings(self):
        from services.retro_service import RetroRefused
        self._candidate()
        run = self.retro.preview(KIND, self.admin)
        with self.assertRaises(RetroRefused) as wrong:
            self.retro.start_apply(run.id, self.admin, confirm_count=run.eligible_count + 1)
        self.assertEqual(wrong.exception.code, 'count_mismatch')
        self.assertEqual(set(self.retro.get_kind(KIND).settings_keys),
                         {KEY, 'CPE_CHECK_ENABLED', 'VULN_INTEL_ADVISORY_ECOSYSTEMS'})
        self._switch(True)
        with self.assertRaises(RetroRefused) as changed:
            self.retro.start_apply(run.id, self.admin, confirm_count=run.eligible_count)
        self.assertEqual(changed.exception.code, 'settings_changed')

    def test_the_retroactive_actions_page_lists_the_kind(self):
        self._candidate()
        self.retro.preview(KIND, self.admin)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'px_admin'
            sess['_fresh'] = True
        response = self.client.get('/config/retroactive-actions/')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('CVEs matched through a CPE made up from a pip extras name', html)
        self.assertIn('Live: nightly, while its switch is on', html)
        self.assertIn('Distinct package and CVE pairs that would close: 1', html)
        self.assertIn('data-retro-pip-extras', html)
        self.assertIn('CPE made up from the extras elasticsearch: elasticsearch:elasticsearch', html)


# -- the nightly step -------------------------------------------------------------------------------------------------

class SweepTest(_Base):

    def _runs(self):
        from models import ScheduledJobRun
        return self.db.session.query(ScheduledJobRun).filter_by(job_name='pip_extras_auto_fp').all()

    def _claim(self):
        from models.dashboard import ScheduledJobClaim
        return self.db.session.query(ScheduledJobClaim).filter_by(job_name='pip_extras_auto_fp_job').first()

    def test_the_sweep_claims_its_day_once_and_records_a_run(self):
        self._switch(True)
        finding = self._candidate()
        first = self.rule.run_pip_extras_sweep(self.app)
        second = self.rule.run_pip_extras_sweep(self.app)
        self.assertEqual(first['closed'], 1)
        self.assertIsNone(second, "a second worker loses today's claim")
        self.assertTrue(self._fresh(finding).false_p)
        runs = self._runs()
        self.assertEqual((len(runs), runs[0].status), (1, 'success'))
        self.assertEqual(self._claim().last_run_date, datetime.now(timezone.utc).date())

    def test_the_sweep_closes_nothing_while_off(self):
        finding = self._candidate()
        self.assertIsNone(self.rule.run_pip_extras_sweep(self.app))
        self.assertEqual(self._runs(), [])
        self.assertIsNone(self._claim(), 'no claim taken on a day with nothing to do')
        self.assertTrue(self._is_open(finding))
        self.assertEqual(self._written_rows()[:3], (0, 0, 0))

    def test_the_step_runs_in_the_chain_right_after_the_cpe_check(self):
        from services import intel_chain_service as chain
        from services import schedule
        steps = chain.INTEL_CHAIN_STEPS
        self.assertEqual(steps.index('pip_extras_auto_fp'), steps.index('cpe_check_sweep') + 1)
        runs = schedule.TIMETABLE['intel_chain_job'].runs
        self.assertEqual(runs.index('pip_extras_auto_fp'), runs.index('cpe_check_sweep') + 1)
        with patch('services.pip_extras_fp_service.run_pip_extras_sweep') as sweep:
            chain.run_pip_extras_auto_fp(self.app)
        sweep.assert_called_once_with(self.app)

    def test_job_health_knows_the_job(self):
        from services import job_health_service as health
        self.assertIn('pip_extras_auto_fp', health.KNOWN_DAILY_JOBS)
        self.assertIn('pip_extras_auto_fp', health.CONDITIONAL_JOBS)
        self.assertNotIn('pip_extras_auto_fp', health.JOB_EXPECTED_INTERVAL_SECONDS)


# -- the switch and its text --------------------------------------------------------------------------------------------

class SettingTest(_Base):

    def test_the_switch_is_registered_off_admin_only_and_confirmed(self):
        from services import setting_registry as registry
        spec = registry.spec_for(KEY)
        self.assertEqual((spec.default, spec.edit_role, spec.confirm, spec.group),
                         (False, 'admin', True, registry.ADVISORY_CONTENT_PAGE))
        self.assertTrue(spec.warning)
        keys = [s.key for s in registry.specs_in(registry.ADVISORY_CONTENT_PAGE)]
        self.assertEqual(keys.index(KEY), keys.index('ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED') + 1)
        self.assertFalse(self.rule.rule_enabled(self.settings), 'off until an admin turns it on')

    def test_the_confirmation_names_the_numbers(self):
        with self.app.test_request_context('/'):
            self.assertIn('not known', self.rule.switch_confirmation('true'))
            self._candidate()
            self._candidate()
            self.retro.preview(KIND, self.admin)
            self.assertIn('found 2 open findings', self.rule.switch_confirmation('true'))
            self.assertIn('0 findings', self.rule.switch_confirmation('false'))

    def test_every_new_label_has_turkish(self):
        from flask_babel import force_locale
        from services import retro_pip_extras_fp as kind_module
        from services import setting_registry as registry
        spec = registry.spec_for(KEY)
        kind = kind_module.PipExtrasFpKind()
        metrics = {'by_severity': {'High': 1}, 'by_product': {'elasticsearch:elasticsearch': 1}, 'signatures': 1}
        texts = [spec.label, spec.help, spec.warning, kind.title(), kind.live_mode(),
                 *kind_module.REASON_LABELS.values()]
        with self.app.test_request_context('/'):
            english = [str(t) for t in texts] + kind.metric_lines(metrics)
            with force_locale('tr'):
                turkish = [str(t) for t in texts] + kind.metric_lines(metrics)
                self.assertNotIn('With the switch on, the nightly run marks the ones still open',
                                 self._confirmation_in_turkish())
        for en, tr in zip(english, turkish):
            with self.subTest(en):
                self.assertNotEqual(en, tr)

    def _confirmation_in_turkish(self):
        from models.retro import RetroRun
        self.db.session.add(RetroRun(kind=KIND, status='previewed', settings_fingerprint='x', previewed_at=_now(),
                                     eligible_count=3))
        self.db.session.commit()
        return self.rule.switch_confirmation('true')


if __name__ == '__main__':
    unittest.main()
