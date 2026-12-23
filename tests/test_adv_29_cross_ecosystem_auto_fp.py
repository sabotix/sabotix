"""ADV-29: a Dependency-Check finding whose CVE's advisories name other ecosystems only (the ADV-19 candidate), closed
as a false positive by a rule behind a switch that is off.

Plan: internal plan ADV-29 (user decisions K1, K2, K3, K7 of 2026-10-18; K4, K5, K6, K8
as recommended).

- one rule (`cross_ecosystem_fp_service.decide`) with a reason code for every refusal, used by the live pass and by the
  RETRO-01 kind `cross_ecosystem_fp`;
- closing goes through `mark_false_positive` as the rule's system actor, with a justification naming the CVE and the
  packages its advisories name; the verdict stays `no_local_advisory`, `human_action` and `auto_action` are not written;
- a person's reopen is recorded as `cross_ecosystem_disagree` and sticky; the candidate going away, KEV, an untracked
  risk and the switch turned off reopen;
- nothing changes while the switch is off and nothing is closed; the nightly step claims its day and records job_run;
  the import's pass runs last in the verdict thread.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

KIND = 'cross_ecosystem_fp'
KEY = 'ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED'
GO_TAG = ('Go', 'github.com/dhowden/tag')       # the library finding 242408's CVEs belong to
MAVEN_LIB = 'org.example:lib'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _Base(unittest.TestCase):
    """One schema per class: an admin, a second person, a Turkish admin; one project with two environments, a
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
            for uid, role, locale in (('a29_admin', 'admin', None), ('a29_person', 'admin', None),
                                      ('a29_tr', 'admin', 'tr')):
                user = User(id=uid, name=uid, email=f'{uid}@test.com')
                user.role = role
                user.locale = locale
                db.session.add(user)
            portfolio = NativeProduct(name='A29Portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='a29-project', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            env2 = NativeEnvironment(name='Branch', product_id=project.id)
            dc_tool = NativeScanTool(name='Dependency Check A29')
            trivy = NativeScanTool(name='Trivy A29')
            db.session.add_all([env, env2, dc_tool, trivy])
            db.session.flush()
            tests = {}
            for name, environment, tool in (('dc', env, dc_tool), ('trivy', env, trivy), ('dc2', env2, dc_tool)):
                test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, scan_date=date.today())
                db.session.add(test)
                db.session.flush()
                tests[name] = test.id
            for uid in ('a29_admin', 'a29_person', 'a29_tr'):
                db.session.add(NativeProjectMember(product_id=project.id, user_id=uid, access_level='admin'))
            db.session.commit()
            cls.tests = tests
            db.session.remove()

    def setUp(self):
        from models import db, User
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'ai_review', 'n_finding_advisory_verdict',
                          'n_false_positive_finding', 'n_false_positive', 'n_finding_lifecycle_event', 'n_note',
                          'n_finding', 'n_vuln_intel', 'n_advisory_intel'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM system_setting WHERE key IN (:k, 'VULN_INTEL_ADVISORY_ECOSYSTEMS')"),
                         {'k': KEY})
            conn.execute(text("DELETE FROM audit_log WHERE target_id = :k OR action LIKE 'cross_ecosystem%'"),
                         {'k': KEY})
            conn.execute(text("DELETE FROM scheduled_job_claim WHERE job_name = 'cross_ecosystem_auto_fp_job'"))
            conn.execute(text("DELETE FROM scheduled_job_run WHERE job_name LIKE '%cross_ecosystem%'"))
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.admin = db.session.get(User, 'a29_admin')
        self.person = db.session.get(User, 'a29_person')
        from services import cross_ecosystem_fp_service as rule
        from services import retro_service
        self.rule = rule
        self.retro = retro_service
        self._cve_number = 0
        self._seeded = set()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ---------------------------------------------------------------------------------------------------

    def _cve(self):
        self._cve_number += 1
        return f'CVE-2026-{9000 + self._cve_number}'

    def _advisory(self, cve, ecosystem, package, *, fixed=None, version_range=None, updated_at=None,
                  advisory_id=None):
        from models.native import NativeAdvisoryIntel
        self.db.session.add(NativeAdvisoryIntel(
            advisory_id=advisory_id or f'GHSA-{cve[-4:]}-{ecosystem[:4].lower()}-{len(package) % 10}xxx',
            cve=cve, ecosystem=ecosystem, package_name=package, first_patched_version=fixed,
            vulnerable_version_range=version_range, source='osv', updated_at=updated_at or _now()))
        self.db.session.flush()

    def _seed_ecosystem(self, ecosystem):
        """A fresh advisory row of the finding's own ecosystem (for another CVE): the table carries the ecosystem, so
        "none of this CVE's advisories is of it" is evidence (`ecosystem_no_fresh_advisories`)."""
        if ecosystem not in self._seeded:
            self._seeded.add(ecosystem)
            self._advisory('CVE-1999-0001', {'pypi': 'PyPI', 'maven': 'Maven'}[ecosystem], 'seed-lib',
                           advisory_id=f'GHSA-seed-{ecosystem}')

    def _finding(self, cve, *, test='dc', component='pyyaml-env-tag', version='1.1', ecosystem='pypi', tags=None,
                 severity='High', risk_level='medium', file_path=None, open_=True, **extra):
        from models.native import NativeFinding
        self._seed_ecosystem(ecosystem)
        values = dict(test_id=self.tests[test], title=f'{component}:{version} - {cve}', severity=severity,
                      date=date.today(), active=open_, false_p=not open_, duplicate=False, out_of_scope=False,
                      risk_accepted=False, risk_level=risk_level, component_name=component,
                      component_version=version, cve=cve,
                      file_path=file_path or ('pom.xml' if ecosystem == 'maven' else 'requirements.txt'),
                      tags=list(tags if tags is not None else ['dependency-check', 'sca', f'ecosystem:{ecosystem}']))
        values.update(extra)
        finding = NativeFinding(**values)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _store(self, *findings):
        from services.advisory_verdict_service import recompute_advisory_verdicts
        self.db.session.commit()
        recompute_advisory_verdicts(session=self.db.session, finding_ids=[f.id for f in findings])
        self.db.session.expire_all()

    def _candidate(self, *, advisories=(GO_TAG,), cve=None, store=True, **finding):
        """A Dependency-Check PyPI finding (finding 242408's shape) whose CVE's advisories name `advisories` only,
        with its verdict stored."""
        cve = cve or self._cve()
        for ecosystem, package in advisories:
            self._advisory(cve, ecosystem, package,
                           **({'fixed': '2.0', 'version_range': '< 2.0'} if ecosystem == 'Maven' else {}))
        found = self._finding(cve, **finding)
        if store:
            self._store(found)
        return found

    def _sibling(self, cve, *, version, package=MAVEN_LIB, test='dc', with_cve=True, open_=True):
        """The Maven package an advisory names, as a finding of the same test (or another). A scenario that shares a
        test with another uses its own `package`: findings stay for the whole test method."""
        return self._finding(cve if with_cve else 'CVE-2000-0001', test=test, component=package, version=version,
                             ecosystem='maven', open_=open_)

    def _row(self, finding):
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.expire_all()
        return self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)

    def _state(self, finding):
        return self._row(finding).named_package_status['state']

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
        return self.rule.run_cross_ecosystem_pass(self.db.session, ids, settings=self.settings)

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

    def _written_rows(self):
        """Counts of what a decision writes: lifecycle events, rule audit rows, notes, and the rule's system user."""
        from models import NativeAppUser
        from models.dashboard import AuditLog
        from models.native import NativeFindingLifecycleEvent, NativeNote
        session = self.db.session
        session.expire_all()
        return (session.query(NativeFindingLifecycleEvent).count(),
                session.query(AuditLog).filter(AuditLog.action.like('cross_ecosystem%')).count(),
                session.query(NativeNote).count(),
                session.query(NativeAppUser).filter_by(email=self.rule.SYSTEM_ACTOR_EMAIL).count())

    def _audits(self, action):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()


# -- the rule ---------------------------------------------------------------------------------------------------------

class DecideTest(_Base):

    def test_finding_242408s_shape_is_eligible(self):
        finding = self._candidate()
        self.assertEqual(self._state(finding), 'absent')
        self.assertEqual(self._decide(finding), (True, None))

    def test_a_named_package_tracked_elsewhere_or_patched_does_not_hold_it(self):
        """`relocated`, `decided_elsewhere` and `patched` are eligible: the risk is tracked there or does not apply."""
        for state, build in (
                ('relocated', lambda cve, lib: self._sibling(cve, version='1.0', package=lib)),
                ('decided_elsewhere', lambda cve, lib: self._sibling(cve, version='1.0', package=lib, open_=False)),
                ('patched', lambda cve, lib: self._sibling(cve, version='2.1', package=lib, with_cve=False))):
            with self.subTest(state):
                cve, lib = self._cve(), f'org.example:{state}'
                finding = self._candidate(advisories=(GO_TAG, ('Maven', lib)), cve=cve, store=False)
                build(cve, lib)
                self._store(finding)
                self.assertEqual(self._state(finding), state)
                self.assertEqual(self._decide(finding), (True, None))

    def test_every_refusal_has_its_reason_code(self):
        from models.dashboard import AIReview
        from models.native import NativeFindingLifecycleEvent
        from models.retro import ITEM_UNDONE, RetroRun, RetroRunItem
        rule = self.rule
        cases = {}

        cases[rule.REASON_NOT_OPEN] = self._candidate(open_=False, active=False, mitigated=_now())
        cases[rule.REASON_NO_VERDICT_ROW] = self._candidate(store=False)
        same = self._cve()
        self._advisory(same, 'PyPI', 'pyyaml-env-tag')
        cases[rule.REASON_NOT_CANDIDATE] = self._candidate(cve=same, advisories=())
        unjudged = self._candidate()
        self._row(unjudged).named_package_status = None
        self.db.session.commit()
        cases[rule.REASON_ROW_NOT_JUDGED] = unjudged
        advisory_id_only = self._candidate()
        self._row(advisory_id_only).cve = None
        self.db.session.commit()
        cases[rule.REASON_NOT_CVE_IDENTITY] = advisory_id_only
        cases[rule.REASON_NOT_CPE_SCANNER] = self._candidate(tags=['trivy', 'ecosystem:pypi'])
        cases[rule.REASON_VENDORED] = self._candidate(advisories=(GO_TAG, ('npm', 'tag-js')))
        cases[rule.REASON_REPACKAGED] = self._candidate(component='org.webjars.npm:jquery', version='3.5.1',
                                                        ecosystem='maven')
        cases[rule.REASON_CRITICAL] = self._candidate(severity='Critical')

        kev = self._cve()
        self._kev(kev)
        cases[rule.REASON_KEV_OR_URGENT] = self._candidate(cve=kev)
        urgent = self._candidate(risk_level='urgent')

        unsafe = self._cve()
        cases[rule.REASON_RISK_WOULD_BE_UNTRACKED] = self._candidate(
            advisories=(GO_TAG, ('Maven', 'org.example:untracked')), cve=unsafe, store=False)
        self._sibling(unsafe, version='1.0', package='org.example:untracked', with_cve=False)
        self._store(cases[rule.REASON_RISK_WOULD_BE_UNTRACKED])
        self.assertEqual(self._state(cases[rule.REASON_RISK_WOULD_BE_UNTRACKED]), 'affected_untracked')

        project_wide = self._cve()
        cases[rule.REASON_RISK_UNTRACKED_IN_PROJECT] = self._candidate(
            advisories=(GO_TAG, ('Maven', 'org.example:elsewhere')), cve=project_wide, store=False)
        self._sibling(project_wide, version='1.0', package='org.example:elsewhere', test='dc2', with_cve=False)
        self._store(cases[rule.REASON_RISK_UNTRACKED_IN_PROJECT])
        self.assertEqual(self._state(cases[rule.REASON_RISK_UNTRACKED_IN_PROJECT]), 'absent')

        stale = self._cve()
        self._advisory(stale, *GO_TAG, updated_at=_now() - timedelta(days=10))
        cases[rule.REASON_ADVISORY_STALE] = self._candidate(cve=stale, advisories=())
        carries = self._candidate()
        self._row(carries).content_result = 'carries_code'
        cases[rule.REASON_CONTENT_CARRIES_CODE] = carries
        supported = self._candidate()
        self._row(supported).cpe_result = 'supported'
        cases[rule.REASON_CPE_SUPPORTED] = supported
        cases[rule.REASON_PACKAGE_CONFIRMED] = self._candidate(scanner_evidence={'ossindex_claim': True})
        acted = self._candidate()
        self._row(acted).human_action = 'cross_ecosystem_agree_keep_open'
        cases[rule.REASON_HUMAN_ACTION] = acted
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

        # The ecosystem the advisory download does not cover, and an unreadable intel lookup.
        eligible = self._candidate()
        self.assertEqual(self._decide(eligible), (True, None))
        self.settings.set('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'npm,Go')
        self.assertEqual(self._decide(eligible), (False, rule.REASON_ECOSYSTEM_NOT_SYNCED))
        self.settings.delete('VULN_INTEL_ADVISORY_ECOSYSTEMS')
        with patch('services.threat_intel_service._lookup_intel_row', return_value=(None, True)):
            self.assertEqual(self._decide(eligible), (False, rule.REASON_INTEL_UNAVAILABLE))

    def test_the_absence_is_evidence_only_where_the_table_carries_the_findings_own_ecosystem(self):
        """An ecosystem in the setting whose download never succeeded (or the feed does not cover) has no rows: "none of
        this CVE's advisories is PyPI" then says nothing. No rows, or none updated within the window: refused."""
        finding = self._candidate()
        self.assertEqual(self._decide(finding), (True, None), 'fresh rows of the own ecosystem: eligible')
        self.db.session.execute(text("UPDATE n_advisory_intel SET updated_at = :old WHERE ecosystem = 'PyPI'"),
                                {'old': _now() - timedelta(days=8)})
        self.db.session.commit()
        self.assertEqual(self._decide(finding), (False, self.rule.REASON_ECOSYSTEM_NO_FRESH_ROWS), 'stale rows')
        self.db.session.execute(text("DELETE FROM n_advisory_intel WHERE ecosystem = 'PyPI'"))
        self.db.session.commit()
        self.assertEqual(self._decide(finding), (False, self.rule.REASON_ECOSYSTEM_NO_FRESH_ROWS), 'no rows')
        # The preview counts it.
        run = self.retro.preview(KIND, self.admin)
        self.assertEqual(json.loads(run.reasons_json), {self.rule.REASON_ECOSYSTEM_NO_FRESH_ROWS: 1})
        self.assertEqual(run.eligible_count, 0)
        # Another spelling of the ecosystem in the table counts (GitHub's `pip` for PyPI), also through a memo.
        self._advisory('CVE-1999-0002', 'pip', 'seed-lib-2', advisory_id='GHSA-seed-pip')
        self.db.session.commit()
        self.assertEqual(self._decide(finding), (True, None))
        memo = {}
        self.rule.prefetch(self.db.session, [finding.id], memo)
        self.assertEqual(self.rule.decide(self.db.session, self._fresh(finding), memo), (True, None))
        self.assertTrue(memo[('ecosystem_fresh', 'pypi')])

    def test_a_risk_the_project_already_tracks_does_not_hold_it(self):
        """The project-wide hold asks for risk nobody reports: the named package in another environment, at an
        affected version, with a finding of this CVE on it, is tracked."""
        cve, lib = self._cve(), 'org.example:tracked-elsewhere'
        finding = self._candidate(advisories=(GO_TAG, ('Maven', lib)), cve=cve, store=False)
        self._sibling(cve, version='1.0', package=lib, test='dc2')
        self._store(finding)
        self.assertEqual(self._state(finding), 'absent')
        self.assertEqual(self._decide(finding), (True, None))

    def test_a_failed_intel_prefetch_closes_nothing(self):
        from services.threat_intel_service import _IntelMap
        finding = self._candidate()
        memo = {}
        with patch.object(_IntelMap, 'update', side_effect=RuntimeError('intel down')):
            self.rule.prefetch(self.db.session, [finding.id], memo)
        self.assertTrue(memo['intel_map'].failed)
        self.assertEqual(self.rule.decide(self.db.session, self._fresh(finding), memo),
                         (False, self.rule.REASON_INTEL_UNAVAILABLE))
        healthy = {}
        self.rule.prefetch(self.db.session, [finding.id], healthy)
        self.assertEqual(self.rule.decide(self.db.session, self._fresh(finding), healthy), (True, None))

    def test_the_ai_review_is_never_read_and_the_cpe_check_only_blocks(self):
        """K4: an AI review that says valid, or one that says false positive, changes nothing. K5: a CPE result other
        than `supported` (`suspect` included) does not block, and no CPE result is needed."""
        from models.dashboard import AIReview
        finding = self._candidate()
        self.db.session.add(AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='ai@test.com',
                                     verdict='disagree', assessment='valid', confidence=0.99))
        self.db.session.commit()
        self.assertEqual(self._decide(finding), (True, None))
        for result in (None, 'suspect', 'likely_refuted', 'unknown'):
            with self.subTest(result):
                self._row(finding).cpe_result = result
                self.db.session.commit()
                self.assertEqual(self._decide(finding), (True, None))

    def test_a_prefetched_memo_decides_as_the_queries_do(self):
        findings = [self._candidate(), self._candidate(severity='Critical'), self._candidate(tags=['trivy', 'ecosystem:pypi']),
                    self._candidate(advisories=(GO_TAG, ('npm', 'tag-js')))]
        kev = self._cve()
        self._kev(kev)
        findings.append(self._candidate(cve=kev))
        plain = [self.rule.decide(self.db.session, self._fresh(f), {}) for f in findings]
        memo = {}
        self.rule.prefetch(self.db.session, [f.id for f in findings], memo)
        batched = [self.rule.decide(self.db.session, self._fresh(f), memo) for f in findings]
        self.assertEqual(plain, batched)
        self.assertEqual(plain[0], (True, None))
        self.assertEqual([reason for _eligible, reason in plain[1:]],
                         [self.rule.REASON_CRITICAL, self.rule.REASON_NOT_CPE_SCANNER, self.rule.REASON_VENDORED,
                          self.rule.REASON_KEV_OR_URGENT])

    def test_the_project_wide_hold_is_asked_for_the_named_ecosystems_and_adv_13s_own_call_is_unchanged(self):
        from services import advisory_content_service as acs
        cve = self._cve()
        finding = self._candidate(advisories=(GO_TAG, ('Maven', MAVEN_LIB)), cve=cve, store=False)
        self._sibling(cve, version='1.0', test='dc2', with_cve=False)
        self._store(finding)
        row = self._row(finding)
        hits = acs.untracked_risk_in_ecosystems(self.db.session, finding, row, ['go', 'maven'])
        self.assertEqual([(h['ecosystem'], h['package'], h['version']) for h in hits], [('maven', MAVEN_LIB, '1.0')])
        self.assertEqual(acs.untracked_risk_in_ecosystems(self.db.session, finding, row, ['go']), [])
        # ADV-13's call reads the finding's own ecosystem (pypi): the advisories name none of it.
        self.assertEqual(acs.untracked_advisory_risk(self.db.session, finding, row), [])
        # ... and the same call for a finding whose own ecosystem the advisory names is what it was.
        own, other_lib = self._cve(), 'org.example:own'
        self._advisory(own, 'Maven', other_lib, fixed='2.0', version_range='< 2.0')
        mine = self._finding(own, component=other_lib, version='1.0', ecosystem='maven')
        self._sibling(own, version='1.5', package=other_lib, test='dc2', with_cve=False)
        self._store(mine)
        plain = acs.untracked_advisory_risk(self.db.session, mine, self._row(mine))
        self.assertEqual(plain, [{'package': other_lib, 'version': '1.5', 'in_range': True}])
        asked = acs.untracked_risk_in_ecosystems(self.db.session, mine, self._row(mine), ['maven'])
        self.assertEqual([{k: v for k, v in hit.items() if k != 'ecosystem'} for hit in asked], plain)


class CloseTest(_Base):

    def test_a_closure_is_one_bundle_with_its_justification_and_audit_row(self):
        from models.native import (NativeFalsePositive, NativeFalsePositiveFinding, NativeFindingAdvisoryVerdict,
                                   NativeFindingLifecycleEvent, NativeNote)
        self._switch(True)
        finding = self._candidate()
        row_before = self._row(finding)
        advisory_ids = list(row_before.advisory_ids)
        stats = self._pass()
        self.assertEqual((stats['closed'], stats['failed']), (1, 0))
        closed = self._fresh(finding)
        self.assertTrue(closed.false_p)
        self.assertFalse(closed.active)

        bundle = (self.db.session.query(NativeFalsePositive)
                  .join(NativeFalsePositiveFinding, NativeFalsePositiveFinding.false_positive_id == NativeFalsePositive.id)
                  .filter(NativeFalsePositiveFinding.finding_id == finding.id).one())
        self.assertEqual(bundle.name, f'{self.rule.FP_NAME_PREFIX}, finding #{finding.id}')
        self.assertTrue(bundle.justification.startswith(self.rule.NOTE_PREFIX + ': Cross-ecosystem advisory candidate'))
        for part in (finding.cve, 'go:github.com/dhowden/tag', 'pypi:pyyaml-env-tag 1.1', 'NVD CPE name',
                     'None of the named packages is in this scan', 'KEV and urgent findings, Critical findings',
                     advisory_ids[0], f'/cve/{finding.cve}'):
            self.assertIn(part, bundle.justification)
        self.assertEqual(bundle.created_by.email, self.rule.SYSTEM_ACTOR_EMAIL)
        event = (self.db.session.query(NativeFindingLifecycleEvent)
                 .filter_by(finding_id=finding.id, event_type='false_positive').one())
        self.assertEqual((event.actor_email, event.decision_ref), (self.rule.SYSTEM_ACTOR_EMAIL, f'fp:{bundle.id}'))
        note = self.db.session.query(NativeNote).filter_by(finding_id=finding.id).one()
        self.assertIn('Cross-ecosystem advisory candidate', note.entry)
        audit = self._audits('cross_ecosystem_auto_fp')[0]
        self.assertEqual((audit.target_id, audit.user_name, audit.actor_type),
                         (str(finding.id), self.rule.SYSTEM_ACTOR_NAME, 'system'))
        self.assertEqual(set(self.rule.rule_closures(self.db.session)), {finding.id})

        # The verdict is untouched; neither of the columns other readers trust is written.
        row = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual(row.verdict, 'no_local_advisory')
        self.assertEqual(row.named_package_status['reason'], 'cross_ecosystem')
        self.assertIsNone(row.human_action)
        self.assertIsNone(row.auto_action)

    def test_the_justification_names_what_tracks_the_risk(self):
        cve = self._cve()
        tracked = self._candidate(advisories=(GO_TAG, ('Maven', 'org.example:tracked')), cve=cve, store=False)
        sibling = self._sibling(cve, version='1.0', package='org.example:tracked')
        self._store(tracked)
        text_ = self.rule.justification_for(self._fresh(tracked), self._row(tracked))
        self.assertIn(f'The risk is tracked by finding #{sibling.id} on maven:org.example:tracked.', text_)
        patched = self._cve()
        both = self._candidate(advisories=(GO_TAG, ('Maven', 'org.example:patched')), cve=patched, store=False)
        self._sibling(patched, version='2.1', package='org.example:patched', with_cve=False)
        self._store(both)
        self.assertIn('is at or above its fixed version', self.rule.justification_for(self._fresh(both), self._row(both)))

    def test_the_decision_is_asked_again_under_the_locks_before_it_closes(self):
        """The import worker's recompute (or a person) may have changed the row since the candidates were read."""
        self._switch(True)
        finding = self._candidate()
        memo = {}
        self.rule.prefetch(self.db.session, [finding.id], memo, include_open=False)
        self._row(finding).human_action = 'cross_ecosystem_agree_keep_open'
        self.db.session.commit()
        _locked, eligible, reason = self.rule.lock_and_decide(self.db.session, finding.id, memo)
        self.db.session.rollback()
        self.assertEqual((eligible, reason), (False, self.rule.REASON_HUMAN_ACTION))
        self.assertTrue(self._is_open(finding))

    def test_a_pass_closes_only_what_decide_allows(self):
        self._switch(True)
        yes = self._candidate()
        trivy = self._candidate(tags=['trivy', 'ecosystem:pypi'])
        critical = self._candidate(severity='Critical')
        npm = self._candidate(advisories=(GO_TAG, ('npm', 'tag-js')))
        stats = self._pass()
        self.assertEqual(stats['closed'], 1)
        self.assertEqual(stats['refused'], {self.rule.REASON_NOT_CPE_SCANNER: 1, self.rule.REASON_CRITICAL: 1,
                                            self.rule.REASON_VENDORED: 1})
        self.assertTrue(self._fresh(yes).false_p)
        for kept in (trivy, critical, npm):
            self.assertTrue(self._is_open(kept))


class ReopenTest(_Base):

    def _closed(self, **kwargs):
        self._switch(True)
        finding = self._candidate(**kwargs)
        self.assertEqual(self._pass()['closed'], 1)
        self.assertTrue(self._fresh(finding).false_p)
        return finding

    def _reopen_event(self, finding):
        from models.native import NativeFindingLifecycleEvent
        return (self.db.session.query(NativeFindingLifecycleEvent)
                .filter_by(finding_id=finding.id, event_type='reopened').one())

    def test_an_advisory_of_its_own_ecosystem_reopens_it_and_the_rule_may_close_it_again_later(self):
        """no_longer_candidate; open question 2: the rule's own reopening is not sticky (ADV-13's behaviour)."""
        finding = self._closed()
        self._advisory(finding.cve, 'PyPI', 'pyyaml-env-tag', fixed='1.2', version_range='< 1.2')
        stats = self._pass()
        self.assertEqual(stats['reopened'], {self.rule.REOPEN_NO_LONGER_CANDIDATE: 1})
        self.assertEqual(stats['closed'], 0, 'not closed again in the pass that reopened it')
        self.assertTrue(self._is_open(finding))
        event = self._reopen_event(finding)
        self.assertEqual(event.actor_email, self.rule.SYSTEM_ACTOR_EMAIL)
        self.assertIn('no longer name other ecosystems only', event.reason)
        self.assertEqual(len(self._audits('cross_ecosystem_auto_fp_reopened')), 1)
        self.assertEqual(self.rule.rule_closures(self.db.session), {})
        # The row the nightly sweep writes now says `match`; the advisory then goes away and the candidate is back.
        self._store(finding)
        self.assertEqual(self._row(finding).verdict, 'match')
        self.db.session.execute(text("DELETE FROM n_advisory_intel WHERE package_name = 'pyyaml-env-tag'"))
        self.db.session.commit()
        self._store(finding)
        self.assertEqual(self._pass()['closed'], 1)

    def test_a_cve_that_enters_kev_or_a_finding_that_turns_urgent_reopens(self):
        finding = self._closed()
        self._kev(finding.cve)
        self.assertEqual(self._pass()['reopened'], {self.rule.REOPEN_KEV_OR_URGENT: 1})
        self.assertTrue(self._is_open(finding))
        self.assertIn('KEV', self._reopen_event(finding).reason)

    def test_the_named_package_arriving_at_an_affected_version_without_the_cve_reopens(self):
        finding = self._closed()
        self._advisory(finding.cve, 'Maven', MAVEN_LIB, fixed='2.0', version_range='< 2.0')
        self._sibling(finding.cve, version='1.0', with_cve=False)
        stats = self._pass()
        self.assertEqual(stats['reopened'], {self.rule.REOPEN_RISK_UNTRACKED: 1})
        self.assertTrue(self._is_open(finding))

    def test_the_project_wide_hold_reopens_too(self):
        finding = self._closed()
        self._advisory(finding.cve, 'Maven', MAVEN_LIB, fixed='2.0', version_range='< 2.0')
        self._sibling(finding.cve, version='1.0', test='dc2', with_cve=False)
        self.assertEqual(self._pass()['reopened'], {self.rule.REOPEN_RISK_UNTRACKED: 1})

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

    def test_a_reset_to_the_default_counts_as_turning_it_off(self):
        from services import setting_registry
        from utils.audit import human_actor
        finding = self._closed()
        self.assertTrue(setting_registry.reset(KEY, 'admin', actor=human_actor(self.admin)))
        self.assertEqual(self._pass()['reopened'], {self.rule.REOPEN_SWITCHED_OFF: 1})
        self.assertTrue(self._is_open(finding))

    def test_closures_made_after_the_switch_went_off_stay(self):
        self._switch(True)
        self._switch(False)
        finding = self._candidate()
        self._apply(self.retro.preview(KIND, self.admin))
        self.assertTrue(self._fresh(finding).false_p)
        self.assertEqual(self._pass()['reopened'], {})
        self.assertTrue(self._fresh(finding).false_p)

    def test_nothing_changes_while_off_and_nothing_is_closed(self):
        self.db.session.execute(text('DELETE FROM n_app_user WHERE email = :e'), {'e': self.rule.SYSTEM_ACTOR_EMAIL})
        self.db.session.commit()
        finding = self._candidate()
        self._kev(self._cve())
        self.assertFalse(self.rule.pass_needed(self.db.session, self.settings))
        before = self._written_rows()
        stats = self._pass()
        self.assertEqual((stats['closed'], stats['reopened'], stats['refused']), (0, {}, {}))
        self.assertTrue(self._is_open(finding))
        self.assertEqual(self._written_rows(), before, 'no lifecycle event, audit row, note or system user')
        self.assertEqual(before[3], 0, 'the rule creates its system user only when it is going to close')


class HumanStickyTest(_Base):

    def _closed(self):
        self._switch(True)
        finding = self._candidate()
        self.assertEqual(self._pass()['closed'], 1)
        return finding

    def test_a_person_who_reopens_it_is_recorded_as_disagreeing_and_it_stays_open(self):
        from services.advisory_verdict_service import CROSS_ECOSYSTEM_DISAGREE
        finding = self._closed()
        self._person_reopens(finding)
        row = self._row(finding)
        self.assertEqual(row.human_action, CROSS_ECOSYSTEM_DISAGREE)
        self.assertEqual(row.human_action_by_id, str(self.person.id))
        self.assertEqual(row.human_action_notes, self.rule.HUMAN_REOPEN_NOTE)
        self.assertIsNotNone(row.human_action_at)
        self.assertIsNone(row.auto_action, 'ADV-13 column is not written')
        self.assertTrue(row.human_action.startswith('cross_ecosystem_'), "ADV-19-F1's precision query reads this")
        stats = self._pass()
        self.assertEqual(stats['closed'], 0)
        self.assertEqual(stats['refused'], {self.rule.REASON_HUMAN_ACTION: 1})
        self.assertTrue(self._is_open(finding))
        self.assertEqual(self._decide(finding), (False, self.rule.REASON_HUMAN_ACTION))

    def test_the_other_three_ways_to_take_a_finding_out_of_a_false_positive_record_it_too(self):
        from models.native import NativeFalsePositiveFinding
        from services import false_positive_service
        from services.finding_state_service import delete_false_positive_bundle, remove_finding_from_false_positive
        from utils.audit import human_actor
        actor = human_actor(self.person)
        for name in ('withdraw_bundle', 'remove_finding', 'bulk'):
            with self.subTest(name):
                self.db.session.rollback()
                finding = self._closed() if name == 'withdraw_bundle' else self._candidate()
                if name != 'withdraw_bundle':
                    self.assertEqual(self._pass([finding.id])['closed'], 1)
                bundle_id = (self.db.session.query(NativeFalsePositiveFinding.false_positive_id)
                             .filter_by(finding_id=finding.id).scalar())
                if name == 'withdraw_bundle':
                    ok, error = delete_false_positive_bundle(
                        self.db.session, bundle_id, actor_email=self.person.email, actor_name=self.person.name,
                        actor=actor)
                elif name == 'remove_finding':
                    ok, error = remove_finding_from_false_positive(
                        self.db.session, bundle_id, finding.id, actor_email=self.person.email,
                        actor_name=self.person.name, actor=actor)
                else:
                    result = false_positive_service.reopen_false_positive_bulk(
                        self.db.session, [finding.id], actor=actor, actor_email=self.person.email,
                        actor_name=self.person.name, reason='Bulk reopen.')
                    ok, error = bool(result), 'bulk'
                self.db.session.commit()
                self.assertTrue(ok, error)
                self.assertEqual(self._row(finding).human_action, 'cross_ecosystem_disagree')

    def test_nothing_is_recorded_for_a_closure_that_was_not_the_rules_or_a_system_reopening(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        # A person's own false positive, reopened by a person: not the rule's closure.
        mine = self._candidate()
        self.assertEqual(self._pass([mine.id])['closed'], 0)   # switch off
        ok, error = transition_finding_status(self.db.session, mine.id, 'false_p', True,
                                              actor=human_actor(self.person), actor_email=self.person.email,
                                              actor_name=self.person.name, reason='By hand.', commit=True)
        self.assertTrue(ok, error)
        self._person_reopens(mine)
        self.assertIsNone(self._row(mine).human_action)
        # The rule's own reopening (a system actor) writes no answer.
        closed = self._closed()
        self._switch(False)
        self.assertEqual(self._pass()['reopened'], {self.rule.REOPEN_SWITCHED_OFF: 1})
        self.assertIsNone(self._row(closed).human_action)

    def test_a_person_reopening_their_own_false_positive_after_an_undone_run_is_not_a_disagreement(self):
        """Rule closed, an admin undid the run (a system reopening), a person closed it by hand, a person reopened
        it: the last false positive is the person's, so no answer is written (the event-based reading of K8)."""
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        finding = self._candidate()
        run = self._apply(self.retro.preview(KIND, self.admin))
        self.retro.start_undo(run.id, self.admin)
        self.retro.execute_undo(self.app, run.id)
        self.assertTrue(self._is_open(finding))
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', True,
                                              actor=human_actor(self.person), actor_email=self.person.email,
                                              actor_name=self.person.name, reason='By hand.', commit=True)
        self.assertTrue(ok, error)
        self._person_reopens(finding)
        self.assertIsNone(self._row(finding).human_action)
        self.assertIsNone(self._row(finding).human_action_notes)

    def test_an_answered_row_keeps_its_answer(self):
        finding = self._closed()
        row = self._row(finding)
        row.human_action = 'cross_ecosystem_agree_keep_open'
        row.human_action_notes = 'first'
        self.db.session.commit()
        self._person_reopens(finding)
        self.assertEqual(self._row(finding).human_action, 'cross_ecosystem_agree_keep_open')
        self.assertEqual(self._row(finding).human_action_notes, 'first')


# -- the first run ----------------------------------------------------------------------------------------------------

class RetroRunTest(_Base):

    def test_the_preview_counts_every_reason_and_changes_nothing(self):
        rule = self.rule
        eligible = self._candidate()
        self._candidate(severity='Critical')
        self._candidate(tags=['trivy', 'ecosystem:pypi'])
        self._candidate(advisories=(GO_TAG, ('npm', 'tag-js')))
        kev = self._cve()
        self._kev(kev)
        self._candidate(cve=kev)
        suspect = self._candidate()
        self._row(suspect).cpe_result = 'suspect'
        self.db.session.commit()
        non_candidate = self._cve()
        self._advisory(non_candidate, 'PyPI', 'pyyaml-env-tag')
        self._candidate(cve=non_candidate, advisories=())

        run = self.retro.preview(KIND, self.admin)
        self.assertEqual(run.candidate_count, 6, 'the match is not a candidate')
        self.assertEqual(run.eligible_count, 2)
        self.assertEqual(json.loads(run.reasons_json),
                         {rule.REASON_CRITICAL: 1, rule.REASON_NOT_CPE_SCANNER: 1, rule.REASON_VENDORED: 1,
                          rule.REASON_KEV_OR_URGENT: 1})
        sample = json.loads(run.sample_json)
        self.assertEqual({row['id'] for row in sample}, {eligible.id, suspect.id})
        first = next(row for row in sample if row['id'] == eligible.id)
        self.assertEqual((first['package'], first['version'], first['cve'], first['named']),
                         ('pyyaml-env-tag', '1.1', eligible.cve, ['go:github.com/dhowden/tag']))
        self.assertTrue(self._is_open(eligible), 'a preview changes nothing')

        metrics = json.loads(run.metrics_json)
        self.assertEqual(metrics['by_severity'], {'High': 2})
        self.assertEqual(metrics['by_state'], {'absent': 2})
        self.assertEqual(metrics['by_ecosystem'], {'pypi -> go': 2})
        self.assertEqual(metrics['signatures'], 2, 'two (package, CVE) pairs')
        self.assertEqual(metrics['cpe_suspect'], 1, "counted, and not a blocker in this version")
        self.assertEqual(metrics['by_scanner'], {'Dependency-Check': 5, 'Trivy': 1})
        with self.app.test_request_context('/'):
            lines = self.retro.get_kind(KIND).metric_lines(metrics)
        self.assertEqual(len(lines), 6)
        self.assertTrue(lines[0].startswith('By severity: High: 2'))

    def test_apply_closes_the_previewed_count_and_undo_reopens_for_good(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        finding = self._candidate()
        run = self.retro.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 1)
        run = self._apply(run)
        self.assertEqual((run.applied_count, run.skipped_count, run.failed_count), (1, 0, 0))
        self.assertTrue(self._fresh(finding).false_p)
        bundle = (self.db.session.query(NativeFalsePositive)
                  .join(NativeFalsePositiveFinding, NativeFalsePositiveFinding.false_positive_id == NativeFalsePositive.id)
                  .filter(NativeFalsePositiveFinding.finding_id == finding.id).one())
        self.assertEqual(bundle.name, self.rule.fp_name(finding.id))
        audit = self._audits('cross_ecosystem_auto_fp')[0]
        self.assertEqual((audit.user_name, audit.actor_type), (self.rule.SYSTEM_ACTOR_NAME, 'system'))
        self.assertIn(f'retroactive run #{run.id}', audit.detail)
        self.assertIn(self.admin.email, audit.detail)
        self.assertIsNone(self._row(finding).human_action)
        self.assertIsNone(self._row(finding).auto_action)

        self.retro.start_undo(run.id, self.admin)
        self.retro.execute_undo(self.app, run.id)
        self.assertTrue(self._is_open(finding), 'undo puts the finding back among the open ones')
        self.assertEqual(self.rule.rule_closures(self.db.session), {})
        self.assertEqual(len(self._audits('cross_ecosystem_auto_fp_undone')), 1)
        self.assertEqual(self._decide(finding), (False, self.rule.REASON_RUN_UNDONE))
        # With the switch on, the nightly pass does not close it again.
        self._switch(True)
        stats = self._pass()
        self.assertEqual((stats['closed'], stats['refused']), (0, {self.rule.REASON_RUN_UNDONE: 1}))
        self.assertTrue(self._is_open(finding))

    def test_the_run_works_with_the_switch_off_and_its_closures_stay(self):
        finding = self._candidate()
        self._apply(self.retro.preview(KIND, self.admin))
        self.assertFalse(self.rule.rule_enabled(self.settings))
        self.assertEqual(self._pass()['reopened'], {})
        self.assertTrue(self._fresh(finding).false_p)

    def test_the_apply_skips_what_a_person_decided_since_the_preview(self):
        kept, closed = self._candidate(), self._candidate()
        run = self.retro.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 2)
        self._row(kept).human_action = 'cross_ecosystem_disagree'
        self.db.session.commit()
        run = self._apply(run)
        self.assertEqual((run.applied_count, run.skipped_count, run.failed_count), (1, 1, 0))
        self.assertTrue(self._is_open(kept))
        self.assertTrue(self._fresh(closed).false_p)

    def test_a_finding_that_stops_being_eligible_under_the_lock_fails_and_closes_nothing(self):
        """The batch decided it eligible; between that and the close a person answered. `apply` decides again on the
        finding and its row under `FOR UPDATE`: the item fails (its savepoint is rolled back), nothing is closed."""
        from models.native import NativeFindingAdvisoryVerdict
        kept, other = self._candidate(), self._candidate()
        run = self.retro.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 2)
        real = self.rule.lock_and_decide

        def racing(session, finding_id, memo=None):
            if finding_id == kept.id:
                row = session.get(NativeFindingAdvisoryVerdict, finding_id)
                row.human_action = 'cross_ecosystem_disagree'
                session.flush()
            return real(session, finding_id, memo)
        with patch.object(self.rule, 'lock_and_decide', racing):
            run = self._apply(run)
        self.assertEqual((run.applied_count, run.skipped_count, run.failed_count), (1, 0, 1))
        self.assertTrue(self._is_open(kept))
        self.assertIsNone(self._row(kept).human_action, "the failed item's savepoint is rolled back whole")
        self.assertEqual(len(self._audits('cross_ecosystem_auto_fp')), 1)
        self.assertTrue(self._fresh(other).false_p)
        self.assertEqual(set(self.rule.rule_closures(self.db.session)), {other.id})

    def test_the_apply_needs_the_typed_count_and_the_same_settings(self):
        self._candidate()
        run = self.retro.preview(KIND, self.admin)
        from services.retro_service import RetroRefused
        with self.assertRaises(RetroRefused) as wrong:
            self.retro.start_apply(run.id, self.admin, confirm_count=run.eligible_count + 1)
        self.assertEqual(wrong.exception.code, 'count_mismatch')
        # The switch and the advisory ecosystems `decide` reads are in the fingerprint.
        self.assertEqual(set(self.retro.get_kind(KIND).settings_keys), {KEY, 'VULN_INTEL_ADVISORY_ECOSYSTEMS'})
        self._switch(True)
        with self.assertRaises(RetroRefused) as changed:
            self.retro.start_apply(run.id, self.admin, confirm_count=run.eligible_count)
        self.assertEqual(changed.exception.code, 'settings_changed')

    def test_the_retroactive_actions_page_lists_the_kind(self):
        self._candidate()
        self.retro.preview(KIND, self.admin)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'a29_admin'
            sess['_fresh'] = True
        response = self.client.get('/config/retroactive-actions/')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('CVEs named only in other ecosystems', html)
        self.assertIn('Distinct package and CVE pairs that would close: 1', html)
        self.assertIn('data-retro-cross-ecosystem', html)
        self.assertIn('advisories name go:github.com/dhowden/tag', html)


# -- the nightly step and the import ------------------------------------------------------------------------------------

class SweepTest(_Base):

    def _runs(self):
        from models import ScheduledJobRun
        return self.db.session.query(ScheduledJobRun).filter_by(job_name='cross_ecosystem_auto_fp').all()

    def _claim(self):
        from models.dashboard import ScheduledJobClaim
        return self.db.session.query(ScheduledJobClaim).filter_by(job_name='cross_ecosystem_auto_fp_job').first()

    def test_the_sweep_claims_its_day_once_and_records_a_run(self):
        self._switch(True)
        finding = self._candidate()
        first = self.rule.run_cross_ecosystem_sweep(self.app)
        second = self.rule.run_cross_ecosystem_sweep(self.app)
        self.assertEqual(first['closed'], 1)
        self.assertIsNone(second, "a second worker loses today's claim")
        self.assertTrue(self._fresh(finding).false_p)
        runs = self._runs()
        self.assertEqual((len(runs), runs[0].status), (1, 'success'))
        self.assertEqual(self._claim().last_run_date, datetime.now(timezone.utc).date())

    def test_the_sweep_does_nothing_while_off_and_nothing_is_closed(self):
        self._candidate()
        self.assertIsNone(self.rule.run_cross_ecosystem_sweep(self.app))
        self.assertEqual(self._runs(), [])
        self.assertIsNone(self._claim(), 'no claim taken on a day with nothing to do')
        self.assertEqual(self._written_rows()[:3], (0, 0, 0))

    def test_the_step_runs_in_the_chain_after_the_content_sweep_and_before_the_kernel_rule(self):
        from services import intel_chain_service as chain
        from services import schedule
        steps = chain.INTEL_CHAIN_STEPS
        self.assertEqual(steps.index('cross_ecosystem_auto_fp'), steps.index('advisory_intel_fetch') + 1)
        self.assertEqual(steps.index('kernel_header_auto_fp'), steps.index('cross_ecosystem_auto_fp') + 1)
        runs = schedule.TIMETABLE['intel_chain_job'].runs
        self.assertEqual(runs.index('cross_ecosystem_auto_fp'), runs.index('advisory_content_sweep') + 1)
        self.assertEqual(runs.index('kernel_header_auto_fp'), runs.index('cross_ecosystem_auto_fp') + 1)
        with patch('services.cross_ecosystem_fp_service.run_cross_ecosystem_sweep') as sweep:
            chain.run_cross_ecosystem_auto_fp(self.app)
        sweep.assert_called_once_with(self.app)

    def test_job_health_knows_the_job(self):
        from services import job_health_service as health
        from services import schedule
        self.assertIn('cross_ecosystem_auto_fp', health.KNOWN_DAILY_JOBS)
        self.assertIn('cross_ecosystem_auto_fp', health.CONDITIONAL_JOBS)
        self.assertNotIn('cross_ecosystem_auto_fp', health.JOB_EXPECTED_INTERVAL_SECONDS)
        self.assertIn('cross_ecosystem_auto_fp', schedule.TIMETABLE['intel_chain_job'].runs)

    def test_an_import_pass_is_limited_to_the_imported_findings_and_starts_nothing_while_idle(self):
        imported, other = self._candidate(), self._candidate()
        self.assertIsNone(self.rule.run_import_pass(self.app, [imported.id]), 'switch off, nothing closed: no pass')
        self.assertIsNone(self._claim())
        self._switch(True)
        stats = self.rule.run_import_pass(self.app, [imported.id])
        self.assertEqual(stats['closed'], 1)
        self.assertTrue(self._fresh(imported).false_p)
        self.assertTrue(self._is_open(other))
        self.assertIsNone(self.rule.run_import_pass(self.app, []))
        self.assertIsNone(self._claim(), 'an import never takes the nightly claim')

    def test_the_verdict_thread_runs_the_pass_last_after_the_content_and_cpe_steps(self):
        from services import advisory_verdict_service as avs
        calls = MagicMock()
        started = []

        class _Thread:
            def __init__(self, target=None, daemon=None):
                started.append(target)

            def start(self):
                pass

        with patch.object(avs.threading, 'Thread', _Thread), \
                patch.object(avs, 'recompute_advisory_verdicts', calls.recompute), \
                patch('services.advisory_content_service.content_pass_needed', return_value=True), \
                patch('services.advisory_content_service.run_content_check', calls.content), \
                patch('services.cpe_check_service.cpe_check_enabled', return_value=True), \
                patch('services.cpe_check_service.run_cpe_check', calls.cpe), \
                patch('services.cross_ecosystem_fp_service.run_import_pass', calls.cross):
            avs.trigger_advisory_verdict_evaluation(self.app, [7, 8])
            self.assertEqual(len(started), 1)
            started[0]()
        self.assertEqual([name for name, _args, _kwargs in calls.mock_calls],
                         ['recompute', 'content', 'cpe', 'cross'])
        calls.cross.assert_called_once_with(self.app, [7, 8])


# -- what stays as it was ------------------------------------------------------------------------------------------------

class InvariantsTest(_Base):

    def test_with_the_switch_on_adv_13_the_ai_gate_and_the_cpe_check_see_what_they_saw(self):
        from models.dashboard import AIReview
        from services import advisory_content_service as acs
        from services import cpe_check_service
        from services.ai_review_service import ADVISORY_VERDICT_CHANGED, get_auto_fp_gate_status
        kev = self._cve()
        self._kev(kev)
        held = [self._candidate(cve=kev), self._candidate(severity='Critical'),
                self._candidate(tags=['trivy', 'ecosystem:pypi'])]
        open_candidate = held[0]
        adv13_before = acs.dry_run_summary(self.db.session)
        cpe_before = cpe_check_service.dry_run_summary(self.db.session)
        self._switch(True)
        stats = self._pass()
        self.assertEqual(stats['closed'], 0, 'nothing here may close')
        self.assertEqual(acs.dry_run_summary(self.db.session), adv13_before)
        self.assertEqual(cpe_check_service.dry_run_summary(self.db.session), cpe_before)
        row = self._row(open_candidate)
        self.assertEqual(acs.dismissal_blocker(self.db.session, open_candidate, row), acs.BLOCK_NOT_ABSENT)
        for key, value in (('AI_FP_AUTO_APPLY_ENABLED', '1'), ('AI_FP_CONFIDENCE_THRESHOLD', '0.95'),
                           ('AI_FP_MIN_ASSESSED_SAMPLES', '0'), ('AI_FP_MIN_PRECISION', '0')):
            self.settings.set(key, value)
        review = AIReview(finding_id=open_candidate.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                          user_name='AI-Review-Bot', verdict='flagged', assessment='false_positive', confidence=0.99,
                          evidence_quality='authoritative', reason_code='advisory_package_mismatch',
                          missing_evidence_json='[]', parse_mode='strict_json', machine_verified=True,
                          prompt_version='structured-v2', model_used='model-a', reasoning='Go package, not PyPI.',
                          evidence_json=json.dumps({'advisory': None}), created_at=datetime.now(timezone.utc))
        self.db.session.add(review)
        self.db.session.commit()
        gate = get_auto_fp_gate_status(review, self._fresh(open_candidate), self.settings)
        self.assertEqual((gate['eligible'], gate['reason_code']), (False, ADVISORY_VERDICT_CHANGED))
        for key in ('AI_FP_AUTO_APPLY_ENABLED', 'AI_FP_CONFIDENCE_THRESHOLD', 'AI_FP_MIN_ASSESSED_SAMPLES',
                    'AI_FP_MIN_PRECISION'):
            self.settings.delete(key)

    def test_a_closed_candidate_leaves_the_cpe_checks_scope_as_any_closed_finding_does(self):
        from services import cpe_check_service
        finding = self._candidate()
        self.assertEqual(list(cpe_check_service._scope(self.db.session, [finding.id], ids_only=True)), [(finding.id,)])
        self._switch(True)
        self._pass()
        self.assertEqual(list(cpe_check_service._scope(self.db.session, [finding.id], ids_only=True)), [])


class SettingAndPageTest(_Base):

    def test_the_switch_is_registered_off_admin_only_and_confirmed(self):
        from services import setting_registry as registry
        spec = registry.spec_for(KEY)
        self.assertEqual((spec.default, spec.edit_role, spec.confirm, spec.group),
                         (False, 'admin', True, registry.ADVISORY_CONTENT_PAGE))
        self.assertTrue(spec.warning)
        keys = [s.key for s in registry.specs_in(registry.ADVISORY_CONTENT_PAGE)]
        self.assertEqual(keys.index(KEY), keys.index('OS_KERNEL_HEADER_AUTO_FP_ENABLED') + 1)
        self.assertFalse(self.rule.rule_enabled(self.settings), 'off until an admin turns it on')

    def test_the_confirmation_names_the_numbers(self):
        with self.app.test_request_context('/'):
            self.assertIn('not known', self.rule.switch_confirmation('true'))
            self._candidate()
            self._candidate()
            self.retro.preview(KIND, self.admin)
            self.assertIn('found 2 open findings', self.rule.switch_confirmation('true'))
            self.assertIn('0 findings', self.rule.switch_confirmation('false'))

    def _page(self, finding, user_id):
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        response = self.client.get(f'/finding/{finding.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_candidate_card_says_nothing_closes_while_off_and_names_the_rule_while_on(self):
        finding = self._candidate()
        off = self._page(finding, 'a29_admin')
        self.assertIn('id="crossEcosystemCard"', off)
        self.assertIn('Nothing closes automatically', off)
        self.assertNotIn('data-cross-ecosystem-rule="on"', off)
        self._switch(True)
        on = self._page(finding, 'a29_admin')
        self.assertIn('data-cross-ecosystem-rule="on"', on)
        self.assertIn('This rule marks such a candidate false positive at the next nightly run', on)
        self.assertNotIn('Nothing closes automatically', on)

    def test_the_card_promises_a_closure_only_for_a_candidate_the_rule_can_take(self):
        self._switch(True)
        for kind, finding, note in (
                ('scanner', self._candidate(tags=['trivy', 'ecosystem:pypi']), 'not_cpe_matched_scanner'),
                ('npm', self._candidate(advisories=(GO_TAG, ('npm', 'tag-js'))), 'vendored_ecosystem_named'),
                ('webjars', self._candidate(component='org.webjars.npm:jquery', version='3.5.1', ecosystem='maven'),
                 'repackaged_artifact'),
                ('critical', self._candidate(severity='Critical'), 'critical')):
            with self.subTest(kind):
                html = self._page(finding, 'a29_admin')
                self.assertIn(f'data-cross-ecosystem-scope="{note}"', html)
                self.assertIn('This rule leaves this candidate to a person', html)
                self.assertNotIn('This rule marks such a candidate false positive', html)
                self.assertNotIn('data-cross-ecosystem-rule="on"', html)
        in_scope = self._candidate()
        html = self._page(in_scope, 'a29_admin')
        self.assertIn('data-cross-ecosystem-rule="on"', html)
        self.assertNotIn('data-cross-ecosystem-scope', html)
        self.assertIsNone(self.rule.scope_note(self._fresh(in_scope), {'ecosystems': ['go']}))

    def test_the_finding_page_shows_the_rules_justification(self):
        finding = self._candidate()
        self._apply(self.retro.preview(KIND, self.admin))
        html = self._page(finding, 'a29_admin')
        self.assertIn('data-cross-ecosystem-decision', html)
        self.assertIn('the rule is switched off', html)
        self.assertIn('data-cross-ecosystem-justification', html)
        self.assertIn('github.com/dhowden/tag', html)
        self.assertIn('Cross-ecosystem advisory candidate (ADV-29)', html)
        other = self._candidate(open_=False, active=False, false_p=True)
        self.assertNotIn('data-cross-ecosystem-justification', self._page(other, 'a29_admin'))

    def test_the_new_text_is_turkish_for_a_turkish_user(self):
        finding = self._candidate()
        self._switch(True)
        html = self._page(finding, 'a29_tr')
        self.assertIn('data-cross-ecosystem-rule="on"', html)
        self.assertNotIn('This rule marks such a candidate false positive', html)
        self.assertEqual(self._pass()['closed'], 1)
        html = self._page(finding, 'a29_tr')
        self.assertIn('data-cross-ecosystem-justification', html)
        self.assertNotIn('Why: the full justification', html)
        self.assertNotIn('Marked false positive by the rule for CVEs whose advisories', html)

    def test_every_new_label_has_turkish(self):
        from flask_babel import force_locale
        from services import retro_cross_ecosystem_fp as kind_module
        from services import setting_registry as registry
        spec = registry.spec_for(KEY)
        kind = kind_module.CrossEcosystemFpKind()
        metrics = {'by_severity': {'High': 1}, 'by_ecosystem': {'pypi -> go': 1}, 'by_state': {'absent': 1},
                   'by_scanner': {'Trivy': 1}, 'signatures': 1, 'cpe_suspect': 1}
        texts = [spec.label, spec.help, spec.warning, kind.title(), kind.live_mode(),
                 *kind_module.REASON_LABELS.values()]
        with self.app.test_request_context('/'):
            english = [str(t) for t in texts] + kind.metric_lines(metrics)
            with force_locale('tr'):
                turkish = [str(t) for t in texts] + kind.metric_lines(metrics)
                self.assertNotEqual(self.rule.switch_confirmation('false'),
                                    '0 findings this rule marked false positive will be reopened by the next '
                                    'nightly run.')
        for en, tr in zip(english, turkish):
            with self.subTest(en):
                self.assertNotEqual(en, tr)


if __name__ == '__main__':
    unittest.main()
