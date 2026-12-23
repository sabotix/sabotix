"""PROFILE-02 part 1: "my open work" (`profile_metrics_service.open_work`) and `risk_approval_service.pending_for_approver`.

PostgreSQL (`pg_support`), the real app. What is pinned:

* the findings aggregate counts what the Findings page counts for the same Projects (`count_findings` and
  `get_finding_counts` with `category=vulnerability`): open means `_robust_active_filter()` and not a licence, not a
  duplicate; a Project that is not the person's contributes nothing; SLA breaches are `SLAService.breach_filter`'s,
  so a late finding under a disabled policy is not a breach;
* the person's own set is their granted Projects, also for an administrator (not "everything"); a manager holds none;
* `pending_for_approver` returns, for every kind of person, exactly the pending requests `is_eligible_approver`
  accepts on the same data: the requester's own (by id and by e-mail twin), a read-only role, an administrator, a
  Project that needs a Security Admin, a per-Project level, the viewer baseline of a person with no grant, a
  deactivated account, a request with no findings, a request spanning two Projects, an approved request;
* the number of statements is fixed whatever the amount of data.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support, sql_counter  # noqa: E402

TODAY = date.today()


class OpenWorkTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True)
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        db.create_all()
        self._seed_people()
        self._seed_projects()
        self._seed_findings()
        self._seed_requests()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ----------------------------------------------------------------------------------------------

    PEOPLE = (('ow-dev', 'user'), ('ow-maint', 'user'), ('ow-owner', 'user'), ('ow-admin', 'admin'),
              ('ow-sec', 'sec_admin'), ('ow-mgr', 'manager'), ('ow-nogrant', 'user'), ('ow-dead', 'deactivated'),
              ('ow-req', 'user'))

    def _seed_people(self):
        from models import User
        from models.native import NativeAppUser
        s = self.db.session
        self.users, self.native = {}, {}
        for uid, role in self.PEOPLE:
            user = User(uid, f'Person {uid}', f'{uid}@example.invalid')
            user.role = role
            s.add(user)
            self.users[uid] = user
            row = NativeAppUser(username=uid, email=f'{uid}@example.invalid')
            s.add(row)
            self.native[uid] = row
        # The same person under a second n_app_user row whose e-mail differs only in case (LOGIN-07-F3).
        twin = NativeAppUser(username='ow-maint-twin', email='OW-MAINT@Example.Invalid')
        dev_twin = NativeAppUser(username='ow-dev-twin', email='OW-DEV@Example.Invalid')
        other = NativeAppUser(username='someone-else', email='someone-else@example.invalid')
        s.add_all([twin, dev_twin, other])
        s.commit()
        self.twin, self.dev_twin, self.other_native = twin, dev_twin, other

    def _seed_projects(self):
        from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember,
                                   NativeRiskApprovalConfig, NativeScanTool, NativeTest)
        s = self.db.session
        portfolio = NativeProduct(name='ow-portfolio')
        s.add(portfolio)
        s.flush()
        self.projects, self.tests = {}, {}
        for name in ('p1', 'p2', 'p3'):
            project = NativeProject(name=f'ow-{name}', prod_type_id=portfolio.id)
            s.add(project)
            s.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            s.add(env)
            s.flush()
            test = NativeTest(environment_id=env.id, title='t', scan_date=TODAY)
            s.add(test)
            s.flush()
            self.projects[name], self.tests[name] = project, test
        grants = (('p1', 'ow-dev', 'developer'), ('p1', 'ow-maint', 'maintainer'), ('p1', 'ow-owner', 'owner'),
                  ('p2', 'ow-owner', 'owner'), ('p1', 'ow-dead', 'owner'), ('p1', 'ow-mgr', 'owner'))
        for name, uid, level in grants:
            s.add(NativeProjectMember(product_id=self.projects[name].id, user_id=uid, access_level=level))
        # p2 needs a Security Admin; p3 lets anybody who can read it approve (so the viewer baseline decides).
        s.add(NativeRiskApprovalConfig(product_id=self.projects['p2'].id, min_approver_level='sec_admin_only'))
        s.add(NativeRiskApprovalConfig(product_id=self.projects['p3'].id, min_approver_level='viewer'))
        s.commit()

    def _seed_findings(self):
        from models.native import NativeFinding, SLAInstanceConfig
        s = self.db.session
        s.query(SLAInstanceConfig).delete()
        for severity, enabled in (('Critical', True), ('High', True), ('Medium', False), ('Low', False)):
            s.add(SLAInstanceConfig(severity=severity, days=7, enabled=enabled))
        late, ahead = TODAY - timedelta(days=3), TODAY + timedelta(days=20)

        def add(project, severity, deadline=None, **state):
            row = dict(active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
            row.update(state)
            finding = NativeFinding(test_id=self.tests[project].id, title=f'{project} {severity}', severity=severity,
                                    date=TODAY - timedelta(days=30), sla_expiration_date=deadline, **row)
            s.add(finding)
            s.flush()
            return finding

        # p1: six open (2 Critical of which one late, 1 High late, 1 Medium late under a disabled policy, 1 Low,
        # 1 Info) and seven that are not open work.
        self.p1_findings = [add('p1', 'Critical', late), add('p1', 'Critical', ahead), add('p1', 'High', late),
                            add('p1', 'Medium', late), add('p1', 'Low', ahead), add('p1', 'Info')]
        add('p1', 'High', late, mitigated=datetime(2026, 1, 1))
        add('p1', 'Critical', late, false_p=True)
        add('p1', 'High', late, duplicate=True)
        add('p1', 'High', late, out_of_scope=True)
        add('p1', 'High', late, risk_accepted=True)
        add('p1', 'High', late, active=False)
        add('p1', 'Critical', late, tags=['license'])
        for _ in range(3):
            add('p2', 'Critical', late)
        add('p3', 'High', late)
        s.commit()

    def _seed_requests(self):
        from models.native import NativeFinding, NativeRiskAcceptance, NativeRiskAcceptanceFinding
        s = self.db.session
        p1, p2, p3 = (self.tests[n] for n in ('p1', 'p2', 'p3'))
        first = {n: s.query(NativeFinding).filter_by(test_id=t.id).order_by(NativeFinding.id).first().id
                 for n, t in (('p1', p1), ('p2', p2), ('p3', p3))}
        base = datetime(2026, 10, 1, 8, 0)

        def request(name, findings, created_by, status='pending', minutes=0):
            ra = NativeRiskAcceptance(name=name, status=status, created_by_id=created_by,
                                      created_at=base + timedelta(minutes=minutes))
            s.add(ra)
            s.flush()
            for fid in findings:
                s.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=fid))
            return ra

        req = self.native['ow-req'].id
        self.requests = {
            'ra1': request('plain p1', [first['p1']], req, minutes=1),
            'ra2_own_maint': request('own by maint', [first['p1']], self.native['ow-maint'].id, minutes=2),
            'ra3_cross': request('p1 and p2', [first['p1'], first['p2']], req, minutes=3),
            'ra4_p2': request('p2 only', [first['p2']], req, minutes=4),
            'ra5_p3': request('p3 only', [first['p3']], req, minutes=5),
            'ra6_no_findings': request('nothing', [], req, minutes=6),
            'ra7_twin_of_maint': request('own by maint twin', [first['p1']], self.twin.id, minutes=7),
            'ra8_approved': request('approved', [first['p1']], req, status='approved', minutes=8),
            'ra9_no_author': request('no author', [first['p1']], None, minutes=9),
            'ra10_own_dev_twin': request('own by dev twin', [first['p1']], self.dev_twin.id, minutes=10),
        }
        s.commit()

    # -- open findings -----------------------------------------------------------------------------------------

    def test_open_work_counts_what_the_findings_page_counts(self):
        from services.findings_service import FindingsService
        from services.profile_metrics_service import open_work
        user = self.users['ow-dev']
        work = open_work(user)
        self.assertEqual(work['project_ids'], [self.projects['p1'].id])
        self.assertTrue(work['has_projects'])
        self.assertEqual((work['open'], work['critical'], work['high'], work['medium'], work['low']), (6, 2, 1, 1, 1))
        self.assertEqual(work['sla_breached'], 2)     # the late Critical and the late High; Medium's policy is off

        service = FindingsService(self.db.session)
        scope = dict(active_only=True, product_ids=work['project_ids'],
                     category=FindingsService.VULNERABILITY_CATEGORY)
        self.assertEqual(work['open'], service.count_findings(**scope))
        for key, severity in (('critical', 'Critical'), ('high', 'High'), ('medium', 'Medium'), ('low', 'Low')):
            self.assertEqual(work[key], service.count_findings(severity=severity, **scope), key)
        self.assertEqual(work['sla_breached'], service.get_finding_counts(**scope)['sla_breached'])
        self.assertEqual(work['sla_breached'], service.count_findings(preset='sla_breached', **scope))

    def test_only_the_persons_own_projects_count(self):
        from services.profile_metrics_service import open_work
        owner = open_work(self.users['ow-owner'])
        self.assertEqual(sorted(owner['project_ids']), sorted([self.projects['p1'].id, self.projects['p2'].id]))
        self.assertEqual((owner['open'], owner['critical'], owner['sla_breached']), (9, 5, 5))
        self.assertEqual(open_work(self.users['ow-nogrant'])['open'], 0)

    def test_an_administrator_has_their_own_set_not_everything(self):
        from models.native import NativeProjectMember
        from services.profile_metrics_service import open_work
        admin = open_work(self.users['ow-admin'])
        self.assertEqual((admin['has_projects'], admin['open'], admin['sla_breached']), (False, 0, 0))
        self.db.session.add(NativeProjectMember(product_id=self.projects['p3'].id, user_id='ow-admin',
                                                access_level='owner'))
        self.db.session.commit()
        granted = open_work(self.users['ow-admin'])
        self.assertEqual((granted['project_ids'], granted['open'], granted['high']),
                         ([self.projects['p3'].id], 1, 1))

    def test_a_manager_and_a_deactivated_account_hold_no_projects(self):
        from services.profile_metrics_service import open_work
        for uid in ('ow-mgr', 'ow-dead'):
            with self.subTest(uid=uid):
                work = open_work(self.users[uid])
                self.assertEqual((work['has_projects'], work['open']), (False, 0))
                self.assertEqual(work['pending_approvals'], 0)

    def test_review_cases_are_the_open_ones_owned_by_a_person_with_this_email(self):
        from models.native import NativeReviewCase
        from services.profile_metrics_service import open_work
        finding = self.p1_findings[0]
        s = self.db.session
        owners = [self.native['ow-dev'].id, self.dev_twin.id, self.other_native.id, self.native['ow-dev'].id, None]
        states = ['open', 'open', 'open', 'resolved', 'open']
        for i, (owner, status) in enumerate(zip(owners, states)):
            s.add(NativeReviewCase(finding_id=finding.id, product_id=self.projects['p1'].id, case_type='ai_needs_review',
                                   case_key=f'ow-case-{i}', reason='needs a person', owner_id=owner, status=status))
        s.commit()
        self.assertEqual(open_work(self.users['ow-dev'])['review_cases'], 2)
        self.assertEqual(open_work(self.users['ow-maint'])['review_cases'], 0)

    # -- pending approvals -------------------------------------------------------------------------------------

    def _by_rule(self, user):
        """The pending requests `is_eligible_approver` accepts, newest first: the reference."""
        from models.native import NativeRiskAcceptance
        from services.risk_approval_service import is_eligible_approver
        pending = (self.db.session.query(NativeRiskAcceptance).filter_by(status='pending')
                   .order_by(NativeRiskAcceptance.created_at.desc(), NativeRiskAcceptance.id.desc()).all())
        return [ra.id for ra in pending if is_eligible_approver(user, ra, session=self.db.session)[0]]

    def test_pending_for_approver_matches_is_eligible_approver_for_every_kind_of_person(self):
        from services.risk_approval_service import pending_for_approver
        results = {}
        for uid, _role in self.PEOPLE:
            with self.subTest(uid=uid):
                results[uid] = pending_for_approver(self.users[uid], session=self.db.session)
                self.assertEqual(results[uid], self._by_rule(self.users[uid]))
        # The comparison is not between two empty lists: the data separates the kinds of person.
        r = {name: ra.id for name, ra in self.requests.items()}
        # p3 asks only for 'viewer', and a person with no grant on a Project holds exactly that baseline.
        self.assertEqual(results['ow-dev'], [r['ra5_p3']])                                  # developer < maintainer on p1
        self.assertEqual(results['ow-mgr'], [])
        self.assertEqual(results['ow-dead'], [])
        self.assertEqual(results['ow-req'], [])                                              # ra5 is their own
        self.assertEqual(results['ow-maint'], [r['ra10_own_dev_twin'], r['ra9_no_author'], r['ra5_p3'], r['ra1']])
        self.assertEqual(results['ow-nogrant'], [r['ra5_p3']])
        self.assertEqual(results['ow-owner'], [r['ra10_own_dev_twin'], r['ra9_no_author'], r['ra7_twin_of_maint'],
                                               r['ra5_p3'], r['ra2_own_maint'], r['ra1']])
        everything = [r[n] for n in ('ra10_own_dev_twin', 'ra9_no_author', 'ra7_twin_of_maint', 'ra6_no_findings',
                                     'ra5_p3', 'ra4_p2', 'ra3_cross', 'ra2_own_maint', 'ra1')]
        for uid in ('ow-admin', 'ow-sec'):
            self.assertEqual(results[uid], everything)
        # An approved request is nobody's to decide.
        self.assertNotIn(r['ra8_approved'], sum(results.values(), []))

    def test_the_requesters_own_request_is_never_theirs_to_approve_not_even_for_an_administrator(self):
        from services.risk_approval_service import pending_for_approver
        own = self.native['ow-admin'].id
        self.requests['ra1'].created_by_id = own
        self.db.session.commit()
        self.assertNotIn(self.requests['ra1'].id, pending_for_approver(self.users['ow-admin']))
        self.assertIn(self.requests['ra1'].id, pending_for_approver(self.users['ow-sec']))
        self.assertEqual(pending_for_approver(self.users['ow-admin']), self._by_rule(self.users['ow-admin']))

    def test_the_limit_takes_the_newest_requests(self):
        from services.risk_approval_service import pending_for_approver
        newest_two = pending_for_approver(self.users['ow-sec'], limit=2)
        self.assertEqual(newest_two, [self.requests['ra10_own_dev_twin'].id, self.requests['ra9_no_author'].id])

    def test_the_approval_rule_is_written_once(self):
        """`is_eligible_approver` and `pending_for_approver` share `_decide_eligibility`; the reasons are the old texts."""
        from services.risk_approval_service import is_eligible_approver
        ra = self.requests['ra1']
        ok, reason = is_eligible_approver(self.users['ow-dev'], ra, session=self.db.session)
        self.assertEqual((ok, reason), (False, 'You do not have sufficient access to approve this request.'))
        ok, reason = is_eligible_approver(self.users['ow-maint'], self.requests['ra2_own_maint'],
                                          session=self.db.session)
        self.assertEqual((ok, reason), (False, 'You cannot approve your own risk acceptance request.'))
        ok, reason = is_eligible_approver(self.users['ow-owner'], self.requests['ra4_p2'], session=self.db.session)
        self.assertEqual((ok, reason), (False, 'This project requires Security Admin approval.'))
        self.assertEqual(is_eligible_approver(self.users['ow-maint'], ra, session=self.db.session), (True, ''))

    # -- cost --------------------------------------------------------------------------------------------------

    def _statements(self, user, work):
        # Touch what the functions read off the user first: a refresh would be a statement of this test's own.
        user.id, user.email, user.role
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            work(user)
        self.last_seen = [' '.join(statement.split())[:150] for statement in seen]
        return len(seen)

    def test_the_number_of_statements_is_fixed(self):
        from models.native import NativeFinding, NativeRiskAcceptance, NativeRiskAcceptanceFinding
        from services.profile_metrics_service import open_work
        from services.risk_approval_service import pending_for_approver
        open_work(self.users['ow-dev'])        # a first call reads the settings the findings filters need
        small = {uid: self._statements(self.users[uid], open_work)
                 for uid in ('ow-dev', 'ow-maint', 'ow-admin', 'ow-nogrant')}
        small_pending = self._statements(self.users['ow-maint'], pending_for_approver)

        s = self.db.session
        for i in range(40):
            finding = NativeFinding(test_id=self.tests['p1'].id, title=f'bulk {i}', severity='High', date=TODAY,
                                    active=True, false_p=False, duplicate=False, out_of_scope=False,
                                    risk_accepted=False, sla_expiration_date=TODAY - timedelta(days=1))
            s.add(finding)
            s.flush()
            ra = NativeRiskAcceptance(name=f'bulk ra {i}', status='pending', created_by_id=self.native['ow-req'].id,
                                      created_at=datetime(2026, 10, 2) + timedelta(minutes=i))
            s.add(ra)
            s.flush()
            s.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
        s.commit()

        large = {uid: self._statements(self.users[uid], open_work)
                 for uid in ('ow-dev', 'ow-maint', 'ow-admin', 'ow-nogrant')}
        self.assertEqual(small, large)
        self.assertEqual(small_pending, self._statements(self.users['ow-maint'], pending_for_approver))
        # access map 1 + settings 1 (the Findings page's own query builder reads the EPSS cut-off; one read per request
        # in the app) + findings 1 + review cases 1 + pending (requests, e-mail twins, levels; the map is passed on) 3.
        self._statements(self.users['ow-dev'], open_work)
        self.assertLessEqual(max(large.values()), 7, (large, self.last_seen))
        self.assertLessEqual(small_pending, 4)
        # An administrator with no Project skips the findings read and the Projects' levels and map.
        self.assertLessEqual(large['ow-admin'], 4)
        # The request count is bounded on its own: 40 more requests, same statements (above), same cap.
        self.assertEqual(len(pending_for_approver(self.users['ow-sec'], limit=5)), 5)


if __name__ == '__main__':
    unittest.main()
