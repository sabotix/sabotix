"""Shared fixtures for the INTG-12 part A tests: INTG-05's binding case (a migrated schema, an admin, a Project with an
environment and a test, a saved GitLab connection, people with each access level) plus helpers to make findings with
the attributes a rule reads, rules straight in the table, a run of the engine and a run of the delivery queue.
Nothing leaves the process: the tracker is a recording fake behind the delivery's `get_tracker`."""
from datetime import datetime, timedelta, timezone

from tests.intg05_support import BindingCase, PROJECT
from tests.test_intg_02_outbox_delivery import FakeClock, RecordingTracker


class LabelRecordingTracker(RecordingTracker):
    """The INTG-02 fake, plus the labels each creation was sent with."""

    def __init__(self, **results):
        super().__init__(**results)
        self.labels = []

    def create_issue(self, project_ref, title, description, labels=None, assignee_email=None, start_date=None,
                     due_date=None):
        self.labels.append(list(labels or []))
        return super().create_issue(project_ref, title, description, labels=labels, assignee_email=assignee_email,
                                    start_date=start_date, due_date=due_date)


def naive_utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class RuleCase(BindingCase):
    """A bound Project (the binding is enabled, on the GitLab connection), the installation switch on, the findings
    service fake that reads the rows. Rules start `live` here (a test about dry run says so)."""

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()
        self.settings.set('ISSUE_RULES_ENABLED', 'true')
        self.bind()
        self.tracker = LabelRecordingTracker()

    # -- findings --------------------------------------------------------------------------------------------------

    def make_finding(self, title='SQLi in login', *, severity='High', risk_level='needs_action', age_days=3,
                     priority=500, component=None, version=None, cwe=None, cve=None, test_id=None, derived_kind=None,
                     **flags):
        """A finding `age_days` old in the Project's test. `flags` are the closing columns (false_p, out_of_scope,
        duplicate, risk_accepted, active, mitigated)."""
        from models.native import NativeFinding
        self.ensure_project()
        values = dict(test_id=test_id or self._test_id, title=title, severity=severity, date=naive_utc_now().date(),
                      active=True, verified=False, risk_level=risk_level, priority=priority,
                      component_name=component, component_version=version, cwe=cwe, cve=cve,
                      created=naive_utc_now() - timedelta(days=age_days), derived_kind=derived_kind)
        closing = any(flags.get(flag) for flag in ('false_p', 'out_of_scope', 'duplicate', 'risk_accepted',
                                                     'mitigated'))
        values.update(flags)
        if values.get('mitigated') is True:
            values['mitigated'] = naive_utc_now()
        if closing and 'active' not in flags:
            values['active'] = False
        row = NativeFinding(**values)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def classify(self, finding_id, source_type):
        from models.dashboard import FindingClassification
        self.db.session.add(FindingClassification(finding_id=finding_id, source_type=source_type))
        self.db.session.commit()

    def sca_finding(self, component='log4j-core', version='2.14.1', *, cve=None, source_type='package', **kwargs):
        """A package finding (classified as `source_type`) of `component` `version` (part C's groups)."""
        fid = self.make_finding(kwargs.pop('title', f'{component} {cve or ""}'), component=component, version=version,
                                cve=cve, **kwargs)
        self.classify(fid, source_type)
        return fid

    def other_environment(self, name='prod'):
        """A second environment of the Project, with a test of the Project's scanner: the test's id."""
        from datetime import date
        from models.native import NativeEnvironment, NativeTest
        self.ensure_project()
        env = NativeEnvironment(name=name, product_id=self.project_id)
        self.db.session.add(env)
        self.db.session.flush()
        tool_id = self.db.session.get(NativeTest, self._test_id).scan_tool_id
        test = NativeTest(environment_id=env.id, scan_tool_id=tool_id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.commit()
        return test.id

    def groups(self):
        from models.native import NativeIssueGroup
        self.db.session.expire_all()
        return self.db.session.query(NativeIssueGroup).order_by(NativeIssueGroup.id).all()

    def members(self, group_id):
        from models.native import NativeIssueGroupMember
        self.db.session.expire_all()
        return sorted(row.finding_id for row in self.db.session.query(NativeIssueGroupMember)
                      .filter_by(group_id=group_id))

    def group_creations(self):
        from services.issue_delivery_service import DESTINATION, EVENT_GROUP_CREATE
        return self.rows(destination=DESTINATION, event_type=EVENT_GROUP_CREATE)

    def comment_rows(self):
        from services.issue_delivery_service import DESTINATION, EVENT_COMMENT
        return self.rows(destination=DESTINATION, event_type=EVENT_COMMENT)

    def other_test(self, scanner_name='other scanner'):
        """A second test (another scanner) in the same environment: its id."""
        from models.native import NativeScanTool, NativeTest
        from datetime import date
        tool = NativeScanTool(name=scanner_name)
        self.db.session.add(tool)
        self.db.session.flush()
        test = NativeTest(environment_id=self.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.commit()
        return test.id

    def intel(self, cve, *, kev=False, epss=None):
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve=cve, kev_listed=kev, epss_score=epss))
        self.db.session.commit()

    # -- rules -----------------------------------------------------------------------------------------------------

    def make_rule(self, **overrides):
        from models.native import NativeIssueRule
        values = dict(name='Rule', scope_type='project', scope_id=self.project_id, mode='live', min_age_days=1,
                      daily_cap=20, grouping='none', enabled=True)
        values.update(overrides)
        rule = NativeIssueRule(**values)
        self.db.session.add(rule)
        self.db.session.commit()
        return rule.id

    def rule(self, rule_id):
        from models.native import NativeIssueRule
        self.db.session.expire_all()
        return self.db.session.get(NativeIssueRule, rule_id)

    def decisions(self, rule_id=None):
        """[(finding id, outcome, reason)] in finding order."""
        from models.native import NativeIssueRuleDecision as D
        self.db.session.expire_all()
        query = self.db.session.query(D.finding_id, D.outcome, D.reason)
        if rule_id is not None:
            query = query.filter(D.rule_id == rule_id)
        return [tuple(row) for row in query.order_by(D.finding_id, D.rule_id).all()]

    def decided_findings(self, rule_id):
        return [row[0] for row in self.decisions(rule_id)]

    # -- running ---------------------------------------------------------------------------------------------------

    def run_rules(self, **kwargs):
        from services import issue_rule_service
        return issue_rule_service.run_issue_rules(self.app, **kwargs)

    def creations(self):
        """The `issue_create` obligations in the outbox, oldest first."""
        from services.issue_delivery_service import DESTINATION, EVENT_CREATE
        return self.rows(destination=DESTINATION, event_type=EVENT_CREATE)

    def staged_findings(self):
        return sorted(row.aggregate_id for row in self.creations())

    def deliver(self):
        from services.issue_delivery_service import Pacer, deliver_issue_obligations
        clock = FakeClock()
        pacer = Pacer(clock=clock, sleep=clock.sleep)
        tracker = self.tracker
        return deliver_issue_obligations(
            self.app, pacer=pacer, clock=clock, owner='intg12', recover=False,
            get_tracker=lambda tracker_type, connection_id=None: tracker)

    def user(self, level):
        return self.people[level]
