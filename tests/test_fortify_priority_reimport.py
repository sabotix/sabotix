"""Fortify severity, part 3: a re-import moves an existing finding to the Fortify Priority Order, with one note.

Plan: internal plan (K1 = (c)+(d), K2: the next FPR import updates old rows, K3: the
deadline keeps its basis at the finding's SLA start date). The real import path against PostgreSQL.
"""
import io
import os
import unittest
from datetime import date, timedelta
from unittest.mock import patch

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

IID_ACCESS = '0000000000000000000000000000A001'      # Access Control: Database, InstanceSeverity 4.0, Fortify High
IID_FALLBACK = '0123456789ABCDEF0123456789ABC002'    # a rule without metadata: InstanceSeverity thresholds
ACCESS_CLASS = 'C0FFEE00-0000-0000-0000-00000000A001'
BARE_CLASS = 'C0FFEE00-0000-0000-0000-00000000A002'


def _fvdl(*, access=True, fallback=False, accuracy='1.0'):
    issues, rules = [], []
    if access:
        issues.append((IID_ACCESS, ACCESS_CLASS, 'Access Control', 'Database', 10))
        rules.append(f'<Rule id="{ACCESS_CLASS}"><MetaInfo><Group name="Impact">4.0</Group>'
                     f'<Group name="Probability">3.0</Group><Group name="Accuracy">{accuracy}</Group>'
                     '</MetaInfo></Rule>')
    if fallback:
        issues.append((IID_FALLBACK, BARE_CLASS, 'Password Management', 'Hardcoded Password', 20))
    body = ''.join(
        f'<Vulnerability><ClassInfo><ClassID>{class_id}</ClassID><Type>{kind}</Type><Subtype>{sub}</Subtype>'
        f'<DefaultSeverity>4.0</DefaultSeverity></ClassInfo><InstanceInfo><InstanceID>{iid}</InstanceID>'
        '<InstanceSeverity>4.0</InstanceSeverity><Confidence>5.0</Confidence></InstanceInfo>'
        '<AnalysisInfo><Unified><Trace><Primary><Entry><Node isDefault="true">'
        f'<SourceLocation path="src/main/java/demo/Dao.java" line="{line}"/>'
        '</Node></Entry></Primary></Trace></Unified></AnalysisInfo></Vulnerability>'
        for iid, class_id, kind, sub, line in issues)
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            '<FVDL xmlns="xmlns://www.fortifysoftware.com/schema/fvdl" version="1.26">'
            '<Build><BuildID>fortify-priority</BuildID></Build>'
            f'<Vulnerabilities>{body}</Vulnerabilities>'
            f'<EngineData><RuleInfo>{"".join(rules)}</RuleInfo></EngineData></FVDL>').encode()


@patch("services.notification_service.NotificationService.schedule_scan_notification")
@patch("services.ai_review_service.trigger_batch_ai_review")
class FortifyPriorityReimportTestCase(unittest.TestCase):

    #: Distinct per severity, so a deadline shows which policy produced it.
    SLA_DAYS = {'Critical': 3, 'High': 7, 'Medium': 15, 'Low': 30, 'Info': 90}

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        from models.native import NativeProject, SLAProjectConfig, SLARiskConfig
        self.db = db
        self.addCleanup(db.session.remove)
        self.project = NativeProject(name='fortify-priority', dedup_enabled=True)
        db.session.add(self.project)
        db.session.flush()
        for severity, days in self.SLA_DAYS.items():
            db.session.add(SLAProjectConfig(product_id=self.project.id, severity=severity, days=days, enabled=True))
        db.session.commit()
        # The deadlines below are severity days alone; a risk-level policy would shorten them.
        self.assertEqual(db.session.query(SLARiskConfig).count(), 0)
        self.build = 0

    def run_import(self, payload):
        from services.import_service import ImportService
        self.build += 1
        common = dict(product_name='fortify-priority', project_name='api', environment_name='main',
                      scan_type='Fortify Scan', service='api', branch_tag='main', test_title='Fortify SAST',
                      build_id=str(self.build))
        service = ImportService(self.db.session)
        if self.build > 1:
            service.reimport_scan(file_obj=io.BytesIO(payload), filename='scan.fvdl', close_old_findings=True,
                                  **common)
        else:
            service.import_scan(file_obj=io.BytesIO(payload), filename='scan.fvdl', **common)
        self.db.session.commit()
        self.db.session.expire_all()

    def finding(self, uid):
        from models.native import NativeFinding
        return self.db.session.query(NativeFinding).filter_by(unique_id_from_tool=uid).one()

    def severity_notes(self, finding_id):
        from models.native import NativeNote
        return [n.entry for n in self.db.session.query(NativeNote)
                .filter(NativeNote.finding_id == finding_id, NativeNote.entry.like('Severity %'))
                .order_by(NativeNote.id)]

    def as_before_the_change(self, finding, severity='Critical'):
        """The row an import before the Fortify severity change left: InstanceSeverity's rating, no evidence, a
        deadline from its own SLA start, which is not its first-seen date."""
        finding.severity = severity
        finding.scanner_evidence = None
        finding.date = date.today() - timedelta(days=30)
        finding.sla_start_date = date.today() - timedelta(days=10)
        finding.sla_expiration_date = finding.sla_start_date + timedelta(days=self.SLA_DAYS[severity])
        self.db.session.commit()

    def test_a_new_finding_takes_the_priority_and_its_evidence(self, *_):
        self.run_import(_fvdl(fallback=True))
        access = self.finding(IID_ACCESS)
        self.assertEqual(access.severity, 'High')               # InstanceSeverity 4.0 alone would say Critical
        self.assertEqual(access.sla_expiration_date, date.today() + timedelta(days=self.SLA_DAYS['High']))
        self.assertEqual(access.scanner_evidence['fortify']['source'], 'priority_order')
        self.assertEqual(access.scanner_evidence['fortify']['likelihood'], 0.6)
        self.assertEqual(self.severity_notes(access.id), [])
        bare = self.finding(IID_FALLBACK)
        self.assertEqual(bare.severity, 'Critical')
        self.assertEqual(bare.scanner_evidence['fortify']['source'], 'instance_severity_fallback')

    def test_an_old_row_moves_to_the_priority_with_one_note_and_keeps_its_sla_start(self, *_):
        self.run_import(_fvdl())
        finding = self.finding(IID_ACCESS)
        self.as_before_the_change(finding)
        start = finding.sla_start_date

        self.run_import(_fvdl())
        finding = self.finding(IID_ACCESS)
        expected = start + timedelta(days=self.SLA_DAYS['High'])
        self.assertEqual(finding.severity, 'High')
        self.assertEqual(finding.sla_expiration_date, expected)            # K3: not today + 7
        self.assertNotEqual(expected, date.today() + timedelta(days=self.SLA_DAYS['High']))
        self.assertEqual(finding.scanner_evidence['fortify']['priority'], 'High')
        note, = self.severity_notes(finding.id)
        self.assertEqual(note, (
            "Severity updated from Critical to High during reimport. A Fortify finding's severity is now Fortify "
            "Priority Order (impact × likelihood), as Fortify itself shows it; earlier imports rated this finding "
            "Critical by InstanceSeverity 4.0. SLA deadline recomputed for High from the finding's SLA start date: "
            f"{expected.isoformat()} (was {(start + timedelta(days=self.SLA_DAYS['Critical'])).isoformat()})."))

        # Once: the next import finds it at its priority already.
        self.run_import(_fvdl())
        self.assertEqual(len(self.severity_notes(finding.id)), 1)

    def test_a_rescore_by_fortify_is_not_a_change_of_definition(self, *_):
        # A finding already on the priority (High); Fortify's rule pack raises Accuracy to 5.0: likelihood 3.0,
        # Critical. That is Fortify's change, said the usual way.
        self.run_import(_fvdl())
        finding = self.finding(IID_ACCESS)
        finding.sla_start_date = date.today() - timedelta(days=10)
        self.db.session.commit()
        start = finding.sla_start_date

        self.run_import(_fvdl(accuracy='5.0'))
        finding = self.finding(IID_ACCESS)
        self.assertEqual(finding.severity, 'Critical')
        note, = self.severity_notes(finding.id)
        self.assertNotIn('Fortify Priority Order', note)
        expected = start + timedelta(days=self.SLA_DAYS['Critical'])
        self.assertEqual(finding.sla_expiration_date, expected)
        self.assertIn(f'SLA deadline recomputed for Critical: {expected.isoformat()}', note)

    def test_a_row_without_rule_metadata_keeps_its_severity(self, *_):
        self.run_import(_fvdl(fallback=True))
        bare = self.finding(IID_FALLBACK)
        self.as_before_the_change(bare)
        self.run_import(_fvdl(fallback=True))
        bare = self.finding(IID_FALLBACK)
        self.assertEqual(bare.severity, 'Critical')
        self.assertEqual(self.severity_notes(bare.id), [])
        self.assertEqual(bare.scanner_evidence['fortify']['missing'], ['impact', 'accuracy', 'probability'])


class SourceChangeRuleTestCase(unittest.TestCase):
    """`_fortify_source_change` without a database: which rows count as a change of definition."""

    def row(self, severity, rating, source='priority_order', value=4.0):
        from services.parsers.base import ParsedFinding
        return ParsedFinding(title='t', severity=severity, description='', scanner_evidence={'fortify': {
            'source': source, 'instance_severity_rating': rating, 'instance_severity': value}})

    def test_the_rule(self):
        from types import SimpleNamespace
        from services.import_service import _fortify_source_change
        stored = SimpleNamespace(severity='Critical')
        self.assertEqual(_fortify_source_change(stored, self.row('High', 'Critical')), ('Critical', 4.0))
        self.assertIsNone(_fortify_source_change(stored, self.row('Critical', 'Critical')))   # no change
        self.assertIsNone(_fortify_source_change(stored, self.row('Low', 'Medium')))          # not its old rating
        self.assertIsNone(_fortify_source_change(
            stored, self.row('High', 'Critical', source='instance_severity_fallback')))
        from services.parsers.base import ParsedFinding
        self.assertIsNone(_fortify_source_change(stored, ParsedFinding(title='t', severity='High', description='')))
        self.assertIsNone(_fortify_source_change(
            stored, ParsedFinding(title='t', severity='High', description='', scanner_evidence={'v': 1})))

    def test_the_note_without_a_number(self):
        from services.import_service import _severity_note
        note = _severity_note('Info', 'Low', reason='fortify_priority', misread=None, source_change=('Info', None),
                              old_deadline=None, new_deadline=None, deadline_applies=False)
        self.assertEqual(note, "Severity updated from Info to Low during reimport. A Fortify finding's severity is "
                               "now Fortify Priority Order (impact × likelihood), as Fortify itself shows it; earlier "
                               "imports rated this finding Info by InstanceSeverity.")


if __name__ == '__main__':
    unittest.main()
