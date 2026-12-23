"""FREV-01 part 4 (owner decision K2): the official score of a CVE may raise a finding's priority and SLA.

* `effective_severity`: higher authoritative primary -> that severity and its source; lower, equal, scanner-only,
  advisory-only and a non-primary CNA entry -> the scanner's; a CNA entry NVD lists as Primary counts.
* the priority engine's severity factor, and only that factor, takes the official score;
* `recompute_finding_priority` reads the SLA policy for the higher severity, tightens only, says so on the timeline,
  and the finding's `severity` field stays the scanner's;
* a batch loads the authoritative scores in ONE statement;
* `sla_divergence_preview` counts what would change and writes nothing;
* the finding page shows the warning, with the source.
"""
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from tests import sql_counter
from app import create_app
from models import db, User, SLAProjectConfig
from models.native import (
    NativeCveSourceRecord, NativeEnvironment, NativeFinding, NativePrioritizationEngine, NativeProduct,
    NativeProject, NativeScanTool, NativeTest,
)

VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'


def _entry(score, provider='nvd', nvd_type='Primary', version='3.1', vector=VECTOR, severity=''):
    entry = {'version': version, 'score': score, 'severity': severity, 'vector': vector, 'provider': provider}
    if nvd_type:
        entry['nvd_type'] = nvd_type
    return entry


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.admin = User(id="admin-frev4", name="Admin", email="admin@frev4.test")
        self.admin.role = "admin"
        self.admin.locale = "en"
        db.session.add(self.admin)
        portfolio = NativeProduct(name="Frev Portfolio")
        db.session.add(portfolio)
        db.session.flush()
        self.project = NativeProject(name="frev-api", prod_type_id=portfolio.id)
        db.session.add(self.project)
        db.session.flush()
        env = NativeEnvironment(product_id=self.project.id, name="Tag Release")
        db.session.add(env)
        db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool)
        db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="Trivy Scan",
                                   scan_date=date.today())
        db.session.add(self.test_obj)
        self.engine = (db.session.query(NativePrioritizationEngine).filter_by(is_default=True).first()
                       or NativePrioritizationEngine(name="frev-default", is_default=True))
        db.session.add(self.engine)
        for severity, days in (('Critical', 7), ('High', 14), ('Medium', 30), ('Low', 90)):
            db.session.add(SLAProjectConfig(product_id=self.project.id, severity=severity, days=days, enabled=True))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _record(self, cve, source, *cvss):
        db.session.add(NativeCveSourceRecord(cve=cve, source=source, cvss=list(cvss)))
        db.session.commit()

    def _finding(self, cve='CVE-2026-4000', severity='Medium', age=10, deadline_days=30, **overrides):
        started = date.today() - timedelta(days=age)
        fields = dict(test_id=self.test_obj.id, title=f"{cve} in lib", severity=severity, date=started,
                      active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                      component_name="lib", component_version="1.0", cve=cve, tags=["prod"],
                      sla_expiration_date=started + timedelta(days=deadline_days))
        fields.update(overrides)
        finding = NativeFinding(**fields)
        db.session.add(finding)
        db.session.commit()
        return finding

    def _authority(self, finding):
        from services.effective_severity import authority_for_finding
        return authority_for_finding(db.session, finding)

    def _breakdown(self, finding, authority=None):
        from services.priority_service import compute_priority_breakdown
        return compute_priority_breakdown(finding, self.project, self.engine, authority=authority)


class EffectiveSeverityTestCase(_Base):

    def test_a_higher_nvd_score_raises_the_effective_severity_and_names_the_source(self):
        from services.effective_severity import effective_severity
        self._record('CVE-2026-4000', 'nvd', _entry(9.8))
        finding = self._finding()
        self.assertEqual(effective_severity(finding, authority=self._authority(finding)), ('Critical', 'NVD'))
        self.assertEqual(finding.severity, 'Medium')

    def test_a_record_argument_is_read_through_the_same_rule(self):
        from services.cve_record_service import load_record
        from services.effective_severity import effective_severity
        self._record('CVE-2026-4000', 'nvd', _entry(9.8))
        finding = self._finding()
        self.assertEqual(effective_severity(finding, record=load_record(db.session, 'CVE-2026-4000')),
                         ('Critical', 'NVD'))

    def test_a_lower_or_equal_official_score_changes_nothing(self):
        from services.effective_severity import effective_severity
        self._record('CVE-2026-4001', 'nvd', _entry(5.0))
        self._record('CVE-2026-4002', 'nvd', _entry(6.5))
        lower = self._finding(cve='CVE-2026-4001', severity='Critical')
        equal = self._finding(cve='CVE-2026-4002', severity='Medium')
        for finding in (lower, equal):
            self.assertEqual(effective_severity(finding, authority=self._authority(finding)),
                             (finding.severity, 'scanner'))

    def test_a_scanner_only_record_changes_nothing(self):
        from services.effective_severity import effective_severity
        # Trivy relays a 9.8 and names NVD as the provider; NVD's own row has nothing: not authoritative.
        self._record('CVE-2026-4000', 'trivy', _entry(9.8, nvd_type=None))
        self._record('CVE-2026-4003', 'dependency_check', _entry(9.8, provider='ossindex', nvd_type=None))
        for cve in ('CVE-2026-4000', 'CVE-2026-4003'):
            finding = self._finding(cve=cve)
            self.assertIsNone(self._authority(finding))
            self.assertEqual(effective_severity(finding, authority=self._authority(finding)), ('Medium', 'scanner'))

    def test_an_advisory_only_record_changes_nothing(self):
        self._record('CVE-2026-4000', 'advisory:GHSA-aaaa-bbbb-cccc', _entry(9.8, provider='github', nvd_type=None))
        self.assertIsNone(self._authority(self._finding()))

    def test_a_cna_score_nvd_lists_as_primary_counts(self):
        from services.effective_severity import effective_severity
        self._record('CVE-2026-4000', 'nvd', _entry(8.1, provider='Red Hat', nvd_type='Primary'))
        finding = self._finding()
        self.assertEqual(effective_severity(finding, authority=self._authority(finding)),
                         ('High', 'NVD, Red Hat'))

    def test_a_cna_score_nvd_lists_as_secondary_does_not(self):
        self._record('CVE-2026-4000', 'nvd', _entry(9.0, provider='Red Hat', nvd_type='Secondary'))
        self.assertIsNone(self._authority(self._finding()))

    def test_a_finding_without_a_cve_or_severity_is_left_alone(self):
        from services.effective_severity import effective_severity
        self.assertEqual(effective_severity({'severity': None}), (None, 'scanner'))
        finding = self._finding(cve=None, resolved_cve=None)
        self.assertIsNone(self._authority(finding))

    def test_a_batch_reads_every_cve_in_one_statement(self):
        from services.priority_service import bulk_lookup_vuln_intel
        for i in range(5):
            self._record(f'CVE-2026-41{i:02d}', 'nvd', _entry(9.8))
        with sql_counter.statements(db.engine) as seen:
            found = bulk_lookup_vuln_intel([f'CVE-2026-41{i:02d}' for i in range(5)])
        self.assertEqual(len(found.authority), 5)
        self.assertEqual(len([s for s in seen if 'n_cve_source_record' in s]), 1, list(seen))
        self.assertIsNone(bulk_lookup_vuln_intel(['CVE-2026-4100'], with_authority=False).authority)


class PriorityFactorTestCase(_Base):

    def test_only_the_severity_factor_changes_and_it_takes_the_official_score(self):
        self._record('CVE-2026-4000', 'nvd', _entry(9.8))
        finding = self._finding()
        base_total, base = self._breakdown(finding)
        total, raised = self._breakdown(finding, self._authority(finding))
        self.assertGreater(total, base_total)
        by_key = {c['key']: c for c in raised}
        self.assertEqual(by_key['severity']['raw_score'], 98)
        self.assertEqual(by_key['severity']['detail'], 'CVSS 9.8 (NVD)')
        self.assertIn('Critical', by_key['severity']['label'])
        for old in base:
            if old['key'] != 'severity':
                self.assertEqual(by_key[old['key']], old)
        self.assertEqual(finding.severity, 'Medium')

    def test_a_lower_official_score_gives_the_same_breakdown(self):
        self._record('CVE-2026-4000', 'nvd', _entry(3.1))
        finding = self._finding(severity='High')
        self.assertEqual(self._breakdown(finding, self._authority(finding)), self._breakdown(finding))

    def test_the_scanners_own_higher_cvss_is_not_lowered(self):
        self._record('CVE-2026-4000', 'nvd', _entry(7.2))
        finding = self._finding(severity='Medium', cvssv3_score=8.0)
        _total, components = self._breakdown(finding, self._authority(finding))
        self.assertEqual({c['key']: c for c in components}['severity']['raw_score'], 80)


class SlaRecomputeTestCase(_Base):

    def _recompute(self, finding, **kw):
        from services.priority_service import recompute_finding_priority
        self.assertTrue(recompute_finding_priority(finding, self.project, db.session, **kw))
        db.session.commit()

    def test_the_sla_uses_the_higher_severity_and_the_timeline_says_so(self):
        from models.native import NativeNote
        self._record('CVE-2026-4000', 'nvd', _entry(9.8))
        finding = self._finding(age=10, deadline_days=30)
        self._recompute(finding)
        self.assertEqual(finding.sla_expiration_date, finding.date + timedelta(days=7))
        self.assertEqual(finding.severity, 'Medium')
        notes = db.session.query(NativeNote).filter_by(finding_id=finding.id).all()
        self.assertEqual(len(notes), 1)
        self.assertIn('official score (NVD, 9.8 Critical) is higher than the scanner\'s Medium', notes[0].entry)
        self.assertIn('Critical applies', notes[0].entry)
        # idempotent: nothing moves, no second note
        self._recompute(finding)
        self.assertEqual(db.session.query(NativeNote).filter_by(finding_id=finding.id).count(), 1)

    def test_a_lower_official_score_moves_nothing(self):
        from models.native import NativeNote
        self._record('CVE-2026-4000', 'nvd', _entry(2.0))
        finding = self._finding(severity='Medium', age=10, deadline_days=30)
        self._recompute(finding)
        self.assertEqual(finding.sla_expiration_date, finding.date + timedelta(days=30))
        self.assertEqual(db.session.query(NativeNote).filter_by(finding_id=finding.id).count(), 0)

    def test_a_scanner_only_record_moves_nothing(self):
        self._record('CVE-2026-4000', 'trivy', _entry(9.8, nvd_type=None))
        finding = self._finding(age=10, deadline_days=30)
        self._recompute(finding)
        self.assertEqual(finding.sla_expiration_date, finding.date + timedelta(days=30))

    def test_the_product_recompute_loads_the_scores_once_per_batch(self):
        from services.priority_service import recompute_findings_for_product
        for i in range(4):
            self._record(f'CVE-2026-42{i:02d}', 'nvd', _entry(9.8))
            self._finding(cve=f'CVE-2026-42{i:02d}')
        with sql_counter.statements(db.engine) as seen:
            self.assertEqual(recompute_findings_for_product(self.project.id, session=db.session), 4)
        self.assertEqual(len([s for s in seen if 'FROM n_cve_source_record' in s]), 1, list(seen))
        for finding in db.session.query(NativeFinding).all():
            self.assertEqual(finding.sla_expiration_date, finding.date + timedelta(days=7))

    def test_deadline_for_finding_reads_the_policy_for_the_higher_severity(self):
        from services.sla_service import SLAService
        self._record('CVE-2026-4000', 'nvd', _entry(9.8))
        finding = self._finding(age=3)
        finding.risk_level = None
        self.assertEqual(SLAService.deadline_for_finding(finding, self.project.id),
                         finding.date + timedelta(days=7))


class PreviewTestCase(_Base):

    def test_the_preview_counts_what_would_change_and_writes_nothing(self):
        from services.effective_severity import sla_divergence_preview
        for cve in ('CVE-2026-4300', 'CVE-2026-4301'):
            self._record(cve, 'nvd', _entry(9.8))
        self._record('CVE-2026-4302', 'nvd', _entry(5.0))
        soon = self._finding(cve='CVE-2026-4300', age=2, deadline_days=30)        # new deadline in 5 days
        overdue = self._finding(cve='CVE-2026-4301', age=20, deadline_days=30)    # new deadline 13 days ago
        self._finding(cve='CVE-2026-4302', age=2, deadline_days=30)               # lower: not diverging
        self._finding(cve='CVE-2026-4303', age=2, deadline_days=30)               # no record
        self._finding(cve='CVE-2026-4300', age=2, deadline_days=30, active=False)  # closed: not examined
        db.session.commit()
        before = {f.id: (f.priority, f.sla_expiration_date, f.severity) for f in db.session.query(NativeFinding)}
        with sql_counter.statements(db.engine) as seen:
            result = sla_divergence_preview(db.session)
        self.assertTrue(all(s.lstrip().lower().startswith(('select', 'with')) for s in seen), list(seen))
        self.assertFalse(db.session.new or db.session.dirty)
        db.session.expire_all()
        self.assertEqual({f.id: (f.priority, f.sla_expiration_date, f.severity)
                          for f in db.session.query(NativeFinding)}, before)
        self.assertEqual(result['open_with_cve'], 4)
        self.assertEqual(result['diverging'], 2)
        self.assertEqual(result['by_severity'], {'Medium->Critical': 2})
        self.assertEqual(result['priority_changes'], 2)
        self.assertEqual(result['sla_changes'], 2)
        self.assertEqual(result['newly_overdue'], 1)
        self.assertEqual([s['id'] for s in result['samples']], [overdue.id])
        self.assertNotIn(soon.id, [s['id'] for s in result['samples']])
        self.assertEqual(result['samples'][0]['new_deadline'], (overdue.date + timedelta(days=7)).isoformat())

    def test_the_preview_agrees_with_what_the_recompute_then_does(self):
        from services.effective_severity import sla_divergence_preview
        from services.priority_service import recompute_findings_for_product
        self._record('CVE-2026-4300', 'nvd', _entry(9.8))
        finding = self._finding(cve='CVE-2026-4300', age=20, deadline_days=30)
        self.assertEqual(sla_divergence_preview(db.session)['newly_overdue'], 1)
        recompute_findings_for_product(self.project.id, session=db.session)
        stored = db.session.get(NativeFinding, finding.id)   # the product recompute detaches what it processed
        self.assertLess(stored.sla_expiration_date, date.today())
        self.assertEqual(sla_divergence_preview(db.session)['sla_changes'], 0)


class FindingPageTestCase(_Base):

    def _page(self, finding):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True
        resp = self.client.get(f"/finding/{finding.id}")
        self.assertEqual(resp.status_code, 200)
        return resp.get_data(as_text=True)

    def test_the_page_warns_when_the_official_score_is_higher(self):
        self._record('CVE-2026-4000', 'nvd', _entry(9.8))
        html = self._page(self._finding())
        self.assertIn('data-status-band="score-divergence"', html)
        self.assertIn('The official score (NVD, 9.8 Critical) is higher than the scanner', html)
        self.assertIn('s Medium.', html)
        self.assertIn('Priority and SLA use the higher severity (Critical)', html)

    def test_the_page_names_a_cna_source(self):
        self._record('CVE-2026-4000', 'nvd', _entry(8.1, provider='Red Hat'))
        html = self._page(self._finding())
        self.assertIn('The official score (NVD, Red Hat, 8.1 High)', html)

    def test_the_page_is_silent_when_nothing_is_higher(self):
        self._record('CVE-2026-4001', 'nvd', _entry(4.0))
        self._record('CVE-2026-4002', 'trivy', _entry(9.8, nvd_type=None))
        for cve in ('CVE-2026-4001', 'CVE-2026-4002', 'CVE-2026-4999'):
            self.assertNotIn('score-divergence', self._page(self._finding(cve=cve)))


if __name__ == '__main__':
    unittest.main()
