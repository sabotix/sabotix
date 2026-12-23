"""INV-02 Part 2 (service level): the decision -> CycloneDX `analysis` table of the plan's section 3
(`cyclonedx_export_service.STATE_OF`, `decision_of`, `vex_entries`).

Plan: internal plan INV-02. Each row of the table is one finding here. Held:

- every STATE_OF row is produced by some finding, with its state, response and detail;
- an AI verdict (or any source that is not a person) never makes an open finding `exploitable`;
- a duplicate is not in the document, an inactive unmitigated finding carries no `analysis`;
- a package the inventory does not list has no `affects` and says so; a risk acceptance's proof and recommendation, and
  any `justification`, never appear.
"""
import os
import sys
from datetime import date, datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inv_02_support import Inv02Base

INVENTORY = [('maven', 'org.apache.logging.log4j', 'log4j-core', '2.14.1'), ('npm', '', 'left-pad', '1.0.0')]
LOG4J = 'org.apache.logging.log4j:log4j-core'


class VexMappingTest(Inv02Base):

    def setUp(self):
        super().setUp()
        self.scan(INVENTORY, env=self.env1)
        self.ada = self.person()

    def _finding(self, cve, name='left-pad', version='1.0.0', **flags):
        return self.scanner_finding(cve, name, version, **flags)

    def _analysis(self, finding):
        return self.entries()[finding.id].get('analysis')

    def test_open_findings(self):
        plain = self._finding('CVE-2024-0001')
        human = self._finding('CVE-2024-0002', verified=True, verified_source='human',
                              verified_at=datetime(2026, 10, 2, 9, 0))
        self.assertEqual(self._analysis(plain), {'state': 'in_triage'})
        self.assertEqual(self._analysis(human), {'state': 'exploitable', 'detail': 'Verified by a person on 2026-10-02'})

    def test_only_a_person_makes_an_open_finding_exploitable(self):
        sources = ('ci', 'import', 'scanner', 'legacy', 'ai', 'ai_review', 'model', None)
        findings = [self._finding(f'CVE-2024-1{n:03d}', verified=True, verified_source=source)
                    for n, source in enumerate(sources)]
        findings.append(self._finding('CVE-2024-1999', verified=False, verified_source='human'))
        entries = self.entries()
        for finding in findings:
            self.assertEqual(entries[finding.id]['analysis'], {'state': 'in_triage'}, finding.verified_source)

    def test_resolved(self):
        mitigated = self._finding('CVE-2024-0003', active=False, mitigated=datetime(2026, 10, 5, 8, 0))
        self.assertEqual(self._analysis(mitigated), {'state': 'resolved', 'detail': 'Not reported since 2026-10-05'})

    def test_false_positive(self):
        finding = self._finding('CVE-2024-0004')
        self.false_positive(finding)
        self.assertEqual(self._analysis(finding), {
            'state': 'false_positive', 'detail': 'lookups are not compiled (review by 2027-01-15)'})
        retired = self._finding('CVE-2024-0005')
        self.false_positive(retired, retired=True)
        self.assertEqual(self._analysis(retired), {'state': 'false_positive'})
        bare = self._finding('CVE-2024-0006', false_p=True)
        self.assertEqual(self._analysis(bare), {'state': 'false_positive'})

    def test_risk_acceptance_by_a_person(self):
        finding = self._finding('CVE-2021-44228', LOG4J, '2.14.1')
        self.accept(finding, owner=self.ada)
        analysis = self._analysis(finding)
        self.assertEqual(analysis, {
            'state': 'exploitable', 'response': ['will_not_fix'],
            'detail': 'Risk accepted by Ada Lovelace on 2026-09-01 until 2027-03-31'})

    def test_automatic_acceptances(self):
        no_fix = self._finding('CVE-2024-0007')
        self.accept(no_fix, origin='no_fix', name='No fix available (auto)')
        rule = self._finding('CVE-2024-0008')
        self.accept(rule, origin='auto_rule', name='Dev dependency rule', expires=None)
        legacy = self._finding('CVE-2024-0009')
        self.accept(legacy, origin=None, owner=self.ada)
        self.assertEqual(self._analysis(no_fix), {
            'state': 'exploitable', 'response': ['can_not_fix'],
            'detail': 'Accepted by rule No fix available (auto): upstream has no fix until 2027-03-31'})
        self.assertEqual(self._analysis(rule), {
            'state': 'exploitable', 'response': ['will_not_fix'],
            'detail': 'Accepted by rule Dev dependency rule: automatic rule'})
        self.assertEqual(self._analysis(legacy)['response'], ['will_not_fix'], 'an unknown origin reads as a person')

    def test_a_risk_acceptance_flag_with_no_record(self):
        finding = self._finding('CVE-2024-0010', risk_accepted=True)
        self.assertEqual(self._analysis(finding), {'state': 'exploitable', 'response': ['will_not_fix'],
                                                   'detail': 'Risk accepted'})

    def test_the_approved_unexpired_acceptance_explains_the_flag(self):
        finding = self._finding('CVE-2024-0011')
        self.accept(finding, origin='human', status='rejected', owner=self.ada, name='old')
        self.accept(finding, origin='no_fix', status='approved', name='rule', expires=date(2099, 1, 1))
        self.assertEqual(self._analysis(finding)['response'], ['can_not_fix'])

    def test_out_of_scope(self):
        finding = self._finding('CVE-2024-0012', out_of_scope=True)
        self.assertEqual(self._analysis(finding), {'state': 'not_affected', 'detail': 'Marked out of scope'})

    def test_duplicates_are_left_out_and_inactive_ones_say_nothing(self):
        duplicate = self._finding('CVE-2024-0013', duplicate=True)
        silent = self._finding('CVE-2024-0014', active=False)
        entries = self.entries()
        self.assertNotIn(duplicate.id, entries)
        self.assertIn(silent.id, entries)
        self.assertNotIn('analysis', entries[silent.id])

    def test_every_row_of_the_table_is_produced(self):
        from services.cyclonedx_export_service import STATE_OF, decision_of
        rows = {
            'open_unverified': self._finding('CVE-2024-2001'),
            'open_verified_human': self._finding('CVE-2024-2002', verified=True, verified_source='human'),
            'resolved': self._finding('CVE-2024-2003', active=False, mitigated=datetime(2026, 10, 5)),
            'false_positive': self._finding('CVE-2024-2004', false_p=True),
            'risk_accepted_human': self._finding('CVE-2024-2005'),
            'risk_accepted_no_fix': self._finding('CVE-2024-2006'),
            'risk_accepted_rule': self._finding('CVE-2024-2007'),
            'out_of_scope': self._finding('CVE-2024-2008', out_of_scope=True),
        }
        self.accept(rows['risk_accepted_human'])
        self.accept(rows['risk_accepted_no_fix'], origin='no_fix')
        self.accept(rows['risk_accepted_rule'], origin='auto_rule')
        self.assertEqual(set(rows), set(STATE_OF))
        entries = self.entries()
        for key, finding in rows.items():
            state, response = STATE_OF[key]
            analysis = entries[finding.id]['analysis']
            self.assertEqual(analysis['state'], state, key)
            self.assertEqual(analysis.get('response'), [response] if response else None, key)
            self.assertNotIn('justification', analysis, key)
        self.assertEqual(decision_of(rows['resolved']), 'resolved')

    def test_a_package_the_inventory_does_not_list(self):
        unlisted = self._finding('CVE-2024-0015', 'transitive-lib', '9.9.9')
        listed = self._finding('CVE-2024-0016')
        wrong_version = self._finding('CVE-2024-0017', 'left-pad', '0.0.1')
        entries = self.entries()
        for finding in (unlisted, wrong_version):
            entry = entries[finding.id]
            self.assertNotIn('affects', entry)
            self.assertIn({'name': 'secops:component_not_in_inventory', 'value': 'true'}, entry['properties'])
            self.assertEqual(entry['analysis'], {'state': 'in_triage'}, 'the decision is still written')
        self.assertEqual(entries[listed.id]['affects'], [{'ref': 'pkg:npm/left-pad@1.0.0'}])

    def test_a_finding_reaches_a_maven_component_by_its_group_and_artifact_name(self):
        by_full = self._finding('CVE-2024-0018', LOG4J, '2.14.1')
        self.assertEqual(self.entries()[by_full.id]['affects'],
                         [{'ref': 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1'}])

    def test_entries_need_a_package_and_an_id(self):
        from models.native import NativeFinding
        no_name = self._finding('CVE-2024-0019')
        no_name.component_name = None
        no_id = self._finding('CVE-2024-0020')
        no_id.cve = None
        ghsa = self._finding('CVE-2024-0021')
        ghsa.cve = None
        ghsa.advisory_id = 'GHSA-aaaa-bbbb-cccc'
        self.db.session.commit()
        self.assertEqual(self.db.session.query(NativeFinding).count(), 3)
        entries = self.entries()
        self.assertEqual(set(entries), {ghsa.id})
        self.assertEqual(entries[ghsa.id]['id'], 'GHSA-aaaa-bbbb-cccc')
        self.assertEqual(entries[ghsa.id]['source']['name'], 'GitHub Advisories')

    def test_no_proof_and_no_justification_in_the_document(self):
        finding = self._finding('CVE-2021-44228', LOG4J, '2.14.1')
        self.accept(finding, owner=self.ada)
        text = self.dumped(self.bom())
        self.assertNotIn('SECRET-PROOF-TEXT', text)
        self.assertNotIn('SECRET-RECOMMENDATION', text)
        self.assertNotIn('"justification"', text)
        self.assertNotIn('inv02-ada@test.com', text)
        props = {p['name']: p['value'] for p in self.bom()['metadata']['properties']}
        self.assertEqual(props['secops:vex'], 'on')
        self.assertIn('AI assessment never produces one', props['secops:vex_policy'])
