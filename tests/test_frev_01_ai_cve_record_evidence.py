"""FREV-01 part 2: the AI review reads the merged CVE record, and a CVE's first advisory re-queues its findings.

- `advisory_evidence_service.cve_record_evidence` labels every value with its source and `independent` (false for a
  scanner's copy); `evidence['cve_record']` exists only when a source holds a record; the `unavailable` lookup carries
  a note; `machine_verified`, `evidence_quality` and the lookup keys the gates read do not change.
- The reading rule is in a prompt only when the key is present; every other prompt is byte for byte what it was
  (the hashes pinned by tests/test_cpe_02_ai_evidence.py).
- K3: the first `n_advisory_intel` row of a CVE queues (`dispatch=False`) the findings whose latest AUTO_TRIAGE review
  is `insufficient_evidence`, no others, within a nightly cap.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support
from tests.test_cpe_02_ai_evidence import CPE_BLOCK, NO_ADVISORY, PINNED, SCA_FINDING, _sha, pinned_prompts

from services import ai_review_service as ars
from services import advisory_evidence_service as aes

CVE = 'CVE-2026-93751'
SCANNER_TEXT = 'A flaw in uri-js allows a crafted host name to bypass an allow list check (OSS Index).'


def _record_prompt(**extra):
    evidence = dict(NO_ADVISORY, cve_record={'sources': [{'source': 'dependency_check', 'independent': False}],
                                             'note': aes.CVE_RECORD_NOTE}, **extra)
    return ars._build_dependency_prompt(SCA_FINDING, advisory_evidence=evidence)


class PromptTest(unittest.TestCase):

    def test_the_rule_stands_before_the_evidence_and_only_with_the_key(self):
        prompt = _record_prompt()
        self.assertIn('How to read the cve_record block', prompt)
        self.assertLess(prompt.index('How to read the cve_record block'),
                        prompt.index('## Application-supplied advisory and sibling evidence'))
        self.assertIn('"cve_record"', prompt)
        self.assertNotIn('How to read the cpe block', prompt)

    def test_every_prompt_without_the_key_is_byte_for_byte_the_same(self):
        pins = PINNED[ars.AI_REVIEW_PROMPT_VERSION]
        for name, prompt in pinned_prompts().items():
            with self.subTest(name):
                self.assertEqual(_sha(prompt), pins[name])
                self.assertNotIn('cve_record', prompt)

    def test_an_empty_key_adds_no_rule(self):
        prompt = ars._build_dependency_prompt(SCA_FINDING, advisory_evidence=dict(NO_ADVISORY, cve_record=None))
        self.assertNotIn('How to read the cve_record block', prompt)

    def test_with_the_cpe_block_both_rules_stand_and_survive_the_budget_cut(self):
        evidence = dict(NO_ADVISORY, cpe=CPE_BLOCK, cve_record={'note': aes.CVE_RECORD_NOTE})
        prompt = ars._build_dependency_prompt(SCA_FINDING, advisory_evidence=evidence)
        self.assertLess(prompt.index('How to read the cpe block'), prompt.index('How to read the cve_record block'))
        padded = dict(evidence, same_cve_findings=[{'finding_id': i, 'component': 'x' * 400, 'version': '1',
                                                    'scanner': 's', 'false_positive': False} for i in range(900)])
        with mock.patch.object(ars, '_prompt_budget', return_value=9000):
            cut = ars._build_dependency_prompt(SCA_FINDING, advisory_evidence=padded)
        self.assertIn('prompt truncated', cut)
        self.assertIn('How to read the cve_record block', cut)
        self.assertIn('How to read the cpe block', cut)


class IndependenceTest(unittest.TestCase):

    def test_which_sources_are_independent(self):
        for source in ('nvd', 'kev', 'advisory:GHSA-aaaa-bbbb-cccc'):
            self.assertTrue(aes.source_is_independent(source), source)
        for source in ('trivy', 'dependency_check', 'osv_scanner:GHSA-aaaa-bbbb-cccc', 'something_new', '', None):
            self.assertFalse(aes.source_is_independent(source), source)


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        self._place = None

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def finding(self, title, cve=CVE, component='uri-js', description=SCANNER_TEXT, **fields):
        from models.native import (NativeEngagement, NativeEnvironment, NativeFinding, NativeProduct, NativeProject,
                                   NativeScanTool, NativeTest)
        db = self.db
        if self._place is None:
            portfolio = NativeProduct(name='Portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='Project', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            legacy = NativeEngagement(name='Legacy', product_id=project.id)
            db.session.add(legacy)
            db.session.flush()
            environment = NativeEnvironment(name='dev', project_id=legacy.id, product_id=project.id)
            tool = NativeScanTool(name='Dependency Check Scan')
            db.session.add_all([environment, tool])
            db.session.flush()
            test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, scan_date=date.today(),
                              commit_hash='0f1e2d3c4b5a')
            db.session.add(test)
            db.session.flush()
            self._place = test.id
        values = dict(test_id=self._place, title=title, severity='Medium', date=date.today(),
                      file_path='package-lock.json', line=0, active=True, cve=cve, component_name=component,
                      component_version='4.4.1', description=description)
        row = NativeFinding(**{**values, **fields})
        db.session.add(row)
        db.session.flush()
        return row

    def scanner_record(self, cve=CVE):
        from services.cve_record_service import upsert_source_records
        upsert_source_records(self.db.session, [{
            'cve': cve, 'source': 'dependency_check', 'description': SCANNER_TEXT,
            'cvss': [{'version': '4.0', 'score': 6.9, 'severity': 'Medium', 'provider': 'ossindex',
                      'vector': 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N'}],
            'cwe_ids': ['CWE-176'], 'reference_links': [{'url': 'https://ossindex.sonatype.org/vulnerability/x'}],
            'extra': {'description_provider': 'ossindex'}}])
        self.db.session.commit()

    def intel(self, cve=CVE):
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve=cve, epss_score=0.004, kev_listed=False))
        self.db.session.commit()

    def review(self, finding, assessment, when=None, status_type='AUTO_TRIAGE'):
        from models.dashboard import AIReview
        row = AIReview(finding_id=finding.id, status_type=status_type, user_email='system@ai-review',
                       verdict='confirmed' if assessment else 'pending', assessment=assessment,
                       created_at=when or datetime.now(timezone.utc))
        self.db.session.add(row)
        self.db.session.flush()
        return row


class EvidenceTest(_Base):

    def test_a_scanner_only_record_is_labelled_as_the_scanner_copy(self):
        finding = self.finding('uri-js')
        self.scanner_record()
        self.intel()
        block = aes.cve_record_evidence(self.db.session, CVE, finding=finding)
        self.assertEqual(block['sources'], [{'source': 'dependency_check', 'independent': False}])
        self.assertEqual(block['description']['source'], 'dependency_check')
        self.assertEqual(block['description']['provider'], 'ossindex')
        self.assertFalse(block['description']['independent'])
        self.assertTrue(block['description']['same_as_finding_description'])
        self.assertEqual((block['cvss'][0]['version'], block['cvss'][0]['score']), ('4.0', 6.9))
        self.assertFalse(block['cvss'][0]['independent'])
        self.assertFalse(block['cvss'][0]['primary'])
        self.assertEqual(block['cwe_ids'], [{'id': 'CWE-176', 'sources': ['dependency_check'], 'independent': False}])
        self.assertEqual(block['references'][0]['sources'], ['dependency_check'])
        self.assertEqual(block['epss']['score'], 0.004)
        self.assertTrue(block['epss']['independent'])
        self.assertEqual(block['kev'], {'listed': False, 'date_added': None, 'source': 'kev', 'independent': True})
        self.assertEqual(block['note'], aes.CVE_RECORD_NOTE)
        self.assertEqual(set(block), set(aes.CVE_RECORD_KEYS))
        json.dumps(block)                      # what the prompt carries is plain JSON

    def test_nvd_and_advisory_values_are_independent_and_a_scanner_copy_of_the_same_vector_joins_them(self):
        from models.native import NativeCveSourceRecord
        from services.cve_record_service import upsert_source_records
        vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'
        self.db.session.add(NativeCveSourceRecord(
            cve=CVE, source='nvd', description='NVD text.', modified_at=datetime(2026, 10, 1),
            cvss=[{'version': '3.1', 'score': 7.5, 'severity': 'High', 'vector': vector, 'provider': 'nvd',
                   'nvd_type': 'Primary'}], cwe_ids=['CWE-79']))
        self.db.session.commit()
        upsert_source_records(self.db.session, [
            {'cve': CVE, 'source': 'advisory:GHSA-aaaa-bbbb-cccc', 'description': 'Advisory text.'},
            {'cve': CVE, 'source': 'osv_scanner:GHSA-aaaa-bbbb-cccc', 'cwe_ids': ['CWE-79', 'CWE-20']}])
        self.db.session.commit()
        block = aes.cve_record_evidence(self.db.session, CVE)
        by_source = {item['source']: item['independent'] for item in block['sources']}
        self.assertEqual(by_source, {'nvd': True, 'advisory:GHSA-aaaa-bbbb-cccc': True,
                                     'osv_scanner:GHSA-aaaa-bbbb-cccc': False})
        self.assertEqual((block['cvss'][0]['score'], block['cvss'][0]['primary'], block['cvss'][0]['independent']),
                         (7.5, True, True))
        cwe = {item['id']: item for item in block['cwe_ids']}
        self.assertTrue(cwe['CWE-79']['independent'])          # NVD and a scanner copy: NVD makes it independent
        self.assertFalse(cwe['CWE-20']['independent'])         # only the scanner's advisory copy
        self.assertEqual(block['modified_at'], {'value': '2026-10-01T00:00:00', 'source': 'nvd', 'independent': True})
        self.assertIsNone(block['epss'])                       # no n_vuln_intel row: not known, not zero
        self.assertIsNone(block['kev'])
        self.assertNotIn('same_as_finding_description', block['description'])

    def test_no_record_and_no_cve_give_nothing(self):
        self.assertIsNone(aes.cve_record_evidence(self.db.session, CVE))
        self.assertIsNone(aes.cve_record_evidence(self.db.session, ''))
        self.assertIsNone(aes.cve_record_evidence(self.db.session, None))
        self.intel()                       # EPSS alone is not a record of the CVE
        self.assertIsNone(aes.cve_record_evidence(self.db.session, CVE))

    def test_long_text_and_many_links_are_bounded(self):
        from services.cve_record_service import upsert_source_records
        upsert_source_records(self.db.session, [{
            'cve': CVE, 'source': 'trivy', 'description': 'x' * 5000,
            'reference_links': [{'url': f'https://example.org/{i}/' + 'y' * 400} for i in range(40)]}])
        self.db.session.commit()
        block = aes.cve_record_evidence(self.db.session, CVE)
        self.assertEqual(len(block['description']['text']), aes.CVE_RECORD_DESCRIPTION_CHARS)
        self.assertEqual(len(block['references']), aes.CVE_RECORD_MAX_REFERENCES)
        self.assertLessEqual(max(len(r['url']) for r in block['references']), 200)

    def test_the_finding_evidence_carries_the_block_and_the_lookup_keys_stay(self):
        finding = self.finding('uri-js')
        before = ars._dependency_identity_and_evidence(finding)
        self.assertNotIn('cve_record', before)           # nothing holds a record yet: the key is absent
        self.scanner_record()
        evidence = ars._dependency_identity_and_evidence(finding)
        self.assertEqual(evidence['cve_record']['sources'], [{'source': 'dependency_check', 'independent': False}])
        # What the gates read, unchanged by the block: an empty local table is still `unavailable`, never `found`.
        for key in ('lookup_status', 'source', 'package_match', 'machine_verified_package_mismatch', 'umbrella_match'):
            self.assertEqual(evidence[key], before[key], key)
        self.assertEqual(evidence['lookup_status'], 'unavailable')
        self.assertEqual(evidence['source'], 'github_advisory_database')
        self.assertFalse(evidence['machine_verified_package_mismatch'])
        self.assertEqual(evidence['note'], aes.NO_LOCAL_ADVISORY_NOTE)
        self.assertIn('not evidence that the CVE does not exist', evidence['note'])
        self.assertLessEqual(set(evidence), set(__import__('services.ai_prompt_inventory', fromlist=['x'])
                                                .BUILDERS['dependency'].evidence_keys))

    def test_a_finding_without_a_cve_has_no_block(self):
        self.scanner_record()
        finding = self.finding('no cve', cve=None)
        self.assertNotIn('cve_record', ars._dependency_identity_and_evidence(finding))

    def test_a_scanner_only_record_never_makes_a_review_verified(self):
        self.finding('uri-js')
        self.scanner_record()
        evidence = ars._dependency_identity_and_evidence(self.finding('second', component='uri-js'))
        review = SimpleNamespace()
        result = ars.LLMReviewResult('flagged', 'The package is not the one the advisory names.', metadata={
            'assessment': 'false_positive', 'reason_code': 'advisory_package_mismatch',
            'evidence_quality': 'authoritative', 'confidence': 0.9})
        ars._apply_structured_result(review, result, 'AUTO_TRIAGE', advisory_evidence=evidence)
        self.assertFalse(review.machine_verified)
        self.assertEqual(review.evidence_quality, 'inferred')
        self.assertIn('cve_record', json.loads(review.evidence_json)['advisory'])


class FirstAdvisoryTest(_Base):

    ROW = {'vulnerable_version_range': None, 'first_patched_version': None, 'summary': None, 'advisory_url': None,
           'source': 'github_advisory'}

    def row(self, advisory_id, cve, package='uri-js'):
        return dict(self.ROW, advisory_id=advisory_id, cve=cve, ecosystem='npm', package_name=package)

    def test_the_writer_reports_only_the_cves_that_had_no_row(self):
        from services.vuln_intel_service import _upsert_advisory_batch
        session = self.db.session
        self.assertEqual(_upsert_advisory_batch(session, [self.row('GHSA-a', CVE), self.row('GHSA-a', 'CVE-2026-1')]),
                         {CVE, 'CVE-2026-1'})
        session.commit()
        # The same CVE again, and a second advisory of it: not a first row. A new CVE is.
        self.assertEqual(_upsert_advisory_batch(session, [self.row('GHSA-a', CVE), self.row('GHSA-b', CVE, 'other'),
                                                          self.row('GHSA-c', 'CVE-2026-2'), self.row('GHSA-d', '')]),
                         {'CVE-2026-2'})
        self.assertEqual(_upsert_advisory_batch(session, []), set())


class RequeueTest(_Base):

    def test_only_an_active_finding_whose_latest_review_is_insufficient_evidence_is_found(self):
        session = self.db.session
        now = datetime.now(timezone.utc)
        wanted = self.finding('insufficient')
        self.review(wanted, 'insufficient_evidence')
        valid = self.finding('valid')
        self.review(valid, 'valid_finding')
        newer_valid = self.finding('older insufficient, newer valid')
        self.review(newer_valid, 'insufficient_evidence', now - timedelta(days=2))
        self.review(newer_valid, 'valid_finding', now - timedelta(days=1))
        closed = self.finding('closed by a person', false_p=True, active=False)
        self.review(closed, 'insufficient_evidence')
        accepted = self.finding('risk accepted', risk_accepted=True)
        self.review(accepted, 'insufficient_evidence')
        self.finding('never reviewed')
        pending = self.finding('re-asked, pending')
        self.review(pending, 'insufficient_evidence', now - timedelta(days=1))
        self.review(pending, None)
        other_flow = self.finding('another flow')
        self.review(other_flow, 'insufficient_evidence', status_type='false_p')
        other_cve = self.finding('other cve', cve='CVE-2026-5')
        self.review(other_cve, 'insufficient_evidence')
        session.commit()
        self.assertEqual(ars.findings_awaiting_advisory(session, {CVE}, limit=50), [wanted.id])
        self.assertEqual(ars.findings_awaiting_advisory(session, {CVE, 'CVE-2026-5'}, limit=50),
                         [wanted.id, other_cve.id])
        self.assertEqual(ars.findings_awaiting_advisory(session, {CVE, 'CVE-2026-5'}, limit=1), [wanted.id])
        self.assertEqual(ars.findings_awaiting_advisory(session, set(), limit=5), [])
        self.assertEqual(ars.findings_awaiting_advisory(session, {CVE}, limit=0), [])

    def test_a_finding_is_found_by_its_resolved_cve_only_when_the_scanner_gave_none(self):
        resolved = self.finding('resolved', cve=None, resolved_cve=CVE, advisory_id='GHSA-aaaa-bbbb-cccc')
        self.review(resolved, 'insufficient_evidence')
        self.db.session.commit()
        self.assertEqual(ars.findings_awaiting_advisory(self.db.session, {CVE}, limit=5), [resolved.id])

    def test_the_queue_is_durable_not_dispatched_and_capped_for_the_night(self):
        from models.dashboard import AIReview, AIReviewJob
        findings = [self.finding(f'f{i}') for i in range(3)]
        for row in findings:
            self.review(row, 'insufficient_evidence')
        self.db.session.commit()
        ids = [row.id for row in findings]
        with mock.patch.object(ars, 'should_trigger_ai_review', return_value=True), \
                mock.patch.object(ars, '_dispatch_job') as dispatch, \
                mock.patch.object(ars, 'ADVISORY_REQUEUE_NIGHTLY_CAP', 2):
            self.assertEqual(ars.advisory_requeue_room(self.db.session), 2)
            self.assertEqual(ars.queue_reviews_for_new_advisory_cves(self.app, ids), 2)
            dispatch.assert_not_called()
            self.assertEqual(ars.advisory_requeue_room(self.db.session), 0)
            self.assertEqual(ars.queue_reviews_for_new_advisory_cves(self.app, ids), 0)
        self.db.session.expire_all()
        jobs = self.db.session.query(AIReviewJob).filter_by(flow='AUTO_TRIAGE').all()
        self.assertEqual(sorted(j.finding_id for j in jobs), ids[:2])
        self.assertEqual({j.status for j in jobs}, {'queued'})
        pending = self.db.session.query(AIReview).filter_by(user_email=ars.ADVISORY_REQUEUE_EMAIL).all()
        self.assertEqual({r.verdict for r in pending}, {'pending'})
        self.assertEqual(len(pending), 2)

    def test_a_review_older_than_the_window_does_not_count_against_the_cap(self):
        row = self.finding('old')
        old = self.review(row, 'insufficient_evidence', datetime.now(timezone.utc) - timedelta(hours=30))
        old.user_email = ars.ADVISORY_REQUEUE_EMAIL
        self.db.session.commit()
        self.assertEqual(ars.advisory_requeue_room(self.db.session), ars.ADVISORY_REQUEUE_NIGHTLY_CAP)

    def test_nothing_is_queued_while_ai_review_is_off(self):
        row = self.finding('off')
        self.review(row, 'insufficient_evidence')
        self.db.session.commit()
        self.assertEqual(ars.queue_reviews_for_new_advisory_cves(self.app, [row.id]), 0)   # no AI_REVIEW_ENABLED

    def test_the_advisory_ingest_queues_the_findings_of_a_cve_on_its_first_advisory_only(self):
        from models.dashboard import AIReviewJob
        from services.vuln_intel_service import ingest_advisory_file
        row = self.finding('uri-js')
        self.review(row, 'insufficient_evidence')
        self.db.session.commit()
        record = {'id': 'GHSA-aaaa-bbbb-cccc', 'aliases': [CVE],
                  'affected': [{'package': {'ecosystem': 'npm', 'name': 'uri-js'},
                                'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '4.4.2'}]}]}]}
        with mock.patch.object(ars, 'should_trigger_ai_review', return_value=True), \
                mock.patch.object(ars, '_dispatch_job') as dispatch:
            ingest_advisory_file(json.dumps(record).encode(), self.db.session, mode='manual')
            self.db.session.expire_all()
            first = self.db.session.query(AIReviewJob).filter_by(finding_id=row.id, flow='AUTO_TRIAGE').one()
            self.assertEqual(first.status, 'queued')
            dispatch.assert_not_called()
            # Take the work as the worker would, then ingest the same advisory again: no row is new, nothing queues.
            first.status = 'succeeded'
            self.review(row, 'insufficient_evidence')
            self.db.session.commit()
            ingest_advisory_file(json.dumps(record).encode(), self.db.session, mode='manual')
            self.db.session.expire_all()
            self.assertEqual(self.db.session.query(AIReviewJob).filter_by(finding_id=row.id).one().status,
                             'succeeded')

    def test_an_ingest_that_cannot_queue_still_keeps_its_advisory_rows(self):
        from models.native import NativeAdvisoryIntel
        from services.vuln_intel_service import ingest_advisory_file
        row = self.finding('uri-js')
        self.review(row, 'insufficient_evidence')
        self.db.session.commit()
        record = {'id': 'GHSA-dddd-eeee-ffff', 'aliases': [CVE],
                  'affected': [{'package': {'ecosystem': 'npm', 'name': 'uri-js'},
                                'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '4.4.2'}]}]}]}
        with mock.patch.object(ars, 'should_trigger_ai_review', return_value=True), \
                mock.patch.object(ars, 'queue_reviews_for_new_advisory_cves', side_effect=RuntimeError('boom')):
            result = ingest_advisory_file(json.dumps(record).encode(), self.db.session, mode='manual')
        self.assertEqual(result['processed'], 1)
        self.assertEqual(self.db.session.query(NativeAdvisoryIntel).filter_by(cve=CVE).count(), 1)


if __name__ == '__main__':
    unittest.main()
