"""PARSE-08: SARIF `suppressions` (plan: internal plan PARSE-08).

User decision K1 = (a): a result with an accepted suppression (inSource or external; status accepted or absent)
is imported as a false positive with its reason, and reopens when a later report drops the suppression.
`underReview` / `rejected` are not suppressions (K3). Identity never changes: suppression is state.
"""
import copy
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from services.dedup_service import DedupService
from services.parsers.sarif import SARIFParser, suppression_of

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers', 'SARIF',
                       'real-defectdojo-suppression-test-current.sarif')


def _result(rule, path, line, suppressions=None, **extra):
    result = {
        'ruleId': rule,
        'level': 'error',
        'message': {'text': f'{rule} found'},
        'locations': [{'physicalLocation': {'artifactLocation': {'uri': path},
                                            'region': {'startLine': line, 'snippet': {'text': f'code_{rule}()'}}}}],
    }
    if suppressions is not None:
        result['suppressions'] = suppressions
    result.update(extra)
    return result


def _sarif(*results):
    return {
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'version': '2.1.0',
        'runs': [{'tool': {'driver': {'name': 'Semgrep OSS', 'rules': []}}, 'results': list(results)}],
    }


def _bytes(doc):
    return json.dumps(doc).encode()


def _parse(doc):
    return SARIFParser().parse_report(io.BytesIO(_bytes(doc)), 'report.sarif')


ACCEPTED = [{'kind': 'inSource', 'status': 'accepted', 'justification': 'Input is a constant.\nReviewed.'}]
NO_STATUS = [{'kind': 'inSource'}]
UNDER_REVIEW = [{'kind': 'external', 'status': 'underReview', 'justification': 'Asked security.'}]
REJECTED = [{'kind': 'external', 'status': 'rejected'}]


class SuppressionRuleTest(unittest.TestCase):
    """The SDK table (`Result.TryIsSuppressed`), on the parser's reading of one result."""

    def state(self, suppressions, set_key=True):
        result = {'ruleId': 'r'}
        if set_key:
            result['suppressions'] = suppressions
        found = suppression_of(result)
        return found['state'] if found else None

    def test_absent_null_empty_and_malformed_are_not_suppressions(self):
        self.assertIsNone(self.state(None, set_key=False))
        self.assertIsNone(self.state(None))
        self.assertIsNone(self.state([]))
        self.assertIsNone(self.state({'kind': 'inSource'}))
        self.assertIsNone(self.state(['inSource']))

    def test_accepted_and_no_status_are_suppressions(self):
        self.assertEqual(self.state(ACCEPTED), 'suppressed')
        self.assertEqual(self.state(NO_STATUS), 'suppressed')
        self.assertEqual(self.state([{'status': 'accepted'}]), 'suppressed', 'kind missing: still the SDK rule')

    def test_under_review_and_rejected_are_not(self):
        self.assertEqual(self.state(UNDER_REVIEW), 'under_review')
        self.assertEqual(self.state(REJECTED), 'rejected')
        self.assertEqual(self.state(ACCEPTED + REJECTED), 'rejected', 'any rejected one wins')
        self.assertEqual(self.state(NO_STATUS + UNDER_REVIEW), 'under_review')

    def test_an_unrecognised_status_is_not_read_as_acceptance(self):
        self.assertEqual(self.state([{'kind': 'inSource', 'status': 'approved'}]), 'unrecognised')

    def test_reason_fields(self):
        found = suppression_of({'suppressions': ACCEPTED + [{'kind': 'external', 'guid': 'g-1'}]})
        self.assertEqual(found['kinds'], ['inSource', 'external'])
        self.assertEqual(found['statuses'], ['accepted', 'none'])
        self.assertEqual(found['justification'], 'Input is a constant. Reviewed.', 'one line')
        self.assertEqual(found['guid'], 'g-1')
        long = suppression_of({'suppressions': [{'kind': 'inSource', 'justification': 'x' * 5000}]})
        self.assertEqual(len(long['justification']), 1000)


class ParserTest(unittest.TestCase):

    def test_findings_carry_their_suppression_and_a_mixed_report_keeps_each(self):
        result = _parse(_sarif(
            _result('a', 'src/a.py', 1, ACCEPTED),
            _result('b', 'src/b.py', 2, UNDER_REVIEW),
            _result('c', 'src/c.py', 3, REJECTED),
            _result('d', 'src/d.py', 4),
            _result('e', 'src/e.py', 5, []),
        ))
        states = {f.file_path: (f.suppression or {}).get('state') for f in result.findings}
        self.assertEqual(states, {'src/a.py': 'suppressed', 'src/b.py': 'under_review', 'src/c.py': 'rejected',
                                  'src/d.py': None, 'src/e.py': None})
        self.assertIn('3 SARIF results carry suppressions (accepted or no status 1, underReview 1, rejected 1)',
                      result.diagnostics)
        self.assertEqual(result.coverage['suppressions'], {'rejected': 1, 'suppressed': 1, 'under_review': 1})
        self.assertIs(result.scan_complete, True, 'a diagnostic, not an incomplete run')

    def test_no_diagnostic_without_suppressions(self):
        result = _parse(_sarif(_result('a', 'src/a.py', 1)))
        self.assertEqual(result.diagnostics, [])
        self.assertNotIn('suppressions', result.coverage)

    def test_merged_identity_is_suppressed_only_when_every_row_is(self):
        fingerprint = {'fingerprints': {'matchBasedId/v1': 'same-id'}}
        both = _parse(_sarif(_result('a', 'src/a.py', 1, ACCEPTED, **fingerprint),
                             _result('a', 'src/a.py', 1, NO_STATUS, **fingerprint))).findings
        self.assertEqual(len(both), 1)
        self.assertEqual(both[0].suppression['state'], 'suppressed')
        for rows in ((ACCEPTED, None), (None, ACCEPTED), (ACCEPTED, UNDER_REVIEW)):
            with self.subTest(rows=rows):
                merged = _parse(_sarif(*(_result('a', 'src/a.py', 1, s, **fingerprint) for s in rows))).findings
                self.assertEqual(len(merged), 1)
                self.assertNotEqual((merged[0].suppression or {}).get('state'), 'suppressed')

    def test_the_defectdojo_sample_reads_three_suppressed_results(self):
        with open(FIXTURE, 'rb') as fh:
            result = SARIFParser().parse_report(fh, 'x.sarif')
        self.assertEqual(sorted((f.suppression or {}).get('state') or '-' for f in result.findings),
                         ['-', 'suppressed', 'suppressed', 'suppressed'])


class IdentityTest(unittest.TestCase):
    """Suppression is state, not identity: uid, hash, legacy hash and SAST identity stay the same."""

    def identities(self, doc):
        dedup = DedupService(None)
        fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE['SARIF']
        return [(f.unique_id_from_tool, dedup.compute_hash(f, 'SARIF', fields=fields),
                 dedup.compute_legacy_hash(f, 'SARIF'), f.sast_identity, f.title, f.cwe, f.file_path)
                for f in _parse(doc).findings]

    def test_the_same_results_with_and_without_suppressions_have_the_same_identities(self):
        plain = _sarif(*(_result(r, f'src/{r}.py', i) for i, r in enumerate('abcd', 1)))
        suppressed = copy.deepcopy(plain)
        for res, s in zip(suppressed['runs'][0]['results'], (ACCEPTED, NO_STATUS, UNDER_REVIEW, REJECTED)):
            res['suppressions'] = s
        self.assertEqual(self.identities(plain), self.identities(suppressed))

    def test_the_defectdojo_sample_with_its_suppressions_stripped(self):
        with open(FIXTURE, 'rb') as fh:
            doc = json.load(fh)
        stripped = copy.deepcopy(doc)
        for res in stripped['runs'][0]['results']:
            res.pop('suppressions', None)
        self.assertEqual(self.identities(doc), self.identities(stripped))


# ---------------------------------------------------------------------------------------------------------------
# Import (PostgreSQL)
# ---------------------------------------------------------------------------------------------------------------

from tests import pg_support  # noqa: E402


class SuppressionImportTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def reimport(self, doc, **kwargs):
        from models import db
        from services.import_service import ImportService
        kwargs.setdefault('close_old_findings', True)
        # Same-day runs are ordered by their build id, as a CI pipeline sends it; without one a second run on the
        # same day cannot be shown to be the latest and writes history only.
        self.build = getattr(self, 'build', 0) + 1
        kwargs.setdefault('build_id', str(self.build))
        return ImportService(db.session).reimport_scan(
            product_name='app', project_name='app', environment_name='main', scan_type='SARIF',
            file_obj=io.BytesIO(_bytes(doc)), filename='semgrep.sarif', **kwargs)

    def findings(self):
        from models import db, NativeFinding
        db.session.expire_all()
        return {f.file_path: f for f in db.session.query(NativeFinding).all()}

    def trace(self, finding):
        from models import db
        from models.native import NativeScannerSuppression
        return db.session.get(NativeScannerSuppression, finding.id)

    def fp_bundles(self, finding):
        from models import db
        from services.finding_state_service import live_false_positive_bundles
        return live_false_positive_bundles(db.session, finding.id)

    def audit_actions(self, finding):
        from models import db
        from models.dashboard import AuditLog
        return [row.action for row in db.session.query(AuditLog).filter(
            AuditLog.target_type == 'finding', AuditLog.target_id == str(finding.id)).order_by(AuditLog.id)]

    def test_a_suppressed_result_imports_as_false_positive_with_its_reason(self):
        test_import = self.reimport(_sarif(_result('a', 'src/a.py', 1, ACCEPTED)))
        finding = self.findings()['src/a.py']
        self.assertTrue(finding.false_p)
        self.assertFalse(finding.active)
        self.assertEqual(test_import.findings_new, 1)
        self.assertIn('1 SARIF results carry suppressions', test_import.diagnostics)

        bundles = self.fp_bundles(finding)
        self.assertEqual(len(bundles), 1)
        self.assertTrue(bundles[0].name.startswith('Scanner suppression: '))
        self.assertIn('Semgrep inSource suppression (status accepted): Input is a constant. Reviewed.',
                      bundles[0].justification)

        trace = self.trace(finding)
        self.assertEqual((trace.state, trace.kinds, trace.statuses), ('applied', ['inSource'], ['accepted']))
        self.assertEqual(trace.justification, 'Input is a constant. Reviewed.')
        self.assertEqual(trace.false_positive_id, bundles[0].id)
        self.assertIn('scanner_suppression_applied', self.audit_actions(finding))

        from models import db
        from models.native import NativeFindingLifecycleEvent
        event = db.session.query(NativeFindingLifecycleEvent).filter_by(
            finding_id=finding.id, new_state='false_positive').one()
        self.assertEqual(event.actor_email, 'scanner-suppression@secops.local')

    def test_no_status_imports_as_false_positive_too(self):
        self.reimport(_sarif(_result('a', 'src/a.py', 1, NO_STATUS)))
        finding = self.findings()['src/a.py']
        self.assertTrue(finding.false_p)
        self.assertIn('(no status): no justification given', self.fp_bundles(finding)[0].justification)

    def test_the_same_report_again_changes_nothing(self):
        doc = _sarif(_result('a', 'src/a.py', 1, ACCEPTED))
        self.reimport(doc)
        first = self.findings()['src/a.py']
        bundle_ids = [b.id for b in self.fp_bundles(first)]
        again = self.reimport(doc)
        finding = self.findings()['src/a.py']
        self.assertEqual(finding.id, first.id)
        self.assertTrue(finding.false_p)
        self.assertEqual([b.id for b in self.fp_bundles(finding)], bundle_ids)
        self.assertEqual((again.findings_new, again.findings_reactivated, again.findings_untouched), (0, 0, 1))
        self.assertEqual(self.audit_actions(finding).count('scanner_suppression_applied'), 1)

    def test_the_same_identity_without_the_suppression_reopens_it(self):
        self.reimport(_sarif(_result('a', 'src/a.py', 1, ACCEPTED)))
        before = self.findings()['src/a.py']
        uid, hash_code = before.unique_id_from_tool, before.hash_code

        test_import = self.reimport(_sarif(_result('a', 'src/a.py', 1)))
        finding = self.findings()['src/a.py']
        self.assertEqual((finding.id, finding.unique_id_from_tool, finding.hash_code), (before.id, uid, hash_code))
        self.assertTrue(finding.active)
        self.assertFalse(finding.false_p)
        self.assertEqual(self.fp_bundles(finding), [])
        self.assertEqual((test_import.findings_new, test_import.findings_reactivated,
                          test_import.findings_untouched), (0, 1, 0))
        self.assertEqual(self.trace(finding).state, 'removed')
        self.assertIsNotNone(self.trace(finding).reopened_at)
        self.assertIn('scanner_suppression_removed', self.audit_actions(finding))

        from models import db
        from models.native import NativeFindingObservation
        outcome = db.session.query(NativeFindingObservation.outcome).filter_by(
            test_import_id=test_import.id, finding_id=finding.id).scalar()
        self.assertEqual(outcome, 'reactivated')

        # Suppressed again later: closed again, by the same path.
        self.reimport(_sarif(_result('a', 'src/a.py', 1, NO_STATUS)))
        finding = self.findings()['src/a.py']
        self.assertTrue(finding.false_p)
        self.assertEqual(self.trace(finding).state, 'applied')

    def test_an_open_finding_suppressed_later_becomes_false_positive(self):
        self.reimport(_sarif(_result('a', 'src/a.py', 1)))
        self.assertTrue(self.findings()['src/a.py'].active)
        self.reimport(_sarif(_result('a', 'src/a.py', 1, ACCEPTED)))
        finding = self.findings()['src/a.py']
        self.assertTrue(finding.false_p)
        self.assertEqual(self.trace(finding).state, 'applied')

    def test_under_review_and_rejected_import_as_open_with_a_tag(self):
        self.reimport(_sarif(_result('b', 'src/b.py', 2, UNDER_REVIEW), _result('c', 'src/c.py', 3, REJECTED)))
        found = self.findings()
        for path, tag in (('src/b.py', 'suppression:under-review'), ('src/c.py', 'suppression:rejected')):
            with self.subTest(path=path):
                finding = found[path]
                self.assertTrue(finding.active)
                self.assertFalse(finding.false_p)
                self.assertIn(tag, finding.tags)
                self.assertIsNone(self.trace(finding))
                self.assertEqual(self.fp_bundles(finding), [])
        # The tag follows the report: gone once the report drops the suppression.
        self.reimport(_sarif(_result('b', 'src/b.py', 2), _result('c', 'src/c.py', 3, REJECTED)))
        found = self.findings()
        self.assertFalse([t for t in found['src/b.py'].tags if t.startswith('suppression:')])
        self.assertIn('suppression:rejected', found['src/c.py'].tags)

    def test_a_mix_in_one_report(self):
        test_import = self.reimport(_sarif(
            _result('a', 'src/a.py', 1, ACCEPTED),
            _result('b', 'src/b.py', 2, UNDER_REVIEW),
            _result('c', 'src/c.py', 3, REJECTED),
            _result('d', 'src/d.py', 4),
            _result('e', 'src/e.py', 5, NO_STATUS),
        ))
        found = self.findings()
        self.assertEqual(test_import.findings_new, 5)
        self.assertEqual({p for p, f in found.items() if f.false_p}, {'src/a.py', 'src/e.py'})
        self.assertEqual({p for p, f in found.items() if f.active}, {'src/b.py', 'src/c.py', 'src/d.py'})

    def test_a_persons_false_positive_is_left_alone(self):
        from models import db
        from services.false_positive_service import mark_false_positive
        from utils.audit import system_actor
        self.reimport(_sarif(_result('a', 'src/a.py', 1)))
        finding = self.findings()['src/a.py']
        mark_false_positive(finding.id, actor=system_actor('Reviewer'), actor_email='reviewer@example.test',
                            actor_name='Reviewer', justification='Test code only.')
        own_bundle = [b.id for b in self.fp_bundles(finding)]

        self.reimport(_sarif(_result('a', 'src/a.py', 1, ACCEPTED)))
        finding = self.findings()['src/a.py']
        self.assertIsNone(self.trace(finding))
        self.assertEqual([b.id for b in self.fp_bundles(finding)], own_bundle)

        self.reimport(_sarif(_result('a', 'src/a.py', 1)))
        finding = self.findings()['src/a.py']
        self.assertTrue(finding.false_p, 'not this path to reopen')
        db.session.rollback()

    def test_a_finding_someone_reopened_is_not_closed_again(self):
        from services.finding_state_service import transition_finding_status
        from models import db
        from utils.audit import system_actor
        doc = _sarif(_result('a', 'src/a.py', 1, ACCEPTED))
        self.reimport(doc)
        finding = self.findings()['src/a.py']
        ok, error = transition_finding_status(
            db.session, finding.id, 'false_p', False, actor=system_actor('Reviewer'),
            actor_email='reviewer@example.test', actor_name='Reviewer', reason='Not a real suppression.')
        self.assertTrue(ok, error)

        self.reimport(doc)
        finding = self.findings()['src/a.py']
        self.assertTrue(finding.active)
        self.assertFalse(finding.false_p)
        self.assertEqual(self.trace(finding).state, 'human_reopened')
        self.reimport(doc)
        self.assertTrue(self.findings()['src/a.py'].active)

    def test_do_not_reactivate_keeps_the_false_positive(self):
        self.reimport(_sarif(_result('a', 'src/a.py', 1, ACCEPTED)))
        self.reimport(_sarif(_result('a', 'src/a.py', 1)), do_not_reactivate=True)
        finding = self.findings()['src/a.py']
        self.assertTrue(finding.false_p)
        self.assertEqual(self.trace(finding).state, 'applied')

    def test_close_old_is_unchanged(self):
        self.reimport(_sarif(_result('a', 'src/a.py', 1, ACCEPTED), _result('d', 'src/d.py', 4)))
        test_import = self.reimport(_sarif(_result('x', 'src/x.py', 9)))
        found = self.findings()
        self.assertEqual(test_import.findings_closed, 1, 'only the open one is closed as mitigated')
        self.assertIsNotNone(found['src/d.py'].mitigated)
        self.assertTrue(found['src/a.py'].false_p)
        self.assertEqual(self.trace(found['src/a.py']).state, 'applied', 'not reported is not "removed"')

    def outcome(self, test_import, finding):
        from models import db
        from models.native import NativeFindingObservation
        return db.session.query(NativeFindingObservation.outcome).filter_by(
            test_import_id=test_import.id, finding_id=finding.id).scalar()

    def mitigated(self, *results):
        """`results` imported, then a report that no longer has the first: close-old mitigates it."""
        self.reimport(_sarif(*results))
        closed = self.reimport(_sarif(*results[1:]))
        self.assertEqual(closed.findings_closed, 1)
        self.assertIsNotNone(self.findings()[results[0]['locations'][0]['physicalLocation']['artifactLocation']['uri']]
                             .mitigated)

    def test_a_finding_closed_as_mitigated_that_arrives_suppressed_is_seen_not_reactivated(self):
        """The loop reactivates it so that the suppression can close it as a false positive, in the same import. The
        end state is a false positive either way; it is not a finding that came back, so it does not count as one."""
        self.mitigated(_result('a', 'src/a.py', 1), _result('d', 'src/d.py', 4))
        test_import = self.reimport(_sarif(_result('a', 'src/a.py', 1, ACCEPTED), _result('d', 'src/d.py', 4)))

        finding = self.findings()['src/a.py']
        self.assertTrue(finding.false_p)
        self.assertFalse(finding.active)
        self.assertIsNone(finding.mitigated)
        self.assertEqual(self.trace(finding).state, 'applied')
        self.assertEqual((test_import.findings_new, test_import.findings_closed, test_import.findings_reactivated,
                          test_import.findings_untouched), (0, 0, 0, 2))
        self.assertEqual(self.outcome(test_import, finding), 'seen_unchanged')
        self.assertEqual(self.outcome(test_import, self.findings()['src/d.py']), 'seen_unchanged')

        from models import db
        from services.notification_service import NotificationService
        new, closed, reactivated = NotificationService._observed_findings(db.session, test_import.id)
        self.assertEqual((new, closed, reactivated), ([], [], []), 'nothing to tell anyone: nothing came back')

    def test_the_same_when_the_evidence_changed_is_seen_updated(self):
        self.mitigated(_result('a', 'src/a.py', 1), _result('d', 'src/d.py', 4))
        test_import = self.reimport(_sarif(
            _result('a', 'src/a.py', 1, ACCEPTED, message={'text': 'a finding described another way'}),
            _result('d', 'src/d.py', 4)))
        finding = self.findings()['src/a.py']
        self.assertTrue(finding.false_p)
        self.assertEqual((test_import.findings_reactivated, test_import.findings_untouched), (0, 2))
        self.assertEqual(self.outcome(test_import, finding), 'seen_updated')

    def test_a_mitigated_finding_that_arrives_without_its_suppression_is_still_reactivated(self):
        self.mitigated(_result('a', 'src/a.py', 1), _result('d', 'src/d.py', 4))
        test_import = self.reimport(_sarif(_result('a', 'src/a.py', 1), _result('d', 'src/d.py', 4)))
        finding = self.findings()['src/a.py']
        self.assertTrue(finding.active)
        self.assertEqual((test_import.findings_reactivated, test_import.findings_untouched), (1, 1))
        self.assertEqual(self.outcome(test_import, finding), 'reactivated')

    def test_a_mitigated_finding_a_person_reopened_is_reactivated_when_it_arrives_suppressed(self):
        """The suppression path never closes it again (it is `human_reopened`), so it really is open again."""
        from models import db
        from services.finding_state_service import transition_finding_status
        from utils.audit import system_actor
        doc = _sarif(_result('a', 'src/a.py', 1, ACCEPTED), _result('d', 'src/d.py', 4))
        self.reimport(doc)
        finding = self.findings()['src/a.py']
        ok, error = transition_finding_status(
            db.session, finding.id, 'false_p', False, actor=system_actor('Reviewer'),
            actor_email='reviewer@example.test', actor_name='Reviewer', reason='Not a real suppression.')
        self.assertTrue(ok, error)
        self.reimport(doc)
        self.assertEqual(self.trace(self.findings()['src/a.py']).state, 'human_reopened')
        closed = self.reimport(_sarif(_result('d', 'src/d.py', 4)))
        self.assertEqual(closed.findings_closed, 1)

        test_import = self.reimport(doc)
        finding = self.findings()['src/a.py']
        self.assertTrue(finding.active)
        self.assertEqual((test_import.findings_reactivated, test_import.findings_untouched), (1, 1))
        self.assertEqual(self.outcome(test_import, finding), 'reactivated')

    def test_the_migration_runs_twice(self):
        from services.migration_service import _migrate_182_create_scanner_suppression
        _migrate_182_create_scanner_suppression(self.app)
        _migrate_182_create_scanner_suppression(self.app)
        from models import db
        from sqlalchemy import inspect
        self.assertIn('n_scanner_suppression', inspect(db.engine).get_table_names())


if __name__ == '__main__':
    unittest.main()
