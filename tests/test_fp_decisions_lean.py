"""`FindingsService.false_positive_decisions` loads five columns, in chunks, not two whole rows per finding.

The old implementation (one statement, `NativeFalsePositive` and `NativeAppUser` as whole entities) is kept here as the
oracle. The new one must return the same dict on findings with no, one and several decisions, a retired bundle, a
bundle whose author is gone and ids that span more than one chunk; and its statement count must not grow with the
number of findings (it grows by one per chunk of ids, and only then).
"""
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from app import create_app
from models import db
from models.native import (
    NativeAppUser, NativeEnvironment, NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding,
    NativeProduct, NativeProject, NativeScanTool, NativeTest,
)
from services import findings_service
from services.findings_service import FindingsService
from tests import pg_support, sql_counter

HEAVY = 'long text ' * 200


def old_false_positive_decisions(session, finding_ids):
    """The implementation as it was: whole bundle and user rows, one statement for every id."""
    rows = (
        session.query(NativeFalsePositiveFinding.finding_id, NativeFalsePositive, NativeAppUser)
        .join(NativeFalsePositive, NativeFalsePositive.id == NativeFalsePositiveFinding.false_positive_id)
        .outerjoin(NativeAppUser, NativeAppUser.id == NativeFalsePositive.created_by_id)
        .filter(NativeFalsePositiveFinding.finding_id.in_(finding_ids), NativeFalsePositive.retired_at.is_(None))
        .order_by(NativeFalsePositive.created_at.desc())
        .all()
    )
    decisions = {}
    for finding_id, bundle, author in rows:
        decisions.setdefault(finding_id, []).append({
            'justification': bundle.justification,
            'decided_by': (author.email if author else None),
            'decided_at': bundle.created_at.isoformat() if bundle.created_at else None,
            'review_due': bundle.review_date.isoformat() if bundle.review_date else None,
        })
    return decisions


class FalsePositiveDecisionsLeanTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        portfolio = NativeProduct(name='LEAN')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='lean service', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='main', product_id=project.id)
        tool = NativeScanTool(name='Dependency Check')
        db.session.add_all([env, tool])
        db.session.flush()
        scan = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='SCA', scan_date=date.today())
        db.session.add(scan)
        db.session.flush()
        self.scan_id = scan.id
        self.analyst = NativeAppUser(username='analyst', email='analyst@example.com')
        self.second = NativeAppUser(username='second', email='second@example.com')
        db.session.add_all([self.analyst, self.second])
        db.session.commit()
        self.analyst_id, self.second_id = self.analyst.id, self.second.id
        self._clock = 0

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    # -- fixtures ---------------------------------------------------------

    def _finding(self, name):
        finding = NativeFinding(
            test_id=self.scan_id, title=name, severity='High', date=date.today(), active=False, false_p=True,
            description=HEAVY, mitigation=HEAVY, impact=HEAVY)
        db.session.add(finding)
        db.session.flush()
        return finding.id

    def _decide(self, finding_ids, justification, *, author='analyst', retired=False, review=None, minute=None):
        """One bundle over `finding_ids`, with distinct creation times so the order is defined."""
        self._clock += 1
        users = {'analyst': self.analyst_id, 'second': self.second_id, None: None}
        bundle = NativeFalsePositive(
            name=f'FP {self._clock}', justification=justification, created_by_id=users[author], review_date=review,
            created_at=datetime(2026, 9, 1, 12, minute if minute is not None else self._clock % 60, self._clock % 60,
                                tzinfo=timezone.utc),
            retired_at=datetime(2026, 9, 2, tzinfo=timezone.utc) if retired else None)
        db.session.add(bundle)
        db.session.flush()
        for finding_id in finding_ids:
            db.session.add(NativeFalsePositiveFinding(false_positive_id=bundle.id, finding_id=finding_id))
        db.session.flush()
        return bundle.id

    def _compare(self, finding_ids):
        db.session.commit()
        db.session.expunge_all()
        new = FindingsService(db.session).false_positive_decisions(finding_ids)
        db.session.expunge_all()
        old = old_false_positive_decisions(db.session, finding_ids)
        db.session.expunge_all()
        self.assertEqual(new, old)
        return new, old

    # -- equality with the old implementation -----------------------------

    def test_none_one_and_several_decisions_a_retired_bundle_and_a_missing_author(self):
        none = self._finding('no decision')
        one = self._finding('one decision')
        several = self._finding('several decisions')
        retired_only = self._finding('only a retired decision')
        no_author = self._finding('author gone')
        self._decide([one], 'Dead code.', review=date(2027, 1, 15))
        self._decide([several], 'First reading.', author='analyst')
        self._decide([several], 'Second reading.', author='second', review=date(2026, 12, 1))
        self._decide([several, one], 'Third, shared with another finding.', author='analyst')
        self._decide([retired_only], 'Withdrawn.', retired=True)
        self._decide([several], 'Also withdrawn.', retired=True)
        self._decide([no_author], 'Written by someone since deleted.', author=None)

        new, _old = self._compare([none, one, several, retired_only, no_author])

        self.assertNotIn(none, new)
        self.assertNotIn(retired_only, new)
        self.assertEqual(len(new[one]), 2)
        self.assertEqual([d['justification'] for d in new[several]],
                         ['Third, shared with another finding.', 'Second reading.', 'First reading.'],
                         'newest first, as every caller reads it')
        self.assertIsNone(new[no_author][0]['decided_by'])
        self.assertEqual(new[several][1]['decided_by'], 'second@example.com')
        self.assertEqual(new[one][1]['review_due'], '2027-01-15')
        self.assertIsNone(new[several][0]['review_due'])
        self.assertEqual(set(new[one][0]), {'justification', 'decided_by', 'decided_at', 'review_due'})

    def test_ids_in_more_than_one_chunk_give_the_same_result(self):
        ids = []
        for index in range(9):
            finding_id = self._finding(f'finding {index}')
            ids.append(finding_id)
            for round_ in range(index % 3):
                self._decide([finding_id], f'decision {index}.{round_}', author='second' if round_ else 'analyst')
        self._decide(ids[::2], 'one bundle over several chunks')
        with patch.object(findings_service, 'FALSE_POSITIVE_DECISION_CHUNK', 2):
            db.session.commit()
            db.session.expunge_all()
            chunked = FindingsService(db.session).false_positive_decisions(ids)
        db.session.expunge_all()
        self.assertEqual(chunked, old_false_positive_decisions(db.session, ids))
        self.assertGreater(len(chunked), 5)
        self.assertTrue(any(len(decisions) > 1 for decisions in chunked.values()))

    def test_a_repeated_id_does_not_repeat_its_decisions(self):
        ids = [self._finding(f'finding {index}') for index in range(5)]
        for finding_id in ids:
            self._decide([finding_id], 'only once')
        db.session.commit()
        repeated = ids + ids[:3] + ids
        with patch.object(findings_service, 'FALSE_POSITIVE_DECISION_CHUNK', 2):
            result = FindingsService(db.session).false_positive_decisions(repeated)
        self.assertEqual(result, old_false_positive_decisions(db.session, ids))
        self.assertTrue(all(len(decisions) == 1 for decisions in result.values()))

    def test_an_empty_list_and_any_iterable_work(self):
        a = self._finding('a')
        self._decide([a], 'x')
        db.session.commit()
        service = FindingsService(db.session)
        self.assertEqual(service.false_positive_decisions([]), {})
        self.assertEqual(service.false_positive_decisions({a}), old_false_positive_decisions(db.session, [a]))
        self.assertEqual(service.false_positive_decisions(iter([a])), old_false_positive_decisions(db.session, [a]))

    # -- the SQL ----------------------------------------------------------

    def _statements(self, ids):
        db.session.commit()
        db.session.expunge_all()
        with sql_counter.statements(db.engine) as seen:
            FindingsService(db.session).false_positive_decisions(ids)
        return list(seen)

    def test_it_selects_columns_not_whole_rows(self):
        a = self._finding('a')
        self._decide([a], 'x')
        seen = self._statements([a])
        self.assertEqual(len(seen), 1)
        select_list = seen[0].split(' FROM ')[0]
        for unused in ('n_false_positive.name', 'n_false_positive.owner_id', 'n_false_positive.retired_by_id',
                       'n_false_positive.retired_reason', 'n_app_user.username', 'n_app_user.first_name',
                       'n_app_user.last_name'):
            self.assertNotIn(unused, select_list)
        for used in ('n_false_positive.justification', 'n_false_positive.created_at',
                     'n_false_positive.review_date', 'n_app_user.email'):
            self.assertIn(used, select_list)

    def test_the_statement_count_does_not_grow_with_the_findings(self):
        small = [self._finding(f'small {i}') for i in range(6)]
        for finding_id in small:
            self._decide([finding_id], 'x')
        small_seen = self._statements(small)

        large = small + [self._finding(f'large {i}') for i in range(60)]
        for finding_id in large[6:]:
            self._decide([finding_id], 'y')
            self._decide([finding_id], 'z', author='second')
        large_seen = self._statements(large)

        self.assertEqual(len(small_seen), 1, small_seen)
        self.assertEqual(len(large_seen), len(small_seen), large_seen)

    def test_one_statement_per_chunk_and_no_more(self):
        ids = [self._finding(f'f {i}') for i in range(7)]
        for finding_id in ids:
            self._decide([finding_id], 'x')
        with patch.object(findings_service, 'FALSE_POSITIVE_DECISION_CHUNK', 3):
            seen = self._statements(ids)
        self.assertEqual(len(seen), 3, seen)       # 3 + 3 + 1


if __name__ == '__main__':
    unittest.main()
