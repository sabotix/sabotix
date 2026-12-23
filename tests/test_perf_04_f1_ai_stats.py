"""PERF-04-F1: get_ai_review_stats no longer joins n_finding for every review.

The oracle below is the pre-change query (one aggregate over ai_review LEFT JOIN n_finding), kept verbatim. The new
function must return the same counts in every bucket, unscoped and scoped.
"""
from datetime import date, datetime, timezone, timedelta

import pytest
from sqlalchemy import and_, func, or_

from app import create_app
from models import db
from models.dashboard import AIReview, User
from models.native import (
    NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest,
)
from services.analytics import get_ai_review_stats
from tests import pg_support
from tests import sql_counter

GONE_FINDING_ID = 987654


@pytest.fixture
def world():
    pg_support.reset_schema()
    app = create_app()
    app.config['TESTING'] = True
    with app.app_context():
        db.create_all()
        yield _seed()
        db.session.remove()


def _env(name, ptype):
    project = NativeProject(name=f'proj-{name}', prod_type_id=ptype.id)
    db.session.add(project)
    db.session.flush()
    env = NativeEnvironment(product_id=project.id, name='prod', type='ci_cd')
    db.session.add(env)
    db.session.flush()
    test = NativeTest(environment_id=env.id, scan_date=date.today())
    db.session.add(test)
    db.session.flush()
    return project, env, test


def _finding(test, title, false_p):
    f = NativeFinding(test_id=test.id, title=title, severity='High', active=True,
                      date=date.today(), false_p=false_p)
    db.session.add(f)
    db.session.flush()
    return f


def _seed():
    ptype = NativeProduct(name='Portfolio-PERF04F1')
    db.session.add(ptype)
    db.session.flush()
    proj_a, env_a, test_a = _env('a', ptype)
    proj_b, env_b, test_b = _env('b', ptype)
    fp_a = _finding(test_a, 'fp in a', True)
    ok_a = _finding(test_a, 'open in a', False)
    fp_b = _finding(test_b, 'fp in b', True)
    admin = User(id='adm_p4f1', name='Adm', email='Adm.P4F1@Test.com')
    admin.role = 'admin'
    dev = User(id='dev_p4f1', name='Dev', email='dev_p4f1@test.com')
    dev.role = 'user'
    db.session.add_all([admin, dev])

    now = datetime.now(timezone.utc)
    rows = []

    def review(finding_id, verdict, days=1.0, **kw):
        kw.setdefault('status_type', 'false_p')
        rows.append(AIReview(finding_id=finding_id, user_email='x@test.com', verdict=verdict,
                             created_at=now - timedelta(days=days), **kw))

    for fid in (fp_a.id, ok_a.id, fp_b.id, GONE_FINDING_ID):
        for verdict in ('confirmed', 'agree', 'flagged', 'disagree', 'pending'):
            for assessment in (None, '', 'correct', 'incorrect'):
                review(fid, verdict, human_assessment=assessment)
    # status types, reverted, window edges (recent, older than 7 days, outside 90 days)
    review(fp_a.id, 'flagged', status_type='risk_accepted', reverted=True)
    review(ok_a.id, 'confirmed', status_type='risk_accepted', reverted=True, days=30)
    review(fp_b.id, 'flagged', days=8)
    review(fp_a.id, 'flagged', days=120)
    review(fp_a.id, 'flagged', days=89.5)
    # auto triage: trusted (case-insensitive admin e-mail), untrusted, wrong assessment text
    for who in ('adm.p4f1@test.com', 'ADM.P4F1@TEST.COM', 'dev_p4f1@test.com', None):
        for human in ('correct', 'incorrect', None):
            review(fp_a.id, 'confirmed', status_type='AUTO_TRIAGE', assessment='false_positive',
                   human_assessment=human, assessed_by_email=who)
    review(ok_a.id, 'confirmed', status_type='AUTO_TRIAGE', assessment='true_positive',
           human_assessment='correct', assessed_by_email='adm.p4f1@test.com')
    db.session.add_all(rows)
    db.session.commit()
    return {'env_a': env_a.id, 'env_b': env_b.id, 'proj_a': proj_a.id, 'proj_b': proj_b.id}


def _old_counts(days=90, product_ids=None, environment_id=None):
    """The query as it was before PERF-04-F1: every review outer-joined to n_finding."""
    from sqlalchemy import select
    from services.user_identity import emails_with_role
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    cutoff_7d = datetime.now(timezone.utc) - timedelta(days=7)
    is_confirmed = AIReview.verdict.in_(['confirmed', 'agree'])
    is_flagged = AIReview.verdict.in_(['flagged', 'disagree'])
    has_human = AIReview.human_assessment.in_(['correct', 'incorrect'])
    not_assessed = or_(AIReview.human_assessment.is_(None), ~has_human)
    is_inferred_fp = and_(
        is_flagged,
        or_(AIReview.human_assessment.is_(None), AIReview.human_assessment == ''),
        func.coalesce(NativeFinding.false_p, False) == True  # noqa: E712
    )
    trusted = emails_with_role(['admin', 'sec_admin'])
    is_auto = and_(
        AIReview.status_type == 'AUTO_TRIAGE', AIReview.assessment == 'false_positive',
        AIReview.human_assessment.in_(['correct', 'incorrect']),
        func.lower(AIReview.assessed_by_email).in_(trusted))
    q = db.session.query(
        func.count(AIReview.id).label('total'),
        func.count().filter(is_confirmed).label('agree_cnt'),
        func.count().filter(is_flagged).label('flagged_cnt'),
        func.count().filter(AIReview.reverted == True).label('reverted_cnt'),  # noqa: E712
        func.count().filter(AIReview.status_type == 'false_p').label('status_false_p'),
        func.count().filter(AIReview.status_type == 'risk_accepted').label('status_risk_accepted'),
        func.count().filter(AIReview.human_assessment == 'correct').label('assessed_correct'),
        func.count().filter(AIReview.human_assessment == 'incorrect').label('assessed_incorrect'),
        func.count().filter(and_(AIReview.human_assessment == 'correct', is_confirmed)).label('confirmed_correct'),
        func.count().filter(and_(has_human, is_confirmed)).label('confirmed_total'),
        func.count().filter(and_(AIReview.human_assessment == 'correct', is_flagged)).label('flagged_correct'),
        func.count().filter(and_(has_human, is_flagged)).label('flagged_total'),
        func.count().filter(is_inferred_fp).label('inferred_fp_cnt'),
        func.count().filter(and_(not_assessed, AIReview.created_at >= cutoff_7d)).label('unassessed_7d'),
        func.count().filter(is_auto).label('auto_fp_count'),
        func.count().filter(and_(is_auto, AIReview.human_assessment == 'correct')).label('auto_fp_correct'),
    ).select_from(AIReview).outerjoin(
        NativeFinding, NativeFinding.id == AIReview.finding_id).filter(AIReview.created_at >= cutoff)
    if environment_id is not None or product_ids:
        sub = select(NativeFinding.id).join(NativeTest, NativeTest.id == NativeFinding.test_id)\
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
        if environment_id is not None:
            sub = sub.where(NativeEnvironment.id == environment_id)
        else:
            sub = sub.where(NativeEnvironment.product_id.in_(sorted(product_ids)))
        q = q.filter(AIReview.finding_id.in_(sub))
    return q.first()


def _assert_same(stats, old):
    assert stats['error'] is False
    assert stats['total'] == old.total
    assert stats['agree'] == old.agree_cnt
    assert stats['flagged'] == stats['disagree'] == old.flagged_cnt
    assert stats['reverted'] == old.reverted_cnt
    assert stats['by_status_type'] == {'false_p': old.status_false_p,
                                       'risk_accepted': old.status_risk_accepted}
    assert stats['assessed_correct'] == old.assessed_correct
    assert stats['assessed_incorrect'] == old.assessed_incorrect
    assert stats['assessed_count'] == old.assessed_correct + old.assessed_incorrect
    assert stats['inferred_fp_count'] == old.inferred_fp_cnt
    assert stats['unassessed_last_7d_count'] == old.unassessed_7d
    assert stats['auto_fp_assessed_count'] == old.auto_fp_count
    if old.confirmed_total:
        assert stats['confirmed_precision'] == round(old.confirmed_correct / old.confirmed_total * 100, 1)
    if old.flagged_total:
        assert stats['flagged_precision'] == round(old.flagged_correct / old.flagged_total * 100, 1)
    if old.auto_fp_count:
        assert stats['auto_fp_precision'] == round(old.auto_fp_correct / old.auto_fp_count * 100, 1)


def test_unscoped_matches_the_old_query(world):
    old = _old_counts()
    # The oracle is not trusted blindly: the buckets that only the join can fill are non-trivial.
    assert old.inferred_fp_cnt > 0
    assert old.total > old.inferred_fp_cnt
    assert old.auto_fp_count > 0
    _assert_same(get_ai_review_stats(days=90), old)


def test_inferred_count_is_exact(world):
    # flagged/disagree with NULL or '' assessment, on a false_p finding, inside 90 days:
    # fp_a and fp_b rows (2 verdicts x 2 assessments each) plus the three extras on false_p findings
    # that are inside the window (risk_accepted/reverted fp_a, 8-day fp_b, 89.5-day fp_a); not the 120-day one,
    # not the gone finding, not the open finding.
    assert get_ai_review_stats(days=90)['inferred_fp_count'] == 2 * 2 * 2 + 3


@pytest.mark.parametrize('days', [1, 7, 30, 90])
def test_windows_match(world, days):
    _assert_same(get_ai_review_stats(days=days), _old_counts(days=days))


def test_scoped_by_environment_and_product_match(world):
    for key in ('env_a', 'env_b'):
        _assert_same(get_ai_review_stats(environment_id=world[key]),
                     _old_counts(environment_id=world[key]))
    for key in ('proj_a', 'proj_b'):
        _assert_same(get_ai_review_stats(product_ids=[world[key]]),
                     _old_counts(product_ids=[world[key]]))
    both = [world['proj_a'], world['proj_b']]
    _assert_same(get_ai_review_stats(product_ids=both), _old_counts(product_ids=both))


def test_empty_scope_and_no_reviews(world):
    assert get_ai_review_stats(product_ids=[])['total'] == 0
    s = get_ai_review_stats(product_ids=[10 ** 6])
    assert s['total'] == 0 and s['inferred_fp_count'] == 0 and s['error'] is False


def test_the_inferred_count_reads_only_the_flagged_unassessed_reviews(world):
    """The plan change in the test database: the main aggregate has no join to n_finding."""
    import services.analytics as analytics
    with sql_counter.statements(db.engine) as captured:
        analytics.get_ai_review_stats(days=90)
    counts = [s for s in captured if 'FROM ai_review' in s and 'count(' in s]
    assert len(counts) == 2
    main = [s for s in counts if 'agree_cnt' in s][0]
    assert 'n_finding' not in main
    small = [s for s in counts if 'agree_cnt' not in s][0]
    assert 'JOIN n_finding' in small and 'false_p' in small
