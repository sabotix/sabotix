from tests import pg_support
import os
import pytest
from datetime import datetime, timezone, timedelta
from app import create_app
from models import db
from models.dashboard import AIReview
from services.analytics import get_ai_review_stats



@pytest.fixture
def app_ctx():
    pg_support.reset_schema()
    app = create_app()
    app.config['TESTING'] = True
    with app.app_context():
        db.create_all()
        yield app

def test_get_ai_review_stats(app_ctx):
    with app_ctx.app_context():
        now = datetime.now(timezone.utc)
        r1 = AIReview(finding_id=1, status_type='false_p', user_email='a@b.com', verdict='agree', reverted=False, created_at=now - timedelta(days=5))
        r2 = AIReview(finding_id=2, status_type='false_p', user_email='a@b.com', verdict='agree', reverted=False, created_at=now - timedelta(days=10))
        r3 = AIReview(finding_id=3, status_type='risk_accepted', user_email='a@b.com', verdict='flagged', reverted=True, created_at=now - timedelta(days=20))
        r4 = AIReview(finding_id=4, status_type='false_p', user_email='a@b.com', verdict='disagree', reverted=False, created_at=now - timedelta(days=100)) # Out of 90-day window

        db.session.add_all([r1, r2, r3, r4])
        db.session.commit()

        stats = get_ai_review_stats(days=90)
        assert stats['total'] == 3
        assert stats['agree'] == 2
        assert stats['flagged'] == 1
        assert stats['reverted'] == 1
        assert stats['pct_agree'] == 66
        assert stats['pct_flagged'] == 33
        assert stats['pct_reverted'] == 33


def test_get_ai_review_stats_current_verdict_spelling(app_ctx):
    """Regression: AIReview.verdict is written as 'confirmed'/'flagged' by
    services/ai_review_service.py (not the legacy 'agree'/'disagree' this
    older test above uses) — the stats function must count these correctly
    too, not just the legacy spelling."""
    with app_ctx.app_context():
        now = datetime.now(timezone.utc)
        db.session.add_all([
            AIReview(finding_id=1, status_type='false_p', user_email='a@b.com',
                     verdict='confirmed', reverted=False, created_at=now),
            AIReview(finding_id=2, status_type='risk_accepted', user_email='a@b.com',
                     verdict='confirmed', reverted=False, created_at=now),
            AIReview(finding_id=3, status_type='false_p', user_email='a@b.com',
                     verdict='flagged', reverted=True, created_at=now),
        ])
        db.session.commit()

        stats = get_ai_review_stats(days=90)
        assert stats['total'] == 3
        assert stats['agree'] == 2
        assert stats['flagged'] == 1
        assert stats['disagree'] == 1
        assert stats['reverted'] == 1


def test_get_ai_review_stats_status_type_breakdown(app_ctx):
    with app_ctx.app_context():
        now = datetime.now(timezone.utc)
        db.session.add_all([
            AIReview(finding_id=1, status_type='false_p', user_email='a@b.com',
                     verdict='confirmed', reverted=False, created_at=now),
            AIReview(finding_id=2, status_type='false_p', user_email='a@b.com',
                     verdict='flagged', reverted=False, created_at=now),
            AIReview(finding_id=3, status_type='risk_accepted', user_email='a@b.com',
                     verdict='confirmed', reverted=False, created_at=now),
        ])
        db.session.commit()

        stats = get_ai_review_stats(days=90)
        assert stats['by_status_type']['false_p'] == 2
        assert stats['by_status_type']['risk_accepted'] == 1


def test_get_ai_review_stats_empty_returns_zeroed_by_status_type(app_ctx):
    with app_ctx.app_context():
        stats = get_ai_review_stats(days=90)
        assert stats['total'] == 0
        assert stats['by_status_type'] == {'false_p': 0, 'risk_accepted': 0}


def test_auto_fp_precision_uses_only_security_admin_assessments(app_ctx):
    from models import User

    with app_ctx.app_context():
        now = datetime.now(timezone.utc)
        admin = User(id='auto-fp-admin', email='admin@fp.test', name='Admin')
        admin.role = 'sec_admin'
        developer = User(id='auto-fp-dev', email='dev@fp.test', name='Dev')
        developer.role = 'user'
        db.session.add_all([admin, developer])
        db.session.add_all([
            AIReview(
                finding_id=101, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                verdict='flagged', assessment='false_positive', human_assessment='correct',
                assessed_by_email=admin.email, created_at=now,
            ),
            AIReview(
                finding_id=102, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                verdict='flagged', assessment='false_positive', human_assessment='incorrect',
                assessed_by_email=developer.email, created_at=now,
            ),
        ])
        db.session.commit()

        stats = get_ai_review_stats(days=90)

        assert stats['auto_fp_assessed_count'] == 1
        assert stats['auto_fp_precision'] == 100.0
        assert 0 < stats['auto_fp_precision_lower_bound'] < 100
