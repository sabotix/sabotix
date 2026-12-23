"""Opt-in REAL PostgreSQL check for finding deletion; never accepts cluster URLs.

Run against a disposable, localhost-only database via LIFECYCLE_TEST_PG_URL.
No production credentials, external providers or data repair are involved.

Why this cannot live in the SQLite suite: `n_finding.duplicate_of_id` is a
foreign key with no `ondelete`, and SQLite does not enforce foreign keys unless
`PRAGMA foreign_keys` is turned on, which this application never does. So on
SQLite the pre-fix code deletes happily and leaves a pointer to a row that is
gone — wrong, but silently wrong. PostgreSQL is where the same delete raises
and, because the route commits once, rolls the entire deletion back. A green
SQLite run says nothing about either outcome.
"""
import os
import uuid
from datetime import date

import pytest

from tests import pg_support
from sqlalchemy import create_engine, make_url, text


@pytest.fixture(scope='module')
def pg_app():
    url = pg_support.schema_url(pg_support.reset_schema())

    from unittest.mock import patch
    with patch.dict(os.environ, DATABASE_URL=url, NATIVE_DATABASE_URL=url,
                    DISABLE_SCHEDULER='1', SKIP_MIGRATIONS='0', CACHE_TYPE='SimpleCache'):
        from app import create_app
        from models import db
        app = create_app()
        app.config['TESTING'] = True
        with app.app_context():
            assert db.engine.dialect.name == 'postgresql'
            yield app
            db.session.remove()
            db.engine.dispose()


def _two_environments(app):
    """One environment to delete, and another whose finding points into it."""
    from models import db
    from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                               NativeScanTool, NativeTest, NativeFinding)
    tag = uuid.uuid4().hex[:8]

    portfolio = NativeProduct(name=f'PG A02 {tag}')
    db.session.add(portfolio); db.session.flush()
    product = NativeProject(name=f'pg-a02-{tag}', prod_type_id=portfolio.id)
    other_product = NativeProject(name=f'pg-a02-other-{tag}', prod_type_id=portfolio.id)
    db.session.add_all([product, other_product]); db.session.flush()

    doomed_env = NativeEnvironment(product_id=product.id, name=f'doomed-{tag}',
                                   type='ci_cd', status='active')
    other_env = NativeEnvironment(product_id=other_product.id, name=f'other-{tag}',
                                  type='ci_cd', status='active')
    db.session.add_all([doomed_env, other_env]); db.session.flush()

    tool = NativeScanTool(name=f'Tool {tag}')
    db.session.add(tool); db.session.flush()
    doomed_test = NativeTest(environment_id=doomed_env.id, scan_tool_id=tool.id,
                             scan_date=date.today())
    other_test = NativeTest(environment_id=other_env.id, scan_tool_id=tool.id,
                            scan_date=date.today())
    db.session.add_all([doomed_test, other_test]); db.session.flush()

    original = NativeFinding(test_id=doomed_test.id, title=f'original {tag}', severity='High',
                             date=date.today(), active=True)
    db.session.add(original); db.session.flush()
    copy = NativeFinding(test_id=other_test.id, title=f'copy {tag}', severity='High',
                         date=date.today(), active=True, duplicate=True,
                         duplicate_of_id=original.id, duplicate_algorithm='hash')
    db.session.add(copy)
    db.session.commit()
    return doomed_env, copy


def test_deleting_the_original_of_an_out_of_scope_duplicate_succeeds(pg_app):
    """The delete that PostgreSQL used to refuse outright.

    Without the cleanup, `n_finding_duplicate_of_id_fkey` rejects the DELETE and
    the route's single commit takes the whole deletion down with it — the
    environment, and every finding under it, silently stay.
    """
    from models import db
    from models.native import NativeEnvironment, NativeFinding
    from services.finding_deletion_service import (
        detach_finding_dependents, finding_scope_for_environments)

    doomed_env, copy = _two_environments(pg_app)
    copy_id, env_id = copy.id, doomed_env.id

    detach_finding_dependents(db.session, finding_scope_for_environments([env_id]))
    db.session.delete(db.session.get(NativeEnvironment, env_id))
    db.session.commit()

    assert db.session.get(NativeEnvironment, env_id) is None
    survivor = db.session.get(NativeFinding, copy_id)
    assert survivor is not None, 'the out-of-scope copy must survive'
    assert survivor.duplicate_of_id is None
    assert survivor.duplicate is False, (
        'a duplicate of a deleted original is excluded from the robust active set — '
        'promoting it back is what keeps it in the risk picture')


def test_without_the_cleanup_postgresql_refuses_the_delete(pg_app):
    """The precondition, asserted rather than assumed.

    If this ever stops raising, the fix above is no longer the thing keeping the
    delete working and this suite would be passing for the wrong reason.
    """
    from sqlalchemy.exc import IntegrityError
    from models import db
    from models.native import NativeEnvironment

    doomed_env, _copy = _two_environments(pg_app)
    env_id = doomed_env.id

    with pytest.raises(IntegrityError):
        db.session.delete(db.session.get(NativeEnvironment, env_id))
        db.session.commit()
    db.session.rollback()

    assert db.session.get(NativeEnvironment, env_id) is not None, (
        'the failed delete rolls back entirely, which is how this stayed invisible')


def test_unlinked_dependents_are_removed_on_postgresql(pg_app):
    """The four plain-integer references, on the dialect that runs in production."""
    from models import db
    from models.dashboard import AIReview, AIReviewJob, FindingClassification, IssueLink
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    from services.finding_deletion_service import (
        detach_finding_dependents, finding_scope_for_environments)

    doomed_env, _copy = _two_environments(pg_app)
    doomed = (db.session.query(NativeFinding)
              .join(NativeTest, NativeFinding.test_id == NativeTest.id)
              .filter(NativeTest.environment_id == doomed_env.id).one())
    db.session.add_all([
        FindingClassification(finding_id=doomed.id, source_type='sca'),
        IssueLink(finding_id=doomed.id, tracker_type='gitlab',
                  issue_url='https://gitlab.example/issues/1'),
        AIReview(finding_id=doomed.id, status_type='ai', user_email='pg@test.com',
                 user_name='PG', verdict='needs_review'),
        AIReviewJob(finding_id=doomed.id, flow='single', status='queued'),
    ])
    db.session.commit()
    doomed_id, env_id = doomed.id, doomed_env.id

    result = detach_finding_dependents(db.session, finding_scope_for_environments([env_id]))
    db.session.delete(db.session.get(NativeEnvironment, env_id))
    db.session.commit()

    assert result.total_rows_deleted == 4
    assert 'gitlab.example' in result.audit_detail()
    for model in (FindingClassification, IssueLink, AIReview, AIReviewJob):
        assert db.session.query(model).filter_by(finding_id=doomed_id).count() == 0
