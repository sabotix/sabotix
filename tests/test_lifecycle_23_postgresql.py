"""Opt-in REAL PostgreSQL check for the bulk product delete; never accepts
cluster URLs. Run against a disposable, localhost-only database via
LIFECYCLE_TEST_PG_URL. No production credentials or data repair are involved.

Why this cannot live in the SQLite suite: the whole contract of a hand-written
bulk delete is its ORDER. Every foreign key into this hierarchy is `ON DELETE
NO ACTION` (checked on the live database 2026-09-11), so a table deleted too
late raises and the route's single commit takes the entire deletion down with
it. SQLite does not enforce foreign keys at all unless `PRAGMA foreign_keys` is
on, which this application never sets — so on SQLite *any* order passes, and a
green run there is not evidence about this at all.

The second thing proven here can only be proven here too: `n_finding
.duplicate_of_id` points inside the set being deleted, and a single bulk
`DELETE ... WHERE id IN (...)` removes both the referencing and the referenced
row in one statement. That is legal because the constraint is NO ACTION rather
than RESTRICT, which lets PostgreSQL defer the check to the end of the
statement. The service module asserts that in a comment; this asserts it
against a real server.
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


def _loaded_product(tag, *, findings=4):
    """A product carrying one of everything the delete has to clear."""
    from models import db
    from models.native import (NativeAppUser, NativeEngagement, NativeEnvironment,
                               NativeFinding, NativeFindingObservation, NativeNote,
                               NativeProduct, NativeProject, NativeScanTool,
                               NativeTest, NativeTestImport)

    portfolio = NativeProduct(name=f'PG L23 {tag}')
    db.session.add(portfolio); db.session.flush()
    product = NativeProject(name=f'pg-l23-{tag}', prod_type_id=portfolio.id)
    db.session.add(product); db.session.flush()
    engagement = NativeEngagement(name=f'eng-{tag}', product_id=product.id)
    db.session.add(engagement); db.session.flush()
    env = NativeEnvironment(product_id=product.id, project_id=engagement.id,
                            name=f'dev-{tag}', type='ci_cd', status='active')
    db.session.add(env); db.session.flush()
    tool = NativeScanTool(name=f'Tool {tag}')
    db.session.add(tool); db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    test_import = NativeTestImport(test_id=test.id)
    db.session.add(test_import); db.session.flush()

    author = NativeAppUser(email=f'{tag}@l23.test', first_name='A', last_name='',
                           username=f'l23-{tag}')
    db.session.add(author); db.session.flush()

    made = []
    for i in range(findings):
        f = NativeFinding(test_id=test.id, title=f'{tag}-f{i}', severity='High',
                          date=date.today(), active=True)
        db.session.add(f); db.session.flush()
        db.session.add(NativeNote(finding_id=f.id, entry='note', author_id=author.id))
        db.session.add(NativeFindingObservation(
            test_import_id=test_import.id, finding_id=f.id, test_id=test.id,
            environment_id=env.id, outcome='new'))
        made.append(f)

    # The self-reference: a duplicate whose original is also inside the scope.
    made[-1].duplicate = True
    made[-1].duplicate_of_id = made[0].id
    made[-1].duplicate_algorithm = 'hash'
    db.session.commit()
    return product, env, made


def test_a_whole_product_is_deleted_in_the_order_postgresql_demands(pg_app):
    """Every foreign key here is NO ACTION: one table cleared too late and
    PostgreSQL refuses the statement, which is the only reason the order in
    services/finding_deletion_service.py is written out by hand."""
    from models import db
    from models.native import (NativeEnvironment, NativeFinding, NativeNote,
                               NativeProject, NativeTest)
    from services.finding_deletion_service import delete_product

    tag = uuid.uuid4().hex[:8]
    product, env, findings = _loaded_product(tag)
    product_id, env_id = product.id, env.id
    finding_ids = [f.id for f in findings]

    delete_product(db.session, product_id)
    db.session.commit()

    assert db.session.get(NativeProject, product_id) is None
    assert db.session.get(NativeEnvironment, env_id) is None
    assert db.session.query(NativeFinding).filter(
        NativeFinding.id.in_(finding_ids)).count() == 0
    assert db.session.query(NativeNote).filter(
        NativeNote.finding_id.in_(finding_ids)).count() == 0


def test_a_duplicate_and_its_original_go_in_the_same_statement(pg_app):
    """`duplicate_of_id` points inside the scope. NO ACTION defers the check to
    the end of the statement, so one bulk DELETE covering both rows is legal —
    asserted here rather than assumed in a comment."""
    from models import db
    from models.native import NativeFinding
    from services.finding_deletion_service import delete_product

    tag = uuid.uuid4().hex[:8]
    product, _, findings = _loaded_product(tag)
    product_id = product.id
    original_id, duplicate_id = findings[0].id, findings[-1].id

    # Precondition: the pointer really is inside the set about to be deleted.
    assert db.session.get(NativeFinding, duplicate_id).duplicate_of_id == original_id

    delete_product(db.session, product_id)
    db.session.commit()

    assert db.session.get(NativeFinding, original_id) is None
    assert db.session.get(NativeFinding, duplicate_id) is None


def test_a_duplicate_outside_the_scope_survives_as_a_standalone_finding(pg_app):
    """The other half of the same foreign key: a pointer from a product that is
    NOT being deleted has to be cleared, not followed."""
    from models import db
    from models.native import NativeFinding
    from services.finding_deletion_service import delete_product

    tag = uuid.uuid4().hex[:8]
    doomed, _, doomed_findings = _loaded_product(f'{tag}a')
    keeper, _, keeper_findings = _loaded_product(f'{tag}b')

    survivor = keeper_findings[1]
    survivor.duplicate = True
    survivor.duplicate_of_id = doomed_findings[0].id
    survivor.duplicate_algorithm = 'hash'
    db.session.commit()

    doomed_id, survivor_id = doomed.id, survivor.id

    delete_product(db.session, doomed_id)
    db.session.commit()

    refreshed = db.session.get(NativeFinding, survivor_id)
    assert refreshed is not None, 'a finding in another product was deleted'
    assert refreshed.duplicate_of_id is None
    assert refreshed.duplicate is False


def test_an_open_delete_does_not_block_an_import_into_another_product(pg_app):
    """The delete runs in one transaction and holds row locks until commit. That
    is only safe if the locks are confined to what is being deleted.

    A second connection writes a finding into a DIFFERENT product while the
    delete is still open and uncommitted, and must not wait for it. The bounded
    `statement_timeout` is what makes a failure show up as a failure instead of
    the suite hanging.
    """
    from models import db
    from models.native import NativeFinding, NativeProject
    from services.finding_deletion_service import delete_product

    tag = uuid.uuid4().hex[:8]
    doomed, _, _ = _loaded_product(f'{tag}a', findings=6)
    keeper, _, keeper_findings = _loaded_product(f'{tag}b', findings=1)
    doomed_id = doomed.id
    keeper_test_id = keeper_findings[0].test_id

    delete_product(db.session, doomed_id)  # deliberately NOT committed yet

    other = create_engine(pg_support.schema_url())
    try:
        with other.begin() as connection:
            connection.execute(text("SET LOCAL statement_timeout = '5s'"))
            connection.execute(text(
                "INSERT INTO n_finding (test_id, title, severity, date, active,"
                " verified, false_p, duplicate, out_of_scope, risk_accepted,"
                " is_manual, kev_listed, under_review, state_version)"
                " VALUES (:t, :title, 'Low', CURRENT_DATE, true,"
                " false, false, false, false, false, false, false, false, 0)"),
                {'t': keeper_test_id, 'title': f'concurrent {tag}'})
    finally:
        other.dispose()

    db.session.commit()

    assert db.session.get(NativeProject, doomed_id) is None
    assert db.session.query(NativeFinding).filter(
        NativeFinding.title == f'concurrent {tag}').count() == 1, \
        'the concurrent write was lost'


def test_deleting_one_environment_leaves_its_siblings_referentially_intact(pg_app):
    """Environment delete is the same machinery with a narrower scope; the
    foreign keys it has to respect are identical."""
    from models import db
    from models.native import (NativeEnvironment, NativeFinding, NativeScanTool,
                               NativeTest)
    from services.finding_deletion_service import delete_environments

    tag = uuid.uuid4().hex[:8]
    product, env, findings = _loaded_product(tag)

    sibling = NativeEnvironment(product_id=product.id, name=f'prod-{tag}',
                                type='ci_cd', status='active')
    db.session.add(sibling); db.session.flush()
    tool = db.session.query(NativeScanTool).filter_by(name=f'Tool {tag}').one()
    sibling_test = NativeTest(environment_id=sibling.id, scan_tool_id=tool.id,
                              scan_date=date.today())
    db.session.add(sibling_test); db.session.flush()
    kept = NativeFinding(test_id=sibling_test.id, title=f'{tag}-kept', severity='Low',
                         date=date.today(), active=True)
    db.session.add(kept)
    db.session.commit()

    env_id, sibling_id, kept_id = env.id, sibling.id, kept.id

    delete_environments(db.session, [env_id])
    db.session.commit()

    assert db.session.get(NativeEnvironment, env_id) is None
    assert db.session.get(NativeEnvironment, sibling_id) is not None
    assert db.session.get(NativeFinding, kept_id) is not None
