"""Opt-in REAL PostgreSQL check for hierarchy-04; never accepts cluster URLs.

Run against a disposable, localhost-only database via LIFECYCLE_TEST_PG_URL.
No production credentials, external providers or data repair are involved.

Why this cannot live in the SQLite suite: the change stops writing a shadow
`n_project` row for every environment created from the Config UI and inserts
`n_environment.project_id` as NULL instead. The comment that stood there
claimed the shadow row was needed "for database FK integrity". SQLite would
accept the NULL either way — it does not enforce foreign keys unless
`PRAGMA foreign_keys` is on, which this application never turns on, and a
column left NOT NULL by a migration that only ran on PostgreSQL would still
look fine there. Only a real, migrated PostgreSQL schema can answer whether
the claim was true.
"""
import os
import uuid

import pytest

from tests import pg_support
from sqlalchemy import create_engine, inspect, make_url, text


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
        app.config['WTF_CSRF_ENABLED'] = False
        with app.app_context():
            assert db.engine.dialect.name == 'postgresql'
            yield app
            db.session.remove()
            db.engine.dispose()


@pytest.fixture(autouse=True)
def fresh_context(pg_app):
    """Each test gets its own application context.

    The outer one is module-scoped so the schema is built once, but Flask-Login
    caches the resolved user on `g`, which lives on the *application* context —
    not the request. Sharing one context across tests would therefore let the
    first test's user answer the second test's requests, and every access check
    after the first would be measuring the wrong person. It also gives each
    test a session that reads the database rather than the previous test's
    identity map.
    """
    from models import db
    with pg_app.app_context():
        yield
        db.session.remove()


def _project_with_maintainer(tag):
    """A Project, a portfolio above it, and a user who may manage it."""
    from models import db, User
    from models.native import (NativeProduct, NativeProject, NativeAppUser,
                               NativeProjectMember)

    user = User(id=f'h04pg-{tag}', name='H04 PG', email=f'h04pg-{tag}@test.com')
    user.role = 'user'
    db.session.add(user); db.session.flush()
    db.session.add(NativeAppUser(email=user.email, first_name='H04', last_name='PG',
                                 username=user.id))

    portfolio = NativeProduct(name=f'PG H04 {tag}')
    db.session.add(portfolio); db.session.flush()
    project = NativeProject(name=f'pg-h04-{tag}', prod_type_id=portfolio.id)
    db.session.add(project); db.session.flush()
    db.session.add(NativeProjectMember(product_id=project.id, user_id=user.id,
                                       access_level='maintainer'))
    db.session.commit()
    return project, user


def _client_for(pg_app, user):
    client = pg_app.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = user.id
        sess['_fresh'] = True
    return client


def test_the_column_the_removed_row_was_said_to_protect_is_nullable(pg_app):
    """The "FK integrity" claim, checked against the migrated schema itself."""
    from models import db
    column = {c['name']: c for c in inspect(db.engine).get_columns('n_environment')}['project_id']
    assert column['nullable'] is True


def test_creating_an_environment_inserts_project_id_null_and_no_engagement(pg_app):
    from models import db
    from models.native import NativeEngagement, NativeEnvironment
    tag = uuid.uuid4().hex[:8]
    project, user = _project_with_maintainer(tag)
    engagements_before = db.session.query(NativeEngagement).count()

    name = f'PGENV{tag}'
    resp = _client_for(pg_app, user).post(
        f'/config/products/{project.id}/environments',
        data={'action': 'create', 'name': name, 'type': 'ci_cd', 'status': 'active'},
        follow_redirects=True)
    assert resp.status_code == 200

    created = db.session.query(NativeEnvironment).filter_by(name=name).one()
    assert created.product_id == project.id
    assert created.project_id is None
    assert db.session.query(NativeEngagement).count() == engagements_before


def test_the_row_is_readable_back_through_its_project(pg_app):
    """A NULL `project_id` must not put the row outside its Project's set."""
    from models import db
    from models.native import NativeProject
    tag = uuid.uuid4().hex[:8]
    project, user = _project_with_maintainer(tag)

    name = f'PGENVREAD{tag}'
    client = _client_for(pg_app, user)
    client.post(f'/config/products/{project.id}/environments',
                data={'action': 'create', 'name': name, 'type': 'ci_cd', 'status': 'active'},
                follow_redirects=True)

    db.session.expire_all()
    owned = {e.name for e in db.session.get(NativeProject, project.id).environments}
    assert name in owned
    assert name in client.get(f'/config/products/{project.id}/environments').get_data(as_text=True)


def test_an_environment_cannot_be_written_into_another_project(pg_app):
    from models import db
    from models.native import NativeEnvironment
    tag = uuid.uuid4().hex[:8]
    mine, user = _project_with_maintainer(tag)
    theirs, _ = _project_with_maintainer(f'{tag}b')

    name = f'PGCROSS{tag}'
    _client_for(pg_app, user).post(
        f'/config/products/{theirs.id}/environments',
        data={'action': 'create', 'name': name, 'type': 'ci_cd', 'status': 'active'},
        follow_redirects=True)

    assert db.session.query(NativeEnvironment).filter_by(name=name).first() is None


def test_an_existing_engagement_linked_environment_survives_an_edit(pg_app):
    """The legacy link is preserved on the real schema, not just in SQLite."""
    from models import db
    from models.native import NativeEngagement, NativeEnvironment
    tag = uuid.uuid4().hex[:8]
    project, user = _project_with_maintainer(tag)

    engagement = NativeEngagement(product_id=project.id, name=f'eng-{tag}')
    db.session.add(engagement); db.session.flush()
    env = NativeEnvironment(product_id=project.id, project_id=engagement.id,
                            name=f'PGLEGACY{tag}', type='ci_cd', status='active')
    db.session.add(env); db.session.commit()
    env_id, engagement_id = env.id, engagement.id

    _client_for(pg_app, user).post(
        f'/config/products/{project.id}/environments',
        data={'action': 'edit', 'id': env_id, 'name': f'PGLEGACYRENAMED{tag}',
              'type': 'ci_cd', 'status': 'active'},
        follow_redirects=True)

    db.session.expire_all()
    refreshed = db.session.get(NativeEnvironment, env_id)
    assert refreshed.name == f'PGLEGACYRENAMED{tag}'
    assert refreshed.project_id == engagement_id
    assert db.session.get(NativeEngagement, engagement_id) is not None
