"""Opt-in REAL PostgreSQL checks for scan-stream adoption; never accepts cluster URLs.

Run against a disposable, localhost-only database via LIFECYCLE_TEST_PG_URL.
No production credentials, external providers or data repair are involved.

What only PostgreSQL can answer here: adoption reads a stream, decides from what
it read, and then rewrites which stream those rows belong to. If the importer
can land in the middle of that, close-old chooses its candidates against one
stream membership and commits against another. The exclusion is an advisory
lock, and an advisory lock either excludes the other party or it does not —
SQLite's lockfile stand-in cannot demonstrate which.
"""
import os
import uuid
import zlib
from datetime import date, datetime, timedelta, timezone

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


def _fork(app, *, now=None):
    """An orphaned stream and the live stream that superseded it."""
    from models import db
    from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                               NativeScanTool, NativeTest, NativeFinding)
    now = now or datetime(2026, 9, 10, 12, 0, 0)
    tag = uuid.uuid4().hex[:8]

    portfolio = NativeProduct(name=f'PG portfolio {tag}')
    db.session.add(portfolio); db.session.flush()
    project = NativeProject(name=f'PG project {tag}', prod_type_id=portfolio.id)
    db.session.add(project); db.session.flush()
    env = NativeEnvironment(name=f'dev-{tag}', product_id=project.id)
    db.session.add(env); db.session.flush()
    tool = NativeScanTool(name=f'Tool {tag}')
    db.session.add(tool); db.session.flush()

    old = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=None,
                     service='platform', branch_tag='dev', scan_date=date.today(),
                     created=now - timedelta(days=60))
    live = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='OWASP Dependency Check',
                      service='platform', branch_tag='dev', scan_date=date.today(),
                      created=now - timedelta(days=1))
    db.session.add_all([old, live]); db.session.flush()
    db.session.add(NativeFinding(test_id=old.id, title=f'stuck {tag}', severity='High',
                                 date=date.today(), active=True, hash_code=f'h-{tag}'))
    db.session.commit()
    return env, tool, old, live, now


def test_adoption_excludes_the_importer_on_the_same_advisory_lock(pg_app):
    """The lock adoption takes is the one the importer waits on.

    Asserted from a second connection, against the lock id the importer's own
    key string produces — not against a constant this test made up, which would
    prove only that the test and the code agree with each other.
    """
    from models import db
    from services.scan_stream_service import StreamKey, adopt_scan_stream, stream_lock_name

    env, tool, old, live, _ = _fork(pg_app)
    source = StreamKey(env.id, tool.id, None, 'platform', 'dev')
    target = StreamKey(env.id, tool.id, 'OWASP Dependency Check', 'platform', 'dev')
    lock_id = zlib.crc32(stream_lock_name(source).encode('utf-8'))

    observer = create_engine(pg_support.schema_url())
    try:
        adopt_scan_stream(db.session, source, target)
        # Still inside adoption's transaction: the importer would block here.
        with observer.connect() as conn:
            held = conn.execute(text('SELECT pg_try_advisory_xact_lock(:i)'),
                                {'i': lock_id}).scalar()
            assert held is False, 'adoption must hold the importer stream lock'

        db.session.commit()

        # Released with the transaction, not left behind for the next caller.
        with observer.connect() as conn:
            free = conn.execute(text('SELECT pg_try_advisory_xact_lock(:i)'),
                                {'i': lock_id}).scalar()
            assert free is True, 'the lock must release when the transaction ends'
    finally:
        db.session.rollback()
        observer.dispose()


def test_adoption_also_holds_the_target_stream_lock(pg_app):
    """Both sides are rewritten, so both sides are excluded.

    Locking only the source would let an import land in the target stream while
    adoption is deciding what to merge into it.
    """
    from models import db
    from services.scan_stream_service import StreamKey, adopt_scan_stream, stream_lock_name

    env, tool, old, live, _ = _fork(pg_app)
    source = StreamKey(env.id, tool.id, None, 'platform', 'dev')
    target = StreamKey(env.id, tool.id, 'OWASP Dependency Check', 'platform', 'dev')
    target_lock = zlib.crc32(stream_lock_name(target).encode('utf-8'))

    observer = create_engine(pg_support.schema_url())
    try:
        adopt_scan_stream(db.session, source, target)
        with observer.connect() as conn:
            held = conn.execute(text('SELECT pg_try_advisory_xact_lock(:i)'),
                                {'i': target_lock}).scalar()
            assert held is False, 'adoption must hold the target stream lock too'
    finally:
        db.session.rollback()
        observer.dispose()


def test_detection_and_adoption_round_trip_on_postgresql(pg_app):
    """The queries themselves, on the dialect that actually runs them.

    Aggregates, HAVING, the NULL-tolerant scan-tool filter and the bulk
    collision join all behave differently enough between SQLite and PostgreSQL
    that a green SQLite suite is not evidence about either.
    """
    from models import db
    from models.native import NativeTest
    from services.scan_stream_service import (StreamKey, adopt_scan_stream,
                                              find_orphan_streams, orphan_stream_report)

    env, tool, old, live, now = _fork(pg_app)

    orphans = find_orphan_streams(db.session, environment_id=env.id, now=now)
    assert len(orphans) == 1
    assert orphans[0].stream.key.test_title is None
    assert orphans[0].successor.key.test_title == 'OWASP Dependency Check'

    report = orphan_stream_report(db.session, environment_id=env.id, now=now)
    assert len(report) == 1
    assert report[0]['product_name'].startswith('PG project')

    source = StreamKey(env.id, tool.id, None, 'platform', 'dev')
    target = StreamKey(env.id, tool.id, 'OWASP Dependency Check', 'platform', 'dev')
    result = adopt_scan_stream(db.session, source, target)
    db.session.commit()

    assert result.tests_moved == 1
    assert result.moved_test_ids == (old.id,)
    assert db.session.get(NativeTest, old.id).title == 'OWASP Dependency Check'
    assert find_orphan_streams(db.session, environment_id=env.id, now=now) == []


def test_streams_with_no_scan_tool_are_not_dropped_by_the_null_filter(pg_app):
    """`IN (...)` never matches NULL, and a test with no scan tool is a stream.

    Dropping it would hide exactly the under-populated legacy rows this module
    exists to find — and hide them silently, since nothing would report a gap.
    """
    from models import db
    from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                               NativeTest, NativeFinding)
    from services.scan_stream_service import find_orphan_streams

    now = datetime(2026, 9, 10, 12, 0, 0)
    tag = uuid.uuid4().hex[:8]
    portfolio = NativeProduct(name=f'PG null portfolio {tag}')
    db.session.add(portfolio); db.session.flush()
    project = NativeProject(name=f'PG null project {tag}', prod_type_id=portfolio.id)
    db.session.add(project); db.session.flush()
    env = NativeEnvironment(name=f'nulldev-{tag}', product_id=project.id)
    db.session.add(env); db.session.flush()

    old = NativeTest(environment_id=env.id, scan_tool_id=None, title=None,
                     service='platform', branch_tag='dev', scan_date=date.today(),
                     created=now - timedelta(days=60))
    live = NativeTest(environment_id=env.id, scan_tool_id=None, title='live',
                      service='platform', branch_tag='dev', scan_date=date.today(),
                      created=now - timedelta(days=1))
    db.session.add_all([old, live]); db.session.flush()
    db.session.add(NativeFinding(test_id=old.id, title=f'null tool {tag}', severity='High',
                                 date=date.today(), active=True))
    db.session.commit()

    orphans = find_orphan_streams(db.session, environment_id=env.id, now=now)
    assert len(orphans) == 1
    assert orphans[0].stream.key.scan_tool_id is None
