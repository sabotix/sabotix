"""Real cross-branch importer concurrency, opt-in disposable localhost PG only.

Uses the guarded stream-03 fixture (lifecycle_release_test / lifecycle_test).
Never point LIFECYCLE_TEST_PG_URL at a database containing useful data.
"""
import io
import json
import threading
import time
import uuid
import zlib
from datetime import date
from unittest.mock import patch

import pytest
from sqlalchemy import text

from test_stream_03_repair_postgresql import pg_app, fresh_context  # noqa: F401


@pytest.mark.parametrize('late_empty', [False, True])
def test_cross_branch_concurrent_imports_serialize_before_dedup_and_ordering(pg_app, late_empty):
    from models import db
    from models.native import NativeFinding, NativeFindingObservation, NativeTest
    from services.import_service import ImportService
    from services.scan_stream_service import StreamKey, stream_lock_name

    payload = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'app', 'Results': [{
        'Target': 'package-lock.json', 'Vulnerabilities': [{
            'VulnerabilityID': 'CVE-2026-12345', 'PkgName': 'lodash',
            'InstalledVersion': '4.17.15', 'Severity': 'HIGH',
        }],
    }]}).encode()
    clean = b'{"SchemaVersion":2,"ArtifactName":"app","Results":[]}'
    kwargs = dict(product_name=f'stream04-{uuid.uuid4().hex}', project_name='backend',
                  environment_name='Development', scan_type='Trivy Scan',
                  filename='scan.json', test_title='Container', service='api', scan_date=date.today())
    entered, release, second_entered = threading.Event(), threading.Event(), threading.Event()
    results, errors = {}, []
    original = ImportService._execute_import

    def guarded(self, **kw):
        if kw['build_id'] == '200':
            entered.set()
            assert release.wait(10), 'test did not release first importer'
        elif kw['build_id'] == '100':
            second_entered.set()
        return original(self, **kw)

    def run(build, branch, content):
        with pg_app.app_context():
            try:
                result = ImportService(db.session).reimport_scan(
                    **kwargs, file_obj=io.BytesIO(content), branch_tag=branch,
                    commit_hash=('a' if build == '200' else 'b') * 40, build_id=build)
                results[build] = (result.findings_new, result.findings_closed)
            except Exception as exc:
                errors.append(exc)
            finally:
                db.session.remove()

    with patch('services.ai_review_service.trigger_batch_ai_review'), patch(
            'services.no_fix_auto_ra_service.trigger_no_fix_check'):
        seed = ImportService(db.session).reimport_scan(
            **kwargs, file_obj=io.BytesIO(clean), branch_tag='seed', build_id='1')
        env_id, tool_id = seed.test.environment_id, seed.test.scan_tool_id
        lock_id = zlib.crc32(stream_lock_name(StreamKey(
            env_id, tool_id, 'Container', 'api', 'repair-branch')).encode())
        db.session.commit()
        first = threading.Thread(target=run, args=('200', 'dev', payload), daemon=True)
        second = threading.Thread(target=run, args=(
            '100', 'feature/late', clean if late_empty else payload), daemon=True)
        with patch.object(ImportService, '_execute_import', guarded):
            try:
                first.start()
                assert entered.wait(10), errors
                second.start()
                deadline = time.monotonic() + 5
                waiting = False
                while time.monotonic() < deadline:
                    with db.engine.connect() as conn:
                        waiting = conn.execute(text(
                            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype='advisory' "
                            "AND objid=:lock_id AND NOT granted)"), {'lock_id': lock_id}).scalar()
                    if waiting or errors or second_entered.is_set():
                        break
                    time.sleep(0.05)
                assert waiting, 'second branch must wait on the same real PostgreSQL lock'
                assert not second_entered.is_set(), 'dedup/order check ran before lock acquisition'
            finally:
                release.set()
                first.join(15)
                if second.ident is not None:
                    second.join(15)
        assert not first.is_alive() and not second.is_alive()
        assert not errors, errors
        assert results['200'] == (1, 0)
        assert results['100'] == (0, 0)
        db.session.expire_all()
        finding = db.session.query(NativeFinding).join(NativeTest).filter(
            NativeTest.environment_id == env_id).one()
        assert finding.active
        if not late_empty:
            observation = db.session.query(NativeFindingObservation).filter_by(
                finding_id=finding.id, build_id='100').one()
            assert observation.run_authority == 'superseded'


def test_cross_branch_orphan_detection_postgresql(pg_app):
    from datetime import datetime, timezone
    from models import db
    from models.native import NativeTest
    from services.scan_stream_service import find_orphan_streams
    from test_stream_03_repair_postgresql import _fixture

    _, _, old, _, _ = _fixture(uuid.uuid4().hex)
    recent = NativeTest(environment_id=old.environment_id, scan_tool_id=old.scan_tool_id,
                        title=old.title, service=old.service, branch_tag='feature/new',
                        scan_date=date.today(), created=datetime.now(timezone.utc))
    db.session.add(recent)
    db.session.commit()
    assert find_orphan_streams(db.session, environment_id=old.environment_id) == []
