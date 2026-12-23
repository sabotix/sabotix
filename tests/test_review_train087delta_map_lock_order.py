"""Review of the 0.8.8 train delta (cloud/review-train087-delta): the product map's writer lock and `n_nvd_cve`.

`nvd_product_map.lock_writers` says (docstring): "Every map writer takes it before it reads or writes a row, and
`write_rows` (`n_nvd_cve`) comes after it in both paths, so the order is one."

D4: that holds only for a file of MAP_ENTRY_CAP (1,000) CVEs or more, whose `MapWriter.add` flushes (and so locks)
while the file is read. A smaller file, which is every daily feed delta and most year files of an upload, calls
`write_rows` first and `writer.finish()` (the first flush, the first `lock_writers`) after it. A large upload and a
small feed delta that share an in-scope CVE then take the two locks in opposite orders: the delta holds the
`n_nvd_cve` row and waits for the advisory lock, the upload holds the advisory lock and waits for the row. PostgreSQL
breaks the deadlock by aborting one of them (the nightly `nvd-cve` section, or the administrator's upload).
"""
import gzip
import io
import json
import os
import sys
import threading
import time
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import nvd_cve_service as nvd  # noqa: E402
from services import nvd_product_map as pmap  # noqa: E402
from tests.test_cpe_02_f4_product_map import _MapCase, nodes_of  # noqa: E402
from tests.test_cpe_02_nvd_store import _record  # noqa: E402

ACME = 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*'
IN_SCOPE = 'CVE-2026-55501'


def lines(records):
    data = b''.join(json.dumps({'cve': cve, 'cna_packages': []}).encode() + b'\n' for cve in records)
    return io.BytesIO(gzip.compress(data))


class LockOrderTestCase(_MapCase):

    def test_d4_a_small_file_takes_the_map_lock_before_it_writes_n_nvd_cve(self):
        calls = []
        real_lock, real_write = pmap.lock_writers, nvd.write_rows
        self._in_scope(IN_SCOPE)
        record = _record(cve=IN_SCOPE, configurations=[{'nodes': nodes_of(ACME)}])
        with mock.patch.object(pmap, 'lock_writers', lambda s: (calls.append('map-lock'), real_lock(s))[1]), \
                mock.patch.object(nvd, 'write_rows', lambda *a, **k: (calls.append('write_rows'), real_write(*a, **k))[1]):
            nvd.ingest_feed_file(lines([record]), self.db.session, source='feed:7')
        self.assertEqual(calls[:2], ['map-lock', 'write_rows'], calls)

    def test_d4_a_large_upload_and_a_small_feed_delta_sharing_a_cve_do_not_deadlock(self):
        from models import db
        app = self.app
        self._in_scope(IN_SCOPE)
        old = _record(cve=IN_SCOPE, modified='2026-06-01T10:00:00.000', configurations=[{'nodes': nodes_of(ACME)}])
        nvd.write_rows(self.db.session, [nvd.reduce_nvd_record(old)], source='feed:1')
        self.db.session.commit()
        new = _record(cve=IN_SCOPE, modified='2026-09-01T10:00:00.000', configurations=[{'nodes': nodes_of(ACME)}])
        filler = [_record(cve=f'CVE-2026-{60000 + i}', configurations=[{'nodes': nodes_of(
            f'cpe:2.3:a:vendor{i}:thing:*:*:*:*:*:*:*:*')}]) for i in range(pmap.MAP_ENTRY_CAP)]
        upload = gzip.compress(json.dumps({'format': 'NVD_CVE', 'version': '2.0', 'vulnerabilities': [
            {'cve': record} for record in [new, *filler]]}).encode())

        upload_at_write, go = threading.Event(), threading.Event()
        errors = {}
        real_write = nvd.write_rows

        def write_rows(*args, **kwargs):
            if threading.current_thread().name == 'upload':
                upload_at_write.set()          # the map lock is held here when the file has 1,000 CVEs or more
                go.wait(30)
            return real_write(*args, **kwargs)

        def run(name, call):
            with app.app_context():
                try:
                    call(db.session)
                except Exception as exc:                          # noqa: BLE001
                    errors[name] = f'{type(exc).__name__}: {str(exc)[:80]}'
                    db.session.rollback()
                finally:
                    db.session.remove()

        with mock.patch.object(nvd, 'write_rows', write_rows):
            uploader = threading.Thread(name='upload', target=run, args=(
                'upload', lambda s: nvd.ingest_upload(s, io.BytesIO(upload))))
            uploader.start()
            self.assertTrue(upload_at_write.wait(60), errors)
            delta = threading.Thread(name='delta', target=run, args=(
                'delta', lambda s: nvd.ingest_feed_file(lines([new]), s, source='feed:9')))
            delta.start()
            deadline = time.time() + 20
            while time.time() < deadline and delta.is_alive():
                waiting = self.db.session.execute(__import__('sqlalchemy').text(
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")).scalar()
                self.db.session.rollback()
                if waiting:
                    break
                time.sleep(0.2)
            go.set()
            uploader.join(40)
            delta.join(40)
        self.assertEqual(errors, {}, 'one of the two writers was killed by the deadlock detector')
