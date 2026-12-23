"""DC-TITLE-01: a Dependency-Check finding's title names the component, not the scanned file.

The parser titled every finding `<fileName> - <name>`. For a library Dependency-Check found inside a build output the
file is a hashed chunk (`main-be90e00a3c0a73d4.js - CVE-2025-29927`, component nextjs 12.0.1) or an archive path
(`swagger-ui-5.10.3.jar: swagger-ui-bundle.js`, component DOMPurify). The title is now `<component> <version> - <name>`,
`<component> - <name>` without a version, and the file's name as before when nothing identified a component. No
identity moves (tests/parser_identity_lock.py pins that). Migration 273 rewrites stored rows whose title is provably
the old generated one, and only their title.
"""
import io
import json
import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

SCAN_TYPE = 'Dependency Check Scan'
CHUNK = ('main-be90e00a3c0a73d4.js', '/builds/portal/web/out/_next/static/chunks/main-be90e00a3c0a73d4.js',
         'pkg:javascript/nextjs@12.0.1', 'CVE-2025-29927')
EMBEDDED = ('swagger-ui-5.10.3.jar: swagger-ui-bundle.js', '/app/lib/swagger-ui-5.10.3.jar/swagger-ui-bundle.js',
            'pkg:javascript/DOMPurify@2.4.7', 'CVE-2024-45801')

#: (fileName, filePath, purl or None, vulnerability name) -> the title the parser must give.
CASES = {
    'resolved with a version (hashed chunk)': (CHUNK, 'nextjs 12.0.1 - CVE-2025-29927'),
    'resolved with a version (embedded jar: file.js)': (EMBEDDED, 'DOMPurify 2.4.7 - CVE-2024-45801'),
    'resolved without a version (embedded file, no purl)': (
        ('swagger-ui-5.10.3.jar: swagger-ui-bundle.js', '/app/lib/swagger-ui-5.10.3.jar/swagger-ui-bundle.js',
         None, 'GHSA-mmhx-hmjr-r674'),
        'swagger-ui-bundle.js - GHSA-mmhx-hmjr-r674'),
    'archive name with its version': (
        ('commons-text-1.9.jar', '/app/lib/commons-text-1.9.jar', None, 'CVE-2022-42889'),
        'commons-text 1.9 - CVE-2022-42889'),
    'unresolved: the file name, as before': (
        ('vendor-bundle', '/app/static/vendor-bundle', None, 'CVE-2020-11022'),
        'vendor-bundle - CVE-2020-11022'),
}


def _json_report(file_name, file_path, purl, name):
    dep = {'fileName': file_name, 'filePath': file_path,
           'vulnerabilities': [{'source': 'NVD', 'name': name, 'severity': 'HIGH', 'description': f'about {name}'}]}
    if purl:
        dep['packages'] = [{'id': purl}]
    return io.BytesIO(json.dumps({'reportSchema': '1.1', 'dependencies': [dep]}).encode())


def _xml_report(file_name, file_path, purl, name):
    identifiers = f'<identifiers><package><id>{purl}</id></package></identifiers>' if purl else ''
    return io.BytesIO(f"""<?xml version="1.0"?>
<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.2.5.xsd">
  <dependencies>
    <dependency>
      <fileName>{file_name}</fileName>
      <filePath>{file_path}</filePath>
      {identifiers}
      <vulnerabilities><vulnerability><name>{name}</name><severity>HIGH</severity>
        <description>about {name}</description></vulnerability></vulnerabilities>
    </dependency>
  </dependencies>
</analysis>""".encode())


def _parse(report, filename):
    from services.parsers.owasp_dep_check import DependencyCheckParser
    findings = DependencyCheckParser().parse(report, filename)
    assert len(findings) == 1, findings
    return findings[0]


class ParserTitleTest(unittest.TestCase):
    """Both branches, one rule; the file stays in file_path and no identity field moves."""

    def test_json_and_xml_titles(self):
        for label, ((file_name, file_path, purl, name), title) in CASES.items():
            for branch, build, filename in (('json', _json_report, 'dc.json'), ('xml', _xml_report, 'dc.xml')):
                with self.subTest(case=label, branch=branch):
                    pf = _parse(build(file_name, file_path, purl, name), filename)
                    self.assertEqual(pf.title, title)
                    self.assertEqual(pf.file_path, file_path)
                    self.assertEqual(pf.unique_id_from_tool, f'{file_path}|{name}')

    def test_the_identity_is_the_same_as_before(self):
        from services.dedup_service import DedupService
        pf = _parse(_json_report(*CHUNK), 'dc.json')
        self.assertEqual((pf.component_name, pf.component_version, pf.cve), ('nextjs', '12.0.1', 'CVE-2025-29927'))
        before = DedupService(None).compute_hash(pf, SCAN_TYPE)
        pf.title = f'{CHUNK[0]} - {CHUNK[3]}'
        self.assertEqual(DedupService(None).compute_hash(pf, SCAN_TYPE), before)

    def test_the_helper(self):
        from services.parsers.owasp_dep_check import TITLE_MAX_LENGTH, dependency_check_title
        self.assertEqual(dependency_check_title('nextjs', '12.0.1', 'CVE-2025-29927', 'main.js'),
                         'nextjs 12.0.1 - CVE-2025-29927')
        self.assertEqual(dependency_check_title('jquery.js', '', 'CVE-1', 'a.jar: jquery.js'), 'jquery.js - CVE-1')
        self.assertEqual(dependency_check_title('', '', 'CVE-1', 'a.js'), 'a.js - CVE-1')
        self.assertEqual(dependency_check_title('', '', 'CVE-1'), ' - CVE-1')
        self.assertEqual(len(dependency_check_title('x' * 200, '1' * 100, 'n' * 400)), TITLE_MAX_LENGTH)


class MigrationTest(unittest.TestCase):
    """Migration 273 against PostgreSQL: the old shape only, the title only, once."""

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        from models.native import NativeEnvironment, NativeProject, NativeScanTool, NativeTest
        self.db = _db
        project = NativeProject(name='dc-title-project')
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id)
        self.db.session.add(env)
        self.db.session.flush()
        self.tests = {}
        for key, tool_name, parser_key in (('dc', SCAN_TYPE, None),
                                           ('dc-custom', 'OWASP DC (custom name)', SCAN_TYPE),
                                           ('trivy', 'Trivy Scan', 'Trivy Scan')):
            tool = self.db.session.query(NativeScanTool).filter_by(name=tool_name).first()
            if tool is None:  # the catalogue may have seeded the built-in ones
                tool = NativeScanTool(name=tool_name, parser_key=parser_key)
                self.db.session.add(tool)
                self.db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=tool_name)
            self.db.session.add(test)
            self.db.session.flush()
            self.tests[key] = test.id
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, key, title, component, version, uid, *, cve='', closed=False):
        from models.native import NativeFinding
        f = NativeFinding(test_id=self.tests[key], title=title, severity='High', component_name=component,
                          component_version=version, unique_id_from_tool=uid, cve=cve,
                          file_path=uid.rpartition('|')[0], hash_code='h' * 64, state_version=3)
        if closed:
            f.active = False
            f.mitigated = datetime(2026, 10, 1, 12, 0)
        self.db.session.add(f)
        self.db.session.flush()
        return f.id

    def _rows(self):
        from sqlalchemy import text
        return {row['id']: dict(row) for row in self.db.session.execute(text('SELECT * FROM n_finding')).mappings()}

    def test_the_old_shape_is_rewritten_once_and_nothing_else(self):
        from services.migration_service import _migrate_273_dependency_check_titles, _migration_list
        from services.parsers.owasp_dep_check import dependency_check_title
        self.assertIn('273_dependency_check_titles', [name for name, _ in _migration_list()])
        expected = {
            # a hashed build chunk, closed: every lifecycle state is relabelled
            self._finding('dc', 'main-be90e00a3c0a73d4.js - CVE-2025-29927', 'nextjs', '12.0.1',
                          f'{CHUNK[1]}|CVE-2025-29927', cve='CVE-2025-29927', closed=True):
                'nextjs 12.0.1 - CVE-2025-29927',
            # the embedded `jar: file.js` shape
            self._finding('dc', 'swagger-ui-5.10.3.jar: swagger-ui-bundle.js - CVE-2024-45801', 'DOMPurify', '2.4.7',
                          f'{EMBEDDED[1]}|CVE-2024-45801', cve='CVE-2024-45801'):
                'DOMPurify 2.4.7 - CVE-2024-45801',
            # no version, a GHSA name (cve empty: the name comes from the uid)
            self._finding('dc', 'swagger-ui-5.10.3.jar: swagger-ui-bundle.js - GHSA-mmhx-hmjr-r674',
                          'swagger-ui-bundle.js', '', f'{EMBEDDED[1]}|GHSA-mmhx-hmjr-r674'):
                'swagger-ui-bundle.js - GHSA-mmhx-hmjr-r674',
            # a path with '|' in it: the last separator is the one
            self._finding('dc', 'package-lock.json?lodash - CVE-2021-23337', 'lodash', '4.17.15',
                          '/srv/a|b/package-lock.json?lodash|CVE-2021-23337', cve='CVE-2021-23337'):
                'lodash 4.17.15 - CVE-2021-23337',
            # a scan tool that parses as Dependency-Check under another name
            self._finding('dc-custom', 'tika-core-1.21.jar - CVE-2019-10088', 'tika-core', '1.21',
                          '/m2/tika-core-1.21.jar|CVE-2019-10088', cve='CVE-2019-10088'):
                'tika-core 1.21 - CVE-2019-10088',
        }
        untouched = [
            # the component is the file name (nothing identified a library): already the new title
            self._finding('dc', 'vendor-bundle - CVE-2020-11022', 'vendor-bundle', '',
                          '/app/static/vendor-bundle|CVE-2020-11022', cve='CVE-2020-11022'),
            # a title that is not the old generated shape
            self._finding('dc', 'Edited by hand', 'nextjs', '12.0.1', f'{CHUNK[1]}|CVE-2025-30000',
                          cve='CVE-2025-30000'),
            # the name in the title is not the uid's
            self._finding('dc', 'main.js - CVE-2025-1', 'nextjs', '12.0.1', '/x/main.js|CVE-2025-2', cve='CVE-2025-2'),
            # no component name
            self._finding('dc', 'thing.js - CVE-2025-3', '', '', '/x/thing.js|CVE-2025-3', cve='CVE-2025-3'),
            self._finding('dc', 'thing2.js - CVE-2025-4', None, None, '/x/thing2.js|CVE-2025-4', cve='CVE-2025-4'),
            # a percent-encoded legacy component name (out of scope)
            self._finding('dc', 'package-lock.json?%40babel%2Fcore - CVE-2025-5', '%40babel%2Fcore', '7.0.0',
                          '/x/package-lock.json?%40babel%2Fcore|CVE-2025-5', cve='CVE-2025-5'),
            # a uid with no name
            self._finding('dc', 'nouid.js - CVE-2025-6', 'nextjs', '12.0.1', '/x/nouid.js', cve='CVE-2025-6'),
            # another scanner with the same shape
            self._finding('trivy', 'x.js - CVE-2025-7', 'lodash', '4.17.15', '/x/x.js|CVE-2025-7', cve='CVE-2025-7'),
        ]
        self.db.session.commit()
        before = self._rows()

        self.assertEqual(_migrate_273_dependency_check_titles(self.app), len(expected))
        self.db.session.expire_all()
        after = self._rows()
        for fid, title in expected.items():
            with self.subTest(finding=fid):
                self.assertEqual(after[fid]['title'], title)
                row = before[fid]
                self.assertEqual(title, dependency_check_title(row['component_name'], row['component_version'],
                                                               row['unique_id_from_tool'].rpartition('|')[2]))
                self.assertEqual({k: v for k, v in after[fid].items() if k != 'title'},
                                 {k: v for k, v in row.items() if k != 'title'})
        for fid in untouched:
            with self.subTest(untouched=fid):
                self.assertEqual(after[fid], before[fid])

        self.assertEqual(_migrate_273_dependency_check_titles(self.app), 0)
        self.db.session.expire_all()
        self.assertEqual(self._rows(), after)

    def test_an_empty_database_changes_nothing(self):
        from services.migration_service import _migrate_273_dependency_check_titles
        self.assertEqual(_migrate_273_dependency_check_titles(self.app), 0)


if __name__ == '__main__':
    unittest.main()
