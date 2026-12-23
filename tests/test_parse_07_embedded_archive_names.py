"""PARSE-07 — Dependency-Check's embedded-archive names, read as the inner file.

Plan: internal plan PARSE-07.

Dependency-Check names a file it extracted from an archive `"<outer>: <inner>"`
(`app.ear: web.war: x.jar` when nested), and its filePath runs through the
archive. Without a package URL the parser used to split that at the last colon:
component `adapter-ear1.ear`, version `" dom4j-2.1.1.jar"`. Now:

* an inner archive with a version in its name is that name and version;
* a version-less inner file inside a WebJar takes the WebJar's name and version
  (the path must say so: `/webjars/<name>/<version>/`);
* any other version-less inner file is its own name with no version;
* a package URL still wins, and shaded names and `name:version` are untouched.

The uid (`filePath|advisory`) does not change, so a stored finding keeps its
identity across the fix. The title is a label, not identity: since DC-TITLE-01 it
names the component the parser read (`<component> <version> - <advisory>`), not
the whole fileName. Migration 166 re-keys the
rows already stored, through the same function the parser uses.

Fixtures are synthetic, shaped after Dependency-Check's JSON and XML reports.
"""
import io
import json
import logging
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

SCAN_TYPE = 'Dependency Check Scan'
WEBJAR_PATH = ('/root/.m2/repository/org/webjars/swagger-ui/5.32.2/swagger-ui-5.32.2.jar/'
               'META-INF/resources/webjars/swagger-ui/5.32.2/swagger-ui-es-bundle.js')

#: (fileName, filePath, purl, expected (component, version, ecosystem)).
SHAPES = (
    ('adapter.ear: dom4j-2.1.1.jar', '/srv/app/adapter.ear/lib/dom4j-2.1.1.jar', None,
     ('dom4j', '2.1.1', '')),
    ('app.ear: web.war: jackson-databind-2.9.8.jar',
     '/srv/app/app.ear/web.war/WEB-INF/lib/jackson-databind-2.9.8.jar', None,
     ('jackson-databind', '2.9.8', '')),
    ('swagger-ui-5.32.2.jar: swagger-ui-es-bundle.js', WEBJAR_PATH, None,
     ('swagger-ui', '5.32.2', '')),
    ('app.ear: internal-util.jar', '/srv/app/app.ear/lib/internal-util.jar', None,
     ('internal-util.jar', '', '')),
    ('portal.ear: liquibase-core-3.5.3.jar: jquery.js',
     '/srv/app/portal.ear/lib/liquibase-core-3.5.3.jar/META-INF/jquery.js', None,
     ('jquery.js', '', '')),
)

#: Shapes the fix must leave exactly as they were.
UNCHANGED = (
    ('adapter.ear: dom4j-2.1.1.jar', '/srv/app/adapter.ear/lib/dom4j-2.1.1.jar', 'pkg:maven/org.dom4j/dom4j@2.1.1',
     ('dom4j', '2.1.1', 'maven')),
    ('graphql-java-230521-nf-execution.jar (shaded: com.google.guava:guava:30.0-jre)',
     '/root/.m2/graphql-java-230521-nf-execution.jar', None,
     ('graphql-java-230521-nf-execution.jar (shaded: com.google.guava:guava', '30.0-jre)', '')),
    ('yargs-parser:5.0.0', '/src/package-lock.json?yargs-parser', None, ('yargs-parser', '5.0.0', '')),
    ('tomcat-embed-core-11.0.24.jar', '/srv/app/lib/tomcat-embed-core-11.0.24.jar', None,
     ('tomcat-embed-core', '11.0.24', '')),
)


def _cve(index):
    return f'CVE-2020-{10000 + index}'


def _json_report(shapes):
    deps = []
    for index, (file_name, file_path, purl, _expected) in enumerate(shapes):
        dep = {'fileName': file_name, 'filePath': file_path,
               'vulnerabilities': [{'name': _cve(index), 'severity': 'HIGH', 'description': 'd'}]}
        if purl:
            dep['packages'] = [{'id': purl}]
        deps.append(dep)
    return json.dumps({'reportSchema': '1.1', 'scanInfo': {'engineVersion': '12.1.0'},
                       'projectInfo': {'name': 'demo'}, 'dependencies': deps}).encode()


def _xml_report(shapes, *, nested_identifiers=False):
    parts = []
    for index, (file_name, file_path, purl, _expected) in enumerate(shapes):
        identifiers = ''
        if purl:
            package = f'<package confidence="HIGH"><id>{purl}</id></package>'
            identifiers = (f'<identifiers><identifiers>{package}</identifiers></identifiers>' if nested_identifiers
                           else f'<identifiers>{package}</identifiers>')
        parts.append(f'<dependency><fileName>{file_name}</fileName><filePath>{file_path}</filePath>{identifiers}'
                     f'<vulnerabilities><vulnerability><name>{_cve(index)}</name><severity>HIGH</severity>'
                     f'<description>d</description></vulnerability></vulnerabilities></dependency>')
    return ('<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.4.0.xsd">'
            f'<dependencies>{"".join(parts)}</dependencies></analysis>').encode()


def _parse(payload, filename):
    from services.parsers import _predefined_parsers
    return _predefined_parsers()[SCAN_TYPE].parse_report(io.BytesIO(payload), filename).findings


class EmbeddedNamesTestCase(unittest.TestCase):
    """What the parser reads. No database."""

    def _check(self, shapes, *, nested_identifiers=False):
        for shape, payload, filename in (
                ('json', _json_report(shapes), 'dc.json'),
                ('xml', _xml_report(shapes, nested_identifiers=nested_identifiers), 'dc.xml')):
            findings = _parse(payload, filename)
            self.assertEqual(len(findings), len(shapes))
            for index, (finding, (file_name, file_path, _purl, expected)) in enumerate(zip(findings, shapes)):
                with self.subTest(shape=shape, file_name=file_name):
                    self.assertEqual((finding.component_name, finding.component_version, finding.ecosystem),
                                     expected)
                    # The identity a stored finding is matched by does not move.
                    self.assertEqual(finding.unique_id_from_tool, f'{file_path}|{_cve(index)}')
                    # DC-TITLE-01: the title names the component that was read, not the scanned file.
                    name, version, _ecosystem = expected
                    label = f'{name} {version}' if version else name
                    self.assertEqual(finding.title, f'{label} - {_cve(index)}')

    def test_an_embedded_file_is_read_as_itself(self):
        self._check(SHAPES)

    def test_a_package_url_shaded_names_and_plain_names_are_untouched(self):
        self._check(UNCHANGED)

    def test_a_package_nested_one_level_deeper_in_xml_identifiers_is_read(self):
        # DefectDojo's sample writes <identifiers><identifiers><package>; the
        # parser only looked at direct children and fell back to the file name.
        self._check(UNCHANGED[:1], nested_identifiers=True)

    def test_the_webjar_rule_needs_the_webjar_path(self):
        # Same name, but nothing says the jar is a WebJar: its version is not the script's.
        shape = (('swagger-ui-5.32.2.jar: swagger-ui-es-bundle.js',
                  '/srv/app/lib/swagger-ui-5.32.2.jar/static/swagger-ui-es-bundle.js', None,
                  ('swagger-ui-es-bundle.js', '', '')),)
        self._check(shape)

    def test_a_version_less_inner_file_is_counted_as_unresolved(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        parser = DependencyCheckParser()
        with self.assertLogs('services.parsers.owasp_dep_check', level='INFO') as logs:
            parser.parse(io.BytesIO(_json_report(SHAPES[3:5])), 'dc.json')
        self.assertTrue(any('2 dependency entries' in r.getMessage() for r in logs.records), logs.output)


class SharedRuleTestCase(unittest.TestCase):
    """The parser and migration 166 must agree: the migration rebuilds the
    fileName from what the old parser stored and asks the same function."""

    def test_the_old_split_rebuilds_the_file_name_exactly(self):
        for file_name, _path, _purl, _expected in SHAPES:
            with self.subTest(file_name=file_name):
                name, _, version = file_name.rpartition(':')
                self.assertTrue(version.startswith(' '))
                self.assertEqual(f'{name}:{version}', file_name)

    def test_the_migration_input_gives_what_the_parser_gives(self):
        from services.parsers.owasp_dep_check import resolve_embedded_component
        for file_name, file_path, _purl, (component, version, _eco) in SHAPES:
            with self.subTest(file_name=file_name):
                name, _, old_version = file_name.rpartition(':')
                self.assertEqual(resolve_embedded_component(f'{name}:{old_version}', file_path),
                                 (component, version))

    def test_names_that_are_not_embedded_are_refused(self):
        from services.parsers.owasp_dep_check import resolve_embedded_component
        # The purl row's name IS embedded: there the purl wins in the parser, not here.
        for file_name, file_path, purl, _expected in UNCHANGED:
            if purl:
                continue
            with self.subTest(file_name=file_name):
                self.assertIsNone(resolve_embedded_component(file_name, file_path))

    def test_only_a_colon_space_outside_parentheses_separates(self):
        from services.parsers.owasp_dep_check import split_embedded_name
        self.assertEqual(split_embedded_name('a.ear: b.war: c-1.0.jar'), (['a.ear', 'b.war'], 'c-1.0.jar'))
        self.assertEqual(split_embedded_name('x.jar (shaded: g:a:1)'), ([], 'x.jar (shaded: g:a:1)'))
        self.assertEqual(split_embedded_name('app.ear: x.jar (shaded: g:a:1)'), (['app.ear'], 'x.jar (shaded: g:a:1)'))
        self.assertEqual(split_embedded_name('yargs-parser:5.0.0'), ([], 'yargs-parser:5.0.0'))


class FixtureTestCase(unittest.TestCase):
    """tests/fixtures/parsers/Dependency Check Scan/embedded-archives.{json,xml}: the shapes in the report formats,
    read the same way from either."""

    EXPECTED = [('dom4j', '2.1.1', ''), ('jackson-databind', '2.9.8', ''), ('swagger-ui', '5.32.2', ''),
                ('internal-util.jar', '', ''), ('jquery.js', '', ''), ('commons-text', '1.9', 'maven'),
                ('graphql-java-230521-nf-execution.jar (shaded: com.google.guava:guava', '30.0-jre)', ''),
                ('yargs-parser', '5.0.0', '')]

    def test_both_formats_read_every_shape_alike(self):
        from tests import parser_fixtures as fx
        for filename in ('embedded-archives.json', 'embedded-archives.xml'):
            with self.subTest(fixture=filename):
                result = fx.parse_fixture(SCAN_TYPE, filename)
                self.assertIs(result.format_valid, True)
                self.assertEqual([(f.component_name, f.component_version, f.ecosystem) for f in result.findings],
                                 self.EXPECTED)


# ---------------------------------------------------------------------------
# Migration 166 and the import, against PostgreSQL
# ---------------------------------------------------------------------------

#: The report the DB tests import: every embedded shape, a shaded name, and two
#: copies of one jar in two archives, with one CVE (organizer decision D7).
DB_SHAPES = SHAPES + (
    UNCHANGED[1],
    ('other.ear: dom4j-2.1.1.jar', '/srv/app/other.ear/lib/dom4j-2.1.1.jar', None, ('dom4j', '2.1.1', '')),
)
COLLIDING = (0, len(DB_SHAPES) - 1)  # adapter.ear and other.ear dom4j, same CVE below
EMBEDDED = [shape for shape in DB_SHAPES if shape[3][1] != '30.0-jre)']   # everything but the shaded name


def _db_report():
    deps = []
    for index, (file_name, file_path, purl, _expected) in enumerate(DB_SHAPES):
        cve = _cve(0) if index in COLLIDING else _cve(index)
        deps.append({'fileName': file_name, 'filePath': file_path,
                     'vulnerabilities': [{'name': cve, 'severity': 'HIGH', 'description': 'd'}]})
    return io.BytesIO(json.dumps({'reportSchema': '1.1', 'scanInfo': {'engineVersion': '12.1.0'},
                                  'projectInfo': {'name': 'demo'}, 'dependencies': deps}).encode())


# The advisory verdict thread the import starts (and, with ADV-13, the content check it runs) would update
# n_finding while the migration holds its row locks: mocked, it cannot deadlock the test.
@patch("services.notification_service.NotificationService.schedule_scan_notification")
@patch("services.ai_review_service.trigger_batch_ai_review")
@patch("services.advisory_verdict_service.trigger_advisory_verdict_evaluation")
class Migration166TestCase(unittest.TestCase):

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        from models.native import NativeProject
        self.db = _db
        self.db.session.add(NativeProject(name='parse07-project', dedup_enabled=True))
        self.db.session.commit()
        self.build = 0

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, *, old_parser=False):
        """Import the report; `old_parser` reads it the way the parser before PARSE-07 did (last-colon split)."""
        from contextlib import nullcontext
        from services.import_service import ImportService
        self.build += 1
        svc = ImportService(self.db.session)
        common = dict(product_name='parse07-project', project_name='web', environment_name='dev',
                      scan_type=SCAN_TYPE, service='web', branch_tag='main',
                      test_title='OWASP Dependency Check', build_id=str(self.build))
        old = (patch('services.parsers.owasp_dep_check.resolve_embedded_component', return_value=None)
               if old_parser else nullcontext())
        with old:
            if self.build > 1:
                svc.reimport_scan(file_obj=_db_report(), filename='dc.json', close_old_findings=True, **common)
            else:
                svc.import_scan(file_obj=_db_report(), filename='dc.json', **common)
        self.db.session.commit()

    def _rows(self):
        from models.native import NativeFinding
        return {f.file_path: f for f in self.db.session.query(NativeFinding).order_by(NativeFinding.id)}

    def _run_166(self):
        from services.migration_service import _migrate_166_rekey_embedded_archive_components
        _migrate_166_rekey_embedded_archive_components(self.app)
        self.db.session.expire_all()

    def _state(self):
        return {path: (f.id, f.component_name, f.component_version, f.hash_code, f.unique_id_from_tool, f.title,
                       f.active) for path, f in self._rows().items()}

    def _expected_hashes(self):
        """What the new parser computes for each row of the report."""
        from services.dedup_service import DedupService
        from services.parsers.owasp_dep_check import DependencyCheckParser
        dedup = DedupService(self.db.session)
        return {pf.file_path: dedup.compute_hash(pf, SCAN_TYPE)
                for pf in DependencyCheckParser().parse(_db_report(), 'dc.json')}

    def test_the_old_parser_stored_the_shape_the_migration_looks_for(self, *_mocks):
        self._import(old_parser=True)
        rows = self._rows()
        self.assertEqual(len(rows), len(DB_SHAPES))
        for file_name, file_path, _purl, _expected in EMBEDDED:
            with self.subTest(file_name=file_name):
                self.assertTrue(rows[file_path].component_version.startswith(' '))

    def test_a_new_report_with_one_jar_in_two_archives_is_one_finding(self, *_mocks):
        # Organizer decision D7 (a): one library, version and CVE in a project is one finding, as Dependency-Check's
        # own relatedDependencies has it. The second copy merges into the first.
        self._import()
        rows = self._rows()
        self.assertEqual(len(rows), len(DB_SHAPES) - 1)
        merged = [f for path, f in rows.items() if path in (DB_SHAPES[COLLIDING[0]][1], DB_SHAPES[COLLIDING[1]][1])]
        self.assertEqual(len(merged), 1)
        # The finding keeps the first copy's identity and shows the path of the last copy the import matched.
        self.assertEqual(merged[0].unique_id_from_tool, f'{DB_SHAPES[COLLIDING[0]][1]}|{_cve(0)}')
        self.assertEqual((merged[0].component_name, merged[0].component_version), ('dom4j', '2.1.1'))
        self._import()
        self.assertEqual(len(self._rows()), len(DB_SHAPES) - 1, 'a reimport does not split them again')

    def test_the_migration_re_keys_in_place_and_keeps_the_history(self, *_mocks):
        from models.dashboard import AIReview
        from models.native import (NativeNote, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
                                   NativeNoFixAutoRA)
        from services.no_fix_auto_ra_service import decision_input_fingerprint
        self._import(old_parser=True)
        rows = self._rows()
        dom4j = rows[SHAPES[0][1]]
        closed = rows[SHAPES[1][1]]
        closed.active = False
        self.db.session.add(NativeNote(finding_id=dom4j.id, entry='triaged by hand'))
        ra = NativeRiskAcceptance(name='keep me', status='approved')
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=dom4j.id))
        self.db.session.add(AIReview(finding_id=dom4j.id, status_type='AUTO_TRIAGE', user_email='ai@example.com',
                                     verdict='confirmed'))
        tracking = NativeNoFixAutoRA(finding_id=dom4j.id, ecosystem='unknown', package_name='adapter.ear',
                                     installed_version=' dom4j-2.1.1.jar', status='active')
        self.db.session.add(tracking)
        self.db.session.flush()
        tracking.decision_inputs = decision_input_fingerprint(self.db.session, dom4j, tracking)
        self.db.session.commit()
        before = self._state()

        with self.assertLogs('services.migration_service', level='INFO') as logs:
            self._run_166()

        after = self._state()
        expected_hashes = self._expected_hashes()
        for file_name, file_path, _purl, (component, version, _eco) in EMBEDDED:
            with self.subTest(file_name=file_name):
                row_id, name, row_version, hash_code, uid, title, _active = after[file_path]
                self.assertEqual((name, row_version), (component, version))
                self.assertEqual(hash_code, expected_hashes[file_path])
                # id, uid and title are the finding's identity and history: untouched.
                self.assertEqual((row_id, uid, title), (before[file_path][0], before[file_path][4],
                                                        before[file_path][5]))
        self.assertFalse(after[SHAPES[1][1]][6], 'a closed finding is repaired and stays closed')
        self.assertEqual(after[UNCHANGED[1][1]], before[UNCHANGED[1][1]], 'a shaded name is not touched')

        self.assertEqual(self.db.session.query(NativeNote).filter_by(finding_id=dom4j.id, entry='triaged by hand')
                         .count(), 1)
        self.assertEqual(self.db.session.query(NativeRiskAcceptanceFinding).filter_by(finding_id=dom4j.id).count(), 1)
        self.assertEqual(self.db.session.query(AIReview).filter_by(finding_id=dom4j.id).count(), 1)

        tracking = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=dom4j.id).one()
        self.assertIsNone(tracking.decision_inputs, 'the decision rested on the old identity: re-decide')
        self.assertEqual(tracking.installed_version, '2.1.1')
        self.assertIsNone(tracking.next_check_at)

        messages = ' '.join(logs.output)
        self.assertIn('166', messages)
        self.assertIn(f"{len(EMBEDDED)} Dependency-Check finding", messages)

    def test_the_migration_runs_on_a_database_from_before_169(self, *_mocks):
        # FDI-07 B2: an older database (a restored backup) reaches 166 before 169 and 170 have added n_finding's SAST
        # columns. The migration must read only the columns it needs, not the current model's whole row, including
        # through the No-Fix revalidation it triggers.
        from sqlalchemy import text
        from models.native import NativeNoFixAutoRA
        from services.no_fix_auto_ra_service import decision_input_fingerprint
        self._import(old_parser=True)
        dom4j = self._rows()[SHAPES[0][1]]
        tracking = NativeNoFixAutoRA(finding_id=dom4j.id, ecosystem='unknown', package_name='adapter.ear',
                                     installed_version=' dom4j-2.1.1.jar', status='active')
        self.db.session.add(tracking)
        self.db.session.flush()
        tracking.decision_inputs = decision_input_fingerprint(self.db.session, dom4j, tracking)
        self.db.session.commit()
        dom4j_id = dom4j.id
        self.db.session.execute(text('ALTER TABLE n_finding DROP COLUMN sast_identity, '
                                     'DROP COLUMN sast_relocation_blocked'))
        self.db.session.commit()
        self.db.session.expunge_all()

        self._run_166()

        rows = dict(((path, (name, version)) for path, name, version in self.db.session.execute(text(
            'SELECT file_path, component_name, component_version FROM n_finding')).all()))
        for file_name, file_path, _purl, (component, version, _eco) in EMBEDDED:
            with self.subTest(file_name=file_name):
                self.assertEqual(rows[file_path], (component, version))
        inputs, installed = self.db.session.execute(text(
            'SELECT decision_inputs, installed_version FROM n_no_fix_auto_ra WHERE finding_id = :id'),
            {'id': dom4j_id}).one()
        self.assertIsNone(inputs, 'the revalidation ran too')
        self.assertEqual(installed, '2.1.1')

    def test_existing_rows_that_now_collide_are_counted_not_merged(self, *_mocks):
        # Rows stored before PARSE-07 keep their own uids, so both stay; only the count is reported.
        self._import(old_parser=True)
        with self.assertLogs('services.migration_service', level='WARNING') as logs:
            self._run_166()
        rows = self._rows()
        first, second = rows[DB_SHAPES[COLLIDING[0]][1]], rows[DB_SHAPES[COLLIDING[1]][1]]
        self.assertEqual(first.hash_code, second.hash_code)
        self.assertNotEqual(first.id, second.id)
        self.assertTrue(first.active and second.active)
        self.assertTrue(any('1 identity' in line for line in logs.output), logs.output)

    def test_a_second_run_changes_nothing(self, *_mocks):
        self._import(old_parser=True)
        self._run_166()
        once = self._state()
        self._run_166()
        self.assertEqual(self._state(), once)

    def test_a_reimport_after_the_migration_matches_every_row_and_changes_nothing(self, *_mocks):
        self._import(old_parser=True)
        self._run_166()
        before = self._state()
        with patch('services.no_fix_auto_ra_service.revalidate_tracking_for_finding') as revalidate:
            self._import()
        # Same rows, same ids, same identity, nothing closed or opened.
        self.assertEqual(self._state(), before)
        revalidate.assert_not_called()

    def test_the_import_repairs_a_row_written_in_the_deploy_window(self, *_mocks):
        """An old pod may still import with the old parser after the migration ran (rolling deploy)."""
        self._import(old_parser=True)
        self._run_166()
        self._import(old_parser=True)          # the old pod writes the old shape back
        self.assertTrue(self._rows()[SHAPES[0][1]].component_version.startswith(' '))
        self._import()                         # the next import on a new pod repairs it
        after = self._state()
        expected_hashes = self._expected_hashes()
        for file_name, file_path, _purl, (component, version, _eco) in EMBEDDED:
            with self.subTest(file_name=file_name):
                self.assertEqual(after[file_path][1:3], (component, version))
                self.assertEqual(after[file_path][3], expected_hashes[file_path])
        self.assertEqual(len(after), len(DB_SHAPES), 'no finding was forked')


if __name__ == '__main__':
    unittest.main()
