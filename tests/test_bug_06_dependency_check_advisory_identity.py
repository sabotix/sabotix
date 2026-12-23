"""
tests/test_bug_06_dependency_check_advisory_identity.py

BUG-06 — within one Dependency-Check reimport a finding's severity flipped
(High → Info → High → Low) and its SLA deadline stayed at the highest severity.

The cause was an identity, not a duplicate: Dependency-Check's hash is
component_name + component_version + cve, and `cve` is blank for every advisory
that is not named `CVE-…` (GHSA ids, RetireJS "jquery issue: 11974"). Every such
advisory on one package version therefore shared ONE finding: the title and uid
of the first row, the severity and description of the last, and no finding at
all for the rest.

What these tests hold:

* a non-CVE advisory is identified by its own name, and a CVE row keeps exactly
  the hash it had (pinned literally, so a drift cannot hide in a recomputation);
* the import, migration 093's path and the stream repair projection compute the
  identity with the same helper, from the uid suffix for stored rows;
* an old v1 hash — still coarse — cannot re-collapse two advisories;
* rows that truly share an identity resolve to the highest severity, whatever
  their order, with at most one change and one note per finding per import;
* npm's "moderate" is Medium, and that reclassification starts its SLA today;
* a real severity change between imports recomputes the deadline under the new
  severity's policy, in both directions (user decisions, 2026-09-29).

Fixtures are synthetic, shaped after Dependency-Check's JSON report.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

SCAN_TYPE = 'Dependency Check Scan'
LOCK = '/src/web/package-lock.json?/demo-lib:1.2.3'


def _vuln(name, severity, *, cvss=None, description=None):
    v = {'name': name, 'severity': severity, 'source': 'NPM',
         'description': description or f'advisory {name}'}
    if cvss is not None:
        v['cvssv3'] = {'baseScore': cvss}
    return v


def _dep(vulns, *, file_path=LOCK, file_name='demo-lib:1.2.3', purl='pkg:npm/demo-lib@1.2.3'):
    return {'fileName': file_name, 'filePath': file_path,
            'packages': [{'id': purl}], 'vulnerabilities': vulns}


def _report(*deps):
    return io.BytesIO(json.dumps({'reportSchema': '1.1', 'dependencies': list(deps)}).encode())


def _parse(*deps):
    from services.parsers.owasp_dep_check import DependencyCheckParser
    return DependencyCheckParser().parse(_report(*deps), 'dc.json')


class _Stored:
    """A stored row's identity columns, the way the repair code sees one."""

    def __init__(self, component_name, component_version, cve, unique_id_from_tool):
        self.component_name = component_name
        self.component_version = component_version
        self.cve = cve
        self.unique_id_from_tool = unique_id_from_tool


class AdvisoryIdentityTestCase(unittest.TestCase):
    """The identity itself; no database."""

    def setUp(self):
        from services.dedup_service import DedupService
        self.dedup = DedupService(None)

    def _hash(self, pf, scan_type=SCAN_TYPE):
        return self.dedup.compute_hash(pf, scan_type)

    def test_a_cve_row_keeps_exactly_the_hash_it_had(self):
        """Pinned from the code before BUG-06: no CVE finding may move."""
        from services.parsers.base import ParsedFinding
        row = ParsedFinding(title='demo-lib:1.2.3 - CVE-2026-0001', severity='High', description='x',
                            component_name='demo-lib', component_version='1.2.3', cve='CVE-2026-0001',
                            unique_id_from_tool=f'{LOCK}|CVE-2026-0001')
        self.assertEqual(self._hash(row),
                         'bda7b5e9ce62d0399b7b4efdff736b59efdb9a7bf908efabc88b87952259745e')

    def test_a_cve_row_hash_does_not_depend_on_its_uid(self):
        """The CVE, not the uid suffix, is the advisory of a CVE row."""
        from services.parsers.base import ParsedFinding
        a = ParsedFinding(title='t', severity='High', description='x', component_name='demo-lib',
                          component_version='1.2.3', cve='CVE-2026-0001',
                          unique_id_from_tool=f'{LOCK}|CVE-2026-0001')
        b = ParsedFinding(title='t', severity='High', description='x', component_name='demo-lib',
                          component_version='1.2.3', cve='CVE-2026-0001',
                          unique_id_from_tool='/elsewhere|something-else')
        self.assertEqual(self._hash(a), self._hash(b))

    def test_another_scanner_with_the_same_fields_is_unchanged(self):
        """Another scanner hashing the same three fields keeps a blank `cve` slot; BUG-06 is scoped to
        Dependency-Check. The fields are CycloneDX's before PARSE-04 (D11), given explicitly: CycloneDX now hashes
        uid + component + version."""
        from services.parsers.base import ParsedFinding
        row = ParsedFinding(title='t', severity='High', description='x', component_name='demo-lib',
                            component_version='1.2.3', cve='', unique_id_from_tool='urn:x|GHSA-aaaa-bbbb-cccc')
        self.assertEqual(self.dedup.compute_hash(row, 'CycloneDX SBOM',
                                                 fields=['cve', 'component_name', 'component_version']),
                         'ac0638c8ae34c6b57be12ebb4aeaa46f330b3795b7aaca993e77de1228ad8983')

    def test_two_non_cve_advisories_on_one_version_are_two_identities(self):
        a, b = _parse(_dep([_vuln('GHSA-aaaa-bbbb-cccc', 'high'), _vuln('GHSA-dddd-eeee-ffff', 'low')]))
        self.assertNotEqual(self._hash(a), self._hash(b))

    def test_retirejs_names_are_identities_too(self):
        a, b = _parse(_dep([_vuln('jquery issue: 11974', 'medium'), _vuln('jquery issue: 2432', 'low')],
                           file_path='/m2/app.jar/static/jquery-1.8.2.min.js',
                           file_name='app.jar: jquery-1.8.2.min.js', purl='pkg:javascript/jquery@1.8.2'))
        self.assertNotEqual(self._hash(a), self._hash(b))

    def test_one_advisory_at_two_paths_is_one_identity(self):
        """The hash is the path-independent fallback; that must survive the fix."""
        a, = _parse(_dep([_vuln('GHSA-aaaa-bbbb-cccc', 'high')]))
        b, = _parse(_dep([_vuln('GHSA-aaaa-bbbb-cccc', 'high')],
                         file_path='/src/admin/package-lock.json?/demo-lib:1.2.3'))
        self.assertNotEqual(a.unique_id_from_tool, b.unique_id_from_tool)
        self.assertEqual(self._hash(a), self._hash(b))

    def test_a_stored_row_hashes_like_the_parsed_row_it_came_from(self):
        """Stored rows have no name column; the helper reads the uid suffix."""
        pf, = _parse(_dep([_vuln('GHSA-aaaa-bbbb-cccc', 'high')]))
        stored = _Stored(pf.component_name, pf.component_version, pf.cve, pf.unique_id_from_tool)
        self.assertEqual(self._hash(stored), self._hash(pf))

    def test_the_name_is_the_segment_after_the_last_separator(self):
        """Lockfile paths can themselves contain '|'."""
        from services.dedup_service import DedupService
        self.assertEqual(DedupService.dependency_check_advisory('', '/a|b/package-lock.json|GHSA-aaaa-bbbb-cccc'),
                         'GHSA-aaaa-bbbb-cccc')
        self.assertEqual(DedupService.dependency_check_advisory('CVE-2026-0001', '/p|GHSA-x'), 'CVE-2026-0001')
        self.assertEqual(DedupService.dependency_check_advisory('', 'no-separator'), '')
        self.assertEqual(DedupService.dependency_check_advisory(None, None), '')

    def test_the_stream_repair_projection_uses_the_same_identity(self):
        from services.scan_stream_repair_service import projected_hash
        pf, = _parse(_dep([_vuln('GHSA-aaaa-bbbb-cccc', 'high')]))
        self.assertEqual(
            projected_hash(self.dedup, pf.component_name, pf.component_version, pf.cve,
                           pf.unique_id_from_tool),
            self._hash(pf))


class SeverityMappingTestCase(unittest.TestCase):

    def test_moderate_is_medium(self):
        for word in ('moderate', 'MODERATE', 'Moderate'):
            with self.subTest(word=word):
                pf, = _parse(_dep([_vuln('GHSA-aaaa-bbbb-cccc', word)]))
                self.assertEqual(pf.severity, 'Medium')
                # What the mapping before BUG-06 made of it; the import uses this
                # to tell a reclassification from a real change.
                self.assertEqual(pf.previous_mapping_severity, 'Info')

    def test_words_the_old_mapping_already_read_right_carry_no_previous_value(self):
        for word, expected in (('CRITICAL', 'Critical'), ('high', 'High'), ('MEDIUM', 'Medium'),
                               ('low', 'Low'), ('info', 'Info')):
            with self.subTest(word=word):
                pf, = _parse(_dep([_vuln('GHSA-aaaa-bbbb-cccc', word)]))
                self.assertEqual(pf.severity, expected)
                self.assertEqual(pf.previous_mapping_severity, '')

    def test_unrecognised_words_are_counted_and_logged_once_per_import(self):
        """(d): an unknown word still reads as Info, but no longer silently."""
        with self.assertLogs('services.parsers.owasp_dep_check', level='WARNING') as logs:
            rows = _parse(_dep([_vuln('GHSA-aaaa-0000-0001', 'severe'), _vuln('GHSA-aaaa-0000-0002', 'severe'),
                                _vuln('GHSA-aaaa-0000-0003', ''), _vuln('GHSA-aaaa-0000-0004', 'moderate')]))
        self.assertEqual([r.severity for r in rows], ['Info', 'Info', 'Info', 'Medium'])
        self.assertEqual(len(logs.records), 1)
        message = logs.records[0].getMessage()
        self.assertIn("'severe': 2", message)
        self.assertIn("'': 1", message)
        self.assertNotIn('moderate', message)

    def test_known_words_log_nothing(self):
        from services.parsers.owasp_dep_check import logger as parser_logger
        with patch.object(parser_logger, 'warning') as warning:
            _parse(_dep([_vuln('GHSA-aaaa-0000-0001', w) for w in
                         ('critical', 'HIGH', 'medium', 'moderate', 'low', 'info', 'informational', 'none')]))
        warning.assert_not_called()

    def test_the_xml_report_maps_moderate_too(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        xml = ('<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.4.0.xsd">'
               '<dependencies><dependency><fileName>demo-lib:1.2.3</fileName>'
               f'<filePath>{LOCK}</filePath>'
               '<identifiers><package><id>pkg:npm/demo-lib@1.2.3</id></package></identifiers>'
               '<vulnerabilities><vulnerability><name>GHSA-aaaa-bbbb-cccc</name>'
               '<severity>moderate</severity><description>d</description></vulnerability>'
               '</vulnerabilities></dependency></dependencies></analysis>')
        pf, = DependencyCheckParser().parse(io.BytesIO(xml.encode()), 'dc.xml')
        self.assertEqual(pf.severity, 'Medium')
        self.assertEqual(pf.previous_mapping_severity, 'Info')


@patch("services.notification_service.NotificationService.schedule_scan_notification")
@patch("services.ai_review_service.trigger_batch_ai_review")
class ImportTestCase(unittest.TestCase):
    """The real import path against PostgreSQL."""

    #: Distinct per severity, so a deadline shows which policy produced it.
    SLA_DAYS = {'Critical': 3, 'High': 7, 'Medium': 15, 'Low': 30, 'Info': 90}

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        from models.native import NativeProject, SLAProjectConfig, SLARiskConfig
        self.db = _db
        self.project = NativeProject(name='bug06-project', dedup_enabled=True)
        self.db.session.add(self.project)
        self.db.session.flush()
        for severity, days in self.SLA_DAYS.items():
            self.db.session.add(SLAProjectConfig(product_id=self.project.id, severity=severity,
                                                 days=days, enabled=True))
        self.db.session.commit()
        # The deadlines below are severity days alone; a risk-level policy
        # would shorten them and make the expected dates wrong for another reason.
        self.assertEqual(self.db.session.query(SLARiskConfig).count(), 0)
        self.build = 0

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, *deps, reimport=True):
        from services.import_service import ImportService
        self.build += 1
        svc = ImportService(self.db.session)
        common = dict(product_name='bug06-project', project_name='web', environment_name='dev',
                      scan_type=SCAN_TYPE, service='web', branch_tag='main',
                      test_title='OWASP Dependency Check', build_id=str(self.build))
        if reimport and self.build > 1:
            result = svc.reimport_scan(file_obj=_report(*deps), filename='dc.json',
                                       close_old_findings=True, **common)
        else:
            result = svc.import_scan(file_obj=_report(*deps), filename='dc.json', **common)
        self.db.session.commit()
        return result

    def _findings(self):
        from models.native import NativeFinding
        return {f.unique_id_from_tool.rpartition('|')[2]: f
                for f in self.db.session.query(NativeFinding).order_by(NativeFinding.id)}

    def _severity_notes(self, finding_id):
        from models.native import NativeNote
        return [n.entry for n in self.db.session.query(NativeNote)
                .filter(NativeNote.finding_id == finding_id,
                        NativeNote.entry.like('Severity %')).order_by(NativeNote.id)]

    # -- (a) distinct advisories are distinct findings ---------------------

    def test_each_advisory_on_one_version_is_its_own_finding(self, _ai, _notif):
        """The production shape: five advisories, High, moderate, High, moderate, Low."""
        report = [_dep([_vuln('GHSA-aaaa-0000-0001', 'high'), _vuln('GHSA-aaaa-0000-0002', 'moderate'),
                        _vuln('GHSA-aaaa-0000-0003', 'high'), _vuln('GHSA-aaaa-0000-0004', 'moderate'),
                        _vuln('GHSA-aaaa-0000-0005', 'low')])]
        self._import(*report)
        self._import(*report)

        findings = self._findings()
        self.assertEqual({k: f.severity for k, f in findings.items()},
                         {'GHSA-aaaa-0000-0001': 'High', 'GHSA-aaaa-0000-0002': 'Medium',
                          'GHSA-aaaa-0000-0003': 'High', 'GHSA-aaaa-0000-0004': 'Medium',
                          'GHSA-aaaa-0000-0005': 'Low'})
        for f in findings.values():
            with self.subTest(finding=f.title):
                self.assertTrue(f.active)
                self.assertEqual(self._severity_notes(f.id), [])
                # Each keeps its own advisory text instead of the last row's.
                self.assertEqual(f.description, f'advisory {f.title.rpartition(" - ")[2]}')

    def test_a_lockfile_path_containing_the_separator_keeps_advisories_apart(self, _ai, _notif):
        """Real npm lockfile paths contain '|'; the name is after the LAST one."""
        path = '/src/web|legacy/package-lock.json?/demo-lib:1.2.3'
        report = [_dep([_vuln('GHSA-aaaa-0000-0001', 'high'), _vuln('GHSA-aaaa-0000-0002', 'low')],
                       file_path=path)]
        self._import(*report)
        self._import(*report)
        findings = self._findings()
        self.assertEqual({k: f.severity for k, f in findings.items()},
                         {'GHSA-aaaa-0000-0001': 'High', 'GHSA-aaaa-0000-0002': 'Low'})
        for f in findings.values():
            self.assertEqual(self._severity_notes(f.id), [])

    def test_an_old_v1_hash_cannot_re_collapse_two_advisories(self, _ai, _notif):
        """The v1 legacy hash is still component + version + blank.

        Without the advisory check, the first advisory to reach the legacy
        fallback takes over the old row and rewrites its identity — here B,
        arriving first, would take the row titled for A.
        """
        from models.native import NativeFinding
        from services.dedup_service import DedupService
        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'high')]))
        old = self.db.session.query(NativeFinding).one()
        pf, = _parse(_dep([_vuln('GHSA-aaaa-0000-0001', 'high')]))
        # A row from before the v2 hash, created at an older path.
        old.unique_id_from_tool = '/old/package-lock.json?/demo-lib:1.2.3|GHSA-aaaa-0000-0001'
        old.hash_code = DedupService(self.db.session).compute_legacy_hash(pf, SCAN_TYPE)
        old.hash_algorithm = 1
        self.db.session.commit()
        old_id = old.id

        self._import(_dep([_vuln('GHSA-aaaa-0000-0002', 'low'), _vuln('GHSA-aaaa-0000-0001', 'high')]))

        findings = self._findings()
        self.assertEqual(findings['GHSA-aaaa-0000-0001'].id, old_id,
                         'the old row is matched by its own advisory')
        self.assertNotEqual(findings['GHSA-aaaa-0000-0002'].id, old_id)
        self.assertEqual(findings['GHSA-aaaa-0000-0001'].severity, 'High')
        self.assertEqual(self._severity_notes(old_id), [])

    def test_a_uid_match_refreshes_a_stale_stored_hash(self, _ai, _notif):
        """Option (ii): the next reimport heals the identity, so a later path
        change is matched by the hash instead of becoming a new finding."""
        from models.native import NativeFinding
        from services.dedup_service import DedupService
        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'high')]))
        row = self.db.session.query(NativeFinding).one()
        row.hash_code = 'coarse-hash-from-before-bug-06'
        self.db.session.commit()
        row_id = row.id

        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'high')]))
        self.db.session.refresh(row)
        pf, = _parse(_dep([_vuln('GHSA-aaaa-0000-0001', 'high')]))
        self.assertEqual(row.hash_code, DedupService(self.db.session).compute_hash(pf, SCAN_TYPE))

        # The lockfile moved: the uid no longer matches, the hash does.
        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'high')],
                          file_path='/src/app/package-lock.json?/demo-lib:1.2.3'))
        rows = self.db.session.query(NativeFinding).all()
        self.assertEqual([r.id for r in rows], [row_id])
        self.assertTrue(rows[0].active)

    # -- (b) rows that share an identity -----------------------------------

    def _two_analyzers(self, first, second):
        """One CVE on one package version, seen through two dependency entries."""
        return (_dep([_vuln('CVE-2026-0001', first)]),
                _dep([_vuln('CVE-2026-0001', second)],
                     file_path='/src/web/dist/demo-lib.min.js', file_name='demo-lib.min.js'))

    def test_a_new_finding_takes_the_highest_severity_in_any_order(self, _ai, _notif):
        for order in (('low', 'high'), ('high', 'low')):
            with self.subTest(order=order):
                self.setUp()
                try:
                    self._import(*self._two_analyzers(*order))
                    finding, = self._findings().values()
                    self.assertEqual(finding.severity, 'High')
                    self.assertEqual(finding.sla_expiration_date,
                                     date.today() + timedelta(days=self.SLA_DAYS['High']))
                    self.assertEqual(self._severity_notes(finding.id), [])
                finally:
                    self.tearDown()
        self.setUp()

    def test_a_reimport_changes_severity_once_in_any_order(self, _ai, _notif):
        for order in (('high', 'low'), ('low', 'high')):
            with self.subTest(order=order):
                self.setUp()
                try:
                    self._import(*self._two_analyzers('medium', 'medium'))
                    self._import(*self._two_analyzers(*order))
                    self._import(*self._two_analyzers(*order))
                    finding, = self._findings().values()
                    self.assertEqual(finding.severity, 'High')
                    self.assertEqual(len(self._severity_notes(finding.id)), 1)
                    self.assertTrue(self._severity_notes(finding.id)[0].startswith(
                        'Severity updated from Medium to High during reimport.'))
                finally:
                    self.tearDown()
        self.setUp()

    # -- SLA: user decisions 2026-09-29 --------------------------------------

    def _age(self, finding, days):
        finding.date = date.today() - timedelta(days=days)
        self.db.session.commit()

    def test_a_lowered_severity_widens_the_deadline(self, _ai, _notif):
        """A finding showing Low must not carry High's deadline."""
        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'high')]))
        finding = self._findings()['GHSA-aaaa-0000-0001']
        self._age(finding, 5)
        high_deadline = finding.date + timedelta(days=self.SLA_DAYS['High'])
        finding.sla_expiration_date = high_deadline
        self.db.session.commit()

        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'low')]))
        self.db.session.refresh(finding)
        low_deadline = finding.date + timedelta(days=self.SLA_DAYS['Low'])
        self.assertEqual(finding.severity, 'Low')
        self.assertEqual(finding.sla_expiration_date, low_deadline)
        note, = self._severity_notes(finding.id)
        self.assertIn('Severity updated from High to Low during reimport.', note)
        self.assertIn(high_deadline.isoformat(), note)
        self.assertIn(low_deadline.isoformat(), note)

    def test_a_raised_severity_counts_from_the_finding_date(self, _ai, _notif):
        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'low')]))
        finding = self._findings()['GHSA-aaaa-0000-0001']
        self._age(finding, 20)

        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'high')]))
        self.db.session.refresh(finding)
        self.assertEqual(finding.severity, 'High')
        self.assertEqual(finding.sla_expiration_date,
                         finding.date + timedelta(days=self.SLA_DAYS['High']))

    def test_moderate_reclassification_starts_its_deadline_today(self, _ai, _notif):
        """The finding was Info only because of our mapping, so the Medium
        policy counts from the day it is read correctly, not from its first
        sighting — which would make it overdue on arrival."""
        self._import(_dep([_vuln('GHSA-aaaa-0000-0002', 'moderate')]))
        finding = self._findings()['GHSA-aaaa-0000-0002']
        # What an import before BUG-06 stored for this row.
        finding.severity = 'Info'
        finding.sla_expiration_date = date.today() - timedelta(days=60) + timedelta(days=self.SLA_DAYS['Info'])
        self._age(finding, 60)

        self._import(_dep([_vuln('GHSA-aaaa-0000-0002', 'moderate')]))
        self.db.session.refresh(finding)
        self.assertEqual(finding.severity, 'Medium')
        self.assertEqual(finding.sla_expiration_date,
                         date.today() + timedelta(days=self.SLA_DAYS['Medium']))
        note, = self._severity_notes(finding.id)
        self.assertIn('moderate', note)
        self.assertIn((date.today() + timedelta(days=self.SLA_DAYS['Medium'])).isoformat(), note)

        # It fires once: the next reimport sees Medium and changes nothing.
        self._import(_dep([_vuln('GHSA-aaaa-0000-0002', 'moderate')]))
        self.assertEqual(len(self._severity_notes(finding.id)), 1)

    def test_a_collapsed_survivor_corrected_by_the_identity_fix_starts_today(self, _ai, _notif):
        """The collapse was our bug too (organizer, from the user's decision).

        A survivor showed the last absorbed row's Info while its own advisory is
        High. The first reimport after the fix refreshes its coarse hash and
        gives it its own severity; that deadline counts from today. It fires
        once: a later real change counts from the finding's date again.
        """
        from services.dedup_service import DedupService
        own = _vuln('GHSA-aaaa-0000-0001', 'high')
        absorbed = _vuln('GHSA-aaaa-0000-0002', 'moderate')
        self._import(_dep([own]))
        survivor = self._findings()['GHSA-aaaa-0000-0001']
        # The pre-fix state: coarse identity, the last absorbed row's severity,
        # and the tightest deadline it passed through (High's, from its first sighting).
        survivor.hash_code = DedupService(self.db.session).compute_hash(
            _Stored(survivor.component_name, survivor.component_version, '', ''), SCAN_TYPE)
        survivor.severity = 'Info'
        self._age(survivor, 20)
        survivor.sla_expiration_date = survivor.date + timedelta(days=self.SLA_DAYS['High'])
        self.db.session.commit()

        self._import(_dep([own, absorbed]))
        self.db.session.refresh(survivor)
        today_high = date.today() + timedelta(days=self.SLA_DAYS['High'])
        self.assertEqual(survivor.severity, 'High')
        self.assertEqual(survivor.sla_expiration_date, today_high)
        note, = self._severity_notes(survivor.id)
        self.assertIn('Severity updated from Info to High during reimport.', note)
        self.assertIn('merged', note)
        self.assertIn(today_high.isoformat(), note)
        self.assertEqual(self._findings()['GHSA-aaaa-0000-0002'].severity, 'Medium')

        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'low'), absorbed]))
        self.db.session.refresh(survivor)
        self.assertEqual(survivor.sla_expiration_date,
                         survivor.date + timedelta(days=self.SLA_DAYS['Low']))
        self.assertEqual(len(self._severity_notes(survivor.id)), 2)

    def test_a_real_raise_from_info_is_not_a_reclassification(self, _ai, _notif):
        """Only a change our mapping explains starts today; a rescored advisory does not."""
        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'info')]))
        finding = self._findings()['GHSA-aaaa-0000-0001']
        self._age(finding, 20)

        self._import(_dep([_vuln('GHSA-aaaa-0000-0001', 'medium')]))
        self.db.session.refresh(finding)
        self.assertEqual(finding.sla_expiration_date,
                         finding.date + timedelta(days=self.SLA_DAYS['Medium']))


class Migration093UsesTheSameIdentityTestCase(unittest.TestCase):
    """Migration 093 recomputes hashes from stored rows; it must agree with the import."""

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_a_repaired_non_cve_row_gets_the_import_identity(self):
        from models.native import (NativeEnvironment, NativeFinding, NativeProject, NativeScanTool,
                                   NativeTest)
        from services.dedup_service import DedupService
        from services.migration_service import _migrate_093_backfill_archive_named_components
        project = NativeProject(name='bug06-093')
        self.db.session.add(project); self.db.session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id)
        tool = NativeScanTool(name=SCAN_TYPE)
        self.db.session.add_all([env, tool]); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='OWASP Dependency Check',
                          scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        uid = '/m2/demo-lib-1.2.3.jar|GHSA-aaaa-0000-0001'
        row = NativeFinding(test_id=test.id, title='demo-lib-1.2.3.jar - GHSA-aaaa-0000-0001',
                            severity='High', date=date.today(), active=True,
                            component_name='demo-lib-1.2.3.jar', component_version='', cve='',
                            unique_id_from_tool=uid, hash_code='stale')
        self.db.session.add(row); self.db.session.commit()

        _migrate_093_backfill_archive_named_components(self.app)
        self.db.session.refresh(row)

        pf, = _parse(_dep([_vuln('GHSA-aaaa-0000-0001', 'high')], file_path='/m2/demo-lib-1.2.3.jar',
                          file_name='demo-lib-1.2.3.jar', purl='pkg:maven/org.demo/demo-lib@1.2.3'))
        self.assertEqual(pf.unique_id_from_tool, uid)
        self.assertEqual(row.hash_code, DedupService(self.db.session).compute_hash(pf, SCAN_TYPE))


if __name__ == "__main__":
    unittest.main()
