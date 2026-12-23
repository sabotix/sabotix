"""suppression.xml and fortify-filter.txt load only the finding columns they read.

The two per-project downloads used to load every `NativeFinding` column, the long text ones included. The files must
stay byte-identical, so the old implementations are kept here as the oracle (copied from the tree before the change);
the new ones are compared with them on a project with several ecosystems and every triage state, and the SQL they send
is checked: no long text column in any statement, and a statement count that does not grow with the findings.
"""
import re
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from sqlalchemy import func

from app import create_app
from models import db
from models.native import (
    NativeAdvisoryIntel, NativeAppUser, NativeEnvironment, NativeFalsePositive, NativeFalsePositiveFinding,
    NativeFinding, NativeFindingAdvisoryVerdict, NativeProduct, NativeProject, NativeScanTool, NativeTest,
)
from services import fortify_filter_service, suppression_service
from tests import pg_support, sql_counter

HEAVY = 'long text ' * 200
LONG_TEXT_COLUMNS = ('n_finding.description', 'n_finding.mitigation', 'n_finding.impact',
                     'n_finding.steps_to_reproduce', 'n_finding.refs', 'n_finding.severity_justification')


def _long_text_statements(statements):
    return [s for s in statements if any(column in s for column in LONG_TEXT_COLUMNS)]


# ---- the oracle: the implementations as they were, full ORM rows -----------------------------------------------

def old_pypi_mismatch_rules(project_id, session=None, active_only=False):
    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_evidence_service import _evaluate_package_match
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    from services.suppression_service import _CVE, _pypi_name, _snapshot_packages

    s = session if session is not None else db.session
    from services.findings_service import FindingsService

    with s.no_autoflush:
        query = (s.query(NativeFindingAdvisoryVerdict, NativeFinding)
                 .join(NativeFinding, NativeFindingAdvisoryVerdict.finding_id == NativeFinding.id)
                 .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                 .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                 .filter(NativeEnvironment.product_id == project_id))
        if active_only:
            query = query.filter(FindingsService._robust_active_filter())
        rows = query.all()
        cves = {(v.cve or '').strip().upper() for v, _ in rows
                if canonical_ecosystem(v.ecosystem) == 'pypi'}
        cves = {cve for cve in cves if _CVE.fullmatch(cve)}
        evidence = {}
        if cves:
            for advisory in s.query(NativeAdvisoryIntel).filter(NativeAdvisoryIntel.cve.in_(cves)).all():
                if canonical_ecosystem(advisory.ecosystem) == 'pypi':
                    evidence.setdefault(advisory.cve, []).append(advisory)
        sibling_ids = {}
        test_ids = {finding.test_id for _, finding in rows}
        derived_ids = {}
        environment_of = {}
        if test_ids:
            from services.derived_finding_service import DERIVED_KIND_ADVISORY
            environment_of = dict(s.query(NativeTest.id, NativeTest.environment_id)
                                  .filter(NativeTest.id.in_(test_ids)).all())
            for derived, environment_id in (
                    s.query(NativeFinding, NativeTest.environment_id)
                    .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                    .filter(NativeTest.environment_id.in_(set(environment_of.values())),
                            NativeFinding.derived_kind == DERIVED_KIND_ADVISORY,
                            FindingsService._robust_active_filter()).all()):
                eco, name, _ = resolve_ecosystem_and_package(derived)
                if canonical_ecosystem(eco) == 'pypi' and (name := _pypi_name(name)):
                    key = (environment_id, name, (derived.cve or '').strip().upper())
                    derived_ids.setdefault(key, set()).add(derived.id)
        if test_ids:
            for sibling in s.query(NativeFinding).filter(NativeFinding.test_id.in_(test_ids)).all():
                eco, name, _ = resolve_ecosystem_and_package(sibling)
                if canonical_ecosystem(eco) == 'pypi' and (name := _pypi_name(name)):
                    key = (sibling.test_id, name, (sibling.cve or '').strip().upper())
                    sibling_ids.setdefault(key, set()).add(sibling.id)

    rules, blocked = {}, set()
    for verdict, finding in rows:
        pkg = _pypi_name(verdict.package_name)
        cve = (verdict.cve or '').strip().upper()
        if canonical_ecosystem(verdict.ecosystem) != 'pypi' or not pkg or cve not in cves:
            continue
        key = (pkg, cve)
        if verdict.verdict != 'mismatch' or verdict.human_action in ('disagree', 'agree_kept_open'):
            blocked.add(key)
            continue
        eco, current_pkg, _ = resolve_ecosystem_and_package(finding)
        snapshot_names = _snapshot_packages(verdict.advisory_packages)
        if (canonical_ecosystem(eco) != 'pypi' or _pypi_name(current_pkg) != pkg
                or (finding.cve or '').strip().upper() != cve
                or not snapshot_names or pkg in snapshot_names
                or not isinstance(verdict.advisory_ids, list) or not verdict.advisory_ids):
            continue
        advisories = evidence.get(cve, [])
        names = [_pypi_name(a.package_name) for a in advisories]
        if not names or any(name is None for name in names):
            continue
        result = _evaluate_package_match('pypi', pkg, [{'name': name} for name in names])
        if not result['machine_verified_package_mismatch']:
            continue
        ids = {a.advisory_id for a in advisories if a.advisory_id}
        if not ids:
            continue
        rule = rules.setdefault(key, {
            'package_name': pkg, 'cve': cve, 'advisory_ids': set(),
            'advisory_packages': set(), 'finding_ids': set(),
            'named_package_finding_ids': set(), 'findings_without_named_package': set(),
            'derived_finding_ids': set(),
        })
        rule['advisory_ids'].update(ids)
        rule['advisory_packages'].update(names)
        rule['finding_ids'].add(finding.id)
        present = set().union(*(sibling_ids.get((finding.test_id, name, cve), set()) for name in names))
        rule['named_package_finding_ids'].update(present)
        tracked = set().union(*(derived_ids.get((environment_of.get(finding.test_id), name, cve), set())
                                for name in names))
        rule['derived_finding_ids'].update(tracked)
        if not present and not tracked:
            rule['findings_without_named_package'].add(finding.id)
    return [{k: sorted(v) if isinstance(v, set) else v for k, v in rule.items()}
            for key, rule in sorted(rules.items()) if key not in blocked]


def old_fortify_project_findings(session, project_id):
    return (session.query(NativeFinding)
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
            .filter(NativeEnvironment.product_id == project_id,
                    func.lower(NativeScanTool.name).contains('fortify'),
                    NativeFinding.duplicate.isnot(True))
            .order_by(NativeFinding.id)
            .all())


class _Case(unittest.TestCase):
    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        portfolio = NativeProduct(name='LEAN')
        db.session.add(portfolio)
        db.session.flush()
        self.project = NativeProject(name='lean service', prod_type_id=portfolio.id)
        db.session.add(self.project)
        db.session.flush()
        self.project_id = self.project.id
        self.project_name = self.project.name
        self.env = NativeEnvironment(name='release', product_id=self.project_id)
        self.env_two = NativeEnvironment(name='main', product_id=self.project_id)
        self.dc_tool = NativeScanTool(name='Dependency Check')
        self.fortify_tool = NativeScanTool(name='Fortify Scan')
        db.session.add_all([self.env, self.env_two, self.dc_tool, self.fortify_tool])
        db.session.flush()
        self.scan = NativeTest(environment_id=self.env.id, scan_tool_id=self.dc_tool.id, title='SCA',
                               scan_date=date.today())
        self.scan_two = NativeTest(environment_id=self.env_two.id, scan_tool_id=self.dc_tool.id, title='SCA 2',
                                   scan_date=date.today())
        self.fscan = NativeTest(environment_id=self.env.id, scan_tool_id=self.fortify_tool.id,
                                title='Fortify SAST', scan_date=date.today())
        self.fscan_two = NativeTest(environment_id=self.env_two.id, scan_tool_id=self.fortify_tool.id,
                                    title='Fortify SAST 2', scan_date=date.today())
        db.session.add_all([self.scan, self.scan_two, self.fscan, self.fscan_two])
        db.session.commit()
        self.scan_id, self.scan_two_id = self.scan.id, self.scan_two.id
        self.fscan_id, self.fscan_two_id = self.fscan.id, self.fscan_two.id

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()


class SuppressionLeanLoadTestCase(_Case):

    def _finding(self, name, cve, *, scan_id=None, version='1.0.0', path='requirements.txt', state='open',
                 tags=None, **extra):
        values = dict(
            test_id=scan_id or self.scan_id, title='probe', component_name=name, component_version=version,
            cve=cve, severity='High', date=date.today(), file_path=path, tags=tags or ['sca'],
            description=HEAVY, mitigation=HEAVY, impact=HEAVY, steps_to_reproduce=HEAVY, refs=HEAVY,
            active=state in ('open', 'ra'), false_p=state == 'fp', risk_accepted=state == 'ra',
            mitigated=datetime.now(timezone.utc) if state == 'mitigated' else None)
        values.update(extra)
        finding = NativeFinding(**values)
        db.session.add(finding)
        db.session.flush()
        return finding

    def _candidate(self, name, cve, *, state='open', ecosystem='pypi', verdict='mismatch', human_action=None,
                   scan_id=None, path='requirements.txt', **extra):
        finding = self._finding(name, cve, state=state, scan_id=scan_id, path=path, **extra)
        db.session.add(NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem=ecosystem, package_name=name, cve=cve, verdict=verdict,
            human_action=human_action, advisory_ids=['GHSA-aaaa-bbbb-cccc'],
            advisory_packages=[{'ecosystem': 'PyPI', 'name': 'litellm'}]))
        if not db.session.query(NativeAdvisoryIntel).filter_by(cve=cve).first():
            db.session.add(NativeAdvisoryIntel(advisory_id=f'GHSA-{cve[-4:]}-bbbb-cccc', cve=cve,
                                               ecosystem='pypi', package_name='litellm'))
        return finding

    def _wide_project(self):
        from services.derived_finding_service import DERIVED_KIND_ADVISORY
        # Candidates in every triage state, a pypi one found through a Pipfile and a pyproject, one a person vetoed.
        self._candidate('litellm-proxy-extras', 'CVE-2024-0001')
        self._candidate('litellm-fp', 'CVE-2024-0002', state='fp')
        self._candidate('litellm-ra', 'CVE-2024-0003', state='ra')
        self._candidate('litellm-mitigated', 'CVE-2024-0004', state='mitigated')
        self._candidate('Pipfile_Wrapper', 'CVE-2024-0005', path='Pipfile')
        self._candidate('pyproject-wrapper', 'CVE-2024-0006', path='app/pyproject.toml', scan_id=self.scan_two_id)
        self._candidate('vetoed-wrapper', 'CVE-2024-0007', human_action='disagree')
        self._candidate('kept-open-wrapper', 'CVE-2024-0008', human_action='agree_kept_open')
        self._candidate('not-a-mismatch', 'CVE-2024-0009', verdict='match')
        # Verdicts of other ecosystems, which must stay out.
        self._candidate('org.example:wrapper', 'CVE-2024-0010', ecosystem='maven', path='pom.xml')
        self._candidate('@scope/wrapper', 'CVE-2024-0011', ecosystem='npm', path='package-lock.json')
        # The named package, in the same scan: a sibling for CVE-0001, a derived finding for CVE-0005.
        self._finding('litellm', 'CVE-2024-0001')
        self._finding('litellm', 'CVE-2024-0005', scan_id=self.scan_two_id, state='mitigated')
        self._finding('pipfile-wrapper', 'CVE-2024-0005', derived_kind=DERIVED_KIND_ADVISORY)
        self._finding('litellm', 'CVE-2024-0005', derived_kind=DERIVED_KIND_ADVISORY, path='Pipfile')
        # Other ecosystems around: npm, maven, go and a name that resolves to nothing.
        self._finding('lodash', 'CVE-2024-0001', path='package-lock.json')
        self._finding('org.apache:commons-lang3', 'CVE-2024-0001', path='pom.xml')
        self._finding('golang.org/x/crypto', 'CVE-2024-0001', version='v0.1.0', path='go.mod')
        self._finding('some thing (odd)', 'CVE-2024-0001', path='x')
        # An OS package carrying only its description's context line: the OS branch of the identity code.
        self._finding('libssl3', 'CVE-2024-0001', path='image:tag', tags=['os-package'],
                      description='Operating system: debian 12.1\n' + HEAVY)
        self._finding('libc6', 'CVE-2024-0001', path='image:tag', tags=['os-package'], os_family='debian',
                      os_release='12')
        db.session.commit()
        db.session.expunge_all()

    def _generate(self, **kw):
        return suppression_service.generate_dependency_check_suppression_xml(
            self.project_id, project_name=self.project_name, session=db.session, **kw)

    def test_rules_and_xml_equal_the_old_ones(self):
        self._wide_project()
        for active_only in (False, True):
            new_rules = suppression_service.get_pypi_mismatch_rules_for_project(
                self.project_id, active_only=active_only)
            db.session.expunge_all()
            old_rules = old_pypi_mismatch_rules(self.project_id, active_only=active_only)
            db.session.expunge_all()
            self.assertEqual(new_rules, old_rules)
            self.assertTrue(old_rules, 'the fixture must produce rules, or the comparison proves nothing')
            new_xml = self._generate(active_only=active_only)
            db.session.expunge_all()
            with patch.object(suppression_service, 'get_pypi_mismatch_rules_for_project', old_pypi_mismatch_rules):
                old_xml = self._generate(active_only=active_only)
            db.session.expunge_all()
            self.assertEqual(new_xml, old_xml)
        rules = {r['cve']: r for r in suppression_service.get_pypi_mismatch_rules_for_project(self.project_id)}
        self.assertEqual(sorted(rules), ['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003', 'CVE-2024-0004',
                                         'CVE-2024-0005', 'CVE-2024-0006'])
        self.assertTrue(rules['CVE-2024-0005']['derived_finding_ids'])
        self.assertTrue(rules['CVE-2024-0001']['named_package_finding_ids'])

    def test_no_long_text_column_is_selected_and_the_count_does_not_grow(self):
        self._wide_project()

        def run():
            db.session.expunge_all()
            with sql_counter.statements(db.engine) as seen:
                xml = self._generate()
            return xml, seen

        xml, small = run()
        self.assertEqual(_long_text_statements(small), [])
        for index in range(12):
            self._candidate(f'extra-wrapper-{index}', f'CVE-2025-{1000 + index}')
            self._finding('litellm', f'CVE-2025-{1000 + index}')
            self._finding('libssl3', f'CVE-2025-{1000 + index}', path='image:tag', tags=['os-package'],
                          description='Operating system: debian 12.1')
        db.session.commit()
        xml_big, big = run()
        self.assertGreater(xml_big[1], xml[1])      # more rules, so more findings were read
        self.assertEqual(_long_text_statements(big), [])
        self.assertEqual(len(big), len(small))
        self.assertLessEqual(len(big), 6)


class FortifyFilterLeanLoadTestCase(_Case):

    def _fortify(self, uid, *, state='open', scan_id=None, line=42, path='routes/api.py',
                 category='CWE-79: Cross-Site Scripting - Reflected', duplicate=False, justification='Dead code.'):
        finding = NativeFinding(
            test_id=scan_id or self.fscan_id, title=f'{category} ({path}:{line})', severity='High',
            date=date.today(), file_path=path, line=line, unique_id_from_tool=uid,
            active=state in ('open', 'ra'), false_p=state == 'fp', risk_accepted=state == 'ra',
            mitigated=datetime.now(timezone.utc) if state == 'mitigated' else None,
            out_of_scope=state == 'oos', duplicate=duplicate, tags=['fortify', 'sast'],
            description=HEAVY, mitigation=HEAVY, impact=HEAVY, steps_to_reproduce=HEAVY, refs=HEAVY)
        db.session.add(finding)
        db.session.flush()
        if state == 'fp':
            analyst = db.session.query(NativeAppUser).filter_by(username='analyst').first()
            if analyst is None:
                analyst = NativeAppUser(username='analyst', email='analyst@example.com')
                db.session.add(analyst)
                db.session.flush()
            bundle = NativeFalsePositive(name=f'FP {finding.id}', justification=justification,
                                         created_by_id=analyst.id,
                                         created_at=datetime(2026, 9, 30, 12, 0, tzinfo=timezone.utc))
            db.session.add(bundle)
            db.session.flush()
            db.session.add(NativeFalsePositiveFinding(false_positive_id=bundle.id, finding_id=finding.id))
        return finding

    def _wide_project(self):
        self._fortify('1' * 32, state='fp')
        self._fortify('1' * 32, state='fp', scan_id=self.fscan_two_id, line=43)
        self._fortify('2' * 32, state='fp', path='services/x.py', line=7, category='Path Manipulation')
        self._fortify('3' * 32)                                    # open, no triage
        self._fortify('4' * 32, state='ra')
        self._fortify('5' * 32, state='fp')                        # false positive here ...
        self._fortify('5' * 32, scan_id=self.fscan_two_id)         # ... open there: held back
        self._fortify('6' * 32, state='mitigated')
        self._fortify('7' * 32, state='oos')
        self._fortify('8' * 32, state='fp', duplicate=True)        # a duplicate is left out of the query
        self._fortify('C0FFEE00-0000|routes/api.py|42', state='fp')   # the fallback key: no instance id
        self._fortify('', state='fp')
        self._fortify(None, state='ra')
        self._fortify('9' * 32, state='fp', path=None, line=None, category='No file here')
        db.session.commit()
        db.session.expunge_all()

    @staticmethod
    def _stamped(text):
        return re.sub(r'Generated [0-9-]+ [0-9:]+ UTC', 'Generated <now>', text)

    def _generate(self):
        return fortify_filter_service.generate_fortify_filter(
            self.project_id, project_name=self.project_name, session=db.session)

    def test_text_and_counts_equal_the_old_ones(self):
        self._wide_project()
        new_text, new_counts = self._generate()
        db.session.expunge_all()
        with patch.object(fortify_filter_service, '_fortify_project_findings', old_fortify_project_findings):
            old_text, old_counts = self._generate()
        self.assertEqual(self._stamped(new_text), self._stamped(old_text))
        self.assertEqual(new_counts, old_counts)
        self.assertEqual((new_counts['false_positive'], new_counts['risk_accepted'], new_counts['held_back']),
                         (3, 1, 1))
        self.assertGreater(new_counts['without_instance_id_false_positive'], 0)

    def test_no_long_text_column_is_selected_and_the_count_does_not_grow(self):
        self._wide_project()

        def run():
            db.session.expunge_all()
            with sql_counter.statements(db.engine) as seen:
                text, _ = self._generate()
            return text, seen

        text, small = run()
        self.assertEqual(_long_text_statements(small), [])
        for index in range(12):
            self._fortify(f'{index + 0xA0:032X}', state='fp')
            self._fortify(f'{index + 0xB0:032X}', state='ra')
        db.session.commit()
        text_big, big = run()
        self.assertGreater(len(text_big), len(text))
        self.assertEqual(_long_text_statements(big), [])
        self.assertEqual(len(big), len(small))
        self.assertLessEqual(len(big), 4)


if __name__ == '__main__':
    unittest.main()
