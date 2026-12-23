"""FEED-ENRICH-01 rule 4, pinned: derived advisory enrichment makes automation only more cautious.

Two halves:

1. **The readers are a fixed list.** Every function of the application that touches `NativeAdvisoryEnrichment`, or calls
   one of `advisory_enrichment_service.READER_FUNCTIONS`, is named below (`TABLE_FUNCTIONS`, `READER_CALLERS`). A new
   reader makes this test red until it is listed here, with its direction proved by a test in the second half.
2. **Each decision moves only one way.** The scenarios of tests/feed_enrich_01_support.py are judged without any
   enrichment row and again with a broad set of rows, including rows that would close something if a reader read them
   the wrong way round (a derived version below the bound, bridges and aliases to other packages, model rows nobody
   reviewed). With the rows:
   - a name verdict is at least as cautious (`mismatch` < `undecided` < `match`), and any other verdict is unchanged;
   - an ADV-09 state that held the finding still holds it, and none becomes `absent` or `patched`;
   - a dismissal blocker that held the finding still holds it (it may name another reason);
   - every package confirmation signal is still there; an untracked-risk hit and a scanned-file hit are still there;
   - every class-G (absent package) row keeps its state and version: the enrichment may only relabel it;
   - model rows nobody reviewed change nothing at all.
"""
import ast
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import advisory_enrichment_service as enrichment
from tests.feed_enrich_01_support import (EnrichmentCase, JLINE_CVE, LITELLM_CVE, SPRING_CVE, TERSER_CVE, TOMCAT_CORE,
                                          TOMCAT_CVE, TOMCAT_STARTER_ROW, XERCES, XERCES_CVE, XERCES_FILE_ROW,
                                          file_name_row, llm, rule, starter_row)

ROOT = Path(__file__).resolve().parent.parent
SCANNED = ('app.py', 'services', 'routes', 'utils', 'scripts')

#: Functions that use the model class itself: the writer, the readers' queries, the migration, the import command.
TABLE_FUNCTIONS = {
    'services/advisory_enrichment_service.py:_flush',
    'services/advisory_enrichment_service.py:apply_rows',
    'services/advisory_enrichment_service.py:_any_rows',
    'services/advisory_enrichment_service.py:_rows_for',
    'services/advisory_enrichment_service.py:_package_aliases',
    'services/migration_service.py:_migrate_232_create_advisory_enrichment',
}
#: Every caller of a reader function outside the enrichment service, and the direction its caller may move.
READER_CALLERS = {
    # verdict: mismatch -> undecided/match only (`_more_cautious_verdict`)
    'services/advisory_verdict_service.py:_enrichment_verdict',
    # ADV-09 ranges: read beside the record's own (`more_affected`)
    'services/advisory_verdict_service.py:_attach_derived_ranges',
    # untracked-risk hold and the scanned-file hold: only adds hits
    'services/advisory_content_service.py:derived_ranges',
    # one more package confirmation: only adds a refusal
    'services/cpe_package_confirmation.py:enrichment_names_package',
    # ADV-09 presence (`depends_on` / `starter_of`): an advisory package at an unknown version, so `absent` or
    # `patched` can only become `unknown`, which holds the finding
    'services/advisory_verdict_service.py:_attach_dependants',
    # class-G dry run: the row's kind is the relation label; decides no state, version or derived finding
    'services/derived_finding_service.py:_feed_relations',
    # the scanned file is an advisory package (`artifact_file_name`): only adds the ADV-13 hold and keeps the content
    # result off `absent`
    'services/advisory_content_service.py:file_named_advisory_package',
}


def _python_files():
    for entry in SCANNED:
        path = ROOT / entry
        if path.is_file():
            yield path
        else:
            yield from sorted(p for p in path.rglob('*.py') if '__pycache__' not in p.parts)


def _functions_using(names, *, skip_module=None):
    """'path:function' of every function (innermost def) whose body mentions one of `names` as a name or attribute."""
    found = set()
    for path in _python_files():
        relative = path.relative_to(ROOT).as_posix()
        if relative == skip_module:
            continue
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=relative)

        def visit(node, owner):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    visit(child, child.name)
                    continue
                if owner and ((isinstance(child, ast.Name) and child.id in names)
                              or (isinstance(child, ast.Attribute) and child.attr in names)
                              or (isinstance(child, ast.alias) and child.name in names)):
                    found.add(f'{relative}:{owner}')
                visit(child, owner)
        visit(tree, None)
    return found


class ReaderListTestCase(unittest.TestCase):

    def test_only_the_listed_functions_touch_the_table(self):
        self.assertEqual(_functions_using({'NativeAdvisoryEnrichment'}), TABLE_FUNCTIONS)

    def test_only_the_listed_functions_call_a_reader(self):
        self.assertEqual(set(enrichment.READER_FUNCTIONS), {'identity_names', 'widened_ranges', 'confirms_package',
                                                            'brought_in_by', 'file_name_packages'})
        callers = _functions_using(set(enrichment.READER_FUNCTIONS),
                                   skip_module='services/advisory_enrichment_service.py')
        self.assertEqual(callers, READER_CALLERS)

    def test_no_raw_sql_reads_the_table(self):
        for path in _python_files():
            text = path.read_text(encoding='utf-8')
            with self.subTest(path=path.name):
                for needle in ('FROM n_advisory_enrichment', 'JOIN n_advisory_enrichment',
                               'from n_advisory_enrichment', 'join n_advisory_enrichment'):
                    self.assertNotIn(needle, text)


_CAUTION = {'mismatch': 0, 'undecided': 1, 'match': 2}
_HOLDING = {'affected_untracked', 'unknown'}


def all_rows():
    """Enrichment rows for every scenario: the ones that should hold findings, and ones that must not release any."""
    terser = {'ecosystem': 'npm', 'package': 'html-minifier-terser', 'range': '<= 7.2.0'}
    litellm_fix = {'ecosystem': 'pypi', 'package': 'litellm', 'version': '1.65.4'}
    spring_fix = {'ecosystem': 'maven', 'package': 'org.springframework:spring-webmvc', 'version': '6.1.6'}
    return [
        rule(TERSER_CVE, 'cpe_package', terser),
        rule(TERSER_CVE, 'cpe_product', {'vendor': 'terser', 'product': 'html-minifier-terser', 'version': '*'}),
        rule(TERSER_CVE, 'cpe_package', dict(terser, package='html-minifier')),
        llm(LITELLM_CVE, 'fixed_version_derived', litellm_fix),
        # A derived version below the record's bound: read the wrong way it would narrow the range and patch 1.62.0.
        llm(LITELLM_CVE, 'fixed_version_derived', dict(litellm_fix, version='1.10.0')),
        llm(LITELLM_CVE, 'cpe_package', {'ecosystem': 'pypi', 'package': 'litellm', 'range': '< 1.0'}),
        rule(JLINE_CVE, 'alias', {'relation': 'relocation', 'ecosystem': 'maven', 'package': 'org.jline:jline'},
             ecosystem='maven', package='jline:jline'),
        rule(JLINE_CVE, 'alias', {'relation': 'fork', 'ecosystem': 'maven', 'package': 'elsewhere:thing'},
             ecosystem='maven', package='jline:jline'),
        llm(SPRING_CVE, 'fixed_version_derived', spring_fix),
        llm(SPRING_CVE, 'fixed_version_derived', dict(spring_fix, version='6.0.0')),
        llm(SPRING_CVE, 'vendor_component', {'ecosystem': 'maven', 'package': 'org.springframework:spring-core',
                                             'affected_classes': []}),
        llm(SPRING_CVE, 'alias', {'relation': 'umbrella', 'ecosystem': 'maven',
                                  'package': 'org.springframework:spring-core'}, ecosystem='maven',
            package='org.springframework:spring-webmvc'),
        # `depends_on` / `starter_of`: the starter brings the advisory's module in (holds); a starter the test does not
        # hold, a module the advisory does not name and a module as its own starter (all change nothing).
        starter_row(TOMCAT_CVE),
        starter_row(TOMCAT_CVE, dict(TOMCAT_STARTER_ROW, package='org.example:elsewhere-starter', via=[])),
        starter_row(TOMCAT_CVE, module='org.example:not-the-advisory-package'),
        starter_row(TOMCAT_CVE, dict(TOMCAT_STARTER_ROW, package=TOMCAT_CORE, via=[]), kind='depends_on'),
        starter_row(SPRING_CVE, dict(TOMCAT_STARTER_ROW, package='org.springframework:spring-core', via=[]),
                    module='org.springframework:spring-webmvc', kind='depends_on'),
        # `artifact_file_name`: the scanned file is the advisory's package in range (holds); the same file name at a
        # version outside the range and another file name (change nothing).
        file_name_row(XERCES_CVE),
        file_name_row(XERCES_CVE, dict(XERCES_FILE_ROW, file_name='xercesImpl-2.12.2.jar', version='2.12.2')),
        file_name_row(XERCES_CVE, dict(XERCES_FILE_ROW, package='xerces:other', file_name='other-2.12.1.jar')),
        file_name_row(SPRING_CVE, {'ecosystem': 'maven', 'package': 'org.springframework:spring-webmvc',
                                   'file_stem': 'spring-webmvc', 'file_name': 'spring-webmvc-6.1.5.jar',
                                   'version': '6.1.5'}),
    ]


#: Model rows that would hold every scenario if they were read: (cve, kind, value, row fields).
UNREVIEWED = [
    (TERSER_CVE, 'cpe_package', {'ecosystem': 'npm', 'package': 'html-minifier-terser', 'range': '*'}, {}),
    (LITELLM_CVE, 'fixed_version_derived', {'ecosystem': 'pypi', 'package': 'litellm', 'version': '9.0.0'}, {}),
    (JLINE_CVE, 'alias', {'relation': 'relocation', 'ecosystem': 'maven', 'package': 'org.jline:jline'},
     {'ecosystem': 'maven', 'package': 'jline:jline'}),
    (SPRING_CVE, 'fixed_version_derived', {'ecosystem': 'maven', 'package': 'org.springframework:spring-webmvc',
                                           'version': '9.0.0'}, {}),
    (TOMCAT_CVE, 'starter_of', TOMCAT_STARTER_ROW, {'ecosystem': 'maven', 'package': TOMCAT_CORE}),
    (XERCES_CVE, 'artifact_file_name', XERCES_FILE_ROW, {'ecosystem': 'maven', 'package': XERCES}),
]


class DirectionTestCase(EnrichmentCase):

    def scenarios(self):
        return [self.terser(), self.litellm(), self.jline(), self.spring(),
                self.terser(version='7.2.1'), self.terser(tags=['sca', 'ecosystem:npm']), self.tomcat(),
                self.xerces()]

    def snapshot(self, cases):
        """What every reader answers for every scenario."""
        from services import advisory_content_service as acs
        from services.derived_finding_service import absent_advisory_packages
        answers = []
        for finding, verdict in cases:
            judged = self.judged(finding)
            self.db.session.expire_all()
            answers.append({
                'verdict': judged['verdict'],
                'state': (judged['named_package_status'] or {}).get('state'),
                'blocker': self.blocker(finding, verdict),
                'confirmed': set(self.confirmation(finding)),
                'untracked': bool(self.untracked(finding, verdict)),
                'file_hit': acs.file_is_advisory_package(finding, verdict, session=self.db.session) is not None,
                # Class G: the enrichment may only relabel a row, never change its state or version.
                'absent': [(row['package'], row['state'], row['version'])
                           for row in absent_advisory_packages(self.db.session, finding, verdict, {})],
            })
        return answers

    def assertNeverLessCautious(self, before, after):
        for index, (old, new) in enumerate(zip(before, after)):
            with self.subTest(scenario=index, before=old, after=new):
                if old['verdict'] in _CAUTION:
                    self.assertGreaterEqual(_CAUTION[new['verdict']], _CAUTION[old['verdict']])
                else:
                    self.assertEqual(new['verdict'], old['verdict'])
                if new['verdict'] == 'mismatch':
                    if old['state'] in _HOLDING:
                        self.assertIn(new['state'], _HOLDING)
                    if new['state'] in ('absent', 'patched'):
                        self.assertEqual(new['state'], old['state'])
                if old['blocker'] is not None:
                    self.assertIsNotNone(new['blocker'])
                self.assertLessEqual(old['confirmed'], new['confirmed'])
                self.assertLessEqual(old['untracked'], new['untracked'])
                self.assertLessEqual(old['file_hit'], new['file_hit'])
                self.assertEqual(new['absent'], old['absent'])

    def test_the_rows_never_release_anything(self):
        cases = self.scenarios()
        before = self.snapshot(cases)
        counts = self.enrich(*all_rows())
        self.assertEqual(counts['skipped'], {})
        after = self.snapshot(cases)
        self.assertNeverLessCautious(before, after)
        # And they did hold what they should: the bridge, the alias, the widened ranges.
        self.assertEqual(after[0]['verdict'], 'match')
        self.assertEqual(after[1]['state'], 'affected_untracked')
        self.assertEqual(after[2]['verdict'], 'match')
        self.assertEqual(after[4]['verdict'], before[4]['verdict'], 'a bridge does not promote a version outside it')
        self.assertTrue(after[3]['file_hit'])
        self.assertIn('advisory_enrichment_names_package', after[5]['confirmed'])
        # The starter brings the advisory's module in; the scanned file's name is the advisory's package.
        self.assertEqual((before[6]['verdict'], before[6]['state']), ('mismatch', 'absent'))
        self.assertEqual(after[6]['state'], 'unknown')
        self.assertEqual((before[7]['file_hit'], after[7]['file_hit']), (False, True))
        self.assertEqual(after[7]['blocker'], 'file_is_advisory_package')

    def test_the_stored_verdicts_follow_the_same_rule(self):
        from models.native import NativeFindingAdvisoryVerdict
        from services.advisory_verdict_service import recompute_advisory_verdicts
        cases = self.scenarios()
        ids = [finding.id for finding, _verdict in cases]
        recompute_advisory_verdicts(self.db.session, finding_ids=ids)
        before = {row.finding_id: row.verdict for row in self.db.session.query(NativeFindingAdvisoryVerdict)}
        self.enrich(*all_rows())
        recompute_advisory_verdicts(self.db.session, finding_ids=ids)
        self.db.session.expire_all()
        after = {row.finding_id: row.verdict for row in self.db.session.query(NativeFindingAdvisoryVerdict)}
        for finding_id in ids:
            with self.subTest(finding=finding_id):
                if before[finding_id] in _CAUTION:
                    self.assertGreaterEqual(_CAUTION[after[finding_id]], _CAUTION[before[finding_id]])
                else:
                    self.assertEqual(after[finding_id], before[finding_id])

    def test_unreviewed_model_rows_change_nothing(self):
        cases = self.scenarios()
        before = self.snapshot(cases)
        for cve, kind, value, fields in UNREVIEWED:
            self.enrich_unreviewed(cve, kind, value, **fields)
        self.assertEqual(self.snapshot(cases), before)

    def test_the_writer_refuses_them_in_the_first_place(self):
        counts = self.enrich(*(llm(cve, kind, value, reviewed=False, **fields)
                               for cve, kind, value, fields in UNREVIEWED))
        self.assertEqual((counts['written'], counts['skipped']), (0, {'unreviewed': len(UNREVIEWED)}))


if __name__ == '__main__':
    unittest.main()
