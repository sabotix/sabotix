"""INV-03 part 2, item 0: internal advisory rows never decide, dismiss, derive or suppress anything.

Organizer decision 2026-10-23 (internal plan INV-03, İlerleme): a published internal advisory is
copied into `n_advisory_intel` with `source='internal'`; only Inventory Watch and the CVE page read those rows. Every
other reader narrows its query with `services.advisory_intel_sources.feed_rows()` (or `feed_only(query)`).

- The guard reads every module under `services/`, `routes/` and `utils/` and fails when a function queries
  `NativeAdvisoryIntel` without the helper and is not on the allow-list below (each entry with its reason). A stale
  allow-list entry fails too, so the list cannot rot.
- An internal advisory with a narrow range (or naming another package) never makes the advisory verdict that feeds the
  ADV-13 content dismissal say `mismatch`, alone or beside a feed row, in the single and the batch path.
- The derived-finding range check, the advisory identity resolver and the feed counts do not see internal rows.

Run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_03_internal_rows_excluded.py -q -n 2`.
"""
import ast
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import InventoryBase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCANNED = ('services', 'routes', 'utils')
HELPERS = {'feed_rows', 'feed_only'}
MODEL = 'NativeAdvisoryIntel'

#: Modules that may read internal rows, whole.
ALLOWED_MODULES = {
    'services/inventory_match_service.py': 'Inventory Watch matches internal advisories by design (INV-03).',
    'services/inventory_match_common.py': 'matched_rows takes the source filter from its callers (Inventory Watch '
                                          "SOURCES, MAL-01 source='osv').",
    'services/cve_page_service.py': 'the CVE page shows internal advisories beside the feeds (INV-03 K6).',
    'services/internal_advisory_service.py': "the one writer of source='internal' rows.",
    'services/advisory_intel_sources.py': 'the helper itself.',
    'services/migration_service.py': 'migrations: schema and one-off data steps, not readers.',
}
#: Single functions that may query the table without the helper.
ALLOWED_FUNCTIONS = {
    ('services/vuln_intel_service.py', '_upsert_advisory_batch'):
        "feed ingest: replaces rows of the feed's own advisory ids, never an INT- id.",
    ('services/vuln_intel_service.py', '_delete_withdrawn_advisories'):
        "feed withdrawal: deletes by the feed's own advisory ids, never an INT- id.",
    ('services/malicious_package_service.py', '_ecosystem_has_records'):
        "reads source='osv' only (narrower than feed_rows).",
}


def _aliases(tree):
    names = {MODEL}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == MODEL and alias.asname:
                    names.add(alias.asname)
    return names


def _names_model(node, aliases):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in aliases:
            return True
        if isinstance(sub, ast.Attribute) and sub.attr == MODEL:
            return True
    return False


def _is_query_call(node):
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else None
    return name in ('query', 'select')


def _uses_helper(node):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in HELPERS:
            return True
        if isinstance(sub, ast.Attribute) and sub.attr in HELPERS:
            return True
    return False


def _outer_functions(tree):
    """(name, node) of every top-level function and every method of a top-level class."""
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node.name, node
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    yield f'{node.name}.{item.name}', item


def readers_without_helper(source):
    """Names of the functions in `source` that query NativeAdvisoryIntel and never mention feed_rows/feed_only."""
    tree = ast.parse(source)
    aliases = _aliases(tree)
    found = []
    for name, func in _outer_functions(tree):
        queries = [node for node in ast.walk(func)
                   if _is_query_call(node) and any(_names_model(arg, aliases) for arg in node.args)]
        if queries and not _uses_helper(func):
            found.append(name)
    return found


def _modules():
    for top in SCANNED:
        for dirpath, _dirs, files in os.walk(os.path.join(ROOT, top)):
            for filename in sorted(files):
                if filename.endswith('.py'):
                    full = os.path.join(dirpath, filename)
                    yield os.path.relpath(full, ROOT).replace(os.sep, '/'), full


class GuardTest(unittest.TestCase):

    def test_every_reader_outside_the_allow_list_uses_the_feed_helper(self):
        offenders, seen_allowed = [], set()
        for rel, full in _modules():
            if rel in ALLOWED_MODULES:
                continue
            with open(full, encoding='utf-8') as handle:
                source = handle.read()
            if MODEL not in source:
                continue
            for name in readers_without_helper(source):
                if (rel, name) in ALLOWED_FUNCTIONS:
                    seen_allowed.add((rel, name))
                else:
                    offenders.append(f'{rel}:{name}')
        self.assertEqual(offenders, [], 'these functions read n_advisory_intel without '
                                        'advisory_intel_sources.feed_rows(): add it, or list them here with a reason')
        self.assertEqual(sorted(set(ALLOWED_FUNCTIONS) - seen_allowed), [],
                         'stale ALLOWED_FUNCTIONS entries: the function no longer reads the table without the helper')

    def test_every_allowed_module_exists(self):
        missing = [rel for rel in ALLOWED_MODULES if not os.path.exists(os.path.join(ROOT, rel))]
        self.assertEqual(missing, [])

    def test_the_guard_catches_a_planted_reader_and_an_alias(self):
        planted = (
            'from models.native import NativeAdvisoryIntel as Adv\n'
            'def bad(session):\n'
            '    return session.query(Adv).filter(Adv.cve == "x").all()\n'
            'def good(session):\n'
            '    from services.advisory_intel_sources import feed_rows\n'
            '    return session.query(Adv).filter(feed_rows()).all()\n'
            'class Thing:\n'
            '    def method(self, session):\n'
            '        from models import native\n'
            '        return session.query(native.NativeAdvisoryIntel.id).first()\n'
        )
        self.assertEqual(readers_without_helper(planted), ['bad', 'Thing.method'])


CVE = 'CVE-2026-55555'


class ReadersTest(InventoryBase):

    def _finding(self, version='1.0.0'):
        return self.scanner_finding(CVE, 'left-pad', version, tags=['sca', 'ecosystem:npm'])

    def _verdict(self, finding):
        from services.advisory_verdict_service import evaluate_single_finding
        return evaluate_single_finding(finding, self.db.session)

    def test_an_internal_row_for_another_package_never_makes_a_mismatch(self):
        finding = self._finding()
        self.advisory('INT-1', CVE, 'npm', 'right-pad', rng='== 9.9.9', source='internal')
        result = self._verdict(finding)
        self.assertEqual(result['verdict'], 'no_local_advisory', result)
        self.assertEqual(result['advisory_ids'], [])
        self.assertEqual(result['advisory_packages'], [])

    def test_an_internal_narrow_range_beside_a_feed_row_changes_nothing(self):
        finding = self._finding()
        self.advisory('GHSA-aaaa-bbbb-cccc', CVE, 'npm', 'left-pad', rng='>= 1.0.0, < 2.0.0', fixed='2.0.0')
        self.advisory('INT-2', CVE, 'npm', 'left-pad', rng='== 9.9.9', fixed='9.9.10', source='internal')
        self.advisory('INT-2', CVE, 'npm', 'other-pad', rng='== 9.9.9', source='internal')
        result = self._verdict(finding)
        self.assertEqual(result['verdict'], 'match', result)
        self.assertEqual(result['advisory_ids'], ['GHSA-aaaa-bbbb-cccc'])
        self.assertEqual([p['name'] for p in result['advisory_packages']], ['left-pad'])

    def test_the_batch_sweep_reads_feed_rows_only(self):
        from models.native import NativeFindingAdvisoryVerdict
        from services.advisory_verdict_service import recompute_advisory_verdicts
        alone = self._finding()
        self.advisory('INT-3', CVE, 'npm', 'right-pad', rng='== 9.9.9', source='internal')
        recompute_advisory_verdicts(self.db.session, finding_ids=[alone.id])
        self.db.session.commit()
        row = self.db.session.get(NativeFindingAdvisoryVerdict, alone.id)
        self.assertIsNotNone(row)
        self.assertNotEqual(row.verdict, 'mismatch')
        self.assertEqual(row.verdict, 'no_local_advisory')
        self.assertFalse(any(str(i).startswith('INT-') for i in (row.advisory_ids or [])))

    def test_the_derived_range_check_does_not_see_internal_rows(self):
        from datetime import datetime, timezone
        from services.derived_finding_service import _advisory_ranges, package_key
        self.advisory('INT-4', CVE, 'npm', 'left-pad', rng='== 9.9.9', source='internal')
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        self.assertEqual(_advisory_ranges(self.db.session, (CVE, 'npm', package_key('npm', 'left-pad'), '1.0.0'),
                                          now), (None, None, False))

    def test_the_identity_resolver_and_the_feed_counts_skip_internal_rows(self):
        from services.advisory_identity import _advisory_cves
        from services.data_sources_service import _query_counts
        self.advisory('INT-5', CVE, 'npm', 'left-pad', source='internal')
        self.advisory('GHSA-dddd-eeee-ffff', CVE, 'npm', 'left-pad')
        self.assertEqual(_advisory_cves(self.db.session, ['INT-5']), {})
        prefixes = {prefix for _eco, prefix, _n in _query_counts(self.db.session)['advisories']}
        self.assertIn('GHSA', prefixes)
        self.assertNotIn('INT', prefixes)


if __name__ == '__main__':
    unittest.main()
