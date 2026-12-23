"""FEED-ENRICH-01 part 3: the `advisory-enrichment` rows get into `n_advisory_enrichment` through one writer.

- `records_of` / `apply_rows`: a rule row is written; a model's row only with a review; unknown kinds and `derived_by`
  values, malformed lines and rows with no identity are skipped and counted; a model's CPE-product answer is one row
  per CVE; the same file twice is the same table (idempotent upsert); provenance is kept;
- the import path (`import_files`, `scripts/import_advisory_enrichment.py`): a dry run writes nothing, `replace` drops
  only its own label's rows, a feed snapshot never drops an import's rows;
- the feed section: the producer's `--enrich-section` package round-trips into the table; a full section drops the
  feed rows it no longer carries and a delta only adds; an unreviewed model row in a package is skipped; a package
  without the section's attribution entry is refused; an installation that does not know the section skips it.
"""
import gzip
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_enrichment_service as enrichment
from services import intel_feed_keys, intel_feed_service as feed
from tests import pg_support
from tests.intel_feed_support import FeedBuilder, FeedSigner, kev_catalog

CVE = 'CVE-2022-37620'


def rule_row(**fields):
    row = {'advisory_id': None, 'cve': CVE, 'ecosystem': None, 'package': None, 'kind': 'cpe_package',
           'value': {'ecosystem': 'npm', 'package': 'html-minifier-terser', 'range': '<= 7.2.0'},
           'source': 'nvd_cpe', 'source_url': f'https://nvd.nist.gov/vuln/detail/{CVE}',
           'evidence': {'cpe': 'cpe:2.3:a:terser:html-minifier-terser:*:*:*:*:*:node.js:*:*'},
           'derived_by': 'rule', 'model': None, 'derived_at': '2026-10-14', 'confidence': 'high', 'reviewed': None}
    row.update(fields)
    return row


REVIEW = {'by': 'reviewer@example.com', 'at': '2026-10-24T10:00:00Z', 'method': 'sample', 'sample_size': 30,
          'errors': 0, 'population': 120}


def llm_row(**fields):
    row = {'advisory_id': 'GHSA-abcd-efgh-ijkl', 'cve': 'CVE-2024-6825', 'ecosystem': 'pypi', 'package': 'litellm',
           'kind': 'fixed_version_derived', 'value': {'ecosystem': 'pypi', 'package': 'litellm', 'version': '1.65.4'},
           'source': 'llm', 'source_url': 'https://github.com/BerriAI/litellm/releases/tag/v1.65.4',
           'source_sha256': 'a' * 64, 'evidence': {'quote': 'Fixed the remote code execution', 'reasoning_short': 'x'},
           'derived_by': 'llm', 'model': 'claude-opus-5-5', 'derived_at': '2026-10-22T03:00:00Z',
           'confidence': 'high', 'reviewed': dict(REVIEW), 'custom_id': 'fvd-0123456789abcdef', 'batch_id': 'msgbatch_1'}
    row.update(fields)
    return row


def jsonl(rows, *, gz=True):
    data = b''.join(json.dumps(row).encode() + b'\n' if not isinstance(row, bytes) else row + b'\n' for row in rows)
    return gzip.compress(data, mtime=0) if gz else data


class RowShapeTestCase(unittest.TestCase):
    """One line to rows; no database."""

    def records(self, raw):
        return enrichment.records_of(raw)

    def skipped(self, raw):
        with self.assertRaises(enrichment._Skip) as caught:
            enrichment.records_of(raw)
        return caught.exception.reason

    def test_a_rule_row_is_one_row(self):
        [row] = self.records(rule_row())
        self.assertEqual((row['cve'], row['kind'], row['derived_by'], row['reviewed']), (CVE, 'cpe_package', 'rule', False))
        self.assertEqual(len(row['row_key']), 64)

    def test_a_model_row_needs_a_review(self):
        self.assertEqual(self.skipped(llm_row(reviewed=None)), enrichment.SKIP_UNREVIEWED)
        self.assertEqual(self.skipped(llm_row(reviewed=False)), enrichment.SKIP_UNREVIEWED)
        self.assertEqual(self.skipped(llm_row(reviewed={'by': ''})), enrichment.SKIP_UNREVIEWED)
        self.assertEqual(self.skipped(llm_row(reviewed={'at': '2026-10-24T10:00:00Z'})), enrichment.SKIP_UNREVIEWED)
        [row] = self.records(llm_row())
        self.assertEqual((row['reviewed'], row['reviewed_by']), (True, 'reviewer@example.com'))
        self.assertEqual(row['reviewed_at'].isoformat(), '2026-10-24T10:00:00')
        [row] = self.records(llm_row(reviewed=True))
        self.assertEqual((row['reviewed'], row['reviewed_by']), (True, None))

    def test_provenance_is_kept(self):
        [row] = self.records(llm_row())
        self.assertEqual(row['provenance']['custom_id'], 'fvd-0123456789abcdef')
        self.assertEqual(row['provenance']['batch_id'], 'msgbatch_1')
        self.assertEqual(row['provenance']['source_sha256'], 'a' * 64)
        self.assertEqual(row['provenance']['review']['population'], 120)
        self.assertEqual((row['model'], row['confidence'], row['advisory_id']),
                         ('claude-opus-5-5', 'high', 'GHSA-ABCD-EFGH-IJKL'))

    def test_unknown_kinds_and_authors_are_skipped(self):
        self.assertEqual(self.skipped(rule_row(kind='future_kind')), enrichment.SKIP_UNKNOWN_KIND)
        self.assertEqual(self.skipped(rule_row(derived_by='guess')), enrichment.SKIP_UNKNOWN_DERIVED_BY)

    def test_malformed_rows_are_skipped(self):
        for raw in (None, [], rule_row(value=None), rule_row(value='x'), rule_row(value={}),
                    rule_row(cve='not-a-cve'), rule_row(source=''), rule_row(evidence='x'),
                    rule_row(value={'blob': 'x' * (enrichment.MAX_VALUE_BYTES + 1)}), rule_row(advisory_id='x' * 51)):
            with self.subTest(raw=str(raw)[:60]):
                self.assertEqual(self.skipped(raw), enrichment.SKIP_MALFORMED)

    def test_a_row_must_name_something(self):
        self.assertEqual(self.skipped(rule_row(cve=None)), enrichment.SKIP_NO_IDENTITY)
        # A package-level alias (a curated pair) names its package instead.
        [row] = self.records(rule_row(cve=None, kind='alias', derived_by='curated', ecosystem='Maven',
                                      package='jline:jline',
                                      value={'relation': 'relocation', 'ecosystem': 'maven', 'package': 'org.jline:jline'}))
        self.assertEqual((row['ecosystem'], row['package_name'], row['cve']), ('maven', 'jline:jline', None))

    def test_a_model_answer_about_a_cpe_product_is_one_row_per_cve(self):
        raw = llm_row(advisory_id=None, cve=None, ecosystem=None, package=None, kind='cpe_package',
                      value={'ecosystem': 'npm', 'package': 'html-minifier-terser', 'range': '<= 7.2.0'},
                      evidence={'quote': 'q' * 30, 'reasoning_short': 'r', 'cves': ['CVE-2022-37620', 'cve-2023-1',
                                                                                  'CVE-2022-37620', 'CVE-2024-0001']},
                      cpe={'vendor': 'terser', 'product': 'html-minifier-terser'})
        rows = self.records(raw)
        self.assertEqual([row['cve'] for row in rows], ['CVE-2022-37620', 'CVE-2024-0001'])
        self.assertEqual(rows[0]['provenance']['cpe'], {'vendor': 'terser', 'product': 'html-minifier-terser'})
        self.assertNotEqual(rows[0]['row_key'], rows[1]['row_key'])
        # The source (a release page) names no CVE and the line lists two: the range is kept on neither.
        self.assertEqual([row['value']['range'] for row in rows], [None, None])

    def test_a_cpe_product_range_stays_on_the_cve_it_was_quoted_for(self):
        """The CVEs of one product have different ranges (the 2026-10-17 trial, rows 4, 5, 7, 8, 12): an older line
        that carries one range for all of them keeps it only on the quoted CVE; the others get the bridge without a
        range, which holds for every version."""
        cves = ['CVE-2026-42198', 'CVE-2026-54291', 'CVE-2026-54292']
        value = {'ecosystem': 'maven', 'package': 'org.postgresql:postgresql', 'range': '>= 42.2.0, < 42.7.11'}

        def product(**changes):
            fields = dict(advisory_id=None, cve=None, ecosystem=None, package=None, kind='cpe_package', value=value,
                          evidence={'quote': 'q' * 30, 'reasoning_short': 'r', 'cves': cves})
            fields.update(changes)
            return llm_row(**fields)

        cases = [
            # the producer names the CVE (lines of 2026-10-17 and later)
            (product(evidence={'quote': 'q' * 30, 'cves': cves, 'range_cve': 'cve-2026-54291'}), 'CVE-2026-54291'),
            # an older line: the source is the OSV record of one of its CVEs
            (product(source_url='https://api.osv.dev/v1/vulns/CVE-2026-42198'), 'CVE-2026-42198'),
            # a stated CVE that is not the line's is not believed; the source decides
            (product(source_url='https://api.osv.dev/v1/vulns/CVE-2026-54292',
                     evidence={'quote': 'q' * 30, 'cves': cves, 'range_cve': 'CVE-2099-0001'}), 'CVE-2026-54292'),
            # the OSV record of a CVE the line does not list, or no CVE page: the range is kept on none
            (product(source_url='https://api.osv.dev/v1/vulns/CVE-2099-0001'), None),
            (product(source_url='https://api.osv.dev/v1/vulns/GHSA-aaaa-bbbb-cccc'), None),
            # exactly one CVE: the range is that CVE's
            (product(evidence={'quote': 'q' * 30, 'cves': ['CVE-2026-42198']}), 'CVE-2026-42198'),
        ]
        for raw, quoted in cases:
            with self.subTest(source=raw['source_url'], evidence=raw['evidence']):
                rows = self.records(raw)
                self.assertEqual({row['cve']: row['value']['range'] for row in rows},
                                 {cve: value['range'] if cve == quoted else None for cve in raw['evidence']['cves']})
        # A line the producer already split (the others' row has `range: null`) reads as it is.
        [row] = self.records(product(value=dict(value, range=None),
                                     evidence={'quote': 'q' * 30, 'cves': ['CVE-2026-54291']}))
        self.assertIsNone(row['value']['range'])
        # The quoted CVE's own row names its CVE and is one row with its interval (deployed readers read it so too).
        [row] = self.records(product(cve='CVE-2026-42198', evidence={'quote': 'q' * 30, 'cves': ['CVE-2026-42198'],
                                                                     'range_cve': 'CVE-2026-42198'}))
        self.assertEqual((row['cve'], row['value']['range']), ('CVE-2026-42198', value['range']))
        # A rule row (one CVE of its own) is untouched.
        [row] = self.records(rule_row())
        self.assertEqual(row['value']['range'], '<= 7.2.0')

    def test_the_key_is_the_fact_not_its_provenance(self):
        [first] = self.records(llm_row())
        [again] = self.records(llm_row(batch_id='msgbatch_2', reviewed=dict(REVIEW, by='other@example.com')))
        [other] = self.records(llm_row(value={'ecosystem': 'pypi', 'package': 'litellm', 'version': '1.65.5'}))
        self.assertEqual(first['row_key'], again['row_key'])
        self.assertNotEqual(first['row_key'], other['row_key'])

    def test_a_non_web_source_url_is_not_kept(self):
        [row] = self.records(rule_row(source_url='javascript:alert(1)'))
        self.assertIsNone(row['source_url'])

    def test_lines_plain_or_gzipped(self):
        for gz in (True, False):
            lines = list(enrichment.iter_lines(io.BytesIO(jsonl([rule_row(), b'not json', b'[1]', b''], gz=gz))))
            self.assertEqual([isinstance(line, dict) for line in lines], [True, False, False])
        long_line = json.dumps(rule_row(note='x' * enrichment.MAX_LINE_BYTES)).encode()
        lines = list(enrichment.iter_lines(io.BytesIO(jsonl([long_line, rule_row()], gz=False))))
        self.assertEqual([line is None for line in lines], [True, False])

    def test_a_damaged_gzip_is_refused(self):
        data = jsonl([rule_row()] * 50)
        with self.assertRaises(enrichment.EnrichmentFileError):
            list(enrichment.iter_lines(io.BytesIO(data[:len(data) // 2])))


class _DbCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        from models import db
        from models.native import NativeAdvisoryEnrichment
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        db.session.query(NativeAdvisoryEnrichment).delete()
        db.session.commit()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def rows(self):
        from models.native import NativeAdvisoryEnrichment
        self.db.session.expire_all()
        return self.db.session.query(NativeAdvisoryEnrichment).order_by(NativeAdvisoryEnrichment.id).all()

    def write(self, paths_rows, name):
        directory = Path(self._tmp())
        path = directory / name
        path.write_bytes(jsonl(paths_rows))
        return str(path)

    def _tmp(self):
        import tempfile
        import shutil
        if not hasattr(self, '_dir'):
            self._dir = tempfile.mkdtemp(prefix='fe01-apply-')
            self.addCleanup(shutil.rmtree, self._dir, ignore_errors=True)
        return self._dir


class ApplyRowsTestCase(_DbCase):

    def test_migration_232_made_the_table_and_runs_again(self):
        from services.migration_service import _migrate_232_create_advisory_enrichment
        from sqlalchemy import text
        _migrate_232_create_advisory_enrichment(self.app)
        indexes = pg_support.index_names(self.db.session, 'n_advisory_enrichment')
        self.assertTrue({'uq_n_advisory_enrichment_row_key', 'ix_n_advisory_enrichment_cve',
                         'ix_n_advisory_enrichment_advisory_id'} <= indexes)

    def test_rows_are_written_with_their_counts(self):
        lines = [rule_row(), llm_row(), llm_row(reviewed=None, cve='CVE-2024-8984'), rule_row(kind='nope'), None]
        counts = enrichment.apply_rows(self.db.session, lines, origin='import:t1')
        self.db.session.commit()
        self.assertEqual((counts['lines'], counts['written']), (5, 2))
        self.assertEqual(counts['skipped'], {'unreviewed': 1, 'unknown_kind': 1, 'malformed': 1})
        self.assertEqual(counts['keys'], ['CVE-2022-37620', 'CVE-2024-6825', 'GHSA-ABCD-EFGH-IJKL'])
        rows = self.rows()
        self.assertEqual([(row.kind, row.derived_by, row.reviewed, row.origin) for row in rows],
                         [('cpe_package', 'rule', False, 'import:t1'), ('fixed_version_derived', 'llm', True, 'import:t1')])
        self.assertEqual(rows[1].provenance['review']['by'], 'reviewer@example.com')
        self.assertEqual(rows[1].evidence['quote'], 'Fixed the remote code execution')

    def test_the_same_lines_twice_are_the_same_table(self):
        enrichment.apply_rows(self.db.session, [rule_row(), llm_row()], origin='import:t1')
        self.db.session.commit()
        first = {(row.row_key, row.id) for row in self.rows()}
        counts = enrichment.apply_rows(self.db.session, [rule_row(), llm_row(), rule_row()], origin='import:t1')
        self.db.session.commit()
        self.assertEqual(counts['written'], 2, 'a repeated line in one file is one row')
        self.assertEqual({(row.row_key, row.id) for row in self.rows()}, first)

    def test_a_full_feed_apply_drops_only_the_feed_rows_it_did_not_write(self):
        enrichment.apply_rows(self.db.session, [rule_row(cve='CVE-2020-0001')], origin='feed:1', replace='feed')
        enrichment.apply_rows(self.db.session, [llm_row()], origin='import:batch1')
        self.db.session.commit()
        counts = enrichment.apply_rows(self.db.session, [rule_row()], origin='feed:2', replace='feed')
        self.db.session.commit()
        self.assertEqual(counts['dropped'], 1)
        self.assertEqual(sorted((row.cve, row.origin) for row in self.rows()),
                         [('CVE-2022-37620', 'feed:2'), ('CVE-2024-6825', 'import:batch1')])
        with self.assertRaises(ValueError):
            enrichment.apply_rows(self.db.session, [], origin='import:x', replace='feed')

    def test_an_import_dry_run_writes_nothing(self):
        path = self.write([rule_row(), llm_row()], 'rows.jsonl.gz')
        counts = enrichment.import_files(self.db.session, [path], label='fe01-test', dry_run=True)
        self.assertEqual((counts['written'], counts['dry_run'], counts['origin']), (2, True, 'import:fe01-test'))
        self.assertEqual(self.rows(), [])
        counts = enrichment.import_files(self.db.session, [path], label='fe01-test')
        self.assertEqual(len(self.rows()), 2)
        with self.assertRaises(ValueError):
            enrichment.import_files(self.db.session, [path], label='bad label')

    def test_an_import_replace_drops_only_its_own_label(self):
        enrichment.import_files(self.db.session, [self.write([rule_row(), llm_row()], 'a.jsonl.gz')], label='one')
        enrichment.import_files(self.db.session, [self.write([rule_row(cve='CVE-2020-0002')], 'b.jsonl.gz')],
                                label='two')
        # Label one again, now without its rule row: `replace` drops that row and nothing of label two.
        counts = enrichment.import_files(self.db.session, [self.write([llm_row()], 'c.jsonl.gz')], label='one',
                                         replace=True)
        self.assertEqual(counts['dropped'], 1)
        self.assertEqual(sorted((row.cve, row.origin) for row in self.rows()),
                         [('CVE-2020-0002', 'import:two'), ('CVE-2024-6825', 'import:one')])


class FeedSectionTestCase(_DbCase):
    """Packages built with tests/intel_feed_support.py's FeedBuilder."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.signer = FeedSigner()

    def setUp(self):
        super().setUp()
        from models.native import NativeIntelFeedApply
        self.db.session.query(NativeIntelFeedApply).delete()
        self.db.session.commit()
        patchers = [mock.patch('services.advisory_verdict_service.run_advisory_verdict_sweep'),
                    mock.patch('services.advisory_content_service.run_advisory_content_sweep')]
        self.verdict_sweep, self.content_sweep = (patcher.start() for patcher in patchers)
        self.addCleanup(mock.patch.stopall)

    def apply(self, builder, **kwargs):
        with feed.BundleBlobSource(builder.bundle(self.signer)) as source:
            manifest = feed.verify_bundle(source, keys=(self.signer.key,))
            return feed.apply_feed(manifest, source, self.db.session, source='upload', ecosystems=['npm'], **kwargs)

    def snapshot(self, rows, sequence=1):
        builder = FeedBuilder(sequence=sequence)
        builder.kev(kev_catalog(['CVE-2026-0001']))
        builder.advisory_enrichment(jsonl(rows), records=len(rows))
        return builder

    def test_the_section_is_applied_and_the_sweeps_run_after_it(self):
        result = self.apply(self.snapshot([rule_row(), llm_row(), llm_row(reviewed=None, cve='CVE-2024-8984'),
                                           rule_row(kind='a_newer_kind')]))
        entry = result.sections['advisory-enrichment']
        self.assertEqual((result.status, entry['status'], entry['kind'], entry['processed']),
                         ('success', 'applied', 'full', 2))
        self.assertEqual(entry['skipped'], {'unknown_kind': 1, 'unreviewed': 1})
        self.assertEqual(entry['enrichment_kinds'], {'cpe_package': 1, 'fixed_version_derived': 1})
        self.assertEqual({row.origin for row in self.rows()}, {'feed:1'})
        self.assertTrue(self.verdict_sweep.called and self.content_sweep.called)
        self.assertTrue(result.swept)

    def test_a_snapshot_replaces_and_a_delta_adds(self):
        self.apply(self.snapshot([rule_row(cve='CVE-2020-0001'), rule_row()], sequence=1))
        delta = FeedBuilder(sequence=2, kind='delta', base_sequence=1)
        delta.advisory_enrichment(jsonl([llm_row()]))
        result = self.apply(delta)
        self.assertEqual(result.sections['advisory-enrichment']['kind'], 'delta')
        self.assertEqual(sorted(row.cve for row in self.rows()), ['CVE-2020-0001', 'CVE-2022-37620', 'CVE-2024-6825'])
        result = self.apply(self.snapshot([rule_row()], sequence=3))
        self.assertEqual(result.sections['advisory-enrichment']['dropped'], 2)
        self.assertEqual([(row.cve, row.origin) for row in self.rows()], [('CVE-2022-37620', 'feed:3')])

    def test_a_file_outside_the_section_directory_fails_the_section(self):
        builder = FeedBuilder(sequence=1)
        builder.kev(kev_catalog(['CVE-2026-0001']))
        path = builder.add_file('kev/other.jsonl.gz', jsonl([rule_row()]))
        builder.section('advisory-enrichment', {'kind': 'full', 'files': [path]})
        result = self.apply(builder)
        self.assertEqual((result.status, result.sections['advisory-enrichment']['status']), ('partial', 'failed'))
        self.assertEqual(self.rows(), [])

    def test_a_damaged_file_fails_the_section_and_writes_nothing(self):
        builder = FeedBuilder(sequence=1)
        builder.kev(kev_catalog(['CVE-2026-0001']))
        data = jsonl([rule_row()] * 200)
        builder.advisory_enrichment(data[:len(data) // 2])
        result = self.apply(builder)
        entry = result.sections['advisory-enrichment']
        self.assertEqual(entry['status'], 'failed')
        self.assertIn('not readable', entry['error'])
        self.assertEqual(self.rows(), [])

    def test_the_attribution_entry_is_required(self):
        builder = self.snapshot([rule_row()])
        self.assertIn('advisory-enrichment', builder.required_attribution())
        builder.attribution_sources = [{'section': 'kev', 'name': 'KEV', 'license': 'CC0', 'modified': False,
                                        'modification_note': 'As published.'}]
        with self.assertRaises(feed.FeedRejected) as caught:
            self.apply(builder)
        self.assertEqual(caught.exception.reason, 'attribution')
        self.assertEqual(self.rows(), [])

    def test_an_installation_that_does_not_know_the_section_skips_it(self):
        kinds = {key: value for key, value in feed._SECTION_KINDS.items() if key != 'advisory-enrichment'}
        handlers = {key: value for key, value in feed._HANDLERS.items() if key != 'advisory-enrichment'}
        order = tuple(name for name in feed.SECTION_ORDER if name != 'advisory-enrichment')
        with mock.patch.object(feed, '_SECTION_KINDS', kinds), mock.patch.object(feed, '_HANDLERS', handlers), \
                mock.patch.object(feed, 'SECTION_ORDER', order), mock.patch.object(
                    feed, '_ADVISORY_SECTIONS', ('osv', 'ghsa', 'content-index', 'package-versions')):
            result = self.apply(self.snapshot([rule_row()]))
        self.assertEqual(result.sections['advisory-enrichment'],
                         {'status': 'skipped', 'reason': 'unknown_section', 'sequence': 1})
        self.assertEqual((result.status, result.sections['kev']['status']), ('success', 'applied'))
        self.assertEqual(self.rows(), [])

    def test_the_section_order_and_kinds(self):
        order = feed.SECTION_ORDER
        self.assertEqual(order.index('advisory-enrichment'), order.index('package-versions') + 1)
        self.assertEqual(feed._SECTION_KINDS['advisory-enrichment'], ('full', 'delta'))
        self.assertIn('advisory-enrichment', feed._ADVISORY_SECTIONS)
        self.assertIn('advisory-enrichment', feed.FILLED_SECTIONS)


if __name__ == '__main__':
    unittest.main()
