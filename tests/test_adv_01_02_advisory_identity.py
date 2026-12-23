"""ADV-01 / ADV-02 — advisory package identity for PyPI, without side effects.

ADV-01: the evidence filter asked for GitHub's `pip` while every PyPI row in
n_advisory_intel said OSV's `pypi`, so PyPI package identity was never decided
(6,372 of 6,962 active PyPI findings "undecided", 0 match, 0 mismatch; measured
in production 2026-09-24). The three cases below are the production findings
that surfaced it.

ADV-02: the collector reached the network from any caller and committed the
caller's shared session while caching; the board's first measurement wrote a row
to production and broke its own `yield_per` cursor that way.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support


def _row(cve, ecosystem, package, advisory_id='GHSA-test-0000-0000', source='osv'):
    from models.native import NativeAdvisoryIntel
    return NativeAdvisoryIntel(advisory_id=advisory_id, cve=cve, ecosystem=ecosystem,
                               package_name=package, source=source)


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        from services.migration_service import run_migrations

        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _evidence(self, cve, ecosystem, package, **kw):
        from services.advisory_evidence_service import collect_advisory_evidence
        return collect_advisory_evidence(cve, ecosystem, package, **kw)


class PyPIIdentityTestCase(_Base):
    """ADV-01 acceptance: the three production cases, from the local table."""

    def setUp(self):
        super().setUp()
        self.db.session.add_all([
            _row('CVE-2026-44843', 'pypi', 'langchain-core', 'GHSA-langchain-core'),
            _row('CVE-2023-46229', 'pypi', 'langchain', 'GHSA-langchain'),
        ])
        self.db.session.commit()

    def test_text_splitters_is_a_mismatch_naming_langchain_core(self):
        ev = self._evidence('CVE-2026-44843', 'pypi', 'langchain-text-splitters')
        self.assertEqual(ev['source'], 'local_advisory_database')
        self.assertFalse(ev['package_match'])
        self.assertTrue(ev['machine_verified_package_mismatch'])
        self.assertEqual([p['name'] for p in ev['affected_packages']], ['langchain-core'])

    def test_langchain_core_itself_is_a_match(self):
        ev = self._evidence('CVE-2026-44843', 'pypi', 'langchain-core')
        self.assertTrue(ev['package_match'])
        self.assertFalse(ev['machine_verified_package_mismatch'])

    def test_langchain_postgres_is_a_mismatch_naming_langchain(self):
        ev = self._evidence('CVE-2023-46229', 'pypi', 'langchain-postgres')
        self.assertFalse(ev['package_match'])
        self.assertTrue(ev['machine_verified_package_mismatch'])

    def test_pypi_name_normalisation_still_applies(self):
        # PEP 503: '_' and '.' are '-'. The canonical ecosystem must still reach
        # the PyPI branch of _normalise_package.
        ev = self._evidence('CVE-2026-44843', 'pypi', 'langchain_core')
        self.assertTrue(ev['package_match'])

    def test_pypi_extras_name_the_same_project(self):
        # PEP 508 extras (`langchain-core[all]`) are not part of the project name: the advisory names the project.
        # Production finding 239336 (`googleapis-common-protos[grpc]`) carries the extras in its component name.
        ev = self._evidence('CVE-2026-44843', 'pypi', 'langchain-core[all]')
        self.assertTrue(ev['package_match'])
        self.assertFalse(ev['machine_verified_package_mismatch'])

    def test_a_caller_using_the_github_name_gets_the_same_answer(self):
        self.assertEqual(
            self._evidence('CVE-2026-44843', 'pip', 'langchain-text-splitters')['machine_verified_package_mismatch'],
            True)


class AliasRowsTestCase(_Base):

    def test_pip_and_pypi_rows_for_one_cve_give_one_answer(self):
        self.db.session.add_all([
            _row('CVE-2026-1000', 'pypi', 'requests', 'GHSA-a'),
            _row('CVE-2026-1000', 'pip', 'requests', 'GHSA-a', source='github_advisory'),
        ])
        self.db.session.commit()

        ev = self._evidence('CVE-2026-1000', 'pypi', 'requests')

        self.assertTrue(ev['package_match'])
        other = self._evidence('CVE-2026-1000', 'pypi', 'urllib3')
        self.assertTrue(other['machine_verified_package_mismatch'])

    def test_the_writer_stores_canonical_names_from_either_source(self):
        from models.native import NativeAdvisoryIntel
        from services.vuln_intel_service import _upsert_advisory_batch

        base = {'vulnerable_version_range': None, 'first_patched_version': None,
                'summary': None, 'advisory_url': None, 'source': 'github_advisory'}
        _upsert_advisory_batch(self.db.session, [
            dict(base, advisory_id='GHSA-b', cve='CVE-2026-2000', ecosystem='pip', package_name='flask'),
            dict(base, advisory_id='GHSA-b', cve='CVE-2026-2000', ecosystem='PyPI', package_name='flask'),
            dict(base, advisory_id='GHSA-c', cve='CVE-2026-2001', ecosystem='composer', package_name='a/b'),
        ])
        self.db.session.commit()

        rows = sorted((r.ecosystem, r.package_name) for r in self.db.session.query(NativeAdvisoryIntel))
        self.assertEqual(rows, [('packagist', 'a/b'), ('pypi', 'flask')])


class Migration122TestCase(_Base):

    def test_twins_are_merged_lone_aliases_renamed_and_a_rerun_is_a_no_op(self):
        from models.native import NativeAdvisoryIntel
        from services.migration_service import _migrate_122_canonicalize_advisory_ecosystems

        self.db.session.add_all([
            _row('CVE-2026-3000', 'pypi', 'jinja2', 'GHSA-d'),
            _row('CVE-2026-3000', 'pip', 'jinja2', 'GHSA-d', source='github_advisory'),   # twin
            _row(None, 'pypi', 'orphan', 'GHSA-e'),
            _row(None, 'pip', 'orphan', 'GHSA-e', source='github_advisory'),              # NULL-cve twin
            _row('CVE-2026-54133', 'composer', 'mtdowling/jmespath.php', 'GHSA-f',
                 source='github_advisory'),                                               # lone alias
            _row('CVE-2026-3001', 'rust', 'hyper', 'GHSA-g', source='github_advisory'),
        ])
        self.db.session.commit()
        self.db.session.remove()

        _migrate_122_canonicalize_advisory_ecosystems(self.app)
        first = sorted((r.cve or '', r.ecosystem, r.package_name)
                       for r in self.db.session.query(NativeAdvisoryIntel))
        self.db.session.remove()
        _migrate_122_canonicalize_advisory_ecosystems(self.app)
        second = sorted((r.cve or '', r.ecosystem, r.package_name)
                        for r in self.db.session.query(NativeAdvisoryIntel))

        self.assertEqual(first, [
            ('', 'pypi', 'orphan'),
            ('CVE-2026-3000', 'pypi', 'jinja2'),
            ('CVE-2026-3001', 'crates.io', 'hyper'),
            ('CVE-2026-54133', 'packagist', 'mtdowling/jmespath.php'),
        ])
        self.assertEqual(second, first)


class SideEffectFreeTestCase(_Base):
    """ADV-02 acceptance. Since INT-09 part 8 the collector reads the local table and nothing else: it writes no cache
    and sends no request, so what is left of the old guarantees is that the caller's session is not touched."""

    def test_the_callers_pending_change_is_not_committed_by_the_collector(self):
        from models import SystemSetting
        self.db.session.add(_row('CVE-2026-7000', 'pypi', 'werkzeug', 'GHSA-local-0000'))
        self.db.session.commit()

        self.db.session.add(SystemSetting(key='ADV02_PENDING', value='x', description='probe'))
        ev = self._evidence('CVE-2026-7000', 'pypi', 'werkzeug')
        self.assertTrue(ev['package_match'])
        self.db.session.rollback()

        self.assertIsNone(self.db.session.get(SystemSetting, 'ADV02_PENDING'),
                          "the collector committed the caller's pending work")

    def test_a_missing_cve_is_unavailable_and_sends_nothing_even_with_the_removed_setting_still_stored(self):
        # An install that has not yet run migration 224 still holds the old row; nothing reads it.
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('AI_REVIEW_ADVISORY_LOOKUP_ENABLED', '1')
        self.addCleanup(settings.set, 'AI_REVIEW_ADVISORY_LOOKUP_ENABLED', '0')
        with patch('requests.sessions.Session.request', side_effect=AssertionError('a request went out')) as send:
            ev = self._evidence('CVE-2026-7002', 'pypi', 'werkzeug')
        send.assert_not_called()
        self.assertEqual(ev['lookup_status'], 'unavailable')
        self.assertIsNone(ev['fetched_at'])

    def test_ai_review_asks_the_local_table_only(self):
        from types import SimpleNamespace
        from services import ai_review_service

        finding = SimpleNamespace(id=1, cve='CVE-2026-7003', component_name='werkzeug',
                                  component_version='2.0', tags=[], file_path='requirements.txt')
        with patch('services.no_fix_auto_ra_service.resolve_ecosystem_and_package',
                   return_value=('pypi', 'werkzeug', None)), \
                patch('services.advisory_evidence_service.collect_advisory_evidence',
                      return_value={'lookup_status': 'found'}) as collect:
            ai_review_service._dependency_identity_and_evidence(finding)

        self.assertNotIn('allow_network', collect.call_args.kwargs)
        self.assertNotIn('force', collect.call_args.kwargs)


if __name__ == '__main__':
    unittest.main()
