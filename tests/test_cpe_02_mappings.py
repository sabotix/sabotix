"""CPE-02 part 14 (K3 = a): administrator-approved package-to-CPE-product mappings: validation, the unique key, the
audit trail, and what a mapping changes in the CPE check.

Plan: internal plan CPE-02, §2 (6), §3 "B1" and the positive control, and Parça 14. The
evaluator cases reuse the recorded releases and the three canaries of `tests/test_cpe_02_evaluator.py` (everything
local, `fetch=False`).
"""
import os
import sys
import json
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import cpe_check_service as ccs  # noqa: E402
from services import cpe_mapping_service as cms  # noqa: E402
from services.cpe_mapping_service import MappingError  # noqa: E402
from tests import pg_support  # noqa: E402
from tests.test_cpe_02_evaluator import REST, CpeCase, _rest_client, view_fields  # noqa: E402

GOOD_URL = 'https://issues.example.test/THRIFT-1234#comment-5'


class ValidationTestCase(unittest.TestCase):
    """The cleaners are pure: no database, no request."""

    def test_a_maven_pattern_is_artifact_or_group_wildcard_and_nothing_else(self):
        self.assertEqual(cms.clean_pattern('maven', ' Org.Apache.Thrift:LibFB303 '), 'org.apache.thrift:libfb303')
        self.assertEqual(cms.clean_pattern('maven', 'org.apache.thrift:*'), 'org.apache.thrift:*')
        for bad in ('', 'org.apache.thrift', 'a:b:c', ':a', 'g:', '*:a', 'g*:a', 'g:a*', 'g:**', 'g: a', 'g:.*',
                    'g:a|b', '../x:y', 'g:a;b', 'g:' + 'x' * 300, 'ünï:code'):
            with self.subTest(bad):
                with self.assertRaises(MappingError):
                    cms.clean_pattern('maven', bad)

    def test_pypi_and_npm_patterns_are_exact_names(self):
        self.assertEqual(cms.clean_pattern('pypi', 'Minio_Client.Extra'), 'minio-client-extra')
        self.assertEqual(cms.clean_pattern('npm', '@Scope/Name'), '@scope/name')
        self.assertEqual(cms.clean_pattern('npm', 'left-pad'), 'left-pad')
        for ecosystem, bad in (('pypi', 'min*'), ('pypi', 'a/b'), ('pypi', 'g:a'), ('pypi', ''), ('npm', '@scope'),
                               ('npm', '@/x'), ('npm', 'a*'), ('npm', 'scope/name'), ('npm', '@scope/*')):
            with self.subTest((ecosystem, bad)):
                with self.assertRaises(MappingError):
                    cms.clean_pattern(ecosystem, bad)

    def test_the_ecosystem_is_one_of_three(self):
        self.assertEqual(cms.clean_ecosystem(' Maven '), 'maven')
        for bad in ('', 'nuget', 'go', None):
            with self.subTest(bad), self.assertRaises(MappingError):
                cms.clean_ecosystem(bad)

    def test_a_cpe_part_is_lower_case_without_wildcards_or_separators(self):
        self.assertEqual(cms.clean_cpe_part(' Apache ', 'vendor'), 'apache')
        self.assertEqual(cms.clean_cpe_part('http_server', 'product'), 'http_server')
        for bad in ('', 'a:b', '*', 'a b', 'a?b', '-x', 'a' * 101, 'a;b', '<b>'):
            with self.subTest(bad), self.assertRaises(MappingError):
                cms.clean_cpe_part(bad, 'vendor')

    def test_the_evidence_url_is_required_and_plain_http_or_https(self):
        for good in (GOOD_URL, 'http://x.test', 'HTTPS://X.TEST/a?b=1&c=2', 'https://x.test:8443/path'):
            with self.subTest(good):
                self.assertEqual(cms.clean_evidence_url(good), good)
        for bad in ('', '   ', None, 'javascript:alert(1)', 'JavaScript:alert(1)', 'data:text/html,x', 'ftp://x.test/a',
                    'file:///etc/passwd', '//x.test/a', '/relative', 'x.test/a', 'https:///a', 'https://',
                    'https://user:pass@x.test/', 'https://user@x.test/', 'https://x.test/a b', 'https://x.test/a\nb',
                    'https://x\ttest/', 'https://x.test:99999/', 'https://x.test:abc/', 'https://x.test/' + 'a' * 1000,
                    'mailto:a@x.test', 'ssh://git@x.test/r'):
            with self.subTest(bad):
                with self.assertRaises(MappingError):
                    cms.clean_evidence_url(bad)

    def test_a_note_loses_control_characters_and_is_bounded(self):
        self.assertEqual(cms.clean_note('  seen in\x00 the\x07 release notes  '), 'seen in  the  release notes')
        self.assertIsNone(cms.clean_note('   '))
        self.assertIsNone(cms.clean_note(None))
        with self.assertRaises(MappingError):
            cms.clean_note('x' * (cms.MAX_NOTE + 1))

    def test_a_refusal_is_a_sentence_for_the_person_and_for_the_log(self):
        with self.assertRaises(MappingError) as caught:
            cms.clean_evidence_url('')
        self.assertIn('evidence URL is required', str(caught.exception))
        self.assertIsInstance(caught.exception, ValueError)

    def test_vendor_aliases_are_a_fixed_short_table(self):
        self.assertEqual(cms.canonical_product('elasticsearch', 'Elasticsearch'), 'elastic:elasticsearch')
        self.assertEqual(cms.canonical_product('Elastic', 'elasticsearch'), 'elastic:elasticsearch')
        self.assertEqual(cms.canonical_product('the_apache_software_foundation', 'thrift'), 'apache:thrift')
        self.assertEqual(cms.canonical_product('facebook', 'thrift'), 'facebook:thrift')
        self.assertLessEqual(len(cms.VENDOR_ALIASES), 5)

    def test_a_pattern_matches_the_package_a_finding_resolved_to_and_nothing_wider(self):
        def mapping(ecosystem, pattern):
            return {'ecosystem': ecosystem, 'pattern': pattern}
        self.assertTrue(cms.pattern_matches(mapping('maven', 'org.apache.thrift:libfb303'), 'maven',
                                            'org.apache.thrift:libfb303'))
        self.assertTrue(cms.pattern_matches(mapping('maven', 'org.apache.thrift:libfb303'), 'maven',
                                            'Org.Apache.Thrift:LibFB303'))
        self.assertFalse(cms.pattern_matches(mapping('maven', 'org.apache.thrift:libfb303'), 'maven',
                                             'org.apache.thrift:libthrift'))
        self.assertTrue(cms.pattern_matches(mapping('maven', 'org.apache.thrift:*'), 'maven',
                                            'org.apache.thrift:libthrift'))
        self.assertFalse(cms.pattern_matches(mapping('maven', 'org.apache:*'), 'maven', 'org.apache.thrift:libthrift'),
                         'a group wildcard is that group, not a prefix')
        self.assertFalse(cms.pattern_matches(mapping('maven', 'org.apache.thrift:*'), 'maven', 'org.apache.thrift'))
        self.assertFalse(cms.pattern_matches(mapping('maven', 'g:a'), 'pypi', 'g:a'), 'another ecosystem')
        self.assertTrue(cms.pattern_matches(mapping('pypi', 'minio-client'), 'pypi', 'Minio_Client'))
        self.assertFalse(cms.pattern_matches(mapping('npm', 'a'), 'npm', 'a-b'))
        self.assertTrue(cms.is_exact(mapping('maven', 'g:a')))
        self.assertFalse(cms.is_exact(mapping('maven', 'g:*')))


class _MappingCase(unittest.TestCase):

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
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        from models.native import NativeCpePackageMapping
        self.db = db
        self.addCleanup(db.session.remove)
        db.session.query(NativeCpePackageMapping).delete()
        db.session.commit()
        from models import AuditLog
        self.audit_floor = db.session.query(db.func.coalesce(db.func.max(AuditLog.id), 0)).scalar()
        self.alice = self.user('alice')
        self.bob = self.user('bob', role='admin')

    def user(self, name, role='sec_admin'):
        from models import User
        uid = f'cpe02p14-{name}'
        user = self.db.session.get(User, uid)
        if user is None:
            user = User(id=uid, name=name.title(), email=f'{name}@example.com')
            user.role = role
            self.db.session.add(user)
            self.db.session.commit()
        return user

    def add(self, pattern='org.apache.thrift:libfb303', vendor='apache', product='thrift', *, ecosystem='maven',
            url=GOOD_URL, note=None, actor=None):
        return cms.create_mapping(self.db.session, ecosystem=ecosystem, package_pattern=pattern, cpe_vendor=vendor,
                                  cpe_product=product, evidence_url=url, note=note, actor=actor or self.alice)

    def audits(self, action=None):
        from models import AuditLog
        self.db.session.expire_all()
        query = self.db.session.query(AuditLog).filter(AuditLog.target_type == 'cpe_package_mapping',
                                                       AuditLog.id > self.audit_floor)
        if action:
            query = query.filter(AuditLog.action == action)
        return query.order_by(AuditLog.id).all()

    def count(self):
        from models.native import NativeCpePackageMapping
        self.db.session.expire_all()
        return self.db.session.query(NativeCpePackageMapping).count()


class StoreTestCase(_MappingCase):

    def test_a_mapping_is_stored_normalised_active_and_approved_by_its_author(self):
        row = self.add('Org.Apache.Thrift:LibFB303', 'Apache', 'Thrift', note=' seen in the 0.9.3 notes ')
        self.assertEqual((row.ecosystem, row.package_pattern, row.cpe_vendor, row.cpe_product),
                         ('maven', 'org.apache.thrift:libfb303', 'apache', 'thrift'))
        self.assertTrue(row.active)
        self.assertEqual((row.created_by, row.reviewed_by), ('alice@example.com', 'alice@example.com'))
        self.assertIsNotNone(row.created_at)
        self.assertIsNotNone(row.reviewed_at)
        self.assertEqual((row.evidence_url, row.note), (GOOD_URL, 'seen in the 0.9.3 notes'))

    def test_the_key_is_ecosystem_pattern_vendor_product(self):
        self.add()
        with self.assertRaises(MappingError) as caught:
            self.add()
        self.assertIn('already mapped', str(caught.exception))
        with self.assertRaises(MappingError):
            self.add('ORG.APACHE.THRIFT:LIBFB303', 'APACHE', 'THRIFT', url='https://other.example.test/x')
        self.assertEqual(self.count(), 1, 'a refused duplicate leaves exactly the first row')
        self.add(vendor='apache', product='thrift_compiler')                  # another product: allowed
        self.add(ecosystem='pypi', pattern='libfb303')                         # another ecosystem: allowed
        self.add('org.apache.thrift:*')                                        # another pattern: allowed
        self.assertEqual(self.count(), 4)

    def test_the_database_holds_the_key_itself(self):
        """The constraint, not only the service's check: a second writer cannot slip a duplicate in."""
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError
        self.add()
        columns = ('ecosystem, package_pattern, cpe_vendor, cpe_product, evidence_url, created_by, reviewed_by')
        values = "'maven', 'org.apache.thrift:libfb303', 'apache', 'thrift', 'https://x.test', 'x', 'x'"
        with self.assertRaises(IntegrityError) as caught:
            self.db.session.execute(text(f'INSERT INTO n_cpe_package_mapping ({columns}) VALUES ({values})'))
            self.db.session.flush()
        self.assertEqual(caught.exception.orig.diag.constraint_name, 'uq_cpe_package_mapping')
        self.db.session.rollback()
        name = self.db.session.execute(text(
            "SELECT conname FROM pg_constraint WHERE conrelid = to_regclass('n_cpe_package_mapping') "
            "AND contype = 'u'")).scalar()
        self.assertEqual(name, 'uq_cpe_package_mapping')

    def test_the_table_is_keyed_to_nothing(self):
        """Not to findings, tests or users: deleting any of them touches no mapping (DB-02, lifecycle 23)."""
        from sqlalchemy import inspect
        inspector = inspect(self.db.engine)
        self.assertEqual(inspector.get_foreign_keys('n_cpe_package_mapping'), [])
        names = {column['name'] for column in inspector.get_columns('n_cpe_package_mapping')}
        self.assertFalse(names & {'finding_id', 'test_id', 'environment_id', 'product_id', 'project_id',
                                  'test_import_id'})

    def test_a_refused_input_writes_neither_a_row_nor_an_audit_entry(self):
        for kwargs in ({'url': 'javascript:alert(1)'}, {'url': ''}, {'pattern': 'g:a*'}, {'vendor': 'a:b'},
                       {'product': ''}, {'ecosystem': 'nuget'}):
            with self.subTest(kwargs), self.assertRaises(MappingError):
                self.add(**kwargs)
        self.assertEqual((self.count(), len(self.audits())), (0, 0))

    def test_the_table_is_bounded(self):
        with mock.patch.object(cms, 'MAX_MAPPINGS', 1):
            self.add()
            with self.assertRaises(MappingError):
                self.add('org.apache.thrift:other')
        self.assertEqual(self.count(), 1)

    def test_only_active_mappings_are_read_by_the_check(self):
        first = self.add()
        self.add('org.apache.thrift:*', vendor='apache', product='thrift')
        cms.set_active(self.db.session, first.id, False, actor=self.bob)
        self.assertEqual([m['pattern'] for m in cms.active_mappings(self.db.session)], ['org.apache.thrift:*'])
        [only] = cms.active_mappings(self.db.session)
        self.assertEqual((only['ecosystem'], only['vendor'], only['product'], only['canonical']),
                         ('maven', 'apache', 'thrift', 'apache:thrift'))

    def test_the_table_migration_195_creates_is_the_one_the_model_maps(self):
        """Tests build tables from the models first, so the migration's own DDL is exercised here: the table is
        dropped, 195 creates it, and its columns, defaults and key are compared with the model's."""
        from sqlalchemy import inspect, text
        from models.native import NativeCpePackageMapping
        from services import migration_service as ms
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP TABLE n_cpe_package_mapping'))
        ms._migrate_195_cpe_package_mapping(self.app)
        inspector = inspect(self.db.engine)
        built = {c['name']: c for c in inspector.get_columns('n_cpe_package_mapping')}
        modelled = {c.name: c for c in NativeCpePackageMapping.__table__.columns}
        self.assertEqual(set(built), set(modelled))
        for name, column in modelled.items():
            with self.subTest(name):
                self.assertEqual(built[name]['nullable'], column.nullable)
                dialect = self.db.engine.dialect
                self.assertEqual(built[name]['type'].compile(dialect=dialect), column.type.compile(dialect=dialect))
        self.assertEqual(built['evidence_url']['type'].length, 1000)
        self.assertIn('true', str(built['active']['default']))
        for stamp in ('created_at', 'reviewed_at'):
            self.assertIn('now()', str(built[stamp]['default']))
        [key] = inspector.get_unique_constraints('n_cpe_package_mapping')
        self.assertEqual((key['name'], key['column_names']),
                         ('uq_cpe_package_mapping', ['ecosystem', 'package_pattern', 'cpe_vendor', 'cpe_product']))
        row = self.add()
        self.assertEqual(row.package_pattern, 'org.apache.thrift:libfb303')

    def test_migration_195_runs_again_without_change_and_sits_between_194_and_196(self):
        from services import migration_service as ms
        self.db.session.remove()
        for _ in range(2):
            ms._migrate_195_cpe_package_mapping(self.app)
        names = ms.known_migration_names()
        self.assertEqual(names.index('195_cpe_package_mapping'), names.index('194_cpe_check_columns') + 1)
        self.assertEqual(names.index('196_widen_advisory_ecosystems_default'),
                         names.index('195_cpe_package_mapping') + 1)
        self.assertEqual(len([n for n in names if n.startswith('195_')]), 1)


class AuditTestCase(_MappingCase):

    def test_every_change_leaves_one_audit_entry_naming_who_and_what(self):
        row = self.add(note='n')
        cms.update_mapping(self.db.session, row.id, evidence_url='https://issues.example.test/NEW', note='n2',
                           actor=self.bob)
        cms.set_active(self.db.session, row.id, False, actor=self.bob)
        cms.set_active(self.db.session, row.id, True, actor=self.alice)
        cms.delete_mapping(self.db.session, row.id, actor=self.alice)
        entries = self.audits()
        self.assertEqual([e.action for e in entries], ['cpe_mapping_create', 'cpe_mapping_update',
                                                       'cpe_mapping_disable', 'cpe_mapping_enable',
                                                       'cpe_mapping_delete'])
        self.assertEqual({e.target_id for e in entries}, {str(row.id)})
        self.assertEqual([e.user_email for e in entries], ['alice@example.com', 'bob@example.com', 'bob@example.com',
                                                           'alice@example.com', 'alice@example.com'])
        self.assertEqual([e.user_role for e in entries], ['sec_admin', 'admin', 'admin', 'sec_admin', 'sec_admin'])
        self.assertTrue(all(e.actor_type == 'human' for e in entries))
        created, updated, _disabled, _enabled, removed = entries
        for needle in ('org.apache.thrift:libfb303', 'apache:thrift', GOOD_URL):
            self.assertIn(needle, created.detail)
        self.assertIn('https://issues.example.test/NEW', updated.detail)
        self.assertIn('https://issues.example.test/NEW', removed.detail, 'a removed mapping stays readable in the log')
        self.assertIn('org.apache.thrift:libfb303 is apache:thrift', removed.detail)

    def test_an_update_reapproves_it_as_the_one_who_changed_it(self):
        row = self.add()
        reviewed = row.reviewed_at
        updated = cms.update_mapping(self.db.session, row.id, evidence_url='https://issues.example.test/NEW',
                                     note=None, actor=self.bob)
        self.assertEqual((updated.created_by, updated.reviewed_by), ('alice@example.com', 'bob@example.com'))
        self.assertGreaterEqual(updated.reviewed_at, reviewed)
        self.assertEqual((updated.package_pattern, updated.cpe_vendor, updated.cpe_product),
                         ('org.apache.thrift:libfb303', 'apache', 'thrift'), 'what the mapping names is not editable')

    def test_a_refused_update_changes_nothing(self):
        row = self.add()
        for url in ('', 'javascript:alert(1)'):
            with self.assertRaises(MappingError):
                cms.update_mapping(self.db.session, row.id, evidence_url=url, note='x', actor=self.bob)
            self.db.session.rollback()
        self.db.session.expire_all()
        self.assertEqual((row.evidence_url, row.reviewed_by), (GOOD_URL, 'alice@example.com'))
        self.assertEqual([e.action for e in self.audits()], ['cpe_mapping_create'])

    def test_a_mapping_that_is_gone_is_a_refusal_not_an_error(self):
        for call in (lambda: cms.update_mapping(self.db.session, 99999, evidence_url=GOOD_URL, note=None,
                                                actor=self.bob),
                     lambda: cms.set_active(self.db.session, 99999, True, actor=self.bob),
                     lambda: cms.delete_mapping(self.db.session, 99999, actor=self.bob),
                     lambda: cms.delete_mapping(self.db.session, 'x', actor=self.bob)):
            with self.assertRaises(MappingError):
                call()

    def test_the_change_and_its_audit_entry_commit_together(self):
        """A failure writing the audit row leaves no mapping: the audit row is staged in the same transaction."""
        with mock.patch.object(cms, 'log_action', side_effect=RuntimeError('audit down')):
            with self.assertRaises(RuntimeError):
                self.add()
        self.db.session.rollback()
        self.assertEqual(self.count(), 0)
        row = self.add()
        with mock.patch.object(cms, 'log_action', side_effect=RuntimeError('audit down')):
            with self.assertRaises(RuntimeError):
                cms.delete_mapping(self.db.session, row.id, actor=self.alice)
        self.db.session.rollback()
        self.assertEqual(self.count(), 1, 'a delete whose audit entry failed did not happen')


class EvaluatorEffectTestCase(CpeCase):
    """A mapping in the CPE check: B1, the supporting reading, the positive control candidate."""

    def setUp(self):
        super().setUp()
        from models import User
        from models.native import NativeCpePackageMapping
        self.db.session.query(NativeCpePackageMapping).delete()
        self.admin = self.db.session.get(User, 'cpe02p14-eval-admin')
        if self.admin is None:
            self.admin = User(id='cpe02p14-eval-admin', name='Eval Admin', email='eval-admin@example.com')
            self.admin.role = 'sec_admin'
            self.db.session.add(self.admin)
        self.db.session.commit()

    def map(self, pattern, vendor, product, *, ecosystem='maven'):
        return cms.create_mapping(self.db.session, ecosystem=ecosystem, package_pattern=pattern, cpe_vendor=vendor,
                                  cpe_product=product, evidence_url=GOOD_URL, note=None, actor=self.admin)

    def recheck(self, finding):
        self.check(finding)
        return self.verdict(finding)

    # -- B1 --
    def test_a_mapping_to_a_product_nvd_does_not_name_refutes_with_a_corroborating_signal(self):
        """211345: libfb303 is not facebook:thrift. Without a mapping the structural layer says `likely_refuted`; the
        administrator's `apache:thrift` mapping makes it `refuted` on its own basis."""
        finding = self.libfb303()
        before = self.recheck(finding)
        self.assertEqual(before.cpe_result, 'likely_refuted')
        self.assertNotIn('mappings', before.cpe_evidence)
        fingerprint = before.cpe_inputs_fingerprint
        mapping = self.map('org.apache.thrift:libfb303', 'apache', 'thrift')
        row = self.recheck(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('refuted', ['reviewed_mapping_disjoint']), row.cpe_evidence)
        self.assertEqual(row.cpe_evidence['mappings'], [{'id': mapping.id, 'pattern': 'org.apache.thrift:libfb303',
                                                         'vendor': 'apache', 'product': 'thrift',
                                                         'evidence_url': GOOD_URL, 'in_nvd': False}])
        self.assertIn('dc_low_confidence', row.cpe_evidence['corroborating'])
        self.assertNotEqual(row.cpe_inputs_fingerprint, fingerprint, 'a mapping used is an input of the result')

    def test_a_mapping_refutation_is_never_one_the_automation_may_close(self):
        finding = self.libfb303()
        self.map('org.apache.thrift:libfb303', 'apache', 'thrift')
        row = self.recheck(finding)
        self.assertEqual(row.cpe_result, 'refuted')
        self.assertTrue(set(row.cpe_basis) <= set(ccs.NEVER_AUTOMATIC_BASES))
        self.assertFalse(set(row.cpe_basis) & set(ccs.AUTO_DISMISS_BASES))
        self.assertFalse(set(ccs.NEVER_AUTOMATIC_BASES) & set(ccs.AUTO_DISMISS_BASES))
        from models.native import NativeFinding
        self.db.session.expire_all()
        stored = self.db.session.get(NativeFinding, finding.id)
        self.assertTrue(stored.active)
        self.assertFalse(stored.false_p)
        self.assertIsNone(row.cpe_auto_action, 'observe only: nothing was closed')

    def test_a_group_wildcard_applies_to_that_group_only(self):
        finding = self.libfb303()
        self.map('org.apache:*', 'apache', 'thrift')
        self.assertEqual(self.recheck(finding).cpe_result, 'likely_refuted', 'org.apache is not org.apache.thrift')
        self.map('org.apache.thrift:*', 'apache', 'thrift')
        row = self.recheck(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('refuted', ['reviewed_mapping_disjoint']))

    def test_a_disabled_or_removed_mapping_is_not_read(self):
        finding = self.libfb303()
        mapping = self.map('org.apache.thrift:libfb303', 'apache', 'thrift')
        self.assertEqual(self.recheck(finding).cpe_result, 'refuted')
        cms.set_active(self.db.session, mapping.id, False, actor=self.admin)
        row = self.recheck(finding)
        self.assertEqual(row.cpe_result, 'likely_refuted')
        self.assertNotIn('mappings', row.cpe_evidence)
        cms.set_active(self.db.session, mapping.id, True, actor=self.admin)
        self.assertEqual(self.recheck(finding).cpe_result, 'refuted')
        cms.delete_mapping(self.db.session, mapping.id, actor=self.admin)
        self.assertEqual(self.recheck(finding).cpe_result, 'likely_refuted')

    def test_without_a_source_that_says_nvd_a_mapping_never_refutes(self):
        finding = self.libfb303()
        finding.scanner_evidence = {**finding.scanner_evidence, 'vuln_source': None}
        self.db.session.commit()
        self.map('org.apache.thrift:libfb303', 'apache', 'thrift')
        row = self.recheck(finding)
        self.assertNotEqual(row.cpe_result, 'refuted')
        self.assertEqual(row.cpe_result, 'likely_refuted', 'what code and metadata alone say, as before')
        self.assertIn('reviewed_mapping_disjoint_unsourced', row.cpe_evidence['corroborating'])

    def test_a_mapping_alone_without_a_corroborating_signal_refutes_nothing(self):
        """No release data, no repository, DC rated the CPE HIGHEST: the mapping is shown, not acted on."""
        finding = self.rest_client(releases=False)
        self.map(REST, 'acme', 'widget')
        row = self.recheck(finding)
        self.assertEqual(row.cpe_result, 'unknown', row.cpe_evidence)
        self.assertEqual(row.cpe_evidence['corroborating'], [])
        self.assertIn('mapping_product_not_in_nvd', row.cpe_evidence['shown'])
        self.assertEqual(row.cpe_evidence['mappings'][0]['in_nvd'], False)

    def test_code_that_already_refutes_keeps_its_own_basis(self):
        finding = self.rest_client()
        self.map(REST, 'acme', 'widget')
        row = self.recheck(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('refuted', ['fix_invariant']), row.cpe_evidence)
        self.assertIn('mapping_product_not_in_nvd', row.cpe_evidence['shown'])
        self.assertEqual(len(row.cpe_evidence['mappings']), 1)

    def test_something_that_supports_the_match_blocks_the_refutation(self):
        test_id = self.project()
        finding = self.libfb303(test_id=test_id)
        self.finding(test_id, cve='CVE-2021-24028', component='libfb303', version='0.9.3',
                     tags=['trivy', 'ecosystem:maven', 'purl-namespace:org.apache.thrift'], scanner_evidence=None,
                     package='org.apache.thrift:libfb303')
        self.map('org.apache.thrift:libfb303', 'apache', 'thrift')
        row = self.recheck(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('unknown', ['conflict']), row.cpe_evidence)
        self.assertIn('package_scanner_confirms', row.cpe_evidence['supporting'])
        self.assertNotIn('reviewed_mapping_disjoint', row.cpe_evidence['refuting'])

    # -- the supporting reading --
    def test_a_mapping_to_a_product_nvd_names_supports_the_match(self):
        """The administrator says rest-client is the product NVD names (vendor spelled `elasticsearch`, an alias of
        `elastic`): a package-level claim, so the match stands."""
        finding = self.rest_client(releases=False)
        self.map(REST, 'elasticsearch', 'elasticsearch')
        row = self.recheck(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('supported', ['reviewed_mapping_consistent']),
                         row.cpe_evidence)
        self.assertEqual(row.cpe_evidence['mappings'][0]['in_nvd'], True)

    def test_a_supporting_mapping_and_a_code_refutation_decide_nothing(self):
        finding = self.rest_client()
        self.map(REST, 'elastic', 'elasticsearch')
        row = self.recheck(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('unknown', ['conflict']), row.cpe_evidence)
        self.assertIn('reviewed_mapping_consistent', row.cpe_evidence['conflicts'])

    def test_with_one_mapping_in_nvd_and_one_not_the_one_in_nvd_decides(self):
        """Two mappings for the package, only one naming NVD's product: the refutation needs every mapping to
        disagree, so it is gone; what is left is a package-level claim against the structural layer."""
        finding = self.libfb303()
        self.map('org.apache.thrift:libfb303', 'apache', 'thrift')
        self.map('org.apache.thrift:libfb303', 'facebook', 'thrift')
        row = self.recheck(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('unknown', ['conflict']), row.cpe_evidence)
        self.assertIn('reviewed_mapping_consistent', row.cpe_evidence['conflicts'])
        self.assertNotIn('reviewed_mapping_disjoint', row.cpe_evidence['refuting'])
        self.assertEqual(sorted(m['in_nvd'] for m in row.cpe_evidence['mappings']), [False, True])

    # -- the positive control candidate --
    def _server_releases(self, *, changed=True):
        server = 'org.elasticsearch:elasticsearch'
        fixture = _rest_client()['releases']
        self.versions('maven', server, ['8.19.21', '8.19.22', '9.4.6', '9.4.7'])
        self.release('maven', server, '8.19.21', view_fields(fixture['8.19.21']))
        after = view_fields(fixture['8.19.22'])
        if changed:
            after['entries'] = [dict(e, h='crc:deadbeef') if e['k'] == 'code' else e for e in after['entries']]
        self.release('maven', server, '8.19.22', after)
        return server

    def test_a_package_mapped_to_the_cves_product_is_a_positive_control_candidate(self):
        server = self._server_releases()
        finding = self.rest_client()
        without = self.recheck(finding)
        self.assertIsNone(without.cpe_evidence['fix_boundary']['control'], 'no candidate without a mapping')
        self.assertNotIn('control_via_mapping', without.cpe_evidence)
        self.map(server, 'elastic', 'elasticsearch')
        row = self.recheck(finding)
        self.assertEqual(row.cpe_result, 'refuted')
        self.assertEqual(row.cpe_evidence['fix_boundary']['control'], {'package': server, 'state': 'changed'})
        self.assertEqual(row.cpe_evidence['control_via_mapping'], server)

    def test_an_unchanged_candidate_makes_the_boundary_suspect_as_any_control_does(self):
        server = self._server_releases(changed=False)
        finding = self.rest_client()
        self.map(server, 'elasticsearch', 'elasticsearch')
        row = self.recheck(finding)
        self.assertNotEqual(row.cpe_result, 'refuted')
        self.assertEqual(row.cpe_evidence['fix_boundary']['control']['state'], 'invariant')

    def test_a_mapping_that_cannot_offer_a_control_offers_none(self):
        server = self._server_releases()
        finding = self.rest_client()
        wildcard = self.map('org.elasticsearch:*', 'elastic', 'elasticsearch')
        self.assertIsNone(self.recheck(finding).cpe_evidence['fix_boundary']['control'], 'a group names no artifact')
        cms.delete_mapping(self.db.session, wildcard.id, actor=self.admin)
        other_product = self.map(server, 'acme', 'widget')
        self.assertIsNone(self.recheck(finding).cpe_evidence['fix_boundary']['control'],
                          'its product is not the CVE\'s')
        cms.delete_mapping(self.db.session, other_product.id, actor=self.admin)
        disabled = self.map(server, 'elastic', 'elasticsearch')
        cms.set_active(self.db.session, disabled.id, False, actor=self.admin)
        self.assertIsNone(self.recheck(finding).cpe_evidence['fix_boundary']['control'])
        cms.delete_mapping(self.db.session, disabled.id, actor=self.admin)

    def test_the_findings_own_package_is_never_its_own_control(self):
        finding = self.rest_client()
        self.map(REST, 'elastic', 'elasticsearch')
        row = self.recheck(finding)
        self.assertNotIn('control_via_mapping', row.cpe_evidence)

    # -- what a mapping must not do --
    def test_findings_no_mapping_touches_keep_their_result_and_fingerprint(self):
        finding = self.rest_client()
        first = self.recheck(finding)
        fingerprint = first.cpe_inputs_fingerprint
        self.map('org.example.unrelated:thing', 'acme', 'widget')
        stats = self.check(finding)
        self.assertEqual((stats['unchanged'], stats['written']), (1, 0))
        self.assertEqual(self.verdict(finding).cpe_inputs_fingerprint, fingerprint)
        self.assertNotIn('mappings', self.verdict(finding).cpe_evidence)

    def test_a_package_name_that_resembles_the_mapped_product_is_still_not_evidence(self):
        """The check matches a mapping by the package identity the finding resolved to. A mapping for a package whose
        name merely contains the vendor changes nothing for another package."""
        finding = self.libfb303()
        self.map('org.apache.thrift:libthrift', 'apache', 'thrift')       # same group and product, another artifact
        row = self.recheck(finding)
        self.assertEqual(row.cpe_result, 'likely_refuted')
        self.assertNotIn('mappings', row.cpe_evidence)

    def test_the_stored_row_reaches_the_card_and_the_ai_block(self):
        finding = self.libfb303()
        self.map('org.apache.thrift:libfb303', 'apache', 'thrift')
        self.check(finding)
        self.db.session.expire_all()
        from models.native import NativeFinding
        stored = self.db.session.get(NativeFinding, finding.id)
        card = ccs.describe_for_card(self.verdict(finding))
        self.assertEqual(card['result'], 'refuted')
        self.assertEqual(card['basis'], ['reviewed_mapping_disjoint'])
        self.assertEqual(card['evidence']['mappings'][0]['pattern'], 'org.apache.thrift:libfb303')
        block = ccs.evidence_for_ai(stored)
        self.assertEqual((block['result'], block['basis']), ('refuted', ['reviewed_mapping_disjoint']))
        self.assertLessEqual(len(json.dumps(block, default=str)), ccs.AI_EVIDENCE_MAX_CHARS)


if __name__ == '__main__':
    unittest.main()
