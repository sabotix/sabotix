"""CPE-02 part 7 — the CPE check's decision rule on the three canaries and its edge cases.

Plan: internal plan CPE-02, §3, "236207, 211345 ve 175727 nasıl karar verilir" and the
Parça 7 table. Everything is local: NVD rows as the sync or a Dependency-Check import writes them, the releases from
`tests/fixtures/cpe_02/elasticsearch-rest-client.json` (recorded from the published rest-client releases) and
synthetic rows for the others, read with `fetch=False`, so no request can leave the test.
"""
import json
import os
import sys
import unittest
import uuid
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import cpe_artifact_service as cas  # noqa: E402
from services import cpe_check_service as ccs  # noqa: E402
from services import nvd_cve_service as nvd  # noqa: E402
from tests import pg_support  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'cpe_02', 'elasticsearch-rest-client.json')
REST = 'org.elasticsearch.client:elasticsearch-rest-client'
ES_CPE = 'cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*'
ES_RANGES = (('8.12.0', '8.19.22'), ('9.0.0', '9.4.7'), ('9.5.0', '9.5.4'))
SHA1_8188 = 'c' * 40


def _rest_client():
    with open(FIXTURE) as fh:
        return json.load(fh)


def _match(criteria, **bounds):
    return {'vulnerable': True, 'criteria': criteria, 'matchCriteriaId': '00000000-0000-0000-0000-000000000000', **bounds}


def nvd_record(cve, matches, *, status='Analyzed', references=()):
    return {'id': cve, 'published': '2026-05-01T10:00:00.000', 'lastModified': '2026-06-01T10:00:00.000',
            'vulnStatus': status, 'configurations': [{'nodes': [{'operator': 'OR', 'negate': False,
                                                                  'cpeMatch': list(matches)}]}],
            'references': list(references)}


def es_matches(ranges=ES_RANGES, criteria=ES_CPE):
    return [_match(criteria, versionStartIncluding=start, versionEndExcluding=end) for start, end in ranges]


def evidence(product, *, version, purl, source='NVD', bounds=None, confidence='HIGHEST', sha1=None, ossindex=None,
             matched_known=True):
    vendor, name = product.split(':')
    out = {'v': 1, 'vuln_source': source, 'repo_hints': [],
           'dependency_cpes': [{'cpe': f'cpe:2.3:a:{vendor}:{name}:{version}:*:*:*:*:*:*:*', 'vendor': vendor,
                                'product': name, 'version': version, 'part': 'a', 'confidence': confidence}],
           'purls': [{'id': purl, 'confidence': 'HIGHEST'}],
           'matched': ([{'cpe': f'cpe:2.3:a:{vendor}:{name}:*:*:*:*:*:*:*:*', 'part': 'a', 'vendor': vendor,
                         'product': name, 'version': '*', **(bounds or {})}] if matched_known else []),
           'matched_known': matched_known}
    if sha1:
        out['file_digests'] = {'sha1': sha1}
    if ossindex:
        out['ossindex_claim'] = ossindex
    return out


def view_fields(view, **changes):
    """`ReleaseStore._write` fields from a recorded view."""
    fields = {'status': view['status'], 'source': 'public', 'entries': view['entries'], 'manifest': view['manifest'],
              'dependencies': view['deps'], 'deps_observable': view['deps_observable'],
              'deps_reason': view['deps_reason'], 'source_repos': view['repos'], 'payload': view['payload'],
              'artifact_sha1': view.get('sha1'), 'artifact_sha256': view.get('sha256')}
    fields.update(changes)
    return fields


def synthetic(classes, *, repos, sha1, payload=None, status='ok', deps=None):
    entries = [{'p': p, 'k': 'code', 'h': f'crc:{i:08x}', 's': 100, 'm': 0o644} for i, p in enumerate(classes)]
    return {'status': status, 'source': 'public', 'entries': entries, 'manifest': None,
            'dependencies': deps or {'pom': [], 'module': None}, 'deps_observable': True, 'deps_reason': None,
            'source_repos': repos, 'payload': payload or cas.payload_of('maven', classes), 'artifact_sha1': sha1,
            'artifact_sha256': None}


class CpeCase(unittest.TestCase):
    """A schema with migrations, and per test: no CPE, NVD, release or verdict rows left, and every earlier finding's
    scanner evidence removed (the D4 index reads every Dependency-Check finding)."""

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
        from models.native import (NativeAdvisoryIntel, NativeArtifactContentIndex, NativeArtifactReleaseDigest,
                                   NativeFinding, NativeFindingAdvisoryVerdict, NativeNvdCve, NativeNvdProductCve,
                                   NativePackageVersions)
        self.db = db
        self.addCleanup(db.session.remove)
        for model in (NativeNvdCve, NativeNvdProductCve, NativeArtifactReleaseDigest, NativePackageVersions,
                      NativeFindingAdvisoryVerdict, NativeAdvisoryIntel, NativeArtifactContentIndex):
            db.session.query(model).delete()
        db.session.query(NativeFinding).update({'scanner_evidence': None}, synchronize_session=False)
        db.session.commit()
        self.settings = self.app.config['SETTINGS_SERVICE']
        for key in ('CPE_CHECK_ENABLED', 'CPE_NVD_FETCH_ENABLED', 'ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED'):
            self.settings.set(key, 'false')
        self.store = cas.ReleaseStore(db.session)

    # -- building rows --
    def project(self):
        from models.native import NativeEnvironment, NativeProject, NativeScanTool, NativeTest
        project = NativeProject(name=f'cpe02-eval-{self._testMethodName[:40]}-{uuid.uuid4().hex[:12]}')
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id)
        tool = NativeScanTool(name=f'dc-{project.id}')
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(title='DC', environment_id=env.id, scan_tool_id=tool.id)
        self.db.session.add(test)
        self.db.session.commit()
        return test.id

    def finding(self, test_id, *, cve, component, version, tags, scanner_evidence, verdict='no_local_advisory',
                ecosystem='maven', package=None, open_=True, file_path=None):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        finding = NativeFinding(title=f'{component} - {cve}', severity='Medium', active=open_, false_p=not open_,
                                duplicate=False, out_of_scope=False, risk_accepted=False, cve=cve,
                                component_name=component, component_version=version, test_id=test_id,
                                tags=list(tags), file_path=file_path, scanner_evidence=scanner_evidence)
        self.db.session.add(finding)
        self.db.session.flush()
        if verdict:
            self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=finding.id, cve=cve, verdict=verdict,
                                                             ecosystem=ecosystem, package_name=package))
        self.db.session.commit()
        return finding

    def nvd_row(self, record=None, *, source=nvd.SOURCE_API, row=None, checked_at=None):
        row = row or nvd.reduce_nvd_record(record)
        nvd.write_rows(self.db.session, [row], source=source)
        if checked_at is not None:
            from models.native import NativeNvdCve
            self.db.session.query(NativeNvdCve).filter_by(cve=row['cve']).update({'checked_at': checked_at})
        self.db.session.commit()

    def release(self, ecosystem, artifact, version, fields):
        self.store._write(ecosystem, cas.store_key(ecosystem, artifact), version, dict(fields))
        self.db.session.commit()

    def versions(self, ecosystem, artifact, versions):
        self.release(ecosystem, artifact, cas.VERSION_LIST, {'status': 'ok', 'source': 'public',
                                                             'versions': list(versions)})

    def check(self, *findings, **kwargs):
        stats = ccs.run_cpe_check(self.db.session, [f.id for f in findings], settings=self.settings, fetch=False,
                                  **kwargs)
        return stats

    def verdict(self, finding):
        from sqlalchemy.orm import undefer_group
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.expire_all()
        return (self.db.session.query(NativeFindingAdvisoryVerdict).options(undefer_group(ccs.CPE_COLUMN_GROUP))
                .filter_by(finding_id=finding.id).one())

    # -- the canaries --
    def rest_client(self, *, cve='CVE-2026-94398', ranges=ES_RANGES, ev=None, test_id=None, releases=True,
                    criteria=ES_CPE):
        """236207: elasticsearch-rest-client 8.18.8, a Dependency-Check NVD match on elastic:elasticsearch."""
        fixture = _rest_client()
        if releases:
            self.versions('maven', REST, fixture['versions'])
            for version, view in fixture['releases'].items():
                self.release('maven', REST, version, view_fields(view))
            own = fixture['releases']['8.19.21']
            self.release('maven', REST, '8.18.8', view_fields(own, artifact_sha1=SHA1_8188, artifact_sha256=None))
        self.nvd_row(nvd_record(cve, es_matches(ranges, criteria), references=[
            {'url': 'https://discuss.elastic.example/t/esa-2026-179', 'tags': ['Vendor Advisory']}]))
        vendor_product = ':'.join(criteria.split(':')[3:5])
        ev = ev if ev is not None else evidence(
            vendor_product, version='8.18.8', purl='pkg:maven/org.elasticsearch.client/elasticsearch-rest-client@8.18.8',
            bounds={'versionStartIncluding': ranges[0][0], 'versionEndExcluding': ranges[0][1]}, sha1=SHA1_8188)
        return self.finding(test_id or self.project(), cve=cve, component='elasticsearch-rest-client',
                            version='8.18.8', scanner_evidence=ev, package=REST,
                            tags=['dependency-check', 'sca', 'ecosystem:maven',
                                  'purl-namespace:org.elasticsearch.client'])

    def libfb303(self, *, scanner_only=False, test_id=None, product='facebook:thrift'):
        """211345: org.apache.thrift:libfb303 0.9.3, CVE-2021-24028 on facebook:thrift."""
        package = 'org.apache.thrift:libfb303'
        self.versions('maven', package, ['0.6.1', '0.7.0', '0.8.0', '0.9.0', '0.9.1', '0.9.2', '0.9.3'])
        self.release('maven', package, '0.9.3', synthetic(
            ['com/facebook/fb303/FacebookService.class', 'com/facebook/fb303/fb_status.class'],
            repos=[{'repo': 'github.com/apache/thrift', 'basis': 'pom_scm'}], sha1='d' * 40))
        patch = 'https://github.com/facebook/fbthrift/commit/bfda1efa547dce11a38592820916db01b05b9339'
        vendor, name = product.split(':')
        thrift = f'cpe:2.3:a:{vendor}:{name}:*:*:*:*:*:*:*:*'
        if scanner_only:
            matches = {'cve': 'CVE-2021-24028', 'entries': [{'cpe': thrift, 'vendor': vendor, 'product': name,
                                                             'version': '*', 'versionEndExcluding': '2021.02.22.00'}]}
            self.nvd_row(row=nvd.scanner_row(matches, [{'url': patch, 'tags': 'PATCH'}]), source=nvd.SOURCE_SCANNER_DC)
        else:
            self.nvd_row(nvd_record('CVE-2021-24028', [_match(thrift, versionEndExcluding='2021.02.22.00')],
                                    status='Modified', references=[{'url': patch, 'tags': ['Patch']}]))
        ev = evidence(product, version='0.9.3', purl='pkg:maven/org.apache.thrift/libfb303@0.9.3',
                      bounds={'versionEndExcluding': '2021.02.22.00'}, confidence='LOW', sha1='d' * 40)
        return self.finding(test_id or self.project(), cve='CVE-2021-24028', component='libfb303', version='0.9.3',
                            scanner_evidence=ev, package=package,
                            tags=['dependency-check', 'sca', 'ecosystem:maven', 'purl-namespace:org.apache.thrift'])

    def minio(self):
        """175727: PyPI minio 7.2.20 from poetry.lock, CVE-2021-21390 on minio:minio (the server)."""
        self.versions('pypi', 'minio', ['7.0.0', '7.1.17', '7.2.19', '7.2.20'])
        self.release('pypi', 'minio', '7.2.20', {
            'status': 'ok', 'source': 'public', 'artifact_sha256': 'e' * 64,
            'entries': [{'p': 'minio/__init__.py', 'k': 'code', 'h': 'sha256:x', 's': 1, 'm': 0o644},
                        {'p': 'minio/api.py', 'k': 'code', 'h': 'sha256:y', 's': 1, 'm': 0o644}],
            'dependencies': {'requires_dist': ['urllib3']}, 'deps_observable': True,
            'source_repos': [{'repo': 'github.com/minio/minio-py', 'basis': 'pypi_project_urls'}],
            'payload': cas.payload_of('pypi', ['minio/__init__.py', 'minio/api.py'], wheel_pure=True)})
        server = 'cpe:2.3:a:minio:minio:*:*:*:*:*:*:*:*'
        self.nvd_row(nvd_record('CVE-2021-21390', [_match(server, versionEndExcluding='2021-03-17t02-33-02z')],
                                status='Modified', references=[
                                    {'url': 'https://github.com/minio/minio/commit/e197800f9055489415b53cf137e31e194aaf7ba0',
                                     'tags': ['Patch']},
                                    {'url': 'https://github.com/minio/minio/pull/11801', 'tags': ['Patch']}]))
        ev = evidence('minio:minio', version='7.2.20', purl='pkg:pypi/minio@7.2.20',
                      bounds={'versionEndExcluding': '2021-03-17t02-33-02z'})
        return self.finding(self.project(), cve='CVE-2021-21390', component='minio', version='7.2.20',
                            scanner_evidence=ev, package='minio', ecosystem='pypi', file_path='poetry.lock',
                            tags=['dependency-check', 'sca', 'ecosystem:pypi'])


class CanaryTestCase(CpeCase):

    def test_236207_is_refuted_by_code(self):
        finding = self.rest_client()
        stats = self.check(finding)
        row = self.verdict(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('refuted', ['fix_invariant']), row.cpe_evidence)
        boundary = row.cpe_evidence['fix_boundary']
        self.assertEqual((boundary['observable'], boundary['independent']), (3, 3))
        self.assertEqual({(b['from'], b['to'], b['state']) for b in boundary['boundaries']},
                         {('8.19.21', '8.19.22', 'invariant'), ('9.4.6', '9.4.7', 'invariant'),
                          ('9.5.3', '9.5.4', 'invariant')})
        self.assertEqual(row.cpe_evidence['checked_product'], 'elastic:elasticsearch')
        self.assertEqual(row.cpe_evidence['digest_check'], 'match')
        self.assertEqual(len(row.cpe_inputs_fingerprint), 64)
        self.assertEqual((stats['evaluated'], stats['written'], stats['results']['refuted']), (1, 1, 1))

    def test_the_sibling_cve_2026_82294_is_refuted_too(self):
        finding = self.rest_client(cve='CVE-2026-82294', ranges=(('8.12.0', '8.19.21'), ('9.0.0', '9.4.6'),
                                                                 ('9.5.0', '9.5.3')))
        self.check(finding)
        self.assertEqual(self.verdict(finding).cpe_result, 'refuted')

    def test_211345_is_likely_a_different_product(self):
        finding = self.libfb303()
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis),
                         ('likely_refuted', ['payload_clean', 'repo_anchored_differs', 'scheme_incomparable']),
                         row.cpe_evidence)
        repo = row.cpe_evidence['repo']
        self.assertEqual((repo['relation'], repo['anchored']), ('differs', True))
        self.assertEqual(repo['package'], [{'repo': 'github.com/apache/thrift', 'basis': 'pom_scm'}])
        self.assertIn('dc_low_confidence', row.cpe_evidence['corroborating'])
        self.assertEqual(row.cpe_evidence['fix_boundary']['observable'], 0, 'libfb303 never published 2021.02.22.00')

    def test_211345_on_the_scanner_row_alone(self):
        """No NVD record (CPE_NVD_FETCH_ENABLED off): the Dependency-Check report's NVD entries and its PATCH-tagged
        reference are enough for `likely_refuted`, on the `scanner` basis."""
        finding = self.libfb303(scanner_only=True)
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual(row.cpe_result, 'likely_refuted')
        self.assertEqual(row.cpe_evidence['nvd']['basis'], 'scanner')

    def test_175727_is_likely_a_different_product(self):
        finding = self.minio()
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual(row.cpe_result, 'likely_refuted', row.cpe_evidence)
        self.assertEqual(row.cpe_evidence['digest_check'], 'no_scanner_digest', 'a poetry.lock finding has no file')
        self.assertEqual(row.cpe_evidence['scheme']['incomparable'], True)


class EdgeTestCase(CpeCase):

    def test_an_unknown_source_never_refutes(self):
        """The old schema's vulnerability carries no `source`: D2 still holds, but only corroborates."""
        ev = evidence('elastic:elasticsearch', version='8.18.8', source=None,
                      purl='pkg:maven/org.elasticsearch.client/elasticsearch-rest-client@8.18.8',
                      bounds={'versionEndExcluding': '8.19.22'}, sha1=SHA1_8188)
        finding = self.rest_client(ev=ev)
        self.check(finding)
        row = self.verdict(finding)
        self.assertNotEqual(row.cpe_result, 'refuted')
        self.assertIn('fix_invariant_unsourced', row.cpe_evidence['corroborating'])
        self.assertIn('source_unknown', row.cpe_basis)

    def test_a_scanned_file_that_is_not_the_registrys_release_is_repackaged(self):
        ev = evidence('elastic:elasticsearch', version='8.18.8', sha1='f' * 40,
                      purl='pkg:maven/org.elasticsearch.client/elasticsearch-rest-client@8.18.8',
                      bounds={'versionEndExcluding': '8.19.22'})
        finding = self.rest_client(ev=ev)
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('unknown', ['repackaged']))

    def test_a_package_level_claim_with_a_refutation_is_a_conflict(self):
        ev = evidence('elastic:elasticsearch', version='8.18.8', sha1=SHA1_8188,
                      purl='pkg:maven/org.elasticsearch.client/elasticsearch-rest-client@8.18.8',
                      bounds={'versionEndExcluding': '8.19.22'},
                      ossindex={'type': 'maven', 'name': 'org.elasticsearch.client/elasticsearch-rest-client'})
        finding = self.rest_client(ev=ev)
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('unknown', ['conflict']))
        self.assertIn('fix_invariant', row.cpe_evidence['conflicts'])

    def test_a_package_matching_scanner_supports_the_match_and_grype_does_not(self):
        test_id = self.project()
        finding = self.rest_client(test_id=test_id)
        self.finding(test_id, cve='CVE-2026-94398', component='elasticsearch-rest-client', version='8.18.8',
                     tags=['grype', 'ecosystem:maven'], scanner_evidence=None, verdict='no_local_advisory',
                     package=REST)
        self.check(finding)
        self.assertEqual(self.verdict(finding).cpe_result, 'refuted', 'Grype matches through NVD CPEs too')
        self.finding(test_id, cve='CVE-2026-94398', component='elasticsearch-rest-client', version='8.18.8',
                     tags=['trivy', 'ecosystem:maven'], scanner_evidence=None, verdict='no_local_advisory',
                     package=REST)
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('unknown', ['conflict']),
                         'a package-level confirmation and a code refutation together decide nothing')
        self.assertIn('package_scanner_confirms', row.cpe_evidence['supporting'])

    def test_supported_alone(self):
        test_id = self.project()
        finding = self.rest_client(test_id=test_id, releases=False)
        self.finding(test_id, cve='CVE-2026-94398', component='elasticsearch-rest-client', version='8.18.8',
                     tags=['trivy', 'ecosystem:maven'], scanner_evidence=None, package=REST)
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('supported', ['package_scanner_confirms']))

    def test_the_blind_reasons(self):
        rest_ev = evidence('elastic:elasticsearch', version='8.18.8', sha1=SHA1_8188,
                           purl='pkg:maven/org.elasticsearch.client/elasticsearch-rest-client@8.18.8',
                           bounds={'versionEndExcluding': '8.19.22'})
        cases = {
            'nvd_missing': None,
            'nvd_unanalyzed': nvd_record('CVE-2026-90001', es_matches(), status='Awaiting Analysis'),
            'nvd_rejected': nvd_record('CVE-2026-90002', [], status='Rejected'),
            'no_app_cpe': nvd_record('CVE-2026-90003', [_match('cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*',
                                                               versionEndExcluding='6.1')]),
        }
        for number, (reason, record) in enumerate(cases.items()):
            with self.subTest(reason):
                cve = record['id'] if record else 'CVE-2026-90009'
                if record:
                    self.nvd_row(record)
                finding = self.finding(self.project(), cve=cve, component='elasticsearch-rest-client',
                                       version='8.18.8', scanner_evidence=rest_ev, package=REST,
                                       tags=['dependency-check', 'ecosystem:maven',
                                             'purl-namespace:org.elasticsearch.client'])
                self.check(finding)
                self.assertEqual((self.verdict(finding).cpe_result, self.verdict(finding).cpe_basis),
                                 ('blind', [reason]))

    def test_a_stale_nvd_row_is_blind_only_while_something_refreshes_it(self):
        finding = self.rest_client()
        from models.native import NativeNvdCve
        old = nvd._now() - timedelta(days=8)
        self.db.session.query(NativeNvdCve).update({'checked_at': old})
        self.db.session.commit()
        self.check(finding)
        self.assertEqual(self.verdict(finding).cpe_result, 'refuted', 'nothing refreshes NVD here: not stale')
        self.settings.set('CPE_NVD_FETCH_ENABLED', 'true')
        self.check(finding)
        self.assertEqual((self.verdict(finding).cpe_result, self.verdict(finding).cpe_basis), ('blind', ['nvd_stale']))

    def test_tied_here_blocks_the_structural_layer_but_not_d2(self):
        """A sibling CVE of the product names this very package in an advisory (D4)."""
        other = self.project()
        self._tie('facebook', 'thrift', 'CVE-2020-13949', 'org.apache.thrift:libfb303', other)
        finding = self.libfb303()
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual(row.cpe_result, 'suspect', row.cpe_evidence)
        self.assertIn('tied_here', row.cpe_evidence['shown'])
        self._tie('elastic', 'elasticsearch', 'CVE-2021-22145', REST, other)
        rest = self.rest_client()
        self.check(rest)
        row = self.verdict(rest)
        self.assertEqual(row.cpe_result, 'refuted')
        self.assertEqual(row.cpe_evidence['d4']['tied_here'], ['CVE-2021-22145'])

    def _tie(self, vendor, product, cve, package, test_id, *, products=1):
        from models.native import NativeAdvisoryIntel
        self.finding(test_id, cve=cve, component=package.split(':')[-1], version='1.0', verdict='match',
                     tags=['dependency-check'], scanner_evidence=evidence(
                         f'{vendor}:{product}', version='1.0', purl=f'pkg:maven/{package.replace(":", "/")}@1.0',
                         bounds={'versionEndExcluding': '2.0'}), open_=False, package=package)
        matches = {'cve': cve, 'entries': [{'vendor': vendor, 'product': product, 'version': '*'}] +
                   [{'vendor': f'v{i}', 'product': f'p{i}', 'version': '*'} for i in range(products - 1)]}
        self.nvd_row(row=nvd.scanner_row(matches, []), source=nvd.SOURCE_SCANNER_DC)
        self.db.session.add(NativeAdvisoryIntel(advisory_id=f'GHSA-{cve[-4:]}-test-test', cve=cve, ecosystem='Maven',
                                                package_name=package, vulnerable_version_range='< 2.0'))
        self.db.session.commit()

    def test_a_product_tied_elsewhere_corroborates_and_offers_a_control(self):
        other = self.project()
        for cve in ('CVE-2025-11111', 'CVE-2025-22222'):
            self._tie('elastic', 'elasticsearch', cve, 'org.elasticsearch:elasticsearch', other)
        server = 'org.elasticsearch:elasticsearch'
        fixture = _rest_client()['releases']
        self.versions('maven', server, ['8.19.21', '8.19.22', '9.4.6', '9.4.7'])
        self.release('maven', server, '8.19.21', view_fields(fixture['8.19.21']))
        changed = view_fields(fixture['8.19.22'])
        changed['entries'] = [dict(e, h='crc:deadbeef') if e['k'] == 'code' else e for e in changed['entries']]
        self.release('maven', server, '8.19.22', changed)
        finding = self.rest_client()
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual(row.cpe_result, 'refuted')
        self.assertEqual(row.cpe_evidence['fix_boundary']['control'], {'package': server, 'state': 'changed'})
        self.assertEqual(row.cpe_evidence['d4']['elsewhere'][0]['package'], server)

    def test_an_invariant_control_makes_the_boundary_suspect(self):
        other = self.project()
        self._tie('elastic', 'elasticsearch', 'CVE-2025-11111', 'org.elasticsearch:elasticsearch', other)
        server = 'org.elasticsearch:elasticsearch'
        fixture = _rest_client()['releases']
        self.versions('maven', server, ['8.19.21', '8.19.22'])
        self.release('maven', server, '8.19.21', view_fields(fixture['8.19.21']))
        self.release('maven', server, '8.19.22', view_fields(fixture['8.19.22']))
        finding = self.rest_client()
        self.check(finding)
        row = self.verdict(finding)
        self.assertNotEqual(row.cpe_result, 'refuted')
        self.assertEqual(row.cpe_evidence['fix_boundary']['control']['state'], 'invariant')

    def test_an_unfixed_cve_closed_with_versionEndIncluding_is_never_refuted(self):
        """Regression (plan §3): NVD closes an unfixed CVE at the latest release with versionEndIncluding; the next
        release is byte-identical to it. The parser reads the old schema's allPreviousVersion the same way."""
        fixture = _rest_client()
        self.versions('maven', REST, fixture['versions'])
        for version, view in fixture['releases'].items():
            self.release('maven', REST, version, view_fields(view))
        self.release('maven', REST, '8.18.8', view_fields(fixture['releases']['8.19.21'], artifact_sha1=SHA1_8188))
        self.nvd_row(nvd_record('CVE-2026-90100', [_match(ES_CPE, versionStartIncluding='8.12.0',
                                                          versionEndIncluding='8.19.21'),
                                                   _match(ES_CPE, versionStartIncluding='9.0.0',
                                                          versionEndIncluding='9.4.6')]))
        ev = evidence('elastic:elasticsearch', version='8.18.8', sha1=SHA1_8188,
                      purl='pkg:maven/org.elasticsearch.client/elasticsearch-rest-client@8.18.8',
                      bounds={'versionStartIncluding': '8.12.0', 'versionEndIncluding': '8.19.21'})
        finding = self.finding(self.project(), cve='CVE-2026-90100', component='elasticsearch-rest-client',
                               version='8.18.8', scanner_evidence=ev, package=REST,
                               tags=['dependency-check', 'ecosystem:maven', 'purl-namespace:org.elasticsearch.client'])
        self.check(finding)
        row = self.verdict(finding)
        self.assertNotIn(row.cpe_result, ('refuted', 'likely_refuted'))
        self.assertEqual(row.cpe_evidence['fix_boundary']['observable'], 0)
        self.assertEqual(row.cpe_evidence['fix_boundary']['boundaries'], [])

    def test_an_unknown_match_and_an_identity_conflict(self):
        ev = evidence('elastic:elasticsearch', version='8.18.8', sha1=SHA1_8188, matched_known=False,
                      purl='pkg:maven/org.elasticsearch.client/elasticsearch-rest-client@8.18.8')
        finding = self.rest_client(ev=ev)
        self.check(finding)
        self.assertEqual(self.verdict(finding).cpe_basis, ['match_unknown'])
        other = evidence('elastic:elasticsearch', version='8.18.8', sha1=SHA1_8188,
                         purl='pkg:maven/org.elasticsearch/elasticsearch@8.18.8',
                         bounds={'versionEndExcluding': '8.19.22'})
        conflicted = self.rest_client(ev=other, releases=False)
        self.check(conflicted)
        self.assertEqual(self.verdict(conflicted).cpe_basis, ['identity_conflict'])

    def test_out_of_scope_findings_get_no_result(self):
        ossindex = evidence('elastic:elasticsearch', version='8.18.8', source='OSSINDEX',
                            purl='pkg:maven/org.elasticsearch.client/elasticsearch-rest-client@8.18.8')
        finding = self.rest_client(ev=ossindex)
        self.check(finding)
        self.assertIsNone(self.verdict(finding).cpe_result, 'a package-level source is outside the CPE check')
        closed = self.finding(self.project(), cve='CVE-2026-94398', component='elasticsearch-rest-client',
                              version='8.18.8', open_=False, package=REST,
                              tags=['dependency-check', 'ecosystem:maven', 'purl-namespace:org.elasticsearch.client'],
                              scanner_evidence=evidence('elastic:elasticsearch', version='8.18.8',
                                                        purl='pkg:maven/org.elasticsearch.client/'
                                                             'elasticsearch-rest-client@8.18.8'))
        self.check(closed)
        self.assertIsNone(self.verdict(closed).cpe_result, 'a closed finding is measured by part 10, not here')


class StoredReadersTestCase(CpeCase):

    def test_the_card_and_the_ai_evidence_read_the_stored_row(self):
        finding = self.rest_client()
        self.check(finding)
        row = self.verdict(finding)
        card = ccs.describe_for_card(row)
        self.assertEqual((card['result'], card['observe_only']), ('refuted', True))
        from models.native import NativeFinding
        block = ccs.evidence_for_ai(self.db.session.get(NativeFinding, finding.id))
        self.assertEqual((block['result'], block['basis']), ('refuted', ['fix_invariant']))
        self.assertLessEqual(len(json.dumps(block, default=str)), ccs.AI_EVIDENCE_MAX_CHARS)
        for key in ('machine_verified_package_mismatch', 'package_match', 'lookup_status', 'umbrella_match',
                    'ecosystem'):
            self.assertNotIn(key, block)
        self.assertIsNone(ccs.evidence_for_ai(self.db.session.get(NativeFinding, finding.id),
                                              machine_verified_mismatch=True))


class AlignmentTestCase(CpeCase):
    """Plan §3, "Sürüm hizalaması": NVD's `4.3.18` is the package's `4.3.18.RELEASE`, and the evidence says so."""

    PACKAGE = 'org.example.spring:spring-thing'
    CVE = 'CVE-2026-90200'
    CPE = 'cpe:2.3:a:vmware:spring_framework:*:*:*:*:*:*:*:*'

    CONTROL = 'org.example.spring:spring-thing-core'
    OWN_VERSIONS = ['4.3.16.RELEASE', '4.3.17.RELEASE', '4.3.18.RELEASE', '5.0.6.RELEASE', '5.0.7.RELEASE']

    def publish(self, package, versions, *, changed_at=()):
        """`package` publishes `versions`; each release has the same classes as the one before it, except those in
        `changed_at`, which carry one more class (the release a fix touched)."""
        classes = ['org/example/spring/Thing.class', 'org/example/spring/Other.class']
        repos = [{'repo': 'github.com/example/spring-thing', 'basis': 'pom_scm'}]
        self.versions('maven', package, versions)
        for i, version in enumerate(versions):
            more = ['org/example/spring/Fixed.class'] if version in changed_at else []
            self.release('maven', package, version, synthetic(classes + more, repos=repos,
                                                              sha1=f'{i + (0 if package == self.PACKAGE else 100):040x}'))

    def spring(self, versions, *, control=None, changed_at=(), cna=None, ranges=None):
        """The finding is spring-thing 4.3.17.RELEASE. NVD closes its two ranges at 4.3.18 and 5.0.7 (`ranges`
        overrides them); `control` = (versions, changed_at) is another package the CNA names; `cna` lists
        `lessThan` fix versions the CNA states for the package itself."""
        self.publish(self.PACKAGE, versions)
        ranges = ranges or [_match(self.CPE, versionStartIncluding='4.3.0', versionEndExcluding='4.3.18'),
                            _match(self.CPE, versionStartIncluding='5.0.0', versionEndExcluding='5.0.7')]
        row = nvd.reduce_nvd_record(nvd_record(self.CVE, ranges))
        packages = []
        if control:
            self.publish(self.CONTROL, control[0], changed_at=control[1])
            packages.append({'collectionURL': 'https://repo1.maven.org/maven2', 'packageName': self.CONTROL})
        if cna:
            packages.append({'collectionURL': 'https://repo1.maven.org/maven2', 'packageName': self.PACKAGE,
                             'versions': [{'version': '0', 'lessThan': fix, 'status': 'affected'} for fix in cna]})
        row['cna_packages'] = packages
        self.nvd_row(row=row)
        own = versions.index('4.3.17.RELEASE')
        ev = evidence('vmware:spring_framework', version='4.3.17.RELEASE', sha1=f'{own:040x}',
                      purl='pkg:maven/org.example.spring/spring-thing@4.3.17.RELEASE',
                      bounds={'versionStartIncluding': '4.3.0', 'versionEndExcluding': '4.3.18'})
        finding = self.finding(self.project(), cve=self.CVE, component='spring-thing', version='4.3.17.RELEASE',
                               scanner_evidence=ev, package=self.PACKAGE,
                               tags=['dependency-check', 'sca', 'ecosystem:maven',
                                     'purl-namespace:org.example.spring'])
        self.check(finding)
        return self.verdict(finding)

    def test_aligned_boundaries_are_observed_and_recorded(self):
        row = self.spring(['4.3.16.RELEASE', '4.3.17.RELEASE', '4.3.18.RELEASE', '5.0.6.RELEASE', '5.0.7.RELEASE'])
        boundary = row.cpe_evidence['fix_boundary']
        self.assertEqual({(b['from'], b['to'], b['state'], b['alignment']['nvd']) for b in boundary['boundaries']},
                         {('4.3.17.RELEASE', '4.3.18.RELEASE', 'invariant', '4.3.18'),
                          ('5.0.6.RELEASE', '5.0.7.RELEASE', 'invariant', '5.0.7')})
        self.assertEqual((boundary['observable'], boundary['independent']), (2, 2))
        self.assertNotIn('ambiguous', boundary)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('refuted', ['fix_invariant']), row.cpe_evidence)

    def test_an_ambiguous_alignment_is_recorded_and_not_observed(self):
        row = self.spring(['4.3.16.RELEASE', '4.3.17.RELEASE', '4.3.18.RELEASE', '5.0.6.RELEASE', '5.0.7.RELEASE',
                           '5.0.7-RELEASE'])
        boundary = row.cpe_evidence['fix_boundary']
        self.assertEqual([(b['to'], b['state']) for b in boundary['boundaries']], [('4.3.18.RELEASE', 'invariant')])
        self.assertEqual(boundary['ambiguous'], [{'product': 'vmware:spring_framework', 'nvd': '5.0.7',
                                                  'candidates': ['5.0.7-RELEASE', '5.0.7.RELEASE'],
                                                  'rule': 'release_qualifier'}])
        self.assertNotEqual(row.cpe_result, 'refuted', 'one observable boundary only corroborates')


    # -- the positive control and the CNA `lessThan` path use the same rule --
    CONTROL_VERSIONS = ['4.3.16.Final', '4.3.17.Final', '4.3.18.Final', '5.0.6.Final', '5.0.7.Final']

    def test_a_control_that_publishes_the_qualifier_the_package_does_not_aligns(self):
        """The control's `4.3.18.Final` is the boundary `4.3.18.RELEASE` of the package. Unchanged there, it makes
        the boundaries suspect, which an exact-string control (nothing found, so nothing said) never did."""
        row = self.spring(self.OWN_VERSIONS, control=(self.CONTROL_VERSIONS, ()))
        control = row.cpe_evidence['fix_boundary']['control']
        self.assertEqual((control['package'], control['state']), (self.CONTROL, 'invariant'), row.cpe_evidence)
        self.assertEqual({(a['boundary'], a['published'], a['rule']) for a in control['aligned']},
                         {('4.3.18.RELEASE', '4.3.18.Final', 'release_qualifier'),
                          ('5.0.7.RELEASE', '5.0.7.Final', 'release_qualifier')})
        self.assertNotIn('ambiguous', control)
        self.assertNotEqual(row.cpe_result, 'refuted')

    def test_a_control_that_changed_at_the_aligned_boundary_keeps_the_refutation(self):
        row = self.spring(self.OWN_VERSIONS, control=(self.CONTROL_VERSIONS, ('4.3.18.Final', '5.0.7.Final')))
        control = row.cpe_evidence['fix_boundary']['control']
        self.assertEqual((control['state'], len(control['aligned'])), ('changed', 2), row.cpe_evidence)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('refuted', ['fix_invariant']), row.cpe_evidence)

    def test_an_exact_control_boundary_is_not_aligned(self):
        row = self.spring(self.OWN_VERSIONS, control=(self.OWN_VERSIONS, ()))
        control = row.cpe_evidence['fix_boundary']['control']
        self.assertEqual(control['state'], 'invariant')
        self.assertNotIn('aligned', control)

    def test_an_ambiguous_control_boundary_blocks_nothing_new(self):
        """The control publishes `.Final` and `.GA` for both boundaries: no boundary, so the control stays unavailable
        although its releases did not change, and D2 is decided by the package's own boundaries alone."""
        versions = ['4.3.16.Final', '4.3.17.Final', '4.3.18.Final', '4.3.18.GA', '5.0.6.Final', '5.0.7.Final',
                    '5.0.7.GA']
        row = self.spring(self.OWN_VERSIONS, control=(versions, ()))
        control = row.cpe_evidence['fix_boundary']['control']
        self.assertEqual((control['package'], control['state']), (self.CONTROL, 'unavailable'), row.cpe_evidence)
        self.assertNotIn('aligned', control)
        self.assertEqual({a['boundary']: a['candidates'] for a in control['ambiguous']},
                         {'4.3.18.RELEASE': ['4.3.18.Final', '4.3.18.GA'],
                          '5.0.7.RELEASE': ['5.0.7.Final', '5.0.7.GA']})
        self.assertEqual((row.cpe_result, row.cpe_basis), ('refuted', ['fix_invariant']), row.cpe_evidence)

    def test_a_cna_less_than_aligns_with_the_next_published_release(self):
        """NVD closes both ranges with versionEndIncluding (no fix named); the CNA's `lessThan` 4.3.18 / 5.0.7 is the
        next release, `4.3.18.RELEASE` / `5.0.7.RELEASE`."""
        ranges = [_match(self.CPE, versionStartIncluding='4.3.0', versionEndIncluding='4.3.17'),
                  _match(self.CPE, versionStartIncluding='5.0.0', versionEndIncluding='5.0.6')]
        row = self.spring(self.OWN_VERSIONS, cna=['4.3.18', '5.0.7'], ranges=ranges)
        boundary = row.cpe_evidence['fix_boundary']
        self.assertEqual({(b['from'], b['to'], b['state'], b['alignment']['nvd']) for b in boundary['boundaries']},
                         {('4.3.17.RELEASE', '4.3.18.RELEASE', 'invariant', '4.3.18'),
                          ('5.0.6.RELEASE', '5.0.7.RELEASE', 'invariant', '5.0.7')})
        self.assertEqual((boundary['observable'], boundary['independent']), (2, 2))
        # The CNA names this very package, which the evaluator weighs as a package-level claim: D2 holds
        # (`refuting`) and meets it as a conflict instead of refuting outright.
        self.assertEqual((row.cpe_evidence['refuting'], row.cpe_evidence['supporting']),
                         (['fix_invariant'], ['cna_package_named']))

    def test_an_ambiguous_cna_less_than_is_recorded_and_gives_no_boundary(self):
        ranges = [_match(self.CPE, versionStartIncluding='4.3.0', versionEndIncluding='4.3.17'),
                  _match(self.CPE, versionStartIncluding='5.0.0', versionEndIncluding='5.0.6')]
        row = self.spring(self.OWN_VERSIONS + ['5.0.7-RELEASE'], cna=['4.3.18', '5.0.7'], ranges=ranges)
        boundary = row.cpe_evidence['fix_boundary']
        self.assertEqual([(b['to'], b['state']) for b in boundary['boundaries']], [('4.3.18.RELEASE', 'invariant')])
        self.assertEqual([(a['nvd'], a['candidates']) for a in boundary['ambiguous']],
                         [('5.0.7', ['5.0.7-RELEASE', '5.0.7.RELEASE'])])
        self.assertNotEqual(row.cpe_result, 'refuted', 'one observable boundary only corroborates')


class PurlIdentityTestCase(unittest.TestCase):
    """Pure: the purl identity against the finding's resolved package. A PyPI requirement's PEP 508 extras
    (`googleapis-common-protos[grpc]`, production finding 239336) stay in Dependency-Check's purl and in the
    component name; the resolver strips them, so the two spellings must compare as one package."""

    def test_pypi_extras_are_not_an_identity_conflict(self):
        ev = {'purls': [{'id': 'pkg:pypi/googleapis-common-protos%5Bgrpc%5D@1.56.4', 'confidence': 'HIGHEST'}]}
        self.assertFalse(ccs.Gatherer._identity_conflict(ev, 'pypi', 'googleapis-common-protos'))
        ev = {'purls': [{'id': 'pkg:pypi/googleapis-common-protos[grpc]@1.56.4', 'confidence': 'HIGHEST'}]}
        self.assertFalse(ccs.Gatherer._identity_conflict(ev, 'pypi', 'googleapis-common-protos'))

    def test_a_different_pypi_package_is_still_a_conflict(self):
        ev = {'purls': [{'id': 'pkg:pypi/grpcio@1.56.4', 'confidence': 'HIGHEST'}]}
        self.assertTrue(ccs.Gatherer._identity_conflict(ev, 'pypi', 'googleapis-common-protos'))


if __name__ == '__main__':
    unittest.main()
