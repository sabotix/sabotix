"""CPE-EXTRAS-01: a CPE that Dependency-Check made up from a pip extras name is not the dependency's CPE.

On `examplepkg[smb,...,google-drive,dropbox,...,elasticsearch,...]==0.2.24` Dependency-Check builds
`cpe:2.3:a:elasticsearch:elasticsearch:0.2.24`, `cpe:2.3:a:google:drive:0.2.24` and `cpe:2.3:a:dropbox:dropbox:0.2.24` from the
extras names with the requirement's own version (production evidence, 2026-10-16). The CPE check
(`cpe_check_service.extras_made_products`) treats them like `services.parsers.cpe.is_synthetic` names.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import cpe_artifact_service as cas  # noqa: E402
from services import cpe_check_service as ccs  # noqa: E402
from services.advisory_ecosystems import extras_of  # noqa: E402
from tests.test_cpe_02_evaluator import CpeCase, _match, evidence, nvd_record  # noqa: E402

EXAMPLEPKG = 'examplepkg[smb,s3,google-drive,dropbox,elasticsearch]'
VERSION = '0.2.24'
ES_CPE = 'cpe:2.3:a:elasticsearch:elasticsearch:*:*:*:*:*:*:*:*'


def dep_cpe(vendor, product, version=VERSION, confidence='LOW'):
    return {'cpe': f'cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*', 'vendor': vendor, 'product': product,
            'version': version, 'part': 'a', 'confidence': confidence}


def examplepkg_evidence(*, matched_products=(('elasticsearch', 'elasticsearch'),), cpes=None, name=EXAMPLEPKG):
    cpes = cpes if cpes is not None else [dep_cpe('elasticsearch', 'elasticsearch'), dep_cpe('google', 'drive'),
                                          dep_cpe('dropbox', 'dropbox')]
    return {'v': 1, 'vuln_source': 'NVD', 'repo_hints': [], 'dependency_cpes': cpes,
            'purls': [{'id': f'pkg:pypi/{name.replace("[", "%5B").replace("]", "%5D")}@{VERSION}',
                       'confidence': 'HIGHEST'}],
            'matched': [{'cpe': f'cpe:2.3:a:{v}:{p}:*:*:*:*:*:*:*:*', 'part': 'a', 'vendor': v, 'product': p,
                         'version': '*', 'versionEndIncluding': '1.6.0'} for v, p in matched_products],
            'matched_known': True}


class ExtrasNamesTestCase(unittest.TestCase):

    def test_the_extras_of_a_requirement_name(self):
        self.assertEqual(extras_of(EXAMPLEPKG), ['smb', 's3', 'google-drive', 'dropbox', 'elasticsearch'])
        self.assertEqual(extras_of('googleapis-common-protos[grpc]'), ['grpc'])
        self.assertEqual(extras_of('examplepkg'), [])
        self.assertEqual(extras_of(None), [])
        self.assertEqual(extras_of('x[ a , ,b ]'), ['a', 'b'])


class RuleTestCase(unittest.TestCase):
    """`extras_made_products`: pure."""

    def made(self, evidence_, name=EXAMPLEPKG, version=VERSION):
        return ccs.extras_made_products(evidence_, name, version)

    def test_examplepkg_elasticsearch_and_google_drive_are_recognised(self):
        made = self.made(examplepkg_evidence())
        self.assertIn('elasticsearch:elasticsearch', made)
        self.assertIn('google:drive', made, 'vendor-product equal to the extras name google-drive')
        self.assertIn('dropbox:dropbox', made)

    def test_vendor_underscore_product_and_case_are_equivalent(self):
        ev = examplepkg_evidence(cpes=[dep_cpe('Google', 'Drive')])
        self.assertEqual(self.made(ev, name='examplepkg[google_drive]'), {'google:drive'})
        self.assertEqual(self.made(ev, name='examplepkg[Google.Drive]'), {'google:drive'})

    def test_pyjwt_crypto_is_unchanged(self):
        ev = examplepkg_evidence(cpes=[dep_cpe('pyjwt', 'pyjwt', '2.8.0'), dep_cpe('jwt', 'pyjwt', '2.8.0')])
        self.assertEqual(self.made(ev, name='pyjwt[crypto]', version='2.8.0'), frozenset(),
                         'the package itself is not made from an extras name')

    def test_a_cpe_named_for_an_extra_of_pyjwt_is_recognised(self):
        ev = examplepkg_evidence(cpes=[dep_cpe('pyjwt', 'pyjwt', '2.8.0'), dep_cpe('crypto', 'crypto', '2.8.0')])
        self.assertEqual(self.made(ev, name='pyjwt[crypto]', version='2.8.0'), {'crypto:crypto'})

    def test_a_name_without_extras_is_unchanged(self):
        self.assertEqual(self.made(examplepkg_evidence(), name='examplepkg'), frozenset())
        self.assertEqual(self.made(examplepkg_evidence(), name='elasticsearch', version=VERSION), frozenset())
        self.assertEqual(self.made(examplepkg_evidence(), name=None), frozenset())

    def test_an_extras_cpe_of_another_version_is_not_extras_made(self):
        ev = examplepkg_evidence(cpes=[dep_cpe('elasticsearch', 'elasticsearch', '7.17.0'), dep_cpe('google', 'drive')])
        self.assertEqual(self.made(ev), {'google:drive'})
        self.assertEqual(self.made(ev, version='7.17.0'), {'elasticsearch:elasticsearch'})
        self.assertEqual(self.made(ev, version=''), frozenset())

    def test_a_product_that_is_no_extras_name_is_unchanged(self):
        ev = examplepkg_evidence(cpes=[dep_cpe('minio', 'minio')])
        self.assertEqual(self.made(ev), frozenset())

    def test_unreadable_evidence_is_no_extras(self):
        for bad in (None, {}, {'dependency_cpes': None}, {'dependency_cpes': ['x', 1]}, 'text'):
            self.assertEqual(self.made(bad), frozenset())

    def test_dc_view_marks_the_match_synthetic_and_drops_the_cpe(self):
        ev = examplepkg_evidence(matched_products=(('elasticsearch', 'elasticsearch'), ('minio', 'minio')),
                              cpes=[dep_cpe('elasticsearch', 'elasticsearch'), dep_cpe('minio', 'minio')])
        extras = self.made(ev)
        dc = ccs.Gatherer._dc(ev, extras)
        flags = {m['product']: (m['synthetic'], m.get('pip_extras')) for m in dc['matched']}
        self.assertEqual(flags, {'elasticsearch:elasticsearch': (True, True), 'minio:minio': (False, None)})
        self.assertEqual([c['product'] for c in dc['cpes']], ['minio:minio'])
        plain = ccs.Gatherer._dc(ev)
        self.assertEqual([c['product'] for c in plain['cpes']], ['elasticsearch:elasticsearch', 'minio:minio'],
                         'without extras the view is what it was')


class CheckTestCase(CpeCase):
    """The rule through the check: a finding built from an extras name is not examined; the others are as before."""

    def examplepkg(self, *, ev=None, name=EXAMPLEPKG, cve='CVE-2015-5531'):
        self.nvd_row(nvd_record(cve, [_match(ES_CPE, versionEndIncluding='1.6.0')], status='Analyzed'))
        return self.finding(self.project(), cve=cve, component=name, version=VERSION,
                            scanner_evidence=ev if ev is not None else examplepkg_evidence(name=name),
                            package=name.split('[')[0], ecosystem='pypi',
                            file_path=f'/builds/g/p/requirements.txt:{name}/{VERSION}',
                            tags=['dependency-check', 'sca', 'ecosystem:pypi'])

    def test_every_match_made_from_an_extras_name_is_not_examined(self):
        finding = self.examplepkg()
        stats = self.check(finding)
        row = self.verdict(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('unknown', ['pip_extras_match']), row.cpe_evidence)
        self.assertEqual(stats['evaluated'], 1)
        dc = row.cpe_evidence['dc']
        self.assertTrue(all(m['synthetic'] and m['pip_extras'] for m in dc['matched']))
        self.assertEqual(dc['cpes'], [], 'all three dependency CPEs were made from extras names')
        self.assertEqual(row.cpe_evidence['pip_extras'], ['elasticsearch:elasticsearch'])

    def test_the_same_match_on_a_name_without_extras_is_examined_as_before(self):
        ev = examplepkg_evidence(name='examplepkg')
        finding = self.examplepkg(ev=ev, name='examplepkg')
        self.check(finding)
        row = self.verdict(finding)
        self.assertNotIn('pip_extras_match', row.cpe_basis or [])
        self.assertEqual(row.cpe_evidence.get('checked_product'), 'elasticsearch:elasticsearch')

    def test_an_extras_cpe_of_another_version_is_examined_as_before(self):
        ev = examplepkg_evidence(cpes=[dep_cpe('elasticsearch', 'elasticsearch', '1.0.0')])
        finding = self.examplepkg(ev=ev)
        self.check(finding)
        row = self.verdict(finding)
        self.assertNotIn('pip_extras_match', row.cpe_basis or [])
        self.assertEqual(row.cpe_evidence.get('checked_product'), 'elasticsearch:elasticsearch')

    def test_pyjwt_crypto_is_examined_as_before(self):
        self.nvd_row(nvd_record('CVE-2022-29217', [_match('cpe:2.3:a:pyjwt_project:pyjwt:*:*:*:*:*:*:*:*',
                                                          versionEndExcluding='2.4.0')]))
        ev = examplepkg_evidence(matched_products=(('pyjwt_project', 'pyjwt'),),
                              cpes=[dep_cpe('pyjwt_project', 'pyjwt', '2.3.0')], name='pyjwt[crypto]')
        finding = self.finding(self.project(), cve='CVE-2022-29217', component='pyjwt[crypto]', version='2.3.0',
                               scanner_evidence=ev, package='pyjwt', ecosystem='pypi', file_path='requirements.txt',
                               tags=['dependency-check', 'sca', 'ecosystem:pypi'])
        self.check(finding)
        row = self.verdict(finding)
        self.assertNotIn('pip_extras_match', row.cpe_basis or [])
        self.assertNotIn('pip_extras', row.cpe_evidence)
        self.assertEqual(row.cpe_evidence.get('checked_product'), 'pyjwt_project:pyjwt')

    def test_the_d4_index_does_not_tie_a_product_through_an_extras_match(self):
        extras_finding = self.examplepkg()
        self.assertIsNotNone(extras_finding.id)
        index = ccs.D4Index(self.db.session)
        index._load('elasticsearch:elasticsearch')
        self.assertNotIn('CVE-2015-5531', index._cves.get('elasticsearch:elasticsearch', ()))
        # The same match on a name without extras still ties the product.
        self.setUp()
        self.examplepkg(ev=examplepkg_evidence(name='elasticsearch-thing'), name='elasticsearch-thing')
        index = ccs.D4Index(self.db.session)
        index._load('elasticsearch:elasticsearch')
        self.assertIn('CVE-2015-5531', index._cves['elasticsearch:elasticsearch'])


if __name__ == '__main__':
    unittest.main()
