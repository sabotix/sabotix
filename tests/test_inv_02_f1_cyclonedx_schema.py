"""INV-02-F1: every CycloneDX document the export produces validates against the official CycloneDX 1.6 JSON schema.

Plan: internal plan INV-02. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_02_f1_cyclonedx_schema.py tests/test_inv_02_sbom_export.py -q -n 2`.

The schema is vendored in `tests/fixtures/cyclonedx/` (source, tag and SHA-256 in its README); validation is offline:
`jsonschema` resolves the `spdx` and `jsf` references from that directory through a `referencing` registry, never over
the network. A failure prints the JSON path of every violation.

Documents come from the real export functions (`build_bom`, `export_response`) over a test database: language packages,
an Amazon Linux 2023 RPM and its distribution row, a Corretto JDK, a per-stream document, VEX on and off, findings in
every decision state (open, verified, false positive, risk accepted by a person and by a rule, out of scope, resolved),
a finding on a component the list does not hold, and a licence finding. The export carries no licence field (the
inventory stores none), so "a component with a licence" is the licence finding's component: the guard also fails when
a `licenses` key appears without this test being taught about it.
"""
import json
import os
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

import jsonschema  # noqa: E402
from referencing import Registry, Resource  # noqa: E402

from tests.inv_02_support import Inv02Base  # noqa: E402
from tests.inventory_match_support import DC, TRIVY  # noqa: E402

SCHEMA_DIR = ROOT / 'tests' / 'fixtures' / 'cyclonedx'
SCHEMA_BASE = 'http://cyclonedx.org/schema/'
SCHEMA_FILES = ('bom-1.6.schema.json', 'spdx.schema.json', 'jsf-0.82.schema.json')

LANGUAGE = [('npm', '', 'left-pad', '1.0.0'), ('npm', '@scope', 'pkg', '2.0.0'),
            ('maven', 'org.apache.logging.log4j', 'log4j-core', '2.14.1'),
            ('go', 'github.com/foo', 'bar', 'v2.0.0+incompatible'),
            ('pypi', '', 'Django_Rest.Framework', '3.14.0'), ('nuget', '', 'Newtonsoft.Json', '13.0.1'),
            ('crates.io', '', 'serde', '1.0.190'), ('rubygems', '', 'rails', '7.0.4'),
            ('packagist', 'monolog', 'monolog', '3.0.0')]
OPERATING_SYSTEM = [('amazon:2023', '', 'glibc', '2.34-231.amzn2023.0.5'),
                    ('amazon:2023', '', 'java-21-amazon-corretto-headless', '1:21.0.12+13-1.amzn2023.1'),
                    ('jdk', '', 'corretto', '21.0.12'), ('os', '', 'amazon', '2023')]


def _registry():
    resources = []
    for name in SCHEMA_FILES:
        contents = json.loads((SCHEMA_DIR / name).read_text(encoding='utf-8'))
        resources.append((SCHEMA_BASE + name, Resource.from_contents(contents)))
    return Registry().with_resources(resources)


def _validator():
    schema = json.loads((SCHEMA_DIR / 'bom-1.6.schema.json').read_text(encoding='utf-8'))
    validator_class = jsonschema.validators.validator_for(schema)
    validator_class.check_schema(schema)
    return validator_class(schema, registry=_registry(), format_checker=validator_class.FORMAT_CHECKER)


def violations(document):
    """['$.vulnerabilities[2].analysis.state: 'x' is not one of [...]', ...] -- empty when the document is valid."""
    found = []
    for error in sorted(_validator().iter_errors(document), key=lambda e: [str(p) for p in e.absolute_path]):
        path = '$' + ''.join(f'[{p}]' if isinstance(p, int) else f'.{p}' for p in error.absolute_path)
        found.append(f'{path}: {error.message[:300]}')
    return found


class CycloneDxSchemaTest(Inv02Base):

    def assertValid(self, document, label):
        found = violations(document)
        self.assertEqual(found, [], f'{label}: {len(found)} schema violation(s) at JSON path:\n' + '\n'.join(found[:20]))
        self.assertEqual(document['specVersion'], '1.6')
        self.assertNotIn('licenses', json.dumps(document), f'{label}: a licence field appeared; extend this test')
        refs = [c['bom-ref'] for c in document['components']] + [v['bom-ref'] for v in document.get('vulnerabilities', [])]
        refs.append(document['metadata']['component']['bom-ref'])
        self.assertEqual(len(refs), len(set(refs)), f'{label}: a bom-ref is used twice')

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def findings(self, test):
        """One finding per decision state over components of the list, plus one off the list and one licence finding."""
        owner = self.person()
        open_ = self.finding(test, 'CVE-2021-44228', 'log4j-core', '2.14.1', severity='Critical', cvssv3_score=10.0)
        self.finding(test, 'CVE-2020-0001', 'left-pad', '1.0.0', verified=True, verified_source='human',
                     verified_at=datetime(2026, 10, 1, 9, 0), severity='Medium')
        fp = self.finding(test, 'GHSA-xxxx-yyyy-zzzz', 'pkg', '2.0.0', severity='Low')
        self.false_positive(fp)
        ra = self.finding(test, 'CVE-2019-0002', 'serde', '1.0.190', severity='High')
        self.accept(ra, owner=owner)
        rule = self.finding(test, 'CVE-2019-0003', 'rails', '7.0.4', severity='High')
        self.accept(rule, origin='auto_rule', name='Rule one')
        no_fix = self.finding(test, 'CVE-2019-0004', 'monolog', '3.0.0', severity='Medium')
        self.accept(no_fix, origin='no_fix', name='No fix')
        self.finding(test, 'CVE-2019-0005', 'bar', 'v2.0.0+incompatible', out_of_scope=True, severity='Info')
        self.finding(test, 'CVE-2019-0006', 'Newtonsoft.Json', '13.0.1', active=False, mitigated=datetime(2026, 10, 2),
                     severity='Low')
        self.finding(test, 'CVE-2024-0007', 'glibc', '2.34-231.amzn2023.0.5', severity='Medium', cvssv3_score=5.5)
        self.finding(test, 'CVE-2024-0008', 'not-listed-anywhere', '9.9.9', severity='High')
        self.finding(test, '', 'left-pad', '1.0.0', severity='Low', title='GPL-3.0-only', tags=['license'],
                     license_category='restricted', license_name='GPL-3.0-only')
        return open_

    def finding(self, test, cve, name, version, **fields):
        from models.native import NativeFinding
        values = dict(test_id=test.id, title=f'{cve} in {name}', severity='High', cve=cve or None, component_name=name,
                      component_version=version, active=True, date=date.today(), tags=['sca'],
                      hash_code=f'{cve}|{name}|{version}|{test.id}')
        values.update(fields)
        row = NativeFinding(**values)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def full_environment(self):
        language = self.scan(LANGUAGE, env=self.env1, tool=DC, title='language', scan_date=date.today() - timedelta(days=1))
        system = self.scan(OPERATING_SYSTEM, env=self.env1, tool=TRIVY, title='image', scan_date=date.today())
        self.imported(language, '12.1.0')
        self.imported(system, '0.68.2')
        self.findings(language)
        return language, system

    # -- tests --------------------------------------------------------------------------------------------------------

    def test_the_schema_files_are_the_vendored_ones_and_a_bad_document_fails(self):
        for name in SCHEMA_FILES:
            self.assertTrue((SCHEMA_DIR / name).is_file(), name)
        good = self.bom(self.env2, include_vex=False)
        self.assertEqual(violations(good), [])
        bad = json.loads(json.dumps(good))
        bad['specVersion'] = '9.9'
        bad['metadata']['component']['type'] = 'not-a-type'
        bad['vulnerabilities'] = [{'id': 'CVE-1', 'analysis': {'state': 'maybe'}}]
        found = '\n'.join(violations(bad))
        self.assertIn('$.metadata.component.type', found)
        self.assertIn('$.vulnerabilities[0].analysis.state', found)

    def test_empty_environment_with_and_without_vex(self):
        for vex in (True, False):
            self.assertValid(self.bom(self.env2, include_vex=vex), f'empty, vex={vex}')

    def test_language_packages_with_and_without_vex(self):
        self.scan(LANGUAGE, env=self.env1, tool=DC, scan_date=date.today() - timedelta(days=1))
        for vex in (True, False):
            self.assertValid(self.bom(include_vex=vex), f'language, vex={vex}')

    def test_operating_system_packages_jdk_and_distribution(self):
        self.scan(OPERATING_SYSTEM, env=self.env1, tool=TRIVY, scan_date=date.today())
        doc = self.bom(include_vex=False)
        types = {c['type'] for c in doc['components']}
        self.assertEqual(types, {'library', 'platform', 'operating-system'})
        self.assertTrue(any(c.get('purl', '').startswith('pkg:rpm/amazon/') for c in doc['components']))
        self.assertTrue(any(c.get('purl', '').startswith('pkg:generic/corretto/jdk@') for c in doc['components']))
        self.assertValid(doc, 'operating system')

    def test_a_full_environment_with_every_decision_state(self):
        self.full_environment()
        doc = self.bom(include_vex=True)
        states = {v.get('analysis', {}).get('state') for v in doc['vulnerabilities']}
        self.assertTrue({'exploitable', 'in_triage', 'false_positive', 'resolved', 'not_affected'} <= states, states)
        self.assertValid(doc, 'full, vex=on')
        self.assertValid(self.bom(include_vex=False), 'full, vex=off')

    def test_the_export_response_body_is_valid(self):
        from services import cyclonedx_export_service as svc
        self.full_environment()
        for vex in (True, False):
            result = svc.export_response(self.env1, include_vex=vex, session=self.db.session)
            self.assertValid(json.loads(result.body.decode('utf-8')), f'response body, vex={vex}')

    def test_each_stream_document_is_valid(self):
        from services import cyclonedx_export_service as svc
        language, system = self.full_environment()
        for test, service in ((language, 'payments'), (system, None)):
            test.service = service
            test.version = '2.4.1' if service else None
            test.branch_tag = 'release/2.4'
            test.commit_hash = 'abc123'
        self.db.session.commit()
        for test in (language, system):
            for vex in (True, False):
                self.assertValid(self.bom(include_vex=vex, stream_test_id=test.id), f'stream {test.id}, vex={vex}')
                result = svc.export_response(self.env1, include_vex=vex, session=self.db.session,
                                             stream_test_id=test.id)
                self.assertValid(json.loads(result.body.decode('utf-8')), f'stream body {test.id}, vex={vex}')
