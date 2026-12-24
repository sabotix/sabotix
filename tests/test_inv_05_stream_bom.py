"""INV-05 part 1 (service level, no HTTP): one scan stream's CycloneDX document, `services/cyclonedx_export_service.py`
(`build_bom(..., stream_test_id=)`, `_stream_of`, `_stream_filter`, `stream_label`, `file_name_for_stream`) and
`scan_component_service.current_streams`.

Plan: internal plan INV-05. Run with
`vm_pytest.sh --guard-lite <wt> inv05 tests/test_inv_05_stream_bom.py tests/test_inv_02_sbom_export.py
tests/test_inv_02_vex_mapping.py -q -n 2`.

The fixture is a monorepo environment: two services (payments, ledger), three scanners, six streams.
"""
import io
import json
import os
import sys
from datetime import date, datetime, time, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inv_02_support import Inv02Base
from tests.inventory_match_support import DC, SBOM, TRIVY

PAYMENTS = [('npm', '', 'lodash', '4.17.20'), ('npm', '', 'left-pad', '1.0.0')]
LEDGER = [('npm', '', 'express', '4.18.2'), ('npm', '', 'lodash', '4.17.21')]


def days_ago(days):
    """A scan date relative to today: INV-07 reads a list older than 30 days as stale, so a fixed date would turn
    a current list stale as the calendar moves."""
    return date.today() - timedelta(days=days)


def props_of(component):
    return {p['name']: p['value'] for p in component['properties']}


class StreamBomBase(Inv02Base):

    def stream(self, components, tool, service, title='report', env=None, scan_date=None, **fields):
        """The test of one stream holding `components`, with the upload's `service` and any other `n_test` column."""
        test = self.scan(components, env=env, tool=tool, title=title, scan_date=scan_date)
        test.service = service
        for name, value in fields.items():
            setattr(test, name, value)
        self.db.session.commit()
        return test

    def finding_in(self, test, cve, name, version, **flags):
        from models.native import NativeFinding
        values = dict(test_id=test.id, title=f'{cve} in {name}', severity='High', cve=cve, component_name=name,
                      component_version=version, active=True, date=date.today(), tags=['sca'],
                      hash_code=f'{cve}|{name}|{version}|{test.id}')
        values.update(flags)
        finding = NativeFinding(**values)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def monorepo(self):
        """{(scanner, service): test} of the six streams."""
        tests = {}
        for tool, title in ((DC, 'dependency-check'), (TRIVY, 'trivy fs'), (SBOM, 'CycloneDX SBOM')):
            tests[(tool, 'payments')] = self.stream(PAYMENTS, tool, 'payments', title=title)
            tests[(tool, 'ledger')] = self.stream(LEDGER, tool, 'ledger', title=title)
        return tests

    def stream_bom(self, test, env=None, include_vex=True):
        return self.bom(env, include_vex=include_vex, stream_test_id=test.id)

    @staticmethod
    def names(doc):
        return sorted(f"{c['name']}@{c['version']}" for c in doc['components'])


class StreamDocumentTest(StreamBomBase):

    def test_the_document_holds_only_its_streams_list_and_scanner(self):
        tests = self.monorepo()
        self.imported(tests[(TRIVY, 'payments')], '0.58.0')
        self.imported(tests[(DC, 'payments')], '12.1.0')
        doc = self.stream_bom(tests[(TRIVY, 'payments')])
        self.assertEqual(self.names(doc), ['left-pad@1.0.0', 'lodash@4.17.20'])
        for comp in doc['components']:
            self.assertEqual(props_of(comp)['secops:listed_by'], TRIVY)
        tools = {(t['name'], t.get('version')) for t in doc['metadata']['tools']['components']}
        self.assertEqual({name for name, _ in tools}, {TRIVY, 'Sabotix'})
        self.assertIn((TRIVY, '0.58.0'), tools)
        self.assertEqual(self.names(self.stream_bom(tests[(TRIVY, 'ledger')])), ['express@4.18.2', 'lodash@4.17.21'])
        self.assertEqual(self.names(self.bom()), ['express@4.18.2', 'left-pad@1.0.0', 'lodash@4.17.20',
                                                  'lodash@4.17.21'])

    def test_metadata_component_k2_with_a_service_and_a_version(self):
        test = self.stream(PAYMENTS, TRIVY, 'payments', title='trivy fs', version='2.4.1', branch_tag='release/2.4',
                           commit_hash='abc123', build_id='ci-internal-77', scan_date=days_ago(0))
        doc = self.stream_bom(test)
        component = doc['metadata']['component']
        self.assertEqual((component['type'], component['bom-ref'], component['name'], component['version']),
                         ('application', f'test-{test.id}', 'payments', '2.4.1'))
        props = props_of(component)
        self.assertEqual(props['secops:product'], 'S01Portfolio')
        self.assertEqual(props['secops:project'], 's01-one')
        self.assertEqual(props['secops:environment'], 'Main')
        self.assertEqual(props['secops:environment_id'], str(self.env1))
        self.assertEqual(props['secops:test_ids'], str(test.id))
        self.assertEqual(props['secops:list_dates'], days_ago(0).isoformat())
        self.assertEqual((props['secops:scope'], props['secops:scanner'], props['secops:stream_title'],
                          props['secops:service']), ('stream', TRIVY, 'trivy fs', 'payments'))
        self.assertEqual((props['secops:branch_tag'], props['secops:commit_hash']), ('release/2.4', 'abc123'))
        self.assertNotIn('ci-internal-77', json.dumps(doc), 'the CI build id is internal and never written')

    def test_metadata_component_k2_without_a_service_or_a_version(self):
        test = self.scan(PAYMENTS, tool=TRIVY, title='trivy fs')
        component = self.stream_bom(test)['metadata']['component']
        self.assertEqual((component['name'], component['version']), ('s01-one', 'Main'))
        props = props_of(component)
        for absent in ('secops:service', 'secops:branch_tag', 'secops:commit_hash'):
            self.assertNotIn(absent, props)
        self.assertEqual(props['secops:stream_title'], 'trivy fs')

    def test_metadata_component_k2_a_service_without_a_version_takes_the_environment_name(self):
        test = self.stream(PAYMENTS, TRIVY, 'payments')
        component = self.stream_bom(test)['metadata']['component']
        self.assertEqual((component['name'], component['version']), ('payments', 'Main'))

    def test_the_environment_document_only_gains_its_scope(self):
        self.monorepo()
        doc = self.bom()
        props = doc['metadata']['component']['properties']
        self.assertEqual([p['name'] for p in props],
                         ['secops:product', 'secops:project', 'secops:environment', 'secops:environment_id',
                          'secops:test_ids', 'secops:list_dates', 'secops:scope'])
        self.assertEqual(props_of(doc['metadata']['component'])['secops:scope'], 'environment')
        self.assertEqual(doc['metadata']['component']['bom-ref'], f'environment-{self.env1}')
        self.assertEqual([p['name'] for p in doc['metadata']['properties']], ['secops:vex', 'secops:vex_policy'])

    def test_the_parser_reads_back_the_streams_rows(self):
        from services import cyclonedx_export_service as svc
        from services.parsers.cyclonedx import CycloneDXParser
        from services.scan_component_service import rows_from
        tests = self.monorepo()
        test = tests[(DC, 'ledger')]
        result = svc.export_response(self.env1, include_vex=True, stream_test_id=test.id)
        parser = CycloneDXParser()
        parser.parse(io.BytesIO(result.body), result.filename)
        listed = {(r['ecosystem'], r['package'], r['version']) for r in rows_from(parser.listed_components())}
        self.assertEqual(listed, {('npm', 'express', '4.18.2'), ('npm', 'lodash', '4.17.21')})

    def test_a_stream_without_a_scanner_is_still_a_stream(self):
        test = self.scan(PAYMENTS, tool=TRIVY, title='untooled')
        test.scan_tool_id = None
        self.db.session.commit()
        other = self.scan(LEDGER, tool=TRIVY, title='untooled')
        doc = self.stream_bom(test)
        self.assertEqual(self.names(doc), ['left-pad@1.0.0', 'lodash@4.17.20'])
        self.assertEqual(props_of(doc['metadata']['component'])['secops:scanner'], '')
        self.assertEqual(self.names(self.stream_bom(other)), ['express@4.18.2', 'lodash@4.17.21'])


class StreamVexTest(StreamBomBase):

    def test_the_vex_section_is_the_streams_own_findings(self):
        self.person()
        tests = self.monorepo()
        mine = self.finding_in(tests[(TRIVY, 'payments')], 'CVE-2024-1', 'lodash', '4.17.20')
        self.finding_in(tests[(TRIVY, 'ledger')], 'CVE-2024-2', 'lodash', '4.17.21')
        self.finding_in(tests[(DC, 'payments')], 'CVE-2024-3', 'lodash', '4.17.20')
        doc = self.stream_bom(tests[(TRIVY, 'payments')])
        ids = [(e['id'], {p['name']: p['value'] for p in e['properties']}['secops:finding_id'])
               for e in doc['vulnerabilities']]
        self.assertEqual(ids, [('CVE-2024-1', str(mine.id))])
        self.assertEqual(len(self.bom()['vulnerabilities']), 3, 'the environment document keeps every decision')
        props = {p['name']: p['value'] for p in doc['metadata']['properties']}
        self.assertEqual((props['secops:vex'], props['secops:vex_scope']), ('on', 'stream'))
        self.assertIn('secops:vex_policy', props)

    def test_no_vex_means_no_section_and_no_scope_note(self):
        tests = self.monorepo()
        self.finding_in(tests[(TRIVY, 'payments')], 'CVE-2024-1', 'lodash', '4.17.20')
        doc = self.stream_bom(tests[(TRIVY, 'payments')], include_vex=False)
        self.assertNotIn('vulnerabilities', doc)
        self.assertEqual([p['name'] for p in doc['metadata']['properties']], ['secops:vex'])

    def test_a_stream_with_no_findings_has_an_empty_list_that_says_it_is_the_streams(self):
        tests = self.monorepo()
        self.finding_in(tests[(DC, 'payments')], 'CVE-2024-3', 'lodash', '4.17.20')
        doc = self.stream_bom(tests[(SBOM, 'payments')])
        self.assertEqual(doc['vulnerabilities'], [])
        self.assertEqual(self.names(doc), ['left-pad@1.0.0', 'lodash@4.17.20'])
        self.assertIn({'name': 'secops:vex_scope', 'value': 'stream'}, doc['metadata']['properties'])

    def test_another_streams_decisions_are_not_in_the_document(self):
        person = self.person()
        tests = self.monorepo()
        mine = self.finding_in(tests[(TRIVY, 'payments')], 'CVE-2024-1', 'lodash', '4.17.20')
        theirs = self.finding_in(tests[(DC, 'payments')], 'CVE-2024-3', 'lodash', '4.17.20')
        ledger = self.finding_in(tests[(TRIVY, 'ledger')], 'CVE-2024-4', 'express', '4.18.2')
        self.accept(mine, owner=person, name='Mine')
        self.accept(theirs, owner=person, name='Theirs')
        self.false_positive(ledger, justification='ledger-only note')
        doc = self.stream_bom(tests[(TRIVY, 'payments')])
        self.assertEqual([e['id'] for e in doc['vulnerabilities']], ['CVE-2024-1'])
        text = self.dumped(doc)
        self.assertEqual(text.count('Risk accepted by Ada Lovelace'), 1, 'only this stream\'s acceptance is written')
        self.assertNotIn('ledger-only note', text)
        self.assertNotIn('SECRET-PROOF-TEXT', text)
        entry = doc['vulnerabilities'][0]
        self.assertEqual((entry['analysis']['state'], entry['analysis']['response']), ('exploitable', ['will_not_fix']))
        ledger_doc = self.stream_bom(tests[(TRIVY, 'ledger')])
        self.assertEqual([e['analysis']['state'] for e in ledger_doc['vulnerabilities']], ['false_positive'])

    def test_a_resolved_finding_of_an_older_test_of_the_stream_is_kept(self):
        current = self.stream(PAYMENTS, TRIVY, 'payments', title='trivy fs', scan_date=days_ago(0))
        older = self.stream([('npm', '', 'old-pkg', '0.1.0')], TRIVY, 'payments', title='trivy fs',
                            scan_date=days_ago(21))
        from models.native import NativeScanComponent
        self.db.session.query(NativeScanComponent).filter_by(test_id=older.id).delete()
        self.db.session.commit()
        self.finding_in(older, 'CVE-2024-9', 'old-pkg', '0.1.0', active=False, mitigated=datetime.combine(days_ago(12), time(9, 0)))
        doc = self.stream_bom(current)
        self.assertEqual([(e['id'], e['analysis']['state']) for e in doc['vulnerabilities']],
                         [('CVE-2024-9', 'resolved')])

    def test_a_finding_on_a_package_the_stream_did_not_list_has_no_affects(self):
        tests = self.monorepo()
        self.finding_in(tests[(TRIVY, 'payments')], 'CVE-2024-5', 'transitive-only', '3.0.0')
        entry = self.stream_bom(tests[(TRIVY, 'payments')])['vulnerabilities'][0]
        self.assertNotIn('affects', entry)
        self.assertIn({'name': 'secops:component_not_in_inventory', 'value': 'true'}, entry['properties'])

    def test_a_duplicate_is_left_out(self):
        tests = self.monorepo()
        self.finding_in(tests[(TRIVY, 'payments')], 'CVE-2024-6', 'lodash', '4.17.20', duplicate=True)
        self.assertEqual(self.stream_bom(tests[(TRIVY, 'payments')])['vulnerabilities'], [])


class StreamResolutionTest(StreamBomBase):

    def test_an_older_tests_id_gives_the_current_list(self):
        older = self.stream([('npm', '', 'gone', '0.0.1')], TRIVY, 'payments', title='trivy fs',
                            scan_date=days_ago(21))
        from models.native import NativeScanComponent
        current = self.stream(PAYMENTS, TRIVY, 'payments', title='trivy fs', scan_date=days_ago(0))
        self.db.session.query(NativeScanComponent).filter_by(test_id=older.id).delete()
        self.db.session.commit()
        doc = self.stream_bom(older)
        self.assertEqual(self.names(doc), ['left-pad@1.0.0', 'lodash@4.17.20'])
        props = props_of(doc['metadata']['component'])
        self.assertEqual(props['secops:test_ids'], str(current.id))
        self.assertEqual(doc['metadata']['component']['bom-ref'], f'test-{current.id}')

    def test_the_newest_list_wins_when_an_older_list_survives(self):
        older = self.stream([('npm', '', 'stale', '0.0.1')], TRIVY, 'payments', title='trivy fs',
                            scan_date=days_ago(21))
        newer = self.stream(PAYMENTS, TRIVY, 'payments', title='trivy fs', scan_date=days_ago(0))
        self.assertEqual(props_of(self.stream_bom(older)['metadata']['component'])['secops:test_ids'], str(newer.id))

    def test_a_stream_with_no_list_is_not_found_and_no_empty_document_is_made(self):
        from services import cyclonedx_export_service as svc
        test = self.stream([('npm', '', 'x', '1')], TRIVY, 'payments', title='trivy fs')
        from models.native import NativeScanComponent
        self.db.session.query(NativeScanComponent).filter_by(test_id=test.id).delete()
        self.db.session.commit()
        with self.assertRaises(svc.StreamHasNoList) as caught:
            self.stream_bom(test)
        self.assertEqual(caught.exception.status, 404)

    def test_a_test_of_another_environment_or_project_or_nothing_is_not_found(self):
        from services import cyclonedx_export_service as svc
        mine = self.stream(PAYMENTS, TRIVY, 'payments')
        foreign_env = self.stream(PAYMENTS, TRIVY, 'payments', env=self.env2)
        for test_id in (foreign_env.id, 987654321):
            with self.assertRaises(svc.StreamNotFound) as caught:
                self.bom(stream_test_id=test_id)
            self.assertEqual(caught.exception.status, 404)
        with self.assertRaises(svc.ExportNotFound):
            self.bom(stream_test_id=mine.id, project_id=self.project2)
        self.assertEqual(self.bom(stream_test_id=mine.id, project_id=self.project1)['bomFormat'], 'CycloneDX')

    def test_a_stream_costs_one_select_more_than_the_environment(self):
        from tests import sql_counter
        tests = self.monorepo()
        self.finding_in(tests[(TRIVY, 'payments')], 'CVE-2024-1', 'lodash', '4.17.20')

        def count(**kwargs):
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                self.bom(**kwargs)
            return len(seen)

        environment = count()
        self.assertEqual(count(stream_test_id=tests[(TRIVY, 'payments')].id), environment + 1)


class StreamNamesTest(StreamBomBase):

    def test_labels(self):
        from services.cyclonedx_export_service import stream_label
        self.assertEqual(stream_label('Trivy', 'trivy fs', 'payments'), 'Trivy · trivy fs · payments')
        self.assertEqual(stream_label('Trivy', 'trivy fs', ''), 'Trivy · trivy fs')
        self.assertEqual(stream_label('Trivy', 'Trivy', 'payments'), 'Trivy · payments')
        self.assertEqual(stream_label('Trivy', '', None), 'Trivy')
        self.assertEqual(stream_label('', 'report', ''), 'report')
        self.assertEqual(stream_label('', '', ''), 'Scan')

    def test_file_name(self):
        from services.cyclonedx_export_service import file_name_for_stream
        when = datetime(2026, 10, 23, tzinfo=timezone.utc)
        self.assertEqual(file_name_for_stream('examplepkg-gateway', 'main', 'Trivy', 'trivy fs', 'payments', when),
                         'examplepkg-gateway--main--trivy-trivy-fs-payments-20261023.cdx.json')
        self.assertEqual(file_name_for_stream('P', 'E', 'Trivy', 'Trivy', '', when), 'p--e--trivy-20261023.cdx.json')
        self.assertEqual(file_name_for_stream('P', 'E', '', '', '', when), 'p--e--scan-20261023.cdx.json')

    def test_export_response_names_the_stream_in_the_file_and_the_audit_line(self):
        from services import cyclonedx_export_service as svc
        test = self.stream(PAYMENTS, TRIVY, 'payments', title='trivy fs')
        result = svc.export_response(self.env1, include_vex=False, stream_test_id=test.id)
        self.assertRegex(result.filename, r'^s01-one--main--trivy-scan-trivy-fs-payments-\d{8}\.cdx\.json$')
        self.assertEqual(result.audit_detail,
                         f'CycloneDX 1.6, 2 components, 0 vulnerabilities, vex=off, stream={test.id} '
                         f'({TRIVY} · trivy fs · payments)')
        self.assertEqual(result.components, 2)
        plain = svc.export_response(self.env1, include_vex=False)
        self.assertNotIn('stream=', plain.audit_detail)

    def test_current_streams_are_named_and_ordered(self):
        from services.scan_component_service import current_streams
        tests = self.monorepo()
        other = self.stream(PAYMENTS, TRIVY, 'payments', title='trivy fs', env=self.env2)
        older = self.stream([('npm', '', 'gone', '0.0.1')], TRIVY, 'payments', title='trivy fs',
                            scan_date=date(2020, 1, 1))
        from models.native import NativeScanComponent
        self.db.session.query(NativeScanComponent).filter_by(test_id=older.id).delete()
        self.db.session.commit()
        found = current_streams(self.db.session, [self.env1, self.env2])
        self.assertEqual(found[self.env1], [
            (tests[(SBOM, 'ledger')].id, SBOM, 'CycloneDX SBOM', 'ledger'),
            (tests[(DC, 'ledger')].id, DC, 'dependency-check', 'ledger'),
            (tests[(TRIVY, 'ledger')].id, TRIVY, 'trivy fs', 'ledger'),
            (tests[(SBOM, 'payments')].id, SBOM, 'CycloneDX SBOM', 'payments'),
            (tests[(DC, 'payments')].id, DC, 'dependency-check', 'payments'),
            (tests[(TRIVY, 'payments')].id, TRIVY, 'trivy fs', 'payments')])
        self.assertEqual(found[self.env2], [(other.id, TRIVY, 'trivy fs', 'payments')])
        self.assertEqual(current_streams(self.db.session, []), {})

    def test_current_streams_match_current_list_tests(self):
        from services.scan_component_service import current_list_tests, current_streams
        self.monorepo()
        self.stream(PAYMENTS, TRIVY, 'payments', title='trivy fs', scan_date=date(2020, 1, 1))
        streams = current_streams(self.db.session, [self.env1])
        self.assertEqual(sorted(row[0] for row in streams[self.env1]),
                         sorted(current_list_tests(self.db.session, [self.env1])[self.env1]))
