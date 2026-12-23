"""The two list endpoints that loaded far more than they return now load only what they return.

`GET /api/v1/products/<id>/findings` and `GET /api/v2/tests/` answer with the same rows as before: the old v1 loader is
kept here as the oracle (full `NativeFinding` rows, joinedloads, full lookup entities), and the v2 body is rebuilt from
full `NativeTest` entities. Both bodies kept their own keys; 0.8.18 paging added `total`, `limit`, `offset`, `next` and
`previous` (tests/test_api_bounds_0818.py). Neither endpoint's statement count grows with the number of rows.
"""
import json
import os
import unittest
import uuid
from datetime import date, datetime

from sqlalchemy.orm import joinedload

from tests import pg_support, sql_counter

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')


def old_findings_for_product(service, product_id, start_date=None, end_date=None):
    """`FindingsService.get_findings_for_product(product_id, start_date, end_date)` as it was before the lean load:
    full entities, the engagement joinedload and the lookups as full entities. Same filters, same default order."""
    from sqlalchemy import desc
    from models import NativeEnvironment, NativeFinding, NativeTest
    from models.dashboard import FindingClassification
    from models.native import NativeNoFixAutoRA, NativeVulnIntel
    from services.advisory_identity import effective_cve

    query = service.session.query(NativeFinding).options(
        joinedload(NativeFinding.test).joinedload(NativeTest.scan_tool),
        joinedload(NativeFinding.test).joinedload(NativeTest.environment).joinedload(NativeEnvironment.engagement)
    ).join(NativeTest).join(NativeEnvironment).filter(NativeEnvironment.product_id == product_id)
    if start_date:
        query = query.filter(NativeFinding.date >= start_date)
    if end_date:
        query = query.filter(NativeFinding.date <= end_date)
    # 0.8.18: the sort ends in the finding id (many rows tie on the other keys), so a page boundary is stable.
    query = query.order_by(NativeFinding.active.desc(), desc(NativeFinding.priority).nulls_last(),
                           NativeFinding.date.desc(), NativeFinding.id)
    findings = query.all()

    ids = [f.id for f in findings]
    classification_map = {c.finding_id: c.source_type for c in service.session.query(FindingClassification).filter(
        FindingClassification.finding_id.in_(ids))}
    no_fix_map = {r.finding_id: r for r in service.session.query(NativeNoFixAutoRA).filter(
        NativeNoFixAutoRA.finding_id.in_(ids), NativeNoFixAutoRA.status == 'active')}
    cves = {effective_cve(f) for f in findings} - {None}
    intel_map = {r.cve: r for r in service.session.query(NativeVulnIntel).filter(NativeVulnIntel.cve.in_(cves))}

    processed = []
    for f in findings:
        intel = intel_map.get(effective_cve(f))
        source = classification_map.get(f.id) or service._determine_auto_classification(f)
        processed.append({
            'id': f.id, 'title': f.title, 'severity': f.severity,
            'active': bool(f.active and not f.mitigated and not f.false_p and not f.duplicate
                           and not f.out_of_scope and not f.risk_accepted),
            'mitigated': f.mitigated, 'date': f.date, 'component_name': f.component_name,
            'component_version': f.component_version, 'sla_expiration_date': f.sla_expiration_date,
            'tool_name': f.test.scan_tool.name if (f.test and f.test.scan_tool) else "Generic",
            'verified': f.verified, 'false_p': f.false_p,
            'duplicate': f.duplicate, 'out_of_scope': f.out_of_scope, 'risk_accepted': f.risk_accepted,
            'source': source, 'no_fix_auto_ra': no_fix_map.get(f.id), 'priority': f.priority,
            'risk_level': f.risk_level, 'cve': f.cve, 'cvssv3_score': f.cvssv3_score,
            'resolved_cve': f.resolved_cve, 'advisory_id': f.advisory_id, 'tags': f.tags if f.tags else [],
            'product_id': f.test.environment.product_id if (f.test and f.test.environment) else None,
            'project_id': f.test.environment.id if (f.test and f.test.environment) else None,
            'project_name': f.test.environment.name if (f.test and f.test.environment) else "Generic",
            'kev_listed': bool(intel.kev_listed) if intel else False,
            'epss_score': intel.epss_score if intel else None,
        })
    return processed


class ApiLeanLoadTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'].clear()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        from models.native import (NativeEngagement, NativeEnvironment, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        portfolio = NativeProduct(name='contoso')
        db.session.add(portfolio)
        db.session.flush()
        self.project = NativeProject(name='contoso-engine', prod_type_id=portfolio.id)
        self.other_project = NativeProject(name='contoso-other', prod_type_id=portfolio.id)
        db.session.add_all([self.project, self.other_project])
        db.session.flush()
        engagement = NativeEngagement(name='eng', product_id=self.project.id)
        db.session.add(engagement)
        db.session.flush()
        self.env = NativeEnvironment(name='Tag Release', product_id=self.project.id, project_id=engagement.id)
        self.env2 = NativeEnvironment(name='Main Branch', product_id=self.project.id)
        self.other_env = NativeEnvironment(name='Other Env', product_id=self.other_project.id)
        db.session.add_all([self.env, self.env2, self.other_env])
        db.session.flush()
        self.trivy = NativeScanTool(name='Trivy Scan')
        self.zap = NativeScanTool(name='ZAP Scan')
        db.session.add_all([self.trivy, self.zap])
        db.session.flush()
        self.tests = [
            NativeTest(environment_id=self.env.id, scan_tool_id=self.trivy.id, title='trivy', branch_tag='v1',
                       commit_hash='abc123', scan_date=date(2026, 9, 1)),
            NativeTest(environment_id=self.env.id, scan_tool_id=self.zap.id, title='zap', branch_tag='v1',
                       commit_hash='abc123', scan_date=date(2026, 9, 2)),
            NativeTest(environment_id=self.env2.id, scan_tool_id=None, title='no tool', branch_tag=None,
                       commit_hash=None, scan_date=None),
            NativeTest(environment_id=self.other_env.id, scan_tool_id=self.trivy.id, title='other',
                       branch_tag='main', commit_hash='def456', scan_date=date(2026, 9, 3)),
        ]
        db.session.add_all(self.tests)
        db.session.flush()
        self._seed_findings(extra=0)
        db.session.commit()
        from services.api_token_service import generate_api_token
        _, self.token = generate_api_token(f'lean-{uuid.uuid4().hex[:8]}', scopes='read', all_projects=True)

    def tearDown(self):
        self.app.config['CACHE'].clear()
        self.db.session.remove()
        self.ctx.pop()

    # -- data ---------------------------------------------------------------------------------------------------------

    def _seed_findings(self, extra):
        """A mix of states, classifications, no-fix rows and intel; `extra` more plain active findings."""
        from models.dashboard import FindingClassification
        from models.native import NativeFinding, NativeNoFixAutoRA, NativeVulnIntel
        db = self.db
        trivy_test, zap_test, no_tool_test, other_test = self.tests
        flags = dict(active=True, mitigated=None, false_p=False, duplicate=False, out_of_scope=False,
                     risk_accepted=False)

        def mk(test, title, **kw):
            row = NativeFinding(test_id=test.id, title=title, severity=kw.pop('severity', 'High'),
                                date=kw.pop('date', date(2026, 9, 5)), **{**flags, **kw})
            db.session.add(row)
            return row

        if extra == 0:
            db.session.add_all([
                NativeVulnIntel(cve='CVE-2026-1001', epss_score=0.91, kev_listed=True),
                NativeVulnIntel(cve='CVE-2026-1002', epss_score=0.02, kev_listed=False),
                NativeVulnIntel(cve='CVE-2026-1003', epss_score=None, kev_listed=False),
            ])
            active = mk(trivy_test, 'active', cve='CVE-2026-1001', cvssv3_score=9.8, priority=90,
                        risk_level='critical', component_name='lib', component_version='1.0.0',
                        description='d' * 50, file_path='package-lock.json', tags=['npm', 'prod'],
                        verified=True, sla_expiration_date=date(2026, 12, 1))
            mitigated = mk(trivy_test, 'mitigated', severity='Medium', active=False, mitigated=datetime(2026, 9, 6),
                           cve='CVE-2026-1002', priority=10)
            fp = mk(trivy_test, 'false positive', severity='Low', false_p=True, cve='  ', resolved_cve='CVE-2026-1003')
            ra = mk(trivy_test, 'risk accepted', risk_accepted=True, active=False, advisory_id='GHSA-aaaa-bbbb-cccc',
                    cve='CVE-2026-1001', date=date(2026, 8, 1))
            dup = mk(zap_test, 'duplicate', duplicate=True, file_path='https://app.example.com/login')
            oos = mk(zap_test, 'out of scope', out_of_scope=True, tags=None)
            dast = mk(zap_test, 'zap active', priority=40, date=date(2026, 9, 10))
            generic = mk(no_tool_test, 'no scan tool', severity='Critical', priority=95, file_path='src/main.py',
                         component_name='svc')
            stored = mk(no_tool_test, 'stored classification', component_name='openssl', priority=None)
            nofix = mk(trivy_test, 'no fix', component_name='lodash', component_version='4.0.0', cve='CVE-2026-9999',
                       date=date(2026, 7, 1))
            pending = mk(trivy_test, 'no fix pending', date=date(2026, 7, 2))
            mk(other_test, 'other project', cve='CVE-2026-1001')
            db.session.flush()
            db.session.add(FindingClassification(finding_id=stored.id, source_type='os'))
            db.session.add(NativeNoFixAutoRA(finding_id=nofix.id, ecosystem='npm', package_name='lodash',
                                             installed_version='4.0.0', status='active', outcome='no_fix'))
            db.session.add(NativeNoFixAutoRA(finding_id=pending.id, ecosystem='npm', package_name='lodash',
                                             installed_version='4.0.0', status='pending'))
            del active, mitigated, fp, ra, dup, oos, dast, generic
        for i in range(extra):
            mk(trivy_test if i % 2 else zap_test, f'extra {i}', cve=f'CVE-2026-{2000 + i}',
               date=date(2026, 9, 1 + i % 20), priority=i, component_name=f'pkg{i}')
        db.session.flush()

    def _headers(self):
        return {'Authorization': f'Token {self.token}'}

    def _get(self, url):
        from flask import g
        for key in ('api_token', 'api_client', '_login_user'):
            g.pop(key, None)
        response = self.app.test_client().get(url, headers=self._headers())
        self.assertEqual(response.status_code, 200, (url, response.get_data()))
        return response

    # -- v1 findings --------------------------------------------------------------------------------------------------

    def _oracle_v1_body(self, start=None, end=None):
        from routes.api import _finding_for_json
        from flask import jsonify
        service = self.app.config['DOJO_SERVICE']
        self.db.session.expire_all()
        findings = [_finding_for_json(f) for f in old_findings_for_product(service, self.project.id, start, end)]
        return jsonify({'count': len(findings), 'findings': findings}).get_data()

    def test_v1_findings_body_keeps_its_keys(self):
        url = f'/api/v1/products/{self.project.id}/findings'
        for query, kwargs in (('', {}), ('?start=2026-08-15', {'start': '2026-08-15'}),
                              ('?end=2026-09-05', {'end': '2026-09-05'}),
                              ('?start=2026-07-02&end=2026-09-05', {'start': '2026-07-02', 'end': '2026-09-05'})):
            expected = json.loads(self._oracle_v1_body(**kwargs))
            self.db.session.expire_all()
            actual = self._get(url + query).get_json()
            # Paging (0.8.18) adds total/limit/offset/next/previous; the two keys the body always had are unchanged.
            self.assertEqual({k: actual[k] for k in ('count', 'findings')}, expected, query)
            self.assertEqual(actual['total'], expected['count'], query)
        body = self._get(url).get_json()
        self.assertEqual(body['count'], 11)                          # the other project's finding is not listed
        by_title = {f['title']: f for f in body['findings']}
        self.assertEqual(by_title['no fix']['no_fix_auto_ra']['status'], 'active')
        self.assertIsNone(by_title['no fix pending']['no_fix_auto_ra'])
        self.assertEqual(by_title['stored classification']['source'], 'os')
        self.assertTrue(by_title['active']['kev_listed'])
        self.assertEqual(by_title['false positive']['epss_score'], None)    # blank cve, resolved_cve has no EPSS
        self.assertEqual(by_title['no scan tool']['tool_name'], 'Generic')
        self.assertEqual(by_title['zap active']['tool_name'], 'ZAP Scan')

    def test_v1_findings_statements_do_not_grow_with_rows(self):
        url = f'/api/v1/products/{self.project.id}/findings'
        self._get(url)                                               # warm the token and settings reads
        with sql_counter.statements(self.db.engine) as small:
            self._get(url)
        self._seed_findings(extra=60)
        self.db.session.commit()
        with sql_counter.statements(self.db.engine) as large:
            body = self._get(url).get_json()
        self.assertEqual(body['count'], 71)
        self.assertEqual(len(large), len(small), (list(small), list(large)))

    # -- v2 tests -----------------------------------------------------------------------------------------------------

    def _oracle_v2_body(self):
        from flask import jsonify
        from models.native import NativeTest
        self.db.session.expire_all()
        tests = self.db.session.query(NativeTest).all()
        results = [{"id": t.id, "environment_id": t.environment_id, "scan_tool_id": t.scan_tool_id,
                    "branch_tag": t.branch_tag, "commit_hash": t.commit_hash, "scan_date": str(t.scan_date)}
                   for t in tests]
        return jsonify({"count": len(results), "results": results}).get_data()

    def test_v2_tests_body_keeps_its_keys(self):
        expected = json.loads(self._oracle_v2_body())
        self.db.session.expire_all()
        response = self._get('/api/v2/tests/')
        body = response.get_json()
        # Paging (0.8.18) adds total/limit/offset/next/previous; the two keys the body always had are unchanged.
        self.assertEqual({k: body[k] for k in ('count', 'results')}, expected)
        self.assertEqual(body['total'], expected['count'])
        self.assertEqual(body['count'], 4)
        self.assertEqual([r['id'] for r in body['results']], [t.id for t in self.tests])
        self.assertEqual(body['results'][2]['scan_date'], 'None')

    def test_v2_tests_statements_do_not_grow_with_rows(self):
        from models.native import NativeTest
        self._get('/api/v2/tests/')
        with sql_counter.statements(self.db.engine) as small:
            self._get('/api/v2/tests/')
        self.db.session.add_all([NativeTest(environment_id=self.env.id, scan_tool_id=self.trivy.id, title=f't{i}',
                                            scan_date=date(2026, 9, 1)) for i in range(50)])
        self.db.session.commit()
        with sql_counter.statements(self.db.engine) as large:
            body = self._get('/api/v2/tests/').get_json()
        self.assertEqual(body['count'], 54)
        self.assertEqual(len(large), len(small), (list(small), list(large)))

    def test_v2_tests_selects_only_the_returned_columns(self):
        with sql_counter.statements(self.db.engine, kinds=('select',), where=lambda s, p: 'n_test' in s) as seen:
            self._get('/api/v2/tests/')
        listing = [s for s in seen if 'FROM n_test' in s]
        self.assertEqual(len(listing), 1, list(seen))
        for hidden in ('n_test.title', 'n_test.version', 'n_test.tags', 'n_test.created', 'n_test.build_id'):
            self.assertNotIn(hidden, listing[0])

    def test_v1_findings_does_not_load_whole_rows(self):
        with sql_counter.statements(self.db.engine, kinds=('select',)) as seen:
            self._get(f'/api/v1/products/{self.project.id}/findings')
        listing = [s for s in seen if 'FROM n_finding' in s]
        self.assertEqual(len(listing), 1, list(seen))
        for hidden in ('n_finding.mitigation', 'n_finding.steps_to_reproduce', 'n_finding.hash_code'):
            self.assertNotIn(hidden, listing[0])
        self.assertNotIn('n_project', ' '.join(s for s in listing))   # the engagement is not joined any more


if __name__ == '__main__':
    unittest.main()
