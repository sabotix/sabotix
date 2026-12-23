"""SAST-05: a false positive stays a false positive when its line moves.

Production (fortify-0.7.3): 232375 was marked false positive; a later scan reported the same `return jsonify(payload)`
in routes/api_v2.py a few lines lower, under a new Fortify InstanceID, and dedup (tool id, then hash) opened it again
as 232587. The fix is a line-independent identity (rule + normalized path + the flagged line's normalized text + the
enclosing function where the scanner names it), used only when the tool id and the hash find nothing, and only when
the match cannot land on the wrong finding (user decisions, 2026-09-29):
- a false-positive decision is carried: the stored finding moves to the new line, with a `relocated` observation and
  a `sast_finding_relocated` audit row;
- a risk acceptance is not carried (it will be suggested), and neither is anything ambiguous: the same code line twice
  in one file and function, the old finding still in the report, an open or mitigated old finding.
"""
import io
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from services.parsers.sast_common import sast_identity

PATH = 'routes/api_v2.py'
LINE = 'return jsonify(payload)'
XSS = 'C0FFEE00-0000-0000-0000-00000000C001'


def _vuln(iid, line, *, text=LINE, function='ingest', cls='ApiV2', path=PATH, class_id=XSS, snippet=True):
    return dict(iid=iid, line=line, text=text, function=function, cls=cls, path=path, class_id=class_id,
                snippet=snippet)


def _fvdl(*vulns):
    """A minimal FVDL: each vulnerability's SourceLocation points at a <Snippet> holding its line in context."""
    body, snippets = [], []
    for n, v in enumerate(vulns):
        sid = f'S{n}'
        body.append(
            '<Vulnerability><ClassInfo>'
            f'<ClassID>{v["class_id"]}</ClassID><Type>Cross-Site Scripting</Type><Subtype>Reflected</Subtype>'
            '<DefaultSeverity>3.0</DefaultSeverity></ClassInfo>'
            f'<InstanceInfo><InstanceID>{v["iid"]}</InstanceID><InstanceSeverity>3.0</InstanceSeverity></InstanceInfo>'
            '<AnalysisInfo><Unified>'
            f'<Context><Function name="{v["function"]}" namespace="routes" enclosingClass="{v["cls"]}"/></Context>'
            '<Trace><Primary><Entry><Node isDefault="true">'
            f'<SourceLocation path="{v["path"]}" line="{v["line"]}"'
            + (f' snippet="{sid}"' if v['snippet'] else '') + '/>'
            '</Node></Entry></Primary></Trace></Unified></AnalysisInfo></Vulnerability>')
        if v['snippet']:
            text = '\n'.join(('    payload = build()', '    audit(payload)', '    ' + v['text'], '', 'def next_view():'))
            snippets.append(
                f'<Snippet id="{sid}"><File>{v["path"]}</File><StartLine>{v["line"] - 2}</StartLine>'
                f'<EndLine>{v["line"] + 2}</EndLine><Text><![CDATA[{text}]]></Text></Snippet>')
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            '<FVDL xmlns="xmlns://www.fortifysoftware.com/schema/fvdl" version="1.26">'
            f'<Vulnerabilities>{"".join(body)}</Vulnerabilities>'
            f'<Snippets>{"".join(snippets)}</Snippets></FVDL>').encode()


def _sarif(*results):
    """SARIF 2.1.0 as OSS Semgrep writes it: no correlationGuid, no usable fingerprint, a region snippet."""
    rule = 'python.flask.security.audit.xss.direct-return'
    return json.dumps({'version': '2.1.0', 'runs': [{
        'tool': {'driver': {'name': 'Semgrep OSS', 'rules': [{'id': rule, 'properties': {'tags': ['CWE-79']}}]}},
        'results': [{
            'ruleId': rule, 'level': 'error', 'message': {'text': 'Direct return of user data.'},
            'fingerprints': {'matchBasedId/v1': 'requires login'},
            'locations': [{'physicalLocation': {'artifactLocation': {'uri': PATH},
                                                'region': {'startLine': line, 'snippet': {'text': text}}}}],
        } for line, text in results]}]}).encode()


def _bandit(line, text='subprocess.Popen(cmd, shell=True)', neighbour='def run(cmd):'):
    """Bandit's JSON as `bandit -r . -f json` writes it: `code` is the flagged line with its neighbours, each behind
    its number, and the uid carries the line number, so a moved line is a new uid."""
    code = f'{line - 1} {neighbour}\n{line}     {text}\n{line + 1} \n'
    return json.dumps({
        'errors': [], 'generated_at': '2026-10-19T00:00:00Z', 'metrics': {'_totals': {'loc': 10}},
        'results': [{'test_id': 'B602', 'test_name': 'subprocess_popen_with_shell_equals_true',
                     'filename': './app/tasks.py', 'line_number': line, 'line_range': [line],
                     'issue_severity': 'HIGH', 'issue_confidence': 'HIGH',
                     'issue_cwe': {'id': 78, 'link': 'https://cwe.mitre.org/data/definitions/78.html'},
                     'issue_text': 'subprocess call with shell=True identified, security issue.',
                     'code': code, 'more_info': 'https://bandit.readthedocs.io/'}]}).encode()


class IdentityTestCase(unittest.TestCase):

    def test_the_identity_ignores_the_line_number_and_indentation(self):
        a = sast_identity('fortify', XSS, PATH, '    return jsonify(payload)', 'ApiV2.ingest')
        self.assertEqual(a, sast_identity('fortify', XSS, './' + PATH, 'return  jsonify(payload)\t', 'ApiV2.ingest'))
        self.assertEqual(a, sast_identity('fortify', XSS, '/workspace/src/' + PATH, LINE, 'ApiV2.ingest'))
        self.assertEqual(len(a), 64)

    def test_what_tells_two_identities_apart(self):
        base = sast_identity('fortify', XSS, PATH, LINE, 'ApiV2.ingest')
        for other in (sast_identity('fortify', 'OTHER-RULE', PATH, LINE, 'ApiV2.ingest'),
                      sast_identity('fortify', XSS, 'routes/api.py', LINE, 'ApiV2.ingest'),
                      sast_identity('fortify', XSS, PATH, 'return jsonify(other)', 'ApiV2.ingest'),
                      sast_identity('fortify', XSS, PATH, LINE, 'ApiV2.export'),
                      sast_identity('sarif', XSS, PATH, LINE, 'ApiV2.ingest')):
            self.assertNotEqual(base, other)

    def test_no_line_text_no_identity(self):
        self.assertEqual(sast_identity('fortify', XSS, PATH, '   '), '')
        self.assertEqual(sast_identity('fortify', '', PATH, LINE), '')
        self.assertEqual(sast_identity('fortify', XSS, '', LINE), '')

    def test_fortify_reads_the_flagged_line_from_the_fvdl_snippet(self):
        from services.parsers.fortify import FortifyParser
        first, moved, other_function, no_snippet = FortifyParser().parse(io.BytesIO(_fvdl(
            _vuln('I-232375', 415), _vuln('I-232587', 420), _vuln('I-232588', 547, function='export'),
            _vuln('I-9', 600, snippet=False))), 'scan.fvdl')
        self.assertEqual(first.sast_identity, sast_identity('fortify', XSS, PATH, LINE, 'ApiV2.ingest'))
        self.assertEqual(first.sast_identity, moved.sast_identity)
        self.assertNotEqual(first.unique_id_from_tool, moved.unique_id_from_tool)
        self.assertNotEqual(first.sast_identity, other_function.sast_identity)
        self.assertEqual(no_snippet.sast_identity, '')
        self.assertNotIn(LINE, first.sast_identity)

    def test_sarif_reads_the_region_snippet_and_refuses_the_login_placeholder(self):
        from services.parsers.sarif import SARIFParser
        real, placeholder = SARIFParser().parse(io.BytesIO(_sarif((415, LINE), (500, 'requires login'))), 'r.sarif')
        self.assertEqual(real.sast_identity,
                         sast_identity('sarif', 'python.flask.security.audit.xss.direct-return', PATH, LINE))
        self.assertEqual(placeholder.sast_identity, '')

    def test_same_unique_id_across_line_move_embeds_line_in_parser_title(self):
        from services.parsers.fortify import FortifyParser
        from services.parsers.sarif import SARIFParser
        iid = 'a' * 32
        f_old, = FortifyParser().parse(io.BytesIO(_fvdl(_vuln(iid, 42))), 'scan.fvdl')
        f_new, = FortifyParser().parse(io.BytesIO(_fvdl(_vuln(iid, 44))), 'scan.fvdl')
        self.assertEqual(f_old.unique_id_from_tool, f_new.unique_id_from_tool)
        self.assertEqual((f_old.line, f_new.line), (42, 44))
        self.assertEqual(f_old.title, f'Cross-Site Scripting - Reflected ({PATH}:42)')
        self.assertEqual(f_new.title, f'Cross-Site Scripting - Reflected ({PATH}:44)')

        def _sarif_fp(line):
            rule = 'python.flask.security.audit.xss.direct-return'
            return io.BytesIO(json.dumps({'version': '2.1.0', 'runs': [{
                'tool': {'driver': {'name': 'Semgrep Pro', 'rules': [{'id': rule, 'properties': {'tags': ['CWE-79']}}]}},
                'results': [{
                    'ruleId': rule, 'level': 'error', 'message': {'text': 'Direct return of user data.'},
                    'fingerprints': {'matchBasedId/v1': 'deadbeefcafebabe_0'},
                    'locations': [{'physicalLocation': {'artifactLocation': {'uri': PATH},
                                                        'region': {'startLine': line, 'snippet': {'text': LINE}}}}],
                }]}]}).encode())

        s_old, = SARIFParser().parse(_sarif_fp(42), 'r.sarif')
        s_new, = SARIFParser().parse(_sarif_fp(44), 'r.sarif')
        self.assertEqual(s_old.unique_id_from_tool, 'deadbeefcafebabe_0')
        self.assertEqual(s_old.unique_id_from_tool, s_new.unique_id_from_tool)
        self.assertEqual((s_old.line, s_new.line), (42, 44))
        self.assertTrue(s_old.title.endswith(f'({PATH}:42)'))
        self.assertTrue(s_new.title.endswith(f'({PATH}:44)'))

    def test_fortify_category_strips_stale_line_suffix(self):
        from types import SimpleNamespace
        from services.fortify_filter_service import _category
        stale = SimpleNamespace(
            title=f'CWE-79: Cross-Site Scripting - Reflected ({PATH}:42)',
            file_path=PATH,
            line=44,
        )
        self.assertEqual(_category(stale), 'CWE-79: Cross-Site Scripting - Reflected')



@patch("services.notification_service.NotificationService.schedule_scan_notification")
@patch("services.ai_review_service.trigger_batch_ai_review")
class RelocationImportTestCase(unittest.TestCase):
    """The real import path against PostgreSQL."""

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        from models.native import NativeProject
        self.db = _db
        self.db.session.add(NativeProject(name='sast05-project', dedup_enabled=True))
        self.db.session.commit()
        self.build = 0

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, payload, *, scan_type='Fortify Scan', filename='scan.fvdl', test_title='Fortify SAST',
                service='api'):
        from services.import_service import ImportService
        self.build += 1
        common = dict(product_name='sast05-project', project_name='api', environment_name='main',
                      scan_type=scan_type, service=service, branch_tag='main', test_title=test_title,
                      build_id=str(self.build))
        svc = ImportService(self.db.session)
        if self.build > 1:
            svc.reimport_scan(file_obj=io.BytesIO(payload), filename=filename, close_old_findings=True, **common)
        else:
            svc.import_scan(file_obj=io.BytesIO(payload), filename=filename, **common)
        self.db.session.expire_all()

    def _findings(self):
        from models.native import NativeFinding
        return self.db.session.query(NativeFinding).order_by(NativeFinding.id).all()

    def _mark(self, finding, *, risk_accepted=False):
        if risk_accepted:
            finding.risk_accepted = True
            finding.active = False
            self.db.session.commit()
        else:
            from services.findings_service import FindingsService
            from utils.audit import system_actor
            self.assertTrue(FindingsService(self.db.session).toggle_finding_status(
                finding.id, 'false_p', True, actor=system_actor('SAST-05 test')))
        self.db.session.expire_all()

    def _relocation_audits(self):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter(AuditLog.action == 'sast_finding_relocated').all()

    def _observations(self, finding):
        from models.native import NativeFindingObservation
        return [o.outcome for o in self.db.session.query(NativeFindingObservation)
                .filter_by(finding_id=finding.id).order_by(NativeFindingObservation.id)]

    # -- the production case -----------------------------------------------------------------------------------

    def test_232375_moves_to_232587s_line_and_stays_a_false_positive(self, *_):
        self._import(_fvdl(_vuln('I-232375', 415)))
        fp, = self._findings()
        self._mark(fp)

        self._import(_fvdl(_vuln('I-232587', 420)))

        finding, = self._findings()                       # no second finding
        self.assertEqual(finding.id, fp.id)
        self.assertTrue(finding.false_p)
        self.assertFalse(finding.active)
        self.assertEqual(finding.line, 420)
        self.assertEqual(finding.unique_id_from_tool, 'I-232587')
        self.assertIn(':420)', finding.title)
        self.assertEqual(self._observations(finding), ['new', 'relocated'])
        audit, = self._relocation_audits()
        self.assertEqual(audit.target_id, str(finding.id))
        self.assertIn('from line 415 to line 420', audit.detail)
        self.assertNotIn(LINE, audit.detail)              # the source line is never written down

        # The next run finds it by its new tool id: no second relocation.
        self._import(_fvdl(_vuln('I-232587', 420)))
        self.assertEqual(len(self._findings()), 1)
        self.assertEqual(len(self._relocation_audits()), 1)

    def test_two_functions_with_the_same_line_move_independently(self, *_):
        # 232587 and 232588: both `return jsonify(payload)`, in two view functions; both lines move.
        self._import(_fvdl(_vuln('I-1', 415), _vuln('I-2', 547, function='export')))
        ingest, export = self._findings()
        self._mark(ingest)
        self._mark(export)
        self._import(_fvdl(_vuln('I-3', 420), _vuln('I-4', 552, function='export')))
        findings = self._findings()
        self.assertEqual([f.id for f in findings], [ingest.id, export.id])
        self.assertEqual([(f.line, f.false_p) for f in findings], [(420, True), (552, True)])

    # -- a wrong merge is refused ---------------------------------------------------------------------------------

    def test_the_same_line_twice_in_one_file_is_never_merged(self, *_):
        # Semgrep names no function, so two `return jsonify(payload)` in one file share an identity. Both lines
        # move: which old one is which new one cannot be told, so neither decision is carried.
        self._import(_sarif((415, LINE), (547, LINE)), scan_type='SARIF', filename='r.sarif', test_title='Semgrep')
        first, second = self._findings()
        self.assertTrue(first.sast_identity)
        self.assertEqual(first.sast_identity, second.sast_identity)
        self._mark(first)
        self._mark(second)
        self._import(_sarif((420, LINE), (552, LINE)), scan_type='SARIF', filename='r.sarif', test_title='Semgrep')
        findings = self._findings()
        self.assertEqual(len(findings), 4)
        new = [f for f in findings if f.id not in (first.id, second.id)]
        self.assertEqual(sorted(f.line for f in new), [420, 552])
        self.assertTrue(all(f.active and not f.false_p for f in new))
        self.assertEqual(self._relocation_audits(), [])

    def test_a_new_real_finding_beside_a_false_positive_is_not_taken_for_it(self, *_):
        # The false positive at 415 is still reported where it was; a second `return jsonify(payload)` appears at
        # 600. The old one did not move, so the new one is a new finding (a suggestion at most, never a carry).
        self._import(_sarif((415, LINE)), scan_type='SARIF', filename='r.sarif', test_title='Semgrep')
        fp, = self._findings()
        self._mark(fp)
        self._import(_sarif((415, LINE), (600, LINE)), scan_type='SARIF', filename='r.sarif', test_title='Semgrep')
        old, new = self._findings()
        self.assertEqual((old.id, old.line, old.false_p), (fp.id, 415, True))
        self.assertEqual((new.line, new.active, new.false_p), (600, True, False))
        self.assertEqual(self._relocation_audits(), [])

    def test_two_report_rows_for_one_moved_false_positive_carry_nothing(self, *_):
        self._import(_sarif((415, LINE)), scan_type='SARIF', filename='r.sarif', test_title='Semgrep')
        fp, = self._findings()
        self._mark(fp)
        self._import(_sarif((420, LINE), (600, LINE)), scan_type='SARIF', filename='r.sarif', test_title='Semgrep')
        findings = self._findings()
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.active and not f.false_p for f in findings if f.id != fp.id))
        self.assertEqual(self._relocation_audits(), [])

    def test_a_single_sarif_false_positive_does_move(self, *_):
        self._import(_sarif((415, LINE)), scan_type='SARIF', filename='r.sarif', test_title='Semgrep')
        fp, = self._findings()
        self._mark(fp)
        self._import(_sarif((420, LINE)), scan_type='SARIF', filename='r.sarif', test_title='Semgrep')
        finding, = self._findings()
        self.assertEqual((finding.id, finding.line, finding.false_p), (fp.id, 420, True))

    # -- only a false positive is carried ------------------------------------------------------------------------

    def test_a_risk_acceptance_is_not_carried(self, *_):
        self._import(_fvdl(_vuln('I-1', 415)))
        ra, = self._findings()
        self._mark(ra, risk_accepted=True)
        self._import(_fvdl(_vuln('I-2', 420)))
        old, new = self._findings()
        self.assertEqual((old.id, old.line, old.risk_accepted), (ra.id, 415, True))
        self.assertEqual((new.line, new.active, new.risk_accepted), (420, True, False))
        self.assertEqual(self._relocation_audits(), [])

    def test_an_open_finding_keeps_todays_behaviour(self, *_):
        self._import(_fvdl(_vuln('I-1', 415)))
        open_one, = self._findings()
        self._import(_fvdl(_vuln('I-2', 420)))
        old, new = self._findings()
        self.assertEqual((old.id, old.line), (open_one.id, 415))   # not moved: only a false positive is
        self.assertEqual((new.line, new.active), (420, True))
        self.assertEqual(self._relocation_audits(), [])

    def test_a_report_without_the_line_text_keeps_todays_behaviour(self, *_):
        self._import(_fvdl(_vuln('I-1', 415, snippet=False)))
        fp, = self._findings()
        self.assertIsNone(fp.sast_identity)
        self._mark(fp)
        self._import(_fvdl(_vuln('I-2', 420, snippet=False)))
        self.assertEqual(len(self._findings()), 2)

    def test_another_stream_is_not_searched(self, *_):
        self._import(_fvdl(_vuln('I-1', 415)), test_title='Fortify SAST', service='api')
        fp, = self._findings()
        self._mark(fp)
        self._import(_fvdl(_vuln('I-2', 420)), test_title='Fortify SAST', service='worker')
        self.assertEqual(len(self._findings()), 2)
        self.assertEqual(self._relocation_audits(), [])

    def test_a_bandit_false_positive_on_line_42_follows_its_code_to_line_44(self, *_):
        # ARG-6: Bandit's uid carries the line number, so line 44 was a new finding and line 42's decision was
        # closed with the old one. The identity is read from the flagged line of `code` (SAST-05).
        kw = dict(scan_type='Bandit Scan', filename='bandit.json', test_title='Bandit')
        self._import(_bandit(42), **kw)
        fp, = self._findings()
        self.assertEqual(fp.unique_id_from_tool, 'B602|app/tasks.py|42')
        self._mark(fp)

        self._import(_bandit(44, neighbour='import os'), **kw)    # two lines lower, other neighbours

        finding, = self._findings()                               # no second finding
        self.assertEqual(finding.id, fp.id)
        self.assertTrue(finding.false_p)
        self.assertFalse(finding.active)
        self.assertEqual(finding.line, 44)
        self.assertEqual(finding.unique_id_from_tool, 'B602|app/tasks.py|44')
        self.assertEqual(self._observations(finding), ['new', 'relocated'])
        audit, = self._relocation_audits()
        self.assertIn('from line 42 to line 44', audit.detail)
        self.assertNotIn('subprocess.Popen', audit.detail)        # the source line is never written down

    def test_a_bandit_false_positive_does_not_follow_changed_code(self, *_):
        kw = dict(scan_type='Bandit Scan', filename='bandit.json', test_title='Bandit')
        self._import(_bandit(42), **kw)
        fp, = self._findings()
        self._mark(fp)
        self._import(_bandit(44, text='subprocess.Popen(cmd, shell=True, cwd=d)'), **kw)
        findings = self._findings()
        self.assertEqual(len(findings), 2)
        self.assertEqual(self._relocation_audits(), [])
        new = next(f for f in findings if f.id != fp.id)
        self.assertTrue(new.active and not new.false_p)

    def test_an_older_finding_gets_its_identity_on_its_next_import(self, *_):
        self._import(_fvdl(_vuln('I-1', 415)))
        finding, = self._findings()
        finding.sast_identity = None                      # as a row imported before migration 169
        self.db.session.commit()
        self._import(_fvdl(_vuln('I-1', 415)))
        finding, = self._findings()
        self.assertEqual(finding.sast_identity, sast_identity('fortify', XSS, PATH, LINE, 'ApiV2.ingest'))

    def test_same_unique_id_line_move_leaves_stale_line_in_title(self, *_):
        # ARG-8 Phase 2: when unique_id_from_tool stays the same across a line move,
        # reimport updates finding.title along with finding.line when the stored title
        # ends with the old (file_path:line) suffix.
        from services.fortify_filter_service import _category
        iid = 'a' * 32
        self._import(_fvdl(_vuln(iid, 42)))
        before, = self._findings()
        self.assertEqual(before.line, 42)
        self.assertEqual(before.title, f'Cross-Site Scripting - Reflected ({PATH}:42)')
        self.assertEqual(_category(before), 'Cross-Site Scripting - Reflected')

        self._import(_fvdl(_vuln(iid, 44)))
        after, = self._findings()
        self.assertEqual(after.id, before.id)
        self.assertEqual(after.line, 44)
        self.assertEqual(after.title, f'Cross-Site Scripting - Reflected ({PATH}:44)')
        self.assertEqual(_category(after), 'Cross-Site Scripting - Reflected')

    def test_hand_edited_title_is_kept_across_line_move(self, *_):
        iid = 'b' * 32
        self._import(_fvdl(_vuln(iid, 42)))
        before, = self._findings()
        before.title = 'Reviewed: XSS in ingest endpoint'
        self.db.session.commit()

        self._import(_fvdl(_vuln(iid, 44)))
        after, = self._findings()
        self.assertEqual(after.id, before.id)
        self.assertEqual(after.line, 44)
        self.assertEqual(after.title, 'Reviewed: XSS in ingest endpoint')

    def test_reimport_title_refresh_does_not_change_hash_code_or_unique_id(self, *_):
        def _sarif_with_fp(line):
            rule = 'python.flask.security.audit.xss.direct-return'
            return json.dumps({'version': '2.1.0', 'runs': [{
                'tool': {'driver': {'name': 'Semgrep Pro', 'rules': [{'id': rule, 'properties': {'tags': ['CWE-79']}}]}},
                'results': [{
                    'ruleId': rule, 'level': 'error', 'message': {'text': 'Direct return of user data.'},
                    'fingerprints': {'matchBasedId/v1': 'deadbeefcafebabe_0'},
                    'locations': [{'physicalLocation': {'artifactLocation': {'uri': PATH},
                                                        'region': {'startLine': line, 'snippet': {'text': LINE}}}}],
                }]}]}).encode()

        self._import(_sarif_with_fp(42), scan_type='SARIF', filename='r.sarif', test_title='Semgrep Pro')
        before, = self._findings()
        old_uid = before.unique_id_from_tool
        old_hash = before.hash_code
        self.assertEqual(old_uid, 'deadbeefcafebabe_0')
        self.assertTrue(old_hash)
        self.assertEqual(before.line, 42)
        self.assertTrue(before.title.endswith(f' ({PATH}:42)'))

        self._import(_sarif_with_fp(44), scan_type='SARIF', filename='r.sarif', test_title='Semgrep Pro')
        after, = self._findings()
        self.assertEqual(after.id, before.id)
        self.assertEqual(after.line, 44)
        self.assertTrue(after.title.endswith(f' ({PATH}:44)'))
        self.assertEqual(after.unique_id_from_tool, old_uid)
        self.assertEqual(after.hash_code, old_hash)


if __name__ == '__main__':
    unittest.main()

