"""PARSE-14 part 3: the AI proposal. The provider is mocked everywhere; nothing here reaches the network.

- the loop (`parser_builder_service.propose`): a valid answer, broken JSON then a repair, code refused, at most
  MAX_REPAIR_ATTEMPTS calls, a dry run with 0 findings sent back, a provider that does not answer, the budget;
- `ai_review_service.raw_completion`: provider order and failover, the quota cooldown, the budget, nothing of the
  prompt in the log; and the review path's own parse unchanged by the split;
- the step's state (K2 b, K3 b, K4 a, cooldown), the route (admin only, audit row without the sample, provider text
  escaped) and the page.
"""
import io
import json
import logging
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from services import parser_builder_service as builder  # noqa: E402
from tests import pg_support  # noqa: E402
from tests.test_parse_14_schema_v2 import fixture  # noqa: E402

TRIVY_DOC = {
    'schema_version': 2, 'file_format': 'json',
    'sections': [{
        'name': 'vulnerabilities', 'findings_path': '$.Results[*].Vulnerabilities[*]', 'scan_class': 'vulnerability',
        'fields': {
            'title': 'Title', 'severity': 'Severity', 'cve': {'path': 'VulnerabilityID', 'transforms': [{'op': 'cve_id'}]},
            'component_name': 'PkgName', 'component_version': 'InstalledVersion',
            'file_path': {'scope': 'ancestor', 'depth': 1, 'path': 'Target'},
            'unique_id': {'concat': ['{ancestor:1:Target}', '|', '{VulnerabilityID}', '|', '{PkgName}']},
        },
        'severity': {'mapping': {'MODERATE': 'Medium'}, 'unknown': 'Info'},
    }],
    'dedup_fields': ['unique_id_from_tool'],
}


def answer(doc=None, notes='', raw=None):
    return raw if raw is not None else json.dumps({'definition': doc, 'notes': notes})


class Scripted:
    """A fake `raw_completion`: returns the scripted answers in order and records the prompts."""

    def __init__(self, *answers, model='custom-openai:test-model'):
        self.answers, self.prompts, self.model = list(answers), [], model

    def __call__(self, prompt, **kwargs):
        self.prompts.append(prompt)
        text = self.answers.pop(0) if self.answers else None
        return (text, self.model if text is not None else None)


SAMPLE = fixture('trivy-like.json')


class ProposalLoopTests(unittest.TestCase):

    def propose(self, fake, content=SAMPLE):
        return builder.propose(content, 'json', 'trivy-like.json', complete=fake)

    def test_a_valid_answer_is_checked_and_returned(self):
        fake = Scripted(answer(TRIVY_DOC, notes='Reads the vulnerabilities.'))
        result = self.propose(fake)
        self.assertEqual(result.outcome, 'valid')
        self.assertEqual(result.attempts, 1)
        self.assertEqual(result.doc, TRIVY_DOC)
        self.assertEqual(result.report.total, 3)
        self.assertEqual(result.notes, 'Reads the vulnerabilities.')
        self.assertEqual(result.model, 'custom-openai:test-model')
        self.assertIn('<<<DATA format=json', fake.prompts[0])
        self.assertNotIn('An overflow in lib-a.', fake.prompts[0].split('<<<DATA', 1)[0])

    def test_broken_json_is_repaired_with_the_same_skeleton(self):
        fake = Scripted('{"definition": {"schema_version": 2,', answer(TRIVY_DOC))
        result = self.propose(fake)
        self.assertEqual(result.outcome, 'valid')
        self.assertEqual(result.attempts, 2)
        self.assertEqual(result.not_json, 1)
        block = fake.prompts[0].split('<<<DATA', 1)[1].split('>>>', 1)[0]
        self.assertIn(block, fake.prompts[1])
        self.assertIn('was not a JSON object', fake.prompts[1])

    def test_an_answer_with_code_is_refused_and_never_returned(self):
        for code in ('```python\nimport os\nos.system("id")\n```',
                     answer({'schema_version': 2, 'sections': [{'name': 'x', 'fields': {'title': {'const': '{{ config }}'},
                                                                                        'severity': 'Severity'}}]}),
                     answer(TRIVY_DOC, notes='<script>alert(1)</script>'),
                     'def parse(report):\n    return eval(report)'):
            fake = Scripted(code, code, code)
            result = self.propose(fake)
            self.assertEqual(result.outcome, 'no_definition', code)
            self.assertIsNone(result.doc)
            self.assertEqual(result.attempts, builder.MAX_REPAIR_ATTEMPTS)
            self.assertGreaterEqual(result.refused_code, 1)
            self.assertIn('program code', fake.prompts[1])

    def test_at_most_three_calls_and_the_last_definition_reaches_the_editor(self):
        broken = json.loads(json.dumps(TRIVY_DOC))
        broken['sections'][0]['fields']['shoe_size'] = 'Size'
        fake = Scripted(answer(broken), answer(broken), answer(broken), answer(TRIVY_DOC))
        result = self.propose(fake)
        self.assertEqual(len(fake.prompts), builder.MAX_REPAIR_ATTEMPTS)
        self.assertEqual(result.outcome, 'invalid')
        self.assertEqual(result.doc, broken)
        self.assertTrue(any('shoe_size' in p for p in result.problems))
        self.assertIn('shoe_size', fake.prompts[1])                    # the problem went back to the model

    def test_zero_findings_and_poor_titles_go_back_as_numbers(self):
        empty = json.loads(json.dumps(TRIVY_DOC))
        empty['sections'][0]['findings_path'] = '$.Nothing[*]'
        untitled = json.loads(json.dumps(TRIVY_DOC))
        untitled['sections'][0]['fields']['title'] = 'NoSuchKey'
        fake = Scripted(answer(empty), answer(untitled), answer(TRIVY_DOC))
        result = self.propose(fake)
        self.assertEqual(result.outcome, 'valid')
        self.assertIn('0 findings', fake.prompts[1])
        self.assertIn('title is empty on 100% of the 3 findings', fake.prompts[2])
        self.assertNotIn('Lib A overflow', fake.prompts[2].split('<<<DATA', 1)[0] + fake.prompts[2].split('>>>', 1)[1])

    def test_a_provider_that_does_not_answer_and_a_full_budget(self):
        result = self.propose(Scripted())
        self.assertEqual((result.outcome, result.attempts), ('provider_failed', 1))

        class Refused(tuple):
            budget_refused = True
        result = self.propose(lambda prompt, **kw: Refused((None, None)))
        self.assertEqual(result.outcome, 'budget')

    def test_a_sample_that_cannot_be_read(self):
        result = builder.propose(b'{not json', 'json', 'x.json', complete=Scripted())
        self.assertEqual(result.outcome, 'unreadable')


class _AppTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(db.session.remove)
        self.db = db
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.admin = User(id='ai-admin', name='A', email='a@ai.test'); self.admin.role = 'admin'
        self.sec = User(id='ai-sec', name='S', email='s@ai.test'); self.sec.role = 'sec_admin'
        db.session.add_all([self.admin, self.sec])
        db.session.commit()

    def configure(self, *, review='1', custom=True, openrouter=False):
        values = {'AI_REVIEW_ENABLED': review, 'OPENROUTER_ENABLED': '1' if openrouter else '0',
                  'OPENROUTER_API_KEY': 'sk-or-v1-testkeytestkeytestkey00' if openrouter else '',
                  'GOOGLE_AI_STUDIO_API_KEY': '',
                  'CUSTOM_OPENAI_ENABLED': '1' if custom else '0',
                  'CUSTOM_OPENAI_ENDPOINT': 'https://llm.test.invalid/v1/chat/completions' if custom else '',
                  'CUSTOM_OPENAI_MODEL': 'test-model' if custom else '',
                  'CUSTOM_OPENAI_API_KEY': 'custom-key-0123456789' if custom else ''}
        for key, value in values.items():
            self.settings.set(key, value)

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True


def _response(status=200, content=None, total_tokens=50, text=''):
    resp = mock.Mock()
    resp.status_code = status
    resp.text = text
    resp.json.return_value = {'choices': [{'message': {'content': content}, 'finish_reason': 'stop'}],
                              'usage': {'total_tokens': total_tokens}}
    return resp


class RawCompletionTests(_AppTestCase):

    def test_the_text_comes_back_unparsed_and_the_prompt_is_not_logged(self):
        from services.ai_review_service import raw_completion
        self.configure()
        prompt = 'PROMPT-MARKER ' + 'x' * 50
        with mock.patch('services.ai_review_service.requests.post',
                        return_value=_response(content='{"definition": {}}')) as post, \
                self.assertLogs('services.ai_review_service', level='DEBUG') as logs:
            text, model = raw_completion(prompt, max_tokens=4000)
        self.assertEqual(text, '{"definition": {}}')
        self.assertEqual(model, 'custom-openai:test-model')
        self.assertEqual(post.call_args.kwargs['json']['max_tokens'], 4000)
        self.assertNotIn('PROMPT-MARKER', '\n'.join(logs.output))

    def test_failover_and_quota_cooldown(self):
        from services.ai_review_service import get_quota_cooldown_until, raw_completion
        self.configure(openrouter=True)
        quota = _response(status=429, text='{"error": "quota exceeded for key"}')
        with mock.patch('services.ai_review_service.requests.post',
                        side_effect=[quota, _response(content='ok')]) as post, \
                self.assertLogs('services.ai_review_service', level='DEBUG') as logs:
            result = raw_completion('p')
        self.assertEqual(tuple(result), ('ok', 'custom-openai:test-model'))
        self.assertEqual(result.attempts, 2)
        self.assertIn('openrouter.ai', post.call_args_list[0].args[0])
        self.assertIsNotNone(get_quota_cooldown_until('OPENROUTER'))
        self.assertNotIn('quota exceeded for key', '\n'.join(logs.output))   # quiet: status code only
        with mock.patch('services.ai_review_service.requests.post', return_value=_response(content='again')) as post:
            raw_completion('p')
        self.assertEqual(post.call_count, 1)                                    # OpenRouter is skipped now
        self.assertIn('llm.test.invalid', post.call_args.args[0])

    def test_no_usable_provider_sends_nothing(self):
        from services.ai_review_service import raw_completion
        self.configure(custom=False)
        with mock.patch('services.ai_review_service.requests.post') as post:
            self.assertEqual(tuple(raw_completion('p')), (None, None))
        post.assert_not_called()

    def test_the_budget_refuses_before_sending(self):
        from services.ai_review_service import raw_completion
        self.configure()
        self.settings.set('AI_REVIEW_DAILY_TOKEN_BUDGET', '10')
        with mock.patch('services.ai_review_service.requests.post') as post:
            result = raw_completion('a prompt that costs more than ten tokens with its output', max_tokens=500)
        post.assert_not_called()
        self.assertTrue(result.budget_refused)
        self.assertIsNone(result.text)

    def test_the_review_path_parses_exactly_as_before(self):
        from services.ai_review_service import _call_custom_openai_compatible, _call_openrouter
        verdict = json.dumps({'verdict': 'confirmed', 'reasoning': 'The code is reachable.'})
        with mock.patch('services.ai_review_service.requests.post',
                        return_value=_response(content=verdict, total_tokens=77)):
            result = _call_custom_openai_compatible('p', 'k', 'm', 'https://llm.test.invalid/v1')
        self.assertEqual(result.verdict, 'confirmed')
        self.assertEqual(result.metadata.get('total_tokens'), 77)
        resp = _response(content=verdict, total_tokens=12)
        resp.json.return_value['provider'] = 'Backend-X'
        with mock.patch('services.ai_review_service.requests.post', return_value=resp):
            result = _call_openrouter('p', 'k', 'm')
        self.assertEqual((result.verdict, result.routing_detail), ('confirmed', 'Backend-X'))
        with mock.patch('services.ai_review_service.requests.post', return_value=_response(status=500, text='boom')):
            self.assertEqual(tuple(_call_openrouter('p', 'k', 'm')), (None, None, None))


class StepStateTests(_AppTestCase):

    def test_k2_k3_k4_and_the_cooldown(self):
        self.configure(review='0')
        self.assertIsNone(builder.ai_step_state('sec_admin', self.settings))              # K3 b
        self.assertEqual(builder.ai_step_state('admin', self.settings)['reason_key'], 'review_off')
        self.configure(review='1', custom=False)
        state = builder.ai_step_state('admin', self.settings)
        self.assertEqual((state['available'], state['reason_key']), (False, 'no_provider'))   # K4 a
        self.configure(review='1', custom=True)
        self.assertTrue(builder.ai_step_state('admin', self.settings)['available'])        # K2 b
        until = datetime.now(timezone.utc) + timedelta(minutes=30)
        self.settings.set('AI_REVIEW_QUOTA_COOLDOWN_UNTIL__CUSTOM_OPENAI', until.isoformat())
        state = builder.ai_step_state('admin', self.settings)
        self.assertEqual(state['reason_key'], 'cooldown')
        self.assertEqual(state['until'][:16], until.replace(microsecond=0).isoformat()[:16])

    def test_the_page_shows_the_k4_band_or_the_button(self):
        self._login(self.admin)
        self.configure(review='1', custom=False)
        html = self.client.get('/config/parsers/builder').get_data(as_text=True)
        self.assertIn('data-ai-card', html)
        self.assertIn('no AI provider is configured', html)
        self.assertIn('custom OpenAI-compatible endpoint can be defined', html)
        self.assertNotIn('data-ai-propose', html)
        self.configure(review='1', custom=True)
        html = self.client.get('/config/parsers/builder').get_data(as_text=True)
        self.assertIn('data-ai-propose', html)
        self.assertIn('/config/parsers/builder/propose', html)
        self._login(self.sec)
        html = self.client.get('/config/parsers/builder').get_data(as_text=True)
        self.assertNotIn('data-ai-card', html)


class ProposeRouteTests(_AppTestCase):

    def post(self, user, data):
        self._login(user)
        return self.client.post('/config/parsers/builder/propose', data=data, content_type='multipart/form-data')

    def sample(self):
        return {'sample': (io.BytesIO(SAMPLE), 'trivy-like.json'), 'name': 'acmescan'}

    def test_sec_admin_cannot_run_the_ai_step(self):
        self.configure()
        resp = self.post(self.sec, self.sample())
        self.assertEqual(resp.status_code, 302)                                          # K3 b

    def test_refused_while_the_step_is_off(self):
        self.configure(review='0')
        resp = self.post(self.admin, self.sample())
        self.assertEqual(resp.status_code, 409)

    def test_inspect_shows_the_data_to_be_sent_to_an_admin_only(self):
        self.configure()
        self._login(self.admin)
        data = self.client.post('/config/parsers/builder/inspect', data={'sample': (io.BytesIO(SAMPLE), 't.json')},
                                content_type='multipart/form-data').get_json()
        self.assertIn('skeleton_html', data)
        self.assertIn('bytes will be sent', data['skeleton_html'])
        self.assertIn('&lt;url&gt;', data['skeleton_html'])                           # every value is its type
        self.assertNotIn('example.invalid', data['skeleton_html'])
        self._login(self.sec)
        data = self.client.post('/config/parsers/builder/inspect', data={'sample': (io.BytesIO(SAMPLE), 't.json')},
                                content_type='multipart/form-data').get_json()
        self.assertNotIn('skeleton_html', data)

    def test_a_proposal_is_audited_without_the_sample_and_escaped(self):
        from models.dashboard import AuditLog
        self.configure()
        reply = answer(TRIVY_DOC, notes='Looks like Trivy. <script>alert(1)</script>')
        reply_plain = answer(TRIVY_DOC, notes='Looks like Trivy. <b>bold</b> & "quoted"')
        for text in (reply, reply_plain):
            with mock.patch('services.ai_review_service.requests.post', return_value=_response(content=text)) as post:
                resp = self.post(self.admin, self.sample())
            self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
            sent = json.dumps(post.call_args.kwargs['json'])
            self.assertNotIn('An overflow in lib-a', sent[:sent.index('<<<DATA')])
            self.assertNotIn('example.invalid', sent)                                   # rule 4 in the real prompt
        data = resp.get_json()
        self.assertTrue(data['ok'])
        self.assertEqual(data['doc'], TRIVY_DOC)
        self.assertIn('Model note: Looks like Trivy. bold &amp; &#34;quoted&#34;', data['html'])
        self.assertNotIn('<b>', data['html'])
        rows = self.db.session.query(AuditLog).filter_by(action='parser_ai_proposal').all()
        self.assertEqual(len(rows), 2)
        detail = json.loads(rows[-1].detail)
        self.assertEqual(detail['outcome'], 'valid')
        self.assertEqual(detail['sample_bytes'], len(SAMPLE))
        self.assertEqual(len(detail['sample_sha256']), 64)
        self.assertEqual(detail['provider'], 'custom-openai')
        self.assertEqual(detail['attempt'], 1)
        self.assertIn('urls', detail['redaction_counts'])
        self.assertNotIn('Lib A overflow', rows[-1].detail)
        self.assertNotIn('<<<DATA', rows[-1].detail)
        first = json.loads(rows[0].detail)
        self.assertEqual(first['outcome'], 'no_definition')                              # the <script> note: code
        self.assertEqual(first['refused_code'], builder.MAX_REPAIR_ATTEMPTS)

    def _propose_token(self):
        self.configure()
        with mock.patch('services.ai_review_service.requests.post',
                        return_value=_response(content=answer(TRIVY_DOC, notes='ok'))):
            data = self.post(self.admin, self.sample()).get_json()
        self.assertTrue(data['origin_token'])
        return data['origin_token'], data['model']

    def _activate(self, user, **extra):
        self._login(user)
        form = {'name': 'acmescan', 'category': 'sca', 'definition': json.dumps(TRIVY_DOC)}
        form.update(extra)
        return self.client.post('/config/parsers/builder/activate', data=form, content_type='multipart/form-data')

    def _revision(self):
        from models.native import NativeParserDefinitionRevision
        self.db.session.expire_all()
        return self.db.session.query(NativeParserDefinitionRevision).one()

    def test_the_proposing_model_is_kept_on_the_revision(self):
        token, model = self._propose_token()
        resp = self._activate(self.admin, origin_token=token)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        row = self._revision()
        self.assertEqual(row.origin_model, model)
        self.assertEqual(row.definition.origin, 'ai')

    def test_an_edited_proposal_is_ai_edited(self):
        token, model = self._propose_token()
        edited = json.loads(json.dumps(TRIVY_DOC))
        edited['sections'][0]['fields']['title'] = 'PkgName'
        resp = self._activate(self.admin, origin_token=token, definition=json.dumps(edited))
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        row = self._revision()
        self.assertEqual((row.definition.origin, row.origin_model), ('ai_edited', model))

    def test_posted_origin_labels_are_ignored(self):
        # Review 086 P6: a sec_admin (who may not run the AI step) cannot label a revision as the model's.
        resp = self._activate(self.sec, origin='ai', origin_model='openrouter:made-up-model')
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        row = self._revision()
        self.assertEqual((row.definition.origin, row.origin_model), ('manual', None))

    def test_a_token_of_another_user_or_a_forged_one_is_manual(self):
        token, _ = self._propose_token()
        resp = self._activate(self.sec, origin_token=token, origin='ai', origin_model='x')
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertEqual((self._revision().definition.origin, self._revision().origin_model), ('manual', None))
        self.assertEqual(builder.origin_from_token(token + 'x', TRIVY_DOC, self.admin.id), ('manual', None))


if __name__ == '__main__':
    unittest.main()
