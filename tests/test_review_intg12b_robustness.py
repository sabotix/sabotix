"""Security review of INTG-12 part B (review/intg12b, commit cc50f7f): inputs the pages take from a person and do not
bound before they reach the database or the stored rule, and (not a security finding, met on the way) a number the
pages state wrongly about a rule that already acted.
"""
from tests.intg12b_review_support import JSON, ReviewCase


class InputBoundsTest(ReviewCase):

    def test_a_huge_page_number_on_a_rule_page_is_clamped_not_a_500(self):
        """`page` is read with `type=int` and multiplied into an OFFSET: past about 3.7e17 PostgreSQL refuses the
        number (DataError, a 500 and a statement with its parameters in the log) for anyone who may open the rule."""
        rule_id = self.make_rule()
        for which in ('all', 'opened', 'skipped'):
            for who in ('admin', 'developer'):
                with self.subTest(decisions=which, who=who):
                    try:
                        response = self.get(who, f'/issue-rules/{rule_id}?decisions={which}&page={10 ** 20}')
                    except Exception as exc:       # the test client re-raises what would be a 500
                        self.db.session.rollback()
                        self.fail(f'GET with a huge page number raised {type(exc).__name__}')
                    self.assertEqual(response.status_code, 200)

    def test_control_and_bidirectional_characters_in_a_rule_name_are_refused_at_the_field(self):
        """The name is printed on the finding page, in the audit text and in the Project window; a line break, an
        escape character or a right-to-left override lets its author shape what a reader sees (and a NUL character is an
        internal error with a log reference instead of a refusal)."""
        for label, name in (('line break', 'first\nsecond'), ('escape', '\x1b[31mred'),
                            ('right-to-left override', 'Low priority ‮tnemges'), ('NUL', 'a\x00b')):
            with self.subTest(character=label):
                response = self.post('admin', '/issue-rules/new', self.rule_form(rule_name=name))
                self.assertEqual(response.status_code, 400, 'a refusal drawn at the name field')
                self.assertIn('data-field-error="name"', response.get_data(as_text=True))
                self.assertEqual(self.rules(), [])


class OwnDecisionsTest(ReviewCase):

    def test_findings_a_live_rule_already_queued_are_not_held_back_again_by_its_own_daily_limit(self):
        """The preview and the rule page's "Checked again at the next run" read the criteria without the rule's own
        decisions, so what the run queued today is listed as "held: daily limit reached" and counted against the limit
        a second time. A rule that has done its day's work reads as one that is blocked."""
        self.make_finding('first', priority=900)
        self.make_finding('second', priority=100)
        rule_id = self.make_rule(mode='live', daily_cap=2)
        self.run_rules()
        self.assertEqual([outcome for _finding, outcome, _reason in self.decisions(rule_id)], ['staged', 'staged'])
        html = self.get('admin', '/issue-rules/preview', headers=JSON, query_string={
            'scope_type': 'project', 'scope_project': str(self.project_id), 'rule_id': str(rule_id),
            'daily_cap': '2'}).get_json()['html']
        self.assertNotIn('data-reason="daily_cap"', html)
        page = self.get('admin', f'/issue-rules/{rule_id}').get_data(as_text=True)
        self.assertNotIn('Daily limit reached', page)
