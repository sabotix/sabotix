"""Security review of INTG-12 part B (review/intg12b, commit cc50f7f): what the finding page's "Automatic issues" card
tells a person whose grants reach no Project.

Every signed-in person has baseline viewer access to every finding page (`get_project_access_level` gives 'viewer' when
there is no grant), so the card is drawn for someone the rule pages turn away: `rule_access` is None for them, a rule's
page is a 404 and the Project's section a 403. The card still prints the rule's name, where its issues go, how many
issues the rule opened today across everything it covers, and the name of the person who excluded the finding.
"""
from tests.intg12b_review_support import ReviewCase, card_of, naive_utc_now


class CardDisclosureTest(ReviewCase):

    def test_the_rules_pages_do_turn_this_person_away(self):
        """The premise: the outsider may open neither the Project's rule nor the product's, nor the section."""
        project_rule = self.make_rule(name='Project rule')
        product_rule = self.make_rule(name='Product rule', scope_type='portfolio', scope_id=self.portfolio_id)
        for rule_id in (project_rule, product_rule):
            self.assertEqual(self.get('outsider', f'/issue-rules/{rule_id}').status_code, 404)
        self.assertEqual(self.get('outsider', f'/issue-rules/project/{self.project_id}/section', headers={
            'Accept': 'application/json'}).status_code, 403)

    def test_a_person_without_grants_does_not_learn_a_rule_s_name_target_or_usage_from_the_finding_page(self):
        from models.native import NativeIssueRuleDecision
        other_project, other_finding = self.second_project()
        finding = self.make_finding('covered by a live rule')
        for label, scope in (('product', dict(scope_type='portfolio', scope_id=self.portfolio_id)), ('project', {})):
            with self.subTest(scope=label):
                self.db.session.query(NativeIssueRuleDecision).delete()
                from models.native import NativeIssueRule
                self.db.session.query(NativeIssueRule).delete()
                self.db.session.commit()
                name = f'Staff only {label} rule'
                rule_id = self.make_rule(name=name, mode='live', **scope)
                if label == 'product':
                    # What the product rule did in the other Project today is part of the number the card prints.
                    self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=other_finding,
                                                                outcome='staged', decided_at=naive_utc_now()))
                    self.db.session.commit()
                admin_card = card_of(self.finding_page('admin', finding))
                self.assertIn(name, admin_card, 'control: a person who may read the rule is told its name')
                card = card_of(self.finding_page('outsider', finding))
                self.assertNotIn(name, card, 'the rule name')
                self.assertNotIn('the issue goes to', card, 'where the issues go')
                self.assertNotIn('issues opened today by this rule', card, 'how much the rule did today')
                self.assertNotIn('grp/app', card, 'the tracker target of the Project')

    def test_a_person_without_grants_does_not_learn_who_excluded_a_finding(self):
        finding = self.make_finding('excluded by the owner')
        self.make_rule(name='Some rule', mode='live')
        self.assertEqual(self.post('owner', f'/issue-rules/finding/{finding}/exclude').status_code, 302)
        self.assertIn('Owner Person', card_of(self.finding_page('admin', finding)),
                      'control: the admin is told who turned automatic issues off')
        card = card_of(self.finding_page('outsider', finding))
        self.assertNotIn('Owner Person', card)
        self.assertNotIn('intg05-owner', card)

    def test_a_person_without_grants_does_not_learn_which_rule_opened_an_issue(self):
        from models.native import NativeIssueRuleDecision
        finding = self.make_finding('opened by a rule')
        rule_id = self.make_rule(name='Opener of issues', mode='live')
        link_id = self.link(finding, number='214')
        self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=finding, outcome='created',
                                                    issue_link_id=link_id, decided_at=naive_utc_now()))
        self.db.session.commit()
        self.assertIn('Opener of issues', card_of(self.finding_page('admin', finding)))
        self.assertNotIn('Opener of issues', card_of(self.finding_page('outsider', finding)))
