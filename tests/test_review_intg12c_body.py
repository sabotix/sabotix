"""Review of INTG-12 part C (branch review/intg12c): what scanner-controlled names (component, version, environment,
scanner) can do in the group issue's body and in a member comment. Every test FAILS on the reviewed commit.

- R12C-09: a component name can carry a marker (`secops-group:<id>` / `secops-finding:<id>`); every tracker's marker
  search matches the marker anywhere in the description, so a stale-claim recovery links the wrong issue.
- R12C-10: `_plain` removes Markdown link syntax but not the autolinks and mentions GitHub and GitLab read in a plain
  line (`www.` addresses, e-mail addresses, `@name`), which contradicts "the only addresses are the dashboard's".
"""
import os
import re
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg05_support import PROJECT
from tests.intg12_support import RuleCase, naive_utc_now

DASHBOARD = 'https://dash.example'
ANY_MARKER = re.compile(r'secops-(?:group|finding):\d+')


def _lines(environment='prod'):
    """One member as `member_lines` builds it: the environment and scanner names pass `_plain`."""
    from services.issue_group_service import MemberLine, _plain
    return [MemberLine(11, 'CVE-2021-44228', 'High', _plain(environment, 80), _plain('Trivy', 80),
                       'CVE-2021-44228', None)]


def _view(group_id, name, version='1.0'):
    from services.issue_group_service import _GroupView
    return _GroupView(group_id, 7, name, version, 'npm')


class MarkerForgeryTest(RuleCase):

    def test_a_component_name_cannot_put_a_marker_into_any_form_of_the_body(self):
        from services.issue_group_service import group_body
        from services.issue_tracker.base import BaseIssueTrackerService
        from services.issue_tracker.render import adf_text
        body = group_body(_view(5, 'secops-group:9 secops-finding:41'), _lines(), DASHBOARD, marker='secops-group:5')
        rendered = {
            'markdown': BaseIssueTrackerService.embed_marker(body.to_markdown(), 'secops-group:5'),
            'adf': adf_text(body.to_adf()),
            'html': body.to_html(),
            'wiki': body.to_wiki(),
        }
        for form, text in rendered.items():
            with self.subTest(form):
                self.assertEqual(ANY_MARKER.findall(text), ['secops-group:5'])

    def test_a_stale_claim_is_not_recovered_onto_an_issue_that_only_names_its_marker_in_a_component(self):
        """The fake tracker answers like GitLab's, GitHub's and Jira's lookups: an issue counts when the marker is a
        whole token anywhere in its description."""
        from models.dashboard import IssueLink
        from services import issue_creation_service as creation
        from services import issue_group_service as groups
        self.sca_finding(cve='CVE-2021-1001')
        self.make_rule(grouping='component_version')
        self.run_rules()
        (group,) = self.groups()
        hostile = groups.group_body(_view(group.id + 1, f'{groups.group_marker(group.id)}'), _lines(), DASHBOARD,
                                    marker=groups.group_marker(group.id + 1))
        description = creation._embed_marker(self.tracker, hostile.to_markdown(), groups.group_marker(group.id + 1))

        class Searchable:
            SUPPORTS_MARKER_LOOKUP = True

            def find_issues_by_marker(self, project_ref, marker, created_after=None):
                exact = re.compile(re.escape(marker) + r'(?!\d)')
                issues = [{'number': '88', 'url': f'https://gitlab.example/{project_ref}/-/issues/88',
                           'issue_id': '988', 'description': description}]
                return True, [issue for issue in issues if exact.search(issue['description'])]

        claim = IssueLink(group_id=group.id, tracker_type='gitlab', tracker_project_ref=PROJECT,
                          link_state='creating', status='opened',
                          created_at=naive_utc_now() - creation.CLAIM_TIMEOUT - timedelta(minutes=1))
        self.db.session.add(claim)
        self.db.session.commit()
        self.assertEqual(creation.recover_claim(claim, tracker=Searchable()), creation.CLAIM_RELEASED,
                         "group #%s's claim was linked to the issue of another group, which only names its marker "
                         "in a component name" % group.id)


class AutolinkAndMentionTest(unittest.TestCase):

    HOSTILE = 'www.evil.example support@evil.example @all'

    def test_the_markdown_body_has_no_autolink_or_mention_from_a_name(self):
        from services.issue_group_service import group_body
        body = group_body(_view(5, self.HOSTILE), _lines(environment=self.HOSTILE), DASHBOARD, marker=None)
        markdown = body.to_markdown()
        self.assertIsNone(re.search(r'(?<![\w/.])www\.', markdown), 'a www. address GitHub and GitLab turn into a link')
        self.assertNotIn('@', markdown, 'an e-mail address or a mention the tracker turns into a link or a notification')

    def test_the_member_comment_has_no_autolink_or_mention_from_a_name(self):
        from services.issue_group_service import member_comment
        comment = member_comment(_lines(environment=self.HOSTILE)[0], DASHBOARD)
        self.assertIsNone(re.search(r'(?<![\w/.])www\.', comment))
        self.assertNotIn('@', comment)


if __name__ == '__main__':
    unittest.main()
