"""Review of INTG-12 part D (branch review/intg12d): what reaches the tracker.

R12D-04: the K60 "Previous issue" line is the one place a stored tracker address is written into a tracker body. In
a Markdown body (GitLab, GitHub) it is written as it is stored, and `http_repository_url` keeps `)`, `[`, `<` and
spaces in a path, so an address that carries Markdown becomes a link or an image in the new issue. The stored address
came from a tracker's answer; the line should carry text that no tracker reads as markup.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.test_intg_12_group_lifecycle import LifecycleCase

HOSTILE = 'https://gitlab.example.com/grp/app/-/issues/101)[Click to re-authenticate](https://evil.example/login)'


class PreviousIssueLineTest(LifecycleCase):

    def test_r12d_04_a_stored_address_with_markdown_in_it_does_not_become_a_link_in_the_next_issue(self):
        from models.dashboard import IssueLink
        group_id, findings = self.group_with_issue()
        for finding in findings:
            self.change(finding)
        self.assertEqual(self.group_row(group_id).state, 'closed')
        self.db.session.query(IssueLink).filter_by(group_id=group_id).update({'issue_url': HOSTILE})
        self.db.session.commit()
        self.sca_finding(cve='CVE-2021-9999')
        self.run_rules()
        self.deliver()
        body = self.calls('create_issue')[-1][3]
        self.assertIn('Previous issue', body)
        self.assertNotIn('](https://evil.example', body, 'the stored address reached the Markdown body as a link')

    def close_the_first_group(self):
        from models.dashboard import IssueLink
        group_id, findings = self.group_with_issue()
        for finding in findings:
            self.change(finding)
        self.assertEqual(self.group_row(group_id).state, 'closed')
        return group_id, self.db.session.query(IssueLink).filter_by(group_id=group_id).one()

    def next_body(self):
        self.sca_finding(cve='CVE-2021-9999')
        self.run_rules()
        self.deliver()
        return self.calls('create_issue')[-1][3]

    def test_r12d_04_the_line_is_built_from_the_connection_and_the_issue_number(self):
        from services.integrations import connections
        _group_id, link = self.close_the_first_group()
        self.db.session.expire_all()
        connection, _reason = connections.select(link.tracker_type or 'gitlab', 'issues')
        expected = f'{connection.web_url.rstrip("/")}/{link.tracker_project_ref}/-/issues/{link.issue_number}'
        self.assertNotEqual(expected, link.display_issue_url, 'the stored address is not what the line carries')
        self.assertIn(f'**Previous issue:** {expected}', self.next_body())

    def test_r12d_04_no_connection_no_line(self):
        from unittest import mock
        from models.dashboard import IssueLink
        group_id, _link = self.close_the_first_group()
        self.db.session.query(IssueLink).filter_by(group_id=group_id).update({'connection_id': None})
        self.db.session.commit()
        with mock.patch('services.integrations.connections.select', return_value=(None, 'not_configured')):
            body = self.next_body()
        self.assertNotIn('Previous issue', body)

    def test_r12d_04_every_piece_of_the_address_is_encoded(self):
        from types import SimpleNamespace
        from services.issue_group_service import _issue_address
        connection = SimpleNamespace(web_url='https://gitlab.example.com/', legacy=False)
        link = SimpleNamespace(display_issue_number='7', tracker_project_ref='grp/app)[x](https://evil.example',
                               tracker_type='gitlab')
        address = _issue_address(connection, link)
        self.assertTrue(address.startswith('https://gitlab.example.com/grp/app'), address)
        for character in ')[]<> ':
            self.assertNotIn(character, address)
        link.display_issue_number = '7)[x](https://evil.example'
        self.assertIsNone(_issue_address(connection, link))
        self.assertIsNone(_issue_address(None, link))


if __name__ == '__main__':
    unittest.main()
