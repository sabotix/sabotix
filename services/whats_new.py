"""What's new (WN-01): user-facing changes per release, shown once after the version changes.

The entries are written for users, not copied from CHANGELOG.md (that one is for developers). A release that changes
something users see adds its entries at the top of ENTRIES, under its own version (WN-03).

Selection (organizer decisions, 2026-09-28):
- the current version is `get_app_version()`, the first released CHANGELOG heading; versions compare as
  `packaging.version.Version`, so 0.10.0 is newer than 0.9.0;
- a user sees entries with ``dismissed < version <= current``; a user who never dismissed counts as having dismissed
  BASELINE, so everyone sees every release since the window shipped; an entry for a version not released yet never
  shows;
- at most MAX_VERSIONS versions in the window; the rest are on the "All what's new" page.
"""
import logging
from dataclasses import dataclass
from typing import Optional

from flask_babel import lazy_gettext
from packaging.version import InvalidVersion, Version

MAX_VERSIONS = 3
# The release before the first one with entries. A user who never pressed "Don't show again" (NULL) is treated as
# having dismissed this one, so the first release that ships the window (0.7.3) still shows 0.7.2's entries.
BASELINE = '0.7.1'
#: The width of dashboard_user.whats_new_dismissed_version.
_DISMISSED_VERSION_MAX = 32

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Entry:
    version: str
    title: object                     # lazy msgid
    body: object                      # lazy msgid
    icon: str                         # a Lucide sprite name
    link_endpoint: Optional[str] = None
    roles: tuple = ()                 # empty: every role
    # A settings switch (as a Highlight's) that must be on for this install: while it is off the entry shows nowhere,
    # in the window or on the page. For a change that is only visible once an admin has turned the feature on.
    enabled_by: Optional[str] = None
    # A page of the user guide ('findings/finding-page', or with an anchor 'findings/finding-page#status'), as the
    # sources under userdocs/content/<lang>/ name it. Shows "Read more in the guide" in the reader's language
    # (DOCS-INFRA-03). tests/test_userdocs_routes_map.py checks that the page exists in both languages.
    doc: Optional[str] = None


ENTRIES = (
    # NOTIF-01, release 0.9.20.
    Entry('0.9.20', lazy_gettext('Choose which e-mails about your projects you get'),
          lazy_gettext('Your Profile now has an E-mail notifications section: all of them, only the kinds you tick '
                       '(scan results, late scans, SLA breaches, reports) or none, with a setting of its own for any '
                       'project. Everything stays on until you change it.'),
          icon='mail', link_endpoint='profile.index', doc='you/my-preferences#email-notifications'),
    # AI verdict in the findings lists, release 0.9.19.
    Entry('0.9.19', lazy_gettext('See what AI review said in the findings list'),
          lazy_gettext('A finding with an AI review now carries its result in the findings lists, with the same label '
                       'as on its own page.'),
          icon='sparkles'),
    # Links and logo in notifications, release 0.9.19.
    Entry('0.9.19', lazy_gettext('Notifications take you to the right page'),
          lazy_gettext('In scan e-mails the Project and every listed finding are links, and Slack and Teams messages '
                       'link to the Project or the finding. Every e-mail shows the logo of your installation.'),
          icon='circle-check'),
    # Settings save guard, release 0.9.18. These two roles save settings.
    Entry('0.9.18', lazy_gettext('Settings no longer lose unsaved changes'),
          lazy_gettext('A settings page now asks before it drops changes you have not saved. Pressing Enter in a field '
                       'saves the section; before, it could delete a value saved there.'),
          icon='circle-check', roles=('admin', 'sec_admin'), doc='administration/branding-and-language'),
    # INTEL-ON-01, release 0.9.17. Only these roles are asked the question.
    Entry('0.9.17', lazy_gettext('Turn on EPSS and KEV data with one answer'),
          lazy_gettext('An installation that has not decided yet now asks whether to download the EPSS scores, the CISA '
                       'KEV catalogue and security advisories. It lists what comes from where and how often. "Turn on '
                       'and download now" starts the download at once instead of the next night.'),
          icon='download', roles=('admin', 'sec_admin'), doc='threat-intel/sources-and-feed'),
    # UPG-01 KEV fix, release 0.9.16.
    Entry('0.9.16', lazy_gettext('The upgrade plan follows the live KEV list'),
          lazy_gettext('A package whose vulnerability is in the CISA KEV catalogue is now marked in the upgrade plan '
                       'and moves up in its order. Before, many of these packages carried no mark.'),
          icon='circle-check', doc='projects/components#upgrade-plan'),
    # OSS-01, release 0.9.16.
    Entry('0.9.16', lazy_gettext('A new logo'),
          lazy_gettext('The sidebar, the sign-in page and the error pages show the new logo. A logo that an '
                       'administrator uploaded stays.'),
          icon='sparkles'),
    # ONBOARD-01-F1, release 0.9.15. The wizard is refused to every other role.
    Entry('0.9.15', lazy_gettext('Add a public repository without a connection'),
          lazy_gettext('Add a Project step by step now takes the address of a public repository on github.com or '
                       'gitlab.com and reads it without a token, so a first scan needs no source code connection.'),
          icon='folder-open', link_endpoint='onboarding.index', enabled_by='MANUAL_SCAN_PUBLIC_CLONE_ENABLED',
          roles=('admin', 'sec_admin'), doc='projects/customer-onboarding'),
    # SEMGREP-CLOSE-RULES-01, release 0.9.14.
    Entry('0.9.14', lazy_gettext('Changing the Semgrep rules no longer closes findings'),
          lazy_gettext('A Run scan with Semgrep now closes a finding only when the scan had its rule. Findings of other '
                       'rules stay open, and the scan page says how many.'),
          icon='circle-check', link_endpoint='manual_scans.list_jobs', doc='scans/manual-scans#semgrep-rules'),
    # ONBOARD-01, release 0.9.13. The page is refused to every other role.
    Entry('0.9.13', lazy_gettext('A checklist for setting up the dashboard'),
          lazy_gettext('Administration › Setup checklist lists what the installation needs for its first findings, what '
                       'is recommended and what is optional. Each item shows its current state and links to the page '
                       'where you set it. Nothing on the list blocks anything.'),
          icon='list-checks', link_endpoint='setup.index', roles=('admin', 'sec_admin'), doc='start/first-setup'),
    # ONBOARD-01, release 0.9.13. Settings › AI review is an administrator's page.
    Entry('0.9.13', lazy_gettext('See what AI review sends'),
          lazy_gettext('Settings › AI review now opens with its current state and a "What is sent" card. The card names '
                       'the fields of a finding that leave the installation and which of them are masked first.'),
          icon='send', roles=('admin',), doc='administration/ai-review-settings'),
    # GITLEAKS-CLEAN-01, release 0.9.13.
    Entry('0.9.13', lazy_gettext('A Gitleaks scan that finds nothing now succeeds'),
          lazy_gettext('A Run scan with Gitleaks on a repository without secrets no longer ends as failed. It counts as '
                       'a clean scan and closes the secrets that earlier scans of the same stream had reported.'),
          icon='circle-check', link_endpoint='manual_scans.list_jobs', doc='scans/manual-scans'),
    # MS-PUBLIC-01, release 0.9.13. Off by default: shows only where an administrator turned the switch on.
    Entry('0.9.13', lazy_gettext('Scan a public repository without a token'),
          lazy_gettext('Run scan can clone a public repository on github.com or gitlab.com without a connection. Such a '
                       'scan carries the chip "Cloned without a token". A private repository still needs a connection.'),
          icon='git-branch', link_endpoint='manual_scans.list_jobs', enabled_by='MANUAL_SCAN_PUBLIC_CLONE_ENABLED',
          doc='scans/manual-scans'),
    # RUNNER-01, release 0.9.12. Admin only: Settings › Runners is refused to every other role. Scans keep starting as
    # Kubernetes Jobs until an administrator switches Scan dispatch to Scan runners.
    Entry('0.9.12', lazy_gettext('Scan runners can take your scans'),
          lazy_gettext('Administrators can now register scan runners under Settings › Runners. A scan runner is a '
                       'separate program that fetches queued scans, runs the scanners on its own machine and sends '
                       'the log and reports back. Nothing changes until you choose Scan runners under Settings › '
                       'Scans › Runner › Scan dispatch; until then every scan starts as a Kubernetes Job, as before.'),
          icon='cpu', link_endpoint='scan_runners.list_runners', roles=('admin',),
          doc='administration/scan-runners'),
    # RUNNER-01 F6/F10, release 0.9.12. Admin only: the scanner list is an administrator's setting.
    Entry('0.9.12', lazy_gettext('Switch DAST scanning on in Settings › Scans'),
          lazy_gettext('Settings › Scans now has a ZAP (DAST) box under Enabled scanners, so you can switch DAST '
                       'scanning on and off on the page. Saving the page no longer drops ZAP from the list.'),
          icon='globe', roles=('admin',), doc='scans/dast-scans#dast-before-you-start'),
    # RUNNER-01 finding 3, release 0.9.12. For everyone who opens a scan.
    Entry('0.9.12', lazy_gettext('A retried scan no longer shows a red error'),
          lazy_gettext('When a scan failed once and then succeeded, or is running its retry, the earlier error now '
                       'reads "Attempt 1 ended: ..." in a neutral band on the scan page and as a muted line in the '
                       'scan list. It is no longer shown as a red failure.'),
          icon='history', link_endpoint='manual_scans.list_jobs', doc='scans/manual-scans'),
    # Release 0.9.12. Trivy Image only; other registry errors keep their sentences.
    Entry('0.9.12', lazy_gettext('Trivy Image says when the image is not found'),
          lazy_gettext('If the registry does not have the image or its tag, the scan now says so and asks you to check '
                       'the image address in the scan definition. It ends at once instead of blaming the '
                       'vulnerability database or the registry login and trying a second time.'),
          icon='circle-alert', link_endpoint='manual_scans.list_jobs', doc='scans/manual-scans'),
    # MS-DIRECT-STUCK-01, release 0.9.12. The path production scans take today.
    Entry('0.9.12', lazy_gettext('A scan whose pod cannot start ends early'),
          lazy_gettext('When the pod of a scan cannot start, because its image cannot be pulled, a Secret or a volume '
                       'it needs is missing, or no node can take it, the scan now ends after a few minutes with a '
                       'sentence that says why, and frees its place in the queue. It no longer waits for the whole '
                       'time limit of the scan.'),
          icon='circle-alert', link_endpoint='manual_scans.list_jobs', doc='scans/manual-scans'),
    # RUNSCAN-01/02/03, release 0.9.11 (owner decision 2026-12-10: a run scan is a normal scan stream with a badge).
    Entry('0.9.11', lazy_gettext('Manual scans close what they no longer find'),
          lazy_gettext('A repository scan started with Run scan, through the API or on a schedule now works like a CI '
                       'upload: it matches the findings of earlier runs, reopens a closed finding it reports again and, '
                       'when it scanned the whole repository and finished successfully, closes the findings it no '
                       'longer reports. Its stream shows the scanner name with a Run scan badge.'),
          icon='refresh-cw', doc='scans/manual-scans#scan-behavior'),
    # RUNSCAN-07, release 0.9.11 (owner decision K5 a).
    Entry('0.9.11', lazy_gettext('Trivy skips test directories in repository scans'),
          lazy_gettext('A manual Trivy scan of a repository no longer reports dependencies found only in test '
                       'directories (tests, test and *.Tests). Findings it reported from them before close at the next '
                       'complete scan. A scan definition can name its own directories to skip instead.'),
          icon='flask-conical', doc='scans/scan-definitions#trivy-skip-dirs'),
    # ISSUE-ASSIGN-01, release 0.9.11. GitLab only: the other trackers are unchanged.
    Entry('0.9.11', lazy_gettext('GitLab issues are assigned to the project developer'),
          lazy_gettext("An issue the dashboard opens on GitLab for a project is now assigned to the project's Developer "
                       "from Access, the person the finding page shows, and gets one comment that mentions the "
                       "project's Owner and its other developers and maintainers."),
          icon='user-check', doc='integrations/gitlab#assignee-and-mentions'),
    # GEMINI4-01, release 0.9.10. For admin and sec_admin, who configure AI review providers and run Test Connection.
    Entry('0.9.10', lazy_gettext('AI review works with Gemini 4 models'),
          lazy_gettext('You can now use Gemini 4 models (gemini-4-*) in Settings › AI review under Google AI Studio '
                       'for triage or decision review, and verify them with Test Connection. The dashboard sets the '
                       'thinking level and output length these models need. Gemini 2.5 and Gemini 3 models work as '
                       'before.'),
          icon='bot', roles=('admin', 'sec_admin'), doc='administration/ai-review-settings'),
    Entry('0.9.9', lazy_gettext('Secret findings are never sent to an AI model'),
          lazy_gettext('Findings from secret scanners such as Gitleaks are no longer reviewed by AI: no source is fetched '
                       'and nothing about them reaches a model. The finding shows AI review as not applicable, with the '
                       'reason. AI review of every other finding masks more credential shapes before anything is sent.'),
          icon='bot', link_endpoint='dashboard.all_findings'),
    Entry('0.9.9', lazy_gettext('Credentials in scanner code snippets are masked'),
          lazy_gettext('Findings imported from now on store their description, mitigation and steps to reproduce with '
                       'passwords, tokens, keys, connection string secrets and webhook addresses masked, so reports, '
                       'issues and the finding page no longer show them. How a finding is matched across scans does '
                       'not change.'),
          icon='key-round', link_endpoint='dashboard.all_findings'),
    Entry('0.9.9', lazy_gettext('Finding search also matches the file path'),
          lazy_gettext('Searching findings by a scanned file name, such as swagger-ui-5.10.3.jar, finds its '
                       'Dependency-Check or SAST finding again, on the Findings page, the Project page and the API.'),
          icon='search', link_endpoint='dashboard.all_findings'),
    Entry('0.9.9', lazy_gettext('Lists keep your place after an action'),
          lazy_gettext('After you edit or delete a project, the project list keeps your search and Product filter. '
                       'Approving, rejecting or deleting a risk acceptance or a false positive takes you back to the '
                       'page you were on.'),
          icon='list-checks', link_endpoint='config.config_products'),
    Entry('0.9.9', lazy_gettext('Inventory Watch keeps a finding open while the new version is still affected'),
          lazy_gettext('When a component moves to another version that the same advisory still affects, its Inventory '
                       'Watch finding stays open and its history names the new version, instead of closing as if the '
                       'risk were gone.'),
          icon='package-open', link_endpoint='internal_advisories.index'),
    Entry('0.9.8', lazy_gettext('IBM Semeru runtimes appear on the Components page and in Inventory Watch'),
          lazy_gettext('An image built on IBM Semeru now lists its Java runtime as a component, so Inventory Watch can '
                       'match it against internal advisories. A scanner finding of the same Java installation, an '
                       'operating system package or a Grype binary finding, now counts as the same risk: Inventory '
                       'Watch no longer opens a second finding beside it, and closes its own once the scanner reports it.'),
          icon='package-open', link_endpoint='components.component_search'),
    Entry('0.9.8', lazy_gettext('Internal advisories show how many findings were opened and closed, and why'),
          lazy_gettext("An internal advisory's page now totals the findings Inventory Watch opened for it, how many are "
                       "open and how many are closed, and says why the closed ones closed: the version changed, the "
                       "scanner took over, the advisory changed, or a person decided. Each environment shows its closed "
                       "findings and when it last changed, the list has a Closed column, and administrators are told "
                       "about matches Inventory Watch has not opened while its switch is off."),
          icon='shield-alert', link_endpoint='internal_advisories.index'),
    Entry('0.9.8', lazy_gettext('Issue rules now open issues for Inventory Watch findings'),
          lazy_gettext('An issue rule can now match a finding that Inventory Watch opened from a component list, '
                       'which no scanner has reported yet. Findings derived by relocation still go to the scanner '
                       'finding they come from. When a scanner later confirms an Inventory Watch finding that '
                       'already has an open issue, no second issue is opened.'),
          icon='list-checks', link_endpoint='issue_rules.list_rules'),
    Entry('0.9.8', lazy_gettext('Issue rules show how many issues are fixed and how many are still open'),
          lazy_gettext("A live rule's page now totals the issues it opened, how many of those findings are fixed and how "
                       "many are still open. A decision row shows one status: the finding's state once it is closed."),
          icon='list-checks', link_endpoint='issue_rules.list_rules'),
    Entry('0.9.7', lazy_gettext('Dependency-Check findings name the library'),
          lazy_gettext('A Dependency-Check finding is now titled with the library and its version, such as '
                       '"nextjs 12.0.1 - CVE-2025-29927", instead of the name of the scanned file, which for a '
                       'build output was often a meaningless chunk name. Existing findings are retitled the same '
                       'way, and the file stays on the finding as its path.'),
          icon='package-open', link_endpoint='dashboard.all_findings'),
    Entry('0.9.6', lazy_gettext("See closed findings on the CVE page's environment card"),
          lazy_gettext("The 'In our environment' card on CVE and advisory pages now shows closed findings "
                       'alongside open ones, with a lifecycle state breakdown, the last closure date, and affected projects.'),
          icon='server'),
    Entry('0.9.6', lazy_gettext("See the finding and issue's current state on issue rule decisions"),
          lazy_gettext("The decisions list on an issue rule now shows each finding's current lifecycle state "
                       'and indicates when the linked issue is closed on the tracker.'),
          icon='list-checks', link_endpoint='issue_rules.list_rules'),
    Entry('0.9.6', lazy_gettext('Derived risk stays visible until evidence resolves it'),
          lazy_gettext('A scanner going quiet no longer closes a relocated finding by itself. Fresh component '
                       'inventories can restore risk that automation closed, and withdrawing Inventory Watch '
                       'rechecks dependent closures. The finding card flags unconfirmed package presence and '
                       'versions inferred only from a shared Maven group.'),
          icon='shield-check', link_endpoint='relocated_risk.index',
          doc='governance/relocated-risk#derived-findings-lifecycle'),
    Entry('0.9.6', lazy_gettext('Derived language findings show the right package class'),
          lazy_gettext('On a derived finding, language packages now show as packages. Inventory Watch findings '
                       'for operating-system packages keep their OS class, and your manual choices are preserved.'),
          icon='package-open', link_endpoint='relocated_risk.index'),
    Entry('0.9.6', lazy_gettext('See how fresh the database was when you scanned'),
          lazy_gettext('Scan readiness now shows when the last scan ran and how old its database was then. '
                       'A scan that used a fresh database stays clear of database-age warnings as time passes.'),
          icon='calendar-days', link_endpoint='manual_scans.run_scan_form', enabled_by='MANUAL_SCAN_ENABLED'),
    Entry('0.9.5', lazy_gettext('See why a derived finding exists'),
          lazy_gettext("The badge under a derived finding's title now names its kind. Select it to see who opened "
                       'the finding, its source findings and version evidence, and what can close it. Admins can '
                       'withdraw it from the same card. Titles no longer carry the English derivation suffix.'),
          icon='info', link_endpoint='relocated_risk.index', doc='governance/relocated-risk#derived-findings-lifecycle'),
    Entry('0.9.5', lazy_gettext('Withdraw the derived findings you choose'),
          lazy_gettext('You can now withdraw a derived finding from its own page, or select several rows on '
                       'Relocated risk. Filter by finding number to reach a specific row. Withdraw all shows its '
                       'count and makes clear that it covers every Project.'),
          icon='rotate-ccw', link_endpoint='relocated_risk.index', roles=('admin',)),
    Entry('0.9.5', lazy_gettext('Connection actions stay in view'),
          lazy_gettext('On Integrations, each connection now shows its status beside its name. Narrow cards stack '
                       'the connection details and actions, and Legacy settings keeps Clear visible on phones.'),
          icon='plug', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    Entry('0.9.5', lazy_gettext('Keep large findings lists in your PDF'),
          lazy_gettext('Environment PDFs can now include up to 20,000 findings. Above 2,500 rows, the list is '
                       'placed in Appendix D at the end of the report, with repeated headings and page numbers. '
                       'Word and comparison reports keep their 2,500-finding limit.'), icon='file-text'),
    Entry('0.9.5', lazy_gettext('Inventory Watch can find risks from CNA records'),
          lazy_gettext('With Inventory Watch enabled, approved package mappings can reveal CVEs that your package '
                       'scanner does not report. These findings use the installed version and CNA affected data. '
                       'They close when your current inventory no longer holds an affected version and reopen when '
                       'it returns. Scanner silence never closes them, and no fixed version is inferred.'),
          icon='eye', enabled_by='INVENTORY_MATCH_FINDINGS_ENABLED'),
    Entry('0.9.5', lazy_gettext('See the severity Inventory Watch would assign'),
          lazy_gettext('The Inventory Watch sample in Retroactive actions now shows the severity each finding would '
                       'receive. When no rating is available, it shows Medium with an unrated note. Previewing '
                       'still opens no findings.'),
          icon='eye', link_endpoint='config_retro.index', roles=('admin', 'sec_admin'),
          doc='administration/job-health-and-audit#previewing-an-action'),
    Entry('0.9.5', lazy_gettext('Start an issue rule from a CVE or CWE'),
          lazy_gettext('On a CVE or CWE page, choose Create issue rule to open a new rule with that identifier filled '
                       'in and All projects selected. The page also lists existing rules that name it, including '
                       'rules that are off. A new rule still starts in dry run.'),
          icon='list-checks', roles=('admin', 'sec_admin'), doc='integrations/issue-rules#write-a-rule'),
    # AUDIT-11, the release after 0.9.4 (the organizer sets the number at the cut). The audit log is read by admin and
    # sec_admin.
    Entry('0.9.5', lazy_gettext('Open what an audit log entry is about'),
          lazy_gettext('In the audit log, an entry\'s target and the findings, Projects, rules, CVEs, CWEs and issue '
                       'addresses named in its detail are now links: select one to open it, older entries included. '
                       'A new issue\'s entry also names the finding, its Project and environment, the rule that '
                       'opened it and the issue\'s address.'),
          icon='clipboard-list', link_endpoint='config.audit_log', roles=('admin', 'sec_admin')),
    # DAST-20-D, release 0.9.4. For the people who add logins (a Product's owner is a `po`, plus admin and sec_admin);
    # a Project maintainer only chooses one on the definition. Not hidden by a switch: a login does nothing until a
    # DAST scan definition names it, and the scan itself waits for the administrator's ZAP set-up as in 0.9.2.
    Entry('0.9.4', lazy_gettext('Scan a web application that needs a login'),
          lazy_gettext('A DAST scan can now sign in first, so it sees what a signed-in user sees instead of the login '
                       'page. On the Hosts tab of your Product\'s DAST routing page, add a scan login: a scan client '
                       'or a scan user from your identity provider, tied to one listed host. Choose it on the DAST '
                       'scan definition, add a check address if you like, and the scan page tells you whether the '
                       'scan was authenticated. The secret is never shown again, and an active scan with a login '
                       'changes data as that login\'s user.'),
          icon='key', roles=('admin', 'sec_admin', 'po'), doc='integrations/dast-routing#scan-logins'),
    # DAST-20-E, release 0.9.4. For the roles that save DAST scan definitions (Project maintainers and owners, plus
    # admin and sec_admin), as the 0.9.2 definition entry. The scan waits for the administrator's ZAP set-up.
    Entry('0.9.4', lazy_gettext('Scan an API from its OpenAPI document'),
          lazy_gettext('A DAST scan definition can now take its requests from an API\'s OpenAPI document instead of '
                       'following links: a document address on the target, or a file in the project\'s repository at '
                       'a branch or tag. Unless the definition allows operations that change data, which needs the '
                       'host\'s active-scan permission and a confirmation, only GET, HEAD and OPTIONS operations are '
                       'sent. A document that fails a check is refused before ZAP starts, and the scan page says why.'),
          icon='code-xml', roles=('admin', 'sec_admin', 'po', 'user'), doc='scans/dast-api-scans'),
    # PROFILE-02 follow-up, release 0.9.4. Every role: a person's own scorecard has always been theirs to open, and an
    # administrator sees another person's on that person's Profile page.
    Entry('0.9.4', lazy_gettext('Your security scorecard is now part of your Profile'),
          lazy_gettext('The security grade, the Critical, High and active counts, SLA breaches, compliance, the 12-week '
                       'trend and the table of your Projects moved from the Developer profile page to a Scorecard tab '
                       'on your Profile. The numbers are the same, and an old link to the Developer profile page opens '
                       'the Scorecard. An administrator finds another person\'s scorecard on that person\'s Profile.'),
          icon='list-checks', link_endpoint='profile.index', doc='you/my-preferences#scorecard'),
    # DAST-16, release 0.9.4. The Product page is every role's that may open it; the card shows only what the reader's
    # Projects hold and is not drawn for a Product with no DAST finding.
    Entry('0.9.4', lazy_gettext('See DAST by host on the Product page, and DAST in the weekly report'),
          lazy_gettext('A Product with DAST findings now shows a DAST by host card: for each host the last scan, the '
                       'open findings by severity, and how many a routing rule took or left unrouted, and beside it '
                       'the number of URLs the last uploads visited. You see the hosts of your own Projects. The '
                       'weekly manager report adds an Open Findings by Scanner Class table with a DAST row, and its '
                       'e-mail says how many DAST findings are open.'),
          icon='globe'),
    # DAST-18, release 0.9.4. The routing page is for everyone who may view it, so no role filter.
    Entry('0.9.4', lazy_gettext('DAST routing now routes Nessus and OpenVAS findings by host'),
          lazy_gettext('Nessus and OpenVAS report a host and a port, not a web address, so a rule with a path never '
                       'took their findings. A rule for a whole host (no path) now routes them: after the next '
                       'upload, the Unrouted tab lists their hosts as Whole host, and Create rule on that row '
                       'fills in the host-wide rule. Rules for web addresses work as before.'),
          icon='git-fork', doc='integrations/dast-routing#viewing-unrouted-findings'),
    # ISSUE-AUTOBIND-01 part C, release 0.9.4. For admin and sec_admin, who write the defaults (a Project's owner does
    # not). Not hidden by a switch: a default is an explicit act and wins over the repository's automatic target.
    Entry('0.9.4', lazy_gettext('Set a default issue target for a Product or for the whole installation'),
          lazy_gettext('A Product\'s Settings window (on its page) and Settings › Connected features › Automatic '
                       'issues now have a Default issue target card. A project with no target of its own sends its '
                       'issues to its Product\'s default, else to the installation default, else to the target its '
                       'repository gives. A target chosen on the project still wins, and the project\'s Issue '
                       'tracker section says where its target comes from. Issues already opened stay where they '
                       'were opened.'),
          icon='layers', link_endpoint='config.connected_features', roles=('admin', 'sec_admin'),
          doc='integrations/issue-rules'),
    # ISSUE-AUTOBIND-01 part D, release 0.9.4. For admin and sec_admin, who write the list; the project owners it
    # serves read about it in the user guide. Not hidden by a switch: an approval is an explicit act.
    Entry('0.9.4', lazy_gettext('Approve the issue targets project owners can choose'),
          lazy_gettext('Settings › Connected features › Automatic issues has an Approved targets card. A project '
                       'owner who is not an administrator now picks the project\'s issue target from a list: the '
                       'project\'s own repository, a target you approved, or the default. A target outside the list '
                       'is refused on the server. Projects already bound to a target off the list keep working and '
                       'are marked Not on the approved list; removing an approval changes no project.'),
          icon='shield-check', link_endpoint='config.connected_features', roles=('admin', 'sec_admin'),
          doc='integrations/issue-rules'),
    # ZAP-IMAGE-UI-01, release 0.9.3 (the immediate release after 0.9.2). Platform DAST is
    # turned on from Settings, Runner (the ZAP image, pinned by digest) and the enabled scanners list: two settings, not a
    # single switch, so the entry says so instead of `enabled_by`.
    Entry('0.9.3', lazy_gettext('Turn on platform DAST scans from the Runner settings'),
          lazy_gettext('The ZAP image for platform DAST scans is now set on Settings, Runner (ZAP image), pinned by '
                       'digest, instead of in the deployment. Platform DAST scans start once the ZAP image is set and '
                       'ZAP is listed under Enabled scanners; an empty ZAP image keeps them off.'),
          icon='globe', roles=('admin', 'sec_admin'), doc='scans/dast-scans#dast-before-you-start'),
    # ISSUE-AUTOBIND-01 part B, release 0.9.2. For admin and sec_admin, who turn the automatic-target switch on and may
    # open the page (a 404 for everyone else). Not hidden by a switch: the page is how a person decides to turn it on.
    Entry('0.9.2', lazy_gettext('See where every project\'s issues would go before you turn automatic targets on'),
          lazy_gettext('The new Issue targets page (Settings › Connected features › Automatic issues, or the link in '
                       'a project\'s Issue tracker section) lists every project with its Product, repository '
                       'address, the target its issues would go to, and why when there is none. Counts per source '
                       'sit at the top and the list filters by source and by problem. Check targets reads each '
                       'distinct target from its tracker once and says whether it exists and takes issues. The page '
                       'saves nothing.'),
          icon='list-checks', link_endpoint='issue_target_preview.page', roles=('admin', 'sec_admin'),
          doc='integrations/issue-rules'),
    # PROFILE-02 parts 2 and 3, release 0.9.2 (owner decisions 2026-10-25). Two entries because an Entry has one set of
    # roles: this one is every role's own Profile; the next is the administrators' view of someone else.
    # DAST-20 A, B and C, release 0.9.2. Hosts and definitions are usable now; a scan runs once an administrator has set
    # up ZAP for the installation (the image pin and MANUAL_SCAN_SCANNERS), which is not a single switch, so the entry
    # says so instead of `enabled_by`.
    Entry('0.9.2', lazy_gettext('Save the web address a DAST scan runs against'),
          lazy_gettext('On the Hosts tab of a Product\'s DAST routing page, its owners list the web hosts the platform '
                       'may scan. A Project maintainer then saves a DAST scan definition: one web address for one '
                       'Environment, passive by default; an active scan needs the host\'s permission and a '
                       'confirmation. Once an administrator has set up ZAP for this installation, the definition runs '
                       'from Run scan, on a schedule, or from CI by its name, so the pipeline holds no web address and '
                       'no login.'),
          icon='globe', roles=('admin', 'sec_admin', 'po', 'user'), doc='integrations/dast-routing#hosts'),
    Entry('0.9.2', lazy_gettext('Your Profile shows your work, not just your settings'),
          lazy_gettext('Your Profile now has tabs. Overview shows the open findings in your Projects and how many are '
                       'past their SLA, what you did in the last 30 and 90 days, a calendar of your actions over the '
                       'last 12 months and your last 20 actions, each linked to its finding, risk acceptance or scan. '
                       'Your language, hint and report e-mail settings are under Preferences, and your password and '
                       'two-step verification under Security.'),
          icon='user', link_endpoint='profile.index', doc='you/my-preferences#overview'),
    Entry('0.9.2', lazy_gettext('Open another person\'s profile'),
          lazy_gettext('Select a person\'s name on the User management page, or Profile on their developer '
                       'scorecard, to see their identity card and Overview: their open work, contributions, activity '
                       'calendar and recent actions. Their preferences, API tokens and security settings stay '
                       'private. Each time you open someone else\'s profile it is recorded in the audit log.'),
          icon='eye', link_endpoint='config.users', roles=('admin', 'sec_admin'),
          doc='you/my-preferences#admin-view'),
    # SELECTOR-STD-01 P4, release 0.9.1. The roles whose Project list is narrower than the installation's: a person
    # with grants (po, user). An administrator, a security administrator and a manager read every Project.
    Entry('0.9.1', lazy_gettext('The Findings Project filter lists only your Projects'),
          lazy_gettext('The Project filter on the Findings page used to offer every Project, although a Project you '
                       'hold no grant on listed nothing. It now offers the Projects you hold a grant on, the way '
                       'Triage and My queue offer theirs.'),
          icon='sliders', roles=('po', 'user')),
    # DAST-17, release 0.9.1. The finding page is every role's.
    Entry('0.9.1', lazy_gettext('Burp and Nuclei findings show whether the last scan reported them'),
          lazy_gettext('Burp, Nuclei and the other scanners whose uploads never close old findings leave a finding '
                       'open even after the scanner stops reporting it. The finding page now says when its stream '
                       'last imported and whether this finding was in that scan, so you can close it with evidence.'),
          icon='history', roles=('admin', 'sec_admin', 'po', 'user')),
    # DAST-12, release 0.9.1. The routing page is for everyone who may view it, so no role filter.
    Entry('0.9.1', lazy_gettext('DAST routing shows what happens with no rule, and what a rule would move'),
          lazy_gettext('The Rules tab of DAST routing now says that, with no enabled rule, every DAST finding stays '
                       'in the Project it is uploaded to. Each row of the Unrouted tab shows how many closed '
                       'findings sit under that path, so the move preview that follows a new rule holds no '
                       'surprise.'),
          icon='git-fork', doc='integrations/dast-routing#viewing-unrouted-findings'),
    # DAST-10, release 0.9.1. Every role that opens a finding page.
    Entry('0.9.1', lazy_gettext('The request and response behind a web-scan finding'),
          lazy_gettext('A finding from a Burp, Nuclei or GitLab DAST report now keeps the request and the response the '
                       'scanner recorded. Open the finding and expand "Request / Response" beside the attack and '
                       'evidence. Cookies, tokens, keys and passwords are masked before they are stored, and each '
                       'text is cut at 8,000 characters, headers first. Findings imported before this release show '
                       'it after their next scan.'),
          icon='file-text'),
    # DAST-07, release 0.9.1. Moving a whole scan is for whoever may manage both Projects (maintainer, owner, admin,
    # sec_admin), so the roles that hold those levels see it.
    Entry('0.9.1', lazy_gettext('Move a whole scan to another Project'),
          lazy_gettext('A scan uploaded to the wrong Project can now be moved without writing a rule. In the import '
                       'history of the Project, "Move" previews the scan\'s findings and moves all of them, with their '
                       'notes, decisions and issue links, to another Project of the same Product. You need maintainer '
                       'access on both Projects, and you can undo the move until either side is scanned again. The '
                       'next upload still lands in the old Project unless the pipeline\'s target changes.'),
          icon='git-merge', roles=('admin', 'sec_admin', 'po', 'user'), doc='integrations/dast-routing#moving-a-scan'),
    # DAST-06, release 0.9.1. For the roles whose people may hold the Project's maintainer or owner level, and the admins.
    Entry('0.9.1', lazy_gettext('Delete a scan uploaded to the wrong place'),
          lazy_gettext('On the project page, the Detailed Import History has a "Delete scan" link on each upload. It '
                       'opens a preview of the findings the scan first reported, how many are open, have an issue '
                       'link or are under a risk acceptance, and what the stream shows afterwards. It works for every '
                       'scanner, needs a maintainer or owner of the Project (or an admin), and is recorded in the '
                       'audit log.'),
          icon='trash-2', roles=('admin', 'sec_admin', 'po', 'user'),
          doc='projects/product-and-project-pages#delete-a-scan'),
    # PROFILE-01, release 0.9.0 (owner decision 2026-10-25). Every role: the page is every signed-in person's.
    Entry('0.9.0', lazy_gettext('Your Profile page'),
          lazy_gettext('The person icon at the bottom of the sidebar opens your Profile: your name, e-mail and role, '
                       'the Products, Projects and teams you have access to, a button to your account console for '
                       'your password and two-step verification, and your language, hint and report e-mail settings '
                       '(they moved here from My preferences).'),
          icon='user', link_endpoint='profile.index'),
    # TOK-SELF-01, release 0.9.0 (owner decision 2026-10-25). Two entries because an Entry has one switch: the admins'
    # entry is about the switch itself and shows while it is off; the po/user entry only once it is on.
    Entry('0.9.0', lazy_gettext('Self-service API tokens, behind a switch'),
          lazy_gettext('On the API tokens page an administrator can now let product owners and Project developers '
                       'create their own tokens (off by default). Such a token carries at most the read, import, gate '
                       'and scan scopes, expires after at most 365 days and stops working at once when its creator '
                       'loses that access. Every token can now have an expiry, and the page shows each token\'s expiry '
                       'and whether it was self-service.'),
          icon='key-round', roles=('admin', 'sec_admin'), doc='administration/api-tokens#self-service-tokens'),
    Entry('0.9.0', lazy_gettext('Create your own API tokens'),
          lazy_gettext('A product owner can now create API tokens for the Products they hold a grant on, and a '
                       'developer of a Project for that Project: under My API tokens on your profile page, or with '
                       '"Create token" in the CI integration wizard. A token expires after at most 365 days (you get '
                       'an e-mail 14 days and 1 day before), works only while you keep your access, and you can hold '
                       'up to 5 at a time.'),
          icon='key-round', roles=('po', 'user'), enabled_by='SELF_SERVICE_TOKENS_ENABLED',
          doc='administration/api-tokens#self-service-tokens'),
    # MS-RUN-DEV-01, release 0.8.29 (owner decision). For user and po: the roles whose people hold the Project's
    # developer level. Cancelling a scan, schedules and saved scan definitions stay with maintainers and owners.
    Entry('0.8.29', lazy_gettext('Developers can start a scan on their Project'),
          lazy_gettext('A developer of a Project can now start a manual scan on its Environments: the Scan menu\'s '
                       '"Run scan" opens a form that lists them, and "Run now" on a saved scan definition works too. '
                       'Cancelling or retrying a scan, scan schedules and saving scan definitions are still for the '
                       'Project\'s maintainers and owners.'),
          icon='zap', roles=('user', 'po'), doc='scans/manual-scans'),
    # ISSUE-AUTOBIND-01 part A, release 0.8.29 (owner decision 2026-10-24). For admin, sec_admin and po (who may bind a
    # Project's issue target). Not hidden by a switch: the entry is about the switch, which is off until an administrator
    # turns it on.
    Entry('0.8.29', lazy_gettext('Issues follow the repository: a project on a GitLab connection needs no binding'),
          lazy_gettext('A project whose environments name a repository on a host with a saved GitLab connection that '
                       'opens issues can now get that repository as its issue target, without anyone binding it. '
                       'Issue rules and the "Create issue" form use it. The project\'s Issue tracker section says '
                       'where new issues go and offers a Check that reads the project from GitLab without saving '
                       'anything; a target chosen on the project always wins, and issues already opened stay where '
                       'they are. Administrators turn it on with "Derive the issue target from the repository '
                       'address" (Integrations › Connected features › Automatic issues); until then the project page '
                       'only shows the target it would get.'),
          icon='git-branch', roles=('admin', 'sec_admin', 'po'), doc='integrations/issue-rules'),
    # ISSUE-EVENTS-01 part C, release 0.8.29. For admin, sec_admin and po, who write and read issue rules. Shown only
    # while the installation switch for issue rules is on.
    Entry('0.8.29', lazy_gettext('Issue rules act within about a minute of a scan import'),
          lazy_gettext('An issue rule used to look for matching findings every 20 minutes, and only for findings an '
                       'hour old. A scan import now tells the rules which project changed, and so does a finding '
                       'that comes back to open; the rules look at that project a minute later, so a matching '
                       'finding gets its issue within a couple of minutes of the scan instead of an hour or more. '
                       'The 20-minute check stays for rules with a minimum age in days and as a safety net, and '
                       'the daily limit of each rule still holds.'),
          icon='git-branch', roles=('admin', 'sec_admin', 'po'), enabled_by='ISSUE_RULES_ENABLED',
          doc='integrations/issue-rules'),
    # ISSUE-CLAIM-HOTFIX, release 0.8.28 (2026-10-25). For admin, sec_admin and Project owners, who create issues by
    # hand, in bulk or by rule: no issue could be created in this installation (the claim insert failed).
    Entry('0.8.28', lazy_gettext('Issues can be created again'),
          lazy_gettext('Creating an issue for a finding, by hand, in bulk or by an issue rule, failed in this '
                       'installation and said the issue was being created elsewhere. It works again; a creation that '
                       'fails now says so with a reference.'),
          icon='circle-check', roles=('admin', 'sec_admin', 'po')),
    # ISSUE-RULES-02, release 0.8.27 (owner decision 2026-10-24). For admin, sec_admin and po (the roles that write issue
    # rules; a Project's owner writes the Project's rules, the other two also the product and all-projects rules). No link: the
    # list page is for admin and sec_admin only. Hidden until the switch is on.
    Entry('0.8.27', lazy_gettext('Issue rules: a rule for all projects, EPSS in percent, and a CVE list'),
          lazy_gettext('Administrators and security administrators can now write a rule for all projects, a company '
                       'policy that covers every project with an issue tracker target, including projects added '
                       'later. A finding that already has an issue is skipped, so a project rule and a rule for all '
                       'projects never open two issues for it. "EPSS at least" is now a percentage from 0 to 100, '
                       'as EPSS is shown everywhere else; saved rules show their value in percent and select the '
                       'same findings as before. A new CVE box takes up to 100 CVE ids and matches the findings '
                       'about them.'),
          icon='list-checks', roles=('admin', 'sec_admin', 'po'), enabled_by='ISSUE_RULES_ENABLED',
          doc='integrations/issue-rules'),
    # GSEARCH-PKG-01, release 0.8.27 (owner decision 2026-10-18). For every role: the top search box now finds packages.
    Entry('0.8.27', lazy_gettext('The top search box finds packages'),
          lazy_gettext('Type a package name, such as "java" or "log4j", and the search box lists up to five matching '
                       'packages from the current package lists of your projects, with the number of environments '
                       'that hold each one; a row opens the Components search for that package. A search for "java" '
                       'or "jdk" also lists the Java runtimes, and the last row of every search opens the Components '
                       'search for what you typed.'),
          icon='search', link_endpoint='components.component_search', doc='start/home-pages'),
    # NAV-DEPUPD-01, release 0.8.27 (owner request 2026-10-24). For every role: the menu item is theirs. No link: the
    # switch is on Connected features, which not every role opens.
    Entry('0.8.27', lazy_gettext('Dependency updates leaves the menu while it is off'),
          lazy_gettext('The "Dependency updates" item in the menu now shows only while the Dependency updates switch '
                       'is on (Integrations › Connected features). While it is off, nothing is refreshed and the menu '
                       'does not list it; the page itself still opens by its address and says that tracking is off. '
                       'An administrator or a security administrator turns it on from that page.'),
          icon='git-merge'),
    # INTG-SCM-TAB-RETIRE-01 part D, release 0.8.27 (owner decision 2026-10-24). For admin, sec_admin and manager: the three
    # roles that opened the Settings tab. The switches keep their roles; clearing a legacy credential is admin only.
    Entry('0.8.27', lazy_gettext('The SCM Integration settings tab is gone'),
          lazy_gettext('The three switches that lived on it (Dependency updates, Inbound webhooks, Automatic issues) are '
                       'now under "Integration switches" on Integrations › Connected features, with the same rights as '
                       'before: administrators change all three, security administrators change the Dependency updates '
                       'switch, and managers read them. The old GitLab, GitHub, Jira and Azure DevOps settings that '
                       'still hold a value are listed under "Legacy settings" on Integrations › Connections, which only '
                       'administrators open. An administrator can clear one there; a security administrator can no '
                       'longer clear a legacy credential. These settings can no longer be typed in anywhere: convert '
                       'one to a connection instead. The old address of the tab takes you to the switches.'),
          icon='plug', link_endpoint='config.connected_features', roles=('admin', 'sec_admin', 'manager'),
          doc='integrations/overview'),
    # NOFIX-IMPORT-01, release 0.8.27. For admin and sec_admin, who own the awaiting-fix sweep and read its digest and
    # Job Health: an automatic acceptance of a new finding now comes with the next nightly check, not after the upload.
    Entry('0.8.27', lazy_gettext('New findings wait for the nightly awaiting-fix check'),
          lazy_gettext('A scan upload no longer starts awaiting-fix checks of its own. Its new findings join the queue '
                       'and the next nightly check takes them first, within the same limits: up to an hour, at most '
                       '200 new acceptances a night, and every acceptance in the night\'s digest. An automatic '
                       'acceptance of a new finding therefore comes the next morning, not minutes after the upload. '
                       'Reopens work as before.'),
          icon='bot', roles=('admin', 'sec_admin'), doc='governance/automatic-risk-rules#nightly-sweep-and-rechecks'),
    # AI-NONREPO-01, release 0.8.27 (owner decision 2026-10-24). For admin and sec_admin, who work the review queue.
    Entry('0.8.27', lazy_gettext('No more "Reviewed without source" cases for files that are not in the repository'),
          lazy_gettext('A secret found in a container image layer or in a package cache (a path such as '
                       '/root/.cache/uv/...) is not a file of the repository, and no person could supply it, yet AI '
                       'review asked the source host for it and opened a "Reviewed without source" case for every '
                       'such finding. It no longer asks and opens no case: the review runs on the scanner\'s '
                       'fragment and says the file is not in the repository. The cases already open for such paths '
                       'are closed in a one-time clean-up. Files of the repository are fetched as '
                       'before, and GitLab CI checkout paths (/builds/...) are now read as repository paths.'),
          icon='clipboard-list', link_endpoint='dashboard.review_queue', roles=('admin', 'sec_admin'),
          doc='findings/review-queue'),
    # AI-REVIEW-ADMIN-01, release 0.8.26 (owner decision 2026-10-24). For admin and sec_admin, whose decisions are the ones
    # that are now kept; everyone else's decisions are reviewed and reverted as before.
    Entry('0.8.26', lazy_gettext('An administrator\'s decision is kept when AI review flags it'),
          lazy_gettext('AI review used to keep only a Security Administrator\'s false positive and risk acceptance '
                       'decisions when it flagged them; an administrator\'s decision was reverted, including a risk '
                       'acceptance an administrator had just approved. Now the decision of an administrator or a '
                       'Security Administrator stays. The review still runs: it writes its note on the finding, opens '
                       'its review case and sends its mail, saying that the decision was retained. A decision made by '
                       'anyone else is reverted when the AI flags it, as before.'),
          icon='shield-check', roles=('admin', 'sec_admin'), doc='findings/ai-review'),
    # SCAN-DETAIL-01, release 0.8.26 (owner decision 2026-10-24). For every role: anyone who can open a scan page sees the
    # stage list; the runner log is for maintainers and above, and the entry says so.
    Entry('0.8.26', lazy_gettext('A scan page that shows what the scan is doing, as it happens'),
          lazy_gettext('The page of a manual scan no longer reloads itself. A list of stages (checkout, each scanner, '
                       'upload and import) shows which one is running, how long it has taken and, for a scanner, what it '
                       'delivered, and the status line above it follows along. If you can read the runner log, it is now '
                       'one stream for all stages that scrolls with the running one: pause it, show only one stage, search '
                       'it with the / key, copy it or download it. A scan that was cancelled or ran out of time shows '
                       'where it stopped and who stopped it.'),
          icon='activity', link_endpoint='manual_scans.list_jobs', doc='scans/following-scans#job-detail'),
    # NOFIX-BOUNDS-01, release 0.8.26 (owner decision 2026-10-24). For admin and sec_admin, who run the sweep from its
    # page, read Job Health and own the awaiting-fix settings (three of which are gone).
    Entry('0.8.26', lazy_gettext('The nightly awaiting-fix check now works by the clock'),
          lazy_gettext('No queue waits for weeks any more: the nightly awaiting-fix check takes its queues in turns for '
                       'up to an hour, makes at most 200 new acceptances a night and leaves the rest for the next '
                       'night. Reopens have no limit. A registry or advisory read that fails is tried again the next '
                       'night instead of weeks later, and 20 failed reads in a row end the night. Job Health shows you '
                       'how each night ended. The three "per sweep" limits are gone from the settings.'),
          icon='bot', roles=('admin', 'sec_admin'), doc='governance/automatic-risk-rules#nightly-sweep-and-rechecks'),
    # MS-SCOPE-01, release 0.8.26. For the roles that can start a manual scan (a maintainer grant on the project or
    # better): admin, sec_admin, po, user.
    Entry('0.8.26', lazy_gettext('A Semgrep or Gitleaks scan of a large repository is no longer refused'),
          lazy_gettext('Run scan used to read only the first 1,000 entries of a repository\'s file listing. In a large '
                       'repository the lock files were not among them, and the Scope check said the scope only held '
                       'container build definitions and refused a Semgrep scan with that sentence. The listing now '
                       'covers a repository of about 10,000 entries, and a listing that still has to stop early says '
                       'so instead of refusing. Semgrep and Gitleaks read source files, so a scope without dependency '
                       'manifests no longer refuses them; a scan that also selects a dependency scanner is refused '
                       'with a sentence that names it and says the others can run without it.'),
          icon='shield-check', link_endpoint='manual_scans.run_scan_form',
          roles=('admin', 'sec_admin', 'po', 'user'), doc='scans/manual-scans'),
    # CIGEN-UX-01, release 0.8.26 (owner decision 2026-10-24). For everyone who can open the CI wizard (every signed-in role).
    Entry('0.8.26', lazy_gettext('The CI wizard tells you, as you type, whether a Project or Environment already exists'),
          lazy_gettext('Step 3 of the CI wizard now shows Product, Project and Environment in one row. Under Project '
                       'and Environment a line says whether the name you typed exists already, will be created at the '
                       'first upload, or looks like a name that exists (Did you mean ...? with a Use it button), so a '
                       'typo no longer opens a second Project unnoticed. In the platform-scan mode a name that does '
                       'not exist is a warning, since the platform scans only an existing Project. The stream name '
                       'is called Stream name and stays under Advanced, closed unless a value differs from its default; '
                       'a line below it shows the stream.'),
          icon='list-checks', link_endpoint='integration.wizard', doc='scans/getting-scans-in#using-the-ci-wizard'),
    # MS-07C-SEL (owner decision 2026-10-24), release 0.8.26. For admin and sec_admin, who write the Package Registries
    # profiles, and the roles that start image scans (a maintainer grant or better: po, user); hidden until container
    # image scans are turned on, like the MS-07C entry.
    Entry('0.8.26', lazy_gettext('Choose the registry login of an image scan'),
          lazy_gettext('A private image registry can now have several logins, each open to every Project or only to the '
                       'Products and Projects chosen on its profile under Package Registries. Run scan shows a '
                       'Registry login choice under the image once Trivy Image is chosen: the logins of the image\'s '
                       'registry this Project may use, and No login. The only one is chosen for you; with several, you '
                       'pick one. A saved scan definition keeps its choice, and its run fails with a sentence when that '
                       'login is deleted, turned off or no longer open to the Project.'),
          icon='server', link_endpoint='manual_scans.run_scan_form', roles=('admin', 'sec_admin', 'po', 'user'),
          enabled_by='MANUAL_SCAN_IMAGE_SCAN_ENABLED', doc='scans/manual-scans#private-registry'),
    # NOFIX-REV-01-F18, release 0.8.26. For the roles that receive the announcements as project contacts (a developer
    # grant or better, the project manager and technical contact): admin, sec_admin, po, user. The change is in the
    # nightly job; what a person sees is the finding's note, the e-mail, the chat message and the daily digest.
    Entry('0.8.26', lazy_gettext('An awaiting-fix acceptance is revoked the night its CVE becomes known-exploited or urgent'),
          lazy_gettext('An awaiting-fix acceptance used to be checked again only when its own next check was due, which '
                       'could be a month away. Now the nightly job looks at every awaiting-fix acceptance in force: '
                       'when its CVE has entered the CISA known-exploited catalogue, or the finding has become urgent, '
                       'the acceptance is revoked that night and the finding reopens. The finding gets a note, the '
                       'project contacts get an e-mail and a chat message, and the daily digest lists it.'),
          icon='bot', roles=('admin', 'sec_admin', 'po', 'user'), doc='governance/automatic-risk-rules#no-fix'),
    # FP-DECISION-CARD-01, release 0.8.26. For the roles that can decide on a finding (developer access on the project
    # is a grant a 'user' or 'po' holds; admin and sec_admin always); the read-only manager sees the card without its
    # actions, so the entry is not for that role.
    Entry('0.8.26', lazy_gettext('One decision card for the false-positive checks on a finding'),
          lazy_gettext('When the package identity check, the CPE check or the AI review suggests that a finding is a '
                       'false positive, the finding page now shows one Decision card instead of a separate button for '
                       'each check. It lists what each check says, with its evidence under Details, prefills one '
                       'reason from them and offers two actions: Mark false positive and Valid — keep open. For a '
                       'Dependency-Check artifact you can apply the decision to every open finding of the package in '
                       'the test with the same CPE result; the card lists them before you confirm. A KEV or urgent '
                       'finding is never closed automatically; the card says so, and a person can still decide.'),
          icon='shield-check', roles=('admin', 'sec_admin', 'po', 'user'), doc='findings/finding-page#decision-card'),
    # METRICS-ALLTIME, release 0.8.26 (owner request 2026-10-24). For every role: Security posture and the Findings page are
    # open to all of them, each seeing the projects they may see.
    Entry('0.8.26', lazy_gettext('See every finding ever recorded, and list the closed ones'),
          lazy_gettext('Security posture has a new All time card: how many findings this installation has recorded since '
                       'the first one, how many are open now and how many were closed, split by why (false positive, '
                       'duplicate, out of scope, awaiting-fix acceptance, risk accepted, fixed or no longer reported). '
                       'Each finding is counted once, so the recorded total is the open count plus the closed lines, and '
                       'each number opens the Findings page with the same set. The Findings page has a new Show '
                       'switch, Open or All, closed included, and every closed finding shows its state.'),
          icon='history', link_endpoint='dashboard.metrics_posture', doc='analytics/metrics#all-time'),
    # AUD-01 part 6, release 0.8.26. For admin, sec_admin and po (the roles that can hold an owner grant; the grant decides
    # who may request one, as for the other scan report entries). Every sentence is in the form's panel or the pack's
    # manifest: sealed but not a qualified seal, names and roles only.
    Entry('0.8.26', lazy_gettext('Request an audit evidence pack: one zip of what an auditor asks for'),
          lazy_gettext('A new Evidence pack, on the project and product pages and under Scan reports, collects for the '
                       'products, projects and environments you choose and a period of up to 400 days: the PDF '
                       'reports issued in that period, scan coverage, SLA, risk acceptances, false positives and the '
                       'audit log as CSV files, a control mapping, and a manifest that lists every file with its '
                       'SHA-256. An administrator, a security administrator or the owner of every project in the '
                       'scope can request one. The manifest is electronically sealed with your organisation\'s '
                       'certificate when one is set; that is not a qualified electronic seal, and the zip itself is '
                       'not sealed, so the verification page checks it by its SHA-256. The pack names people by name '
                       'and role and holds no e-mail address, IP address or identity number.'),
          icon='archive', link_endpoint='reports.scan_reports', roles=('admin', 'sec_admin', 'po'),
          doc='notifications/using-reports-in-an-audit'),
    # RPT-02 retention defaults, release 0.8.26 (owner decision 2026-10-24). For admin and sec_admin: the two settings are
    # an administrator's, and a security administrator reads the page and the report list that says a file was removed.
    Entry('0.8.26', lazy_gettext('Report files are now kept for 90 days, and the latest 3 of each report always'),
          lazy_gettext('A scan report file is now removed 90 days after it was generated, unless it is one of the '
                       'latest 3 files of its report: of an environment, its comparisons, a project, a portfolio, a '
                       'report schedule or an evidence pack scope. The report itself stays with its number, '
                       'requester, counts and SHA-256 values. An administrator changes both numbers under '
                       'Integrations, Mail, Scan reports; 0 days keeps every file.'),
          icon='clock', roles=('admin', 'sec_admin'), doc='notifications/scan-reports#retention-and-file-lifecycle'),
    # NOFIX-REV-01-F8, release 0.8.26. For every role that opens a finding or the risk acceptance list; the monitoring
    # page's new tile and list are for admin and sec_admin and say the same. Visible once the switch has been turned on.
    Entry('0.8.26', lazy_gettext('An awaiting-fix acceptance now shows the evidence it rests on'),
          lazy_gettext('On the finding page and in the details of the risk acceptance list, an awaiting-fix acceptance '
                       'now shows the advisory ids, the matched version range, the registry that was asked, the date '
                       'it was last verified and the reason for its outcome. The list says Last verified instead of '
                       'Rechecked Daily. Acceptances that no check has ever verified say Not verified yet, and the '
                       'Awaiting-fix acceptances page counts them under Accepted without evidence. They stay in '
                       'force; nothing is revoked.'),
          icon='shield-check', enabled_by='NO_FIX_AUTO_RA_ENABLED', doc='governance/automatic-risk-rules#the-evidence'),
    # NOFIX-REV-01-F7 and F9, release 0.8.25. For every role: the "Awaiting fix" badge and line show on findings and
    # projects, and the page and settings are for admin and sec_admin. Visible only once the switch has been turned on.
    Entry('0.8.25', lazy_gettext('Automatic no-fix risk acceptance is now called awaiting-fix acceptance'),
          lazy_gettext('A dependency finding the dashboard accepts on its own now carries the badge Awaiting fix, and '
                       'its page, settings, e-mails and chat messages use the new name. The texts now say the rule '
                       'that decides: the risk is accepted while a fresh advisory covers the installed version and '
                       'names no patched version and the package registry has no newer release, for PyPI, npm, Maven '
                       'and NuGet packages. The acceptance ends, and the finding reopens, when a fix the advisory '
                       'names is published; a newer release alone does not reopen it. New acceptances are named '
                       'Awaiting-fix acceptance in the risk acceptance list. Settings and addresses are unchanged.'),
          icon='bot', enabled_by='NO_FIX_AUTO_RA_ENABLED', doc='governance/automatic-risk-rules#no-fix'),
    # NOFIX-REV-01-F4, release 0.8.25. For the roles that receive the announcements as project contacts (a developer
    # grant or better, the project manager and technical contact): admin, sec_admin, po, user. No link_endpoint: the
    # change is in the finding's timeline, the mail, the chat message and the daily digest.
    Entry('0.8.25', lazy_gettext('You are told when an awaiting-fix acceptance ends, whatever the reason'),
          lazy_gettext('An awaiting-fix acceptance (the automatic no-fix risk acceptance) used to announce only one '
                       'ending, a published fix. Now every ending is announced once: a published fix, another '
                       'acceptance that covers the finding, a finding that was closed, and a vulnerability that '
                       'became known-exploited or urgent. The finding gets a note, the project contacts get an '
                       'e-mail and a chat message, and the daily digest lists it. They all name the same fixed '
                       'version. A temporary problem with the threat-intelligence data no longer ends an '
                       'acceptance; it is checked again later.'),
          icon='bot', roles=('admin', 'sec_admin', 'po', 'user')),
    # NOFIX-REV-01-F2, release 0.8.25. For the roles that can open the Awaiting-fix acceptances page (admin, sec_admin). The page's
    # new tile and list are drawn from the same switch as the page itself, so no `enabled_by`.
    Entry('0.8.25', lazy_gettext('Findings the awaiting-fix check could not decide are no longer forgotten'),
          lazy_gettext('A finding the awaiting-fix check could not decide, for instance because the advisory '
                       'had not arrived yet, is now checked again later, with longer and longer waits, a few hundred a '
                       'night. The Awaiting-fix acceptances page has a new Awaiting a decision tile and a list with the '
                       'outcome and the last check of each. When a newer release exists and the finding is still '
                       'undecided at the longest wait, it is handed to the review queue as one case.'),
          icon='bot', link_endpoint='config.no_fix_auto_ra_dashboard', roles=('admin', 'sec_admin')),
    # AUD-01 parts 1-3, release 0.8.25. For the roles that can hold an owner grant on a project, as the other scan report
    # entries (K1: the grant decides, not the role). Every sentence is in the report's own section 1.2 or 1.3 or on the
    # form's panel; the text promises no certification and no compliance.
    Entry('0.8.25', lazy_gettext('Scan reports now say what they cover and what they prove'),
          lazy_gettext('Every PDF and Word scan report has two new sections under Document control: 1.2 Scope and '
                       'methodology, with the environments, scanners, versions and dates, what was not scanned and '
                       'how a finding changes state, and 1.3 How this report supports an audit. The compliance '
                       'appendix, when you include it, now also lists SOC 2 CC7.1, NIST RA-5 and SI-2 and KVKK '
                       'article 12 among the controls the report can be used as evidence for. The report forms '
                       'have a What you get panel, and the '
                       'new guide page Using reports in an audit says what the report shows and what an auditor '
                       'still has to check.'),
          icon='shield-check', link_endpoint='reports.scan_reports', roles=('admin', 'sec_admin', 'po', 'user'),
          doc='notifications/using-reports-in-an-audit'),
    # NAV-01 parts 2 to 4, release 0.8.25. For every role (each sees the sections its role opens). The text names only
    # moves that are true now: the manager's read-only settings pages (K6), Data sources in the footer (K4) and, for
    # admin and sec_admin, Licence (K5).
    Entry('0.8.25', lazy_gettext('The sidebar is reorganised'),
          lazy_gettext('The sidebar now has up to nine sections: Work, Inventory, Scans, Operations, Analytics, Governance, '
                       'Settings, Integrations and Administration. Your queues and Findings are under Work. Scan '
                       'coverage, CI upload health and Job health are under Operations. SLA overrides, '
                       'Prioritization and the automatic risk rules are under Governance. The settings pages are '
                       'under Settings, Integrations and Administration; a manager sees the ones it can open there, '
                       'each marked Read only, instead of a separate read-only group. Data sources is now a button '
                       'in the footer beside What\'s new, and administrators and security administrators find '
                       'Licence under Administration. Every page is still there; Priority findings is now the '
                       'Findings page, which sorts by priority.'),
          icon='compass', doc='start/sign-in-and-first-look'),
    # INV-06, release 0.8.25. For every role that can open the Components pages (the rows follow the project grants, as
    # before). The last sentence concerns admin and sec_admin, who write internal advisories; it says so.
    Entry('0.8.25', lazy_gettext('Components now list operating-system packages and Java runtimes'),
          lazy_gettext('The Components pages used to list only language packages. They now also list the operating-'
                       'system packages of a scanned image, with the distribution as their ecosystem (for example '
                       'amazon:2023), and the Java runtimes installed in it (ecosystem jdk), such as Corretto 21. '
                       'The overview has a Runtimes tile with one link for each vendor and version, the search and '
                       'the project page can filter by these ecosystems, and the SBOM file lists them as components '
                       'with their own Package URLs. Administrators and security administrators can write an '
                       'internal advisory for them, for example for a Corretto version.'),
          icon='package-open', link_endpoint='components.component_search', doc='projects/components#overview'),
    # SCANCFG-03, release 0.8.25. For the roles that can hold a maintainer or owner grant on a project, or run scans as
    # staff (admin, sec_admin, po, user); a read-only role sees the last and next run but no button. No link_endpoint:
    # the definitions page needs a project.
    Entry('0.8.25', lazy_gettext('Run, schedule and save scan definitions from where you are'),
          lazy_gettext('Each scan definition now has Run now, which opens Run scan with the definition already chosen '
                       'so only the environment and the branch are left, and Schedule. The list shows when each one '
                       'last ran and when its schedule runs it next, and its edit page lists its runs and schedules. '
                       'A scan run without a definition can be kept: tick Save as a definition, and Run on a '
                       'schedule if you want, before you run it, or use Save as definition and Schedule this on the '
                       'scan page afterwards. Every schedule now runs a scan definition; the existing ones were '
                       'given one where their settings allowed it.'),
          icon='sliders-horizontal', roles=('admin', 'sec_admin', 'po', 'user'),
          doc='scans/scan-definitions#run-and-schedule'),
    # COV-UX-01, release 0.8.25. For the roles that can open Scan coverage (admin, sec_admin). The statuses and the
    # numbers on the Operations and Posture pages are unchanged; only the explanation is new.
    Entry('0.8.25', lazy_gettext('Scan coverage says why a cell is Partial, Missing or Stale'),
          lazy_gettext('On the Scan coverage page, select a Partial, Missing, Unverified, Failed or Stale badge to see '
                       'the reason in a sentence and, for a project with several environments, each environment '
                       'with its state, its scanners and the date of its last successful scan. A legend under the '
                       'table explains every status. Nothing about how coverage is judged has changed.'),
          icon='shield-check', link_endpoint='config.scan_coverage', roles=('admin', 'sec_admin'),
          doc='projects/scan-coverage#why-a-cell-reads-as-it-does'),
    # INV-07, release 0.8.25. For every role that can open the Components pages (what a reader sees follows the
    # project grants, as before). No link_endpoint: the project page needs a project.
    Entry('0.8.25', lazy_gettext('Components: most open findings first, and no list from a stream that stopped uploading'),
          lazy_gettext('The Components pages now put the packages with the most open findings first, on a project '
                       'and in the search. A scan stream that has not uploaded for more than 30 days no longer '
                       'adds its packages to the Components pages, the search, the overview, the SBOM files or '
                       'the SBOM menu, so a package that is gone does not stay listed. The project page says which '
                       'streams it left out, and the coverage gaps page lists an environment that only has such a '
                       'list.'),
          icon='package-open', doc='projects/components#stale'),
    # INV-05, release 0.8.25. The same roles as the INV-02 entry (the download needs a developer grant on the project,
    # which the text says). No link_endpoint: the page needs a project.
    Entry('0.8.25', lazy_gettext('Download an SBOM for one scan stream'),
          lazy_gettext('When an Environment has several scan streams, such as one for each service or scanner, the '
                       'SBOM menu on a project\'s Components page now also lists each stream, after the '
                       'whole Environment. A stream\'s file holds only the packages that stream listed, and '
                       'with VEX only its own findings and decisions. It needs Developer access (or higher) on '
                       'the project.'),
          icon='download', roles=('admin', 'sec_admin', 'po', 'user'), doc='projects/components#sbom'),
    # UPG-01-UX, release 0.8.25. For every role that can open a project: the Upgrade plan page. Nothing changes in the
    # plan's numbers or its CSV. No link_endpoint: the page needs a project.
    Entry('0.8.25', lazy_gettext('Upgrade plan shows one row for each package'),
          lazy_gettext('A package installed in several versions is now one row on the Upgrade plan page: its versions '
                       'are chips with their environments, the target shows once, and Closes is one line with the '
                       'severities that have findings. A major version upgrade is marked, and a band at the top sums '
                       'up the plan. The numbers and the CSV are the same as before.'),
          icon='package-open', doc='projects/components#upgrade-plan'),
    # INV-04, release 0.8.25. For every role: the page lists only the projects the reader holds a grant on (admin,
    # sec_admin and manager see all), so a user with no grant sees an empty overview, which the text does not promise
    # otherwise.
    Entry('0.8.25', lazy_gettext('Components opens with an overview of your packages'),
          lazy_gettext('The Components page in the sidebar no longer starts empty. It shows how many packages your '
                       'projects use, which environments have a package list, which packages have open findings and '
                       'how they split by ecosystem. Below that, every package is one row with its versions, the '
                       'projects and environments that use it, its open findings and its licence. The packages with '
                       'the most open findings come first. Filter by ecosystem, Product or Project, and select a '
                       'package to see where each version is installed.'),
          icon='package-open', link_endpoint='components.component_search', doc='projects/components#overview'),
    # UI-SCAN-MENU, release 0.8.24. For every role: the Scan menu shows on every project page, its items follow the
    # same rights as the buttons they replace. No link_endpoint: the page needs a project.
    Entry('0.8.24', lazy_gettext('All scan actions in one Scan menu'),
          lazy_gettext('On a project page, Run scan, Schedule scan and Scan definitions now sit in one Scan menu, '
                       'like the Report menu. Upload health moved there from the More menu, because it is about '
                       'the scans this project receives.'),
          icon='zap', doc='projects/product-and-project-pages#project-page'),
    # INV-01 follow-up, release 0.8.24. For every role: the Components page follows the viewer's own access to the
    # project. No link_endpoint: the page needs a project.
    Entry('0.8.24', lazy_gettext('Components list each package version once'),
          lazy_gettext('A package version that several scanners report is now one row on the Components page, with '
                       'every scanner that reported it, and its open findings are counted once. The package search and '
                       'its CSV do the same.'),
          icon='package-open', doc='projects/components'),
    # ONB-01 part 1 and 2, release 0.8.23. For admin and sec_admin: the wizard answers 403 to every other role, a
    # Project owner included, and the token step is theirs alone.
    Entry('0.8.23', lazy_gettext('Set up a new customer in one guided flow'),
          lazy_gettext('Admins and security admins now find Onboard a customer on Project management. It takes you '
                       'from a Product to a Project with its repository address, three starter scan definitions '
                       '(Gitleaks, Trivy and Semgrep), a scan token for that Project and a GitLab CI snippet that '
                       'starts the scans. The token is shown once and covers only that Project. If you stop halfway, '
                       'the page lists what is still missing, so you can carry on later.'),
          icon='clipboard-check', link_endpoint='onboarding.index', roles=('admin', 'sec_admin'),
          doc='projects/customer-onboarding'),
    # ONB-01 parts 4 and 5, release 0.8.23. For everyone who can open the CI wizard (every signed-in role). The
    # first two changes are a security fix: said plainly, with the step the reader has to take.
    Entry('0.8.23', lazy_gettext('CI wizard pipelines keep secrets out and stay green'),
          lazy_gettext('Security fix: the Gitleaks job in a wizard pipeline now redacts secret values, so they are no '
                       'longer in the report the job keeps or in the upload. Gitleaks and Trufflehog also get the '
                       'full history, so a shallow clone can no longer close a secret that lives in an older commit. '
                       'Generate the pipeline again to get both. Scan and upload jobs no longer block your pipeline '
                       'by default, and a switch turns that off. The token the wizard creates now belongs to the '
                       'Project when it exists. You can also set runner tags, see what each scanner needs, add '
                       'another scanner to the same pipeline and open CI upload health from the last step.'),
          icon='shield-check', link_endpoint='integration.wizard', doc='scans/getting-scans-in#generated-pipelines'),
    # ONB-01 K11, release 0.8.23. For everyone who can open the CI wizard (every signed-in role); the token button is
    # for admin and sec_admin only, and the text says so.
    Entry('0.8.23', lazy_gettext('Start your saved scans from your GitLab pipeline'),
          lazy_gettext('The CI wizard has a new mode, Start a saved scan definition on the platform. Instead of running '
                       'a scanner in your pipeline, the job asks the platform to run the Project\'s saved scan '
                       'definitions, so there is nothing to upload. It needs the Project and its definitions to exist '
                       'already, and it works with GitLab for now. Administrators and security administrators can '
                       'create a scan token for the Project on the last step; it is shown once.'),
          icon='server', link_endpoint='integration.wizard', doc='projects/customer-onboarding#platform-mode'),
    # UPG-01, release 0.8.23. For every role: the page follows the viewer's own access to the project (viewer or
    # higher; a project the person cannot see is a 404). No link_endpoint: the page needs a project.
    Entry('0.8.23', lazy_gettext('See which version to upgrade each package to'),
          lazy_gettext('Each project page has an Upgrade plan button. For every package it names the one version that '
                       'closes the most findings: the highest fix among its open findings, with how many findings '
                       'that closes by severity. You can download the plan as a CSV. The version comes from the '
                       'advisory feed and from the fix the scanner reported; where those cannot be put in order, or '
                       'name no fix, the page says so instead of guessing a version.'),
          icon='trending-up'),
    # LIC-01 parts 1 and 2, release 0.8.23. For every role: the project page, the list and the badge follow the
    # viewer's own access; only admin and sec_admin write the list. The verdict is a view, so the text says it
    # changes nothing.
    Entry('0.8.23', lazy_gettext('Open source licences get an allow, review or deny verdict'),
          lazy_gettext('Admins and security admins can now keep a list of open source licences marked allow, review '
                       'or deny, under Open-source licences in the Governance menu. Everyone with project access '
                       'sees the verdicts: a Licences page on each project, a list of the packages under a deny or '
                       'review licence across your projects (with a CSV), and a badge on licence findings. A verdict '
                       'is only a label. It changes no status, severity or SLA, and a licence that is not on the '
                       'list is shown as not listed, never as allowed.'),
          icon='gavel', link_endpoint='oss_licence_policy.packages'),
    # CIH-01 part 1, release 0.8.23. For admin, sec_admin and manager (they read every project) and for whoever
    # owns a project: the rows are the viewer's granted projects, so a person without a grant sees an empty page.
    Entry('0.8.23', lazy_gettext('Find the CI upload that stopped'),
          lazy_gettext('CI upload health lists each project and scanner with the last upload we accepted, how long '
                       'ago that was, and the uploads we refused in the last 7 and 30 days. A project whose Gitleaks '
                       'or Trivy upload stopped, or is refused every night, shows as failed or stale at the top, so '
                       'you see a broken CI template before the findings go quiet. Admins, security admins and '
                       'managers see every project; project owners see their own.'),
          icon='activity', link_endpoint='ci_upload_health.uploads',
          roles=('admin', 'sec_admin', 'manager', 'po', 'user')),
    # SCANCFG-01 (saved scan definitions), release 0.8.23. For admin and sec_admin and the roles that can hold a
    # maintainer or owner grant on a project (they write the definitions; the same rule as running and scheduling a
    # scan). Gitleaks needs the next runner image, so the text does not say it is live.
    Entry('0.8.23', lazy_gettext('Save how a project is scanned'),
          lazy_gettext('A project can keep named scan definitions: the scanner, the folders, files and rules it leaves '
                       'out, the severities it reports and a few extra scanner flags from a fixed list. Manual scans, '
                       'scheduled scans and scans a pipeline starts can all run from the same definition. The scan '
                       'page and the scan report then say which definition was used and what the scan left out, and '
                       'the coverage matrix marks a scan that left something out. Gitleaks becomes available as a '
                       'manual scanner once the next runner image is installed.'),
          icon='sliders-horizontal', roles=('admin', 'sec_admin', 'po', 'user')),
    # SCANCFG-02 (product scan templates), release 0.8.23. Same roles as the entry above: the ones that write
    # definitions. A Product's maintainers and owners write a template; a Project's maintainers override or turn it off.
    Entry('0.8.23', lazy_gettext('Write a scan definition once for a whole product'),
          lazy_gettext('A product can keep scan templates, written once and inherited by every project of the '
                       'product: a project runs, schedules and triggers from a pipeline the template by its name, '
                       'with nothing to copy. A project can override a template with its own definition of the same '
                       'name, or turn it off for itself. A change to a template applies to each project\'s next '
                       'scan; a scan that is already queued or running keeps the version it started with. The scan '
                       'page, the scan report and the coverage matrix say when a scan ran from a product template, '
                       'and the scan definitions API lists each definition with its source.'),
          icon='sliders-horizontal', roles=('admin', 'sec_admin', 'po', 'user')),
    # INV-01 (component inventory), release 0.8.23. For every role: the project page and the search follow the
    # viewer's own access (the search lists only projects the person holds a grant on, all of them for admin,
    # sec_admin and manager).
    Entry('0.8.23', lazy_gettext('See which packages are installed, and where'),
          lazy_gettext('Each project page has a Components button that lists the packages its scans report, with '
                       'version, Environment and the open findings on them. Under Findings, Components searches the '
                       'projects you can access for a package, with an optional version range, so you can answer '
                       '"where do we run log4j below 2.17?" in one step, and download the answer as a CSV. A list of '
                       'Environments with no inventory shows where the answer cannot be read, because a package is '
                       'never reported as missing from an Environment that has no list.'),
          icon='boxes', link_endpoint='components.component_search'),
    # INV-02, release 0.8.23. For the roles that can hold a developer grant, and staff: the download needs a
    # developer grant on the project (the viewer baseline is refused).
    Entry('0.8.23', lazy_gettext('Download an Environment\'s SBOM and VEX'),
          lazy_gettext('On a project\'s Components page, the SBOM menu downloads an Environment\'s package list as a '
                       'CycloneDX 1.6 file, with or without VEX, the decisions you made about its vulnerabilities '
                       '(false positive, risk accepted, resolved). It needs Developer access (or higher) on the '
                       'project, or an admin or sec_admin account. Every download is recorded in the audit log.'),
          icon='download', roles=('admin', 'sec_admin', 'po', 'user')),
    # INV-03, release 0.8.23. For admin and sec_admin, who write internal advisories (others read a published one
    # that concerns their projects).
    Entry('0.8.23', lazy_gettext('Write your own security advisories'),
          lazy_gettext('Governance has a new Internal advisories page. Describe a vulnerable package and its affected '
                       'version ranges, preview which Environments and components would match, then publish it, or '
                       'withdraw it later with a reason. Findings open from a published advisory only while '
                       'Inventory Watch is switched on; with it off, only the advisory itself is saved.'),
          icon='shield-alert', link_endpoint='internal_advisories.index', roles=('admin', 'sec_admin')),
    # FREV-01 part 1 (K1), release 0.8.23. For every role: Gitleaks findings are on the findings list for all.
    Entry('0.8.23', lazy_gettext('Gitleaks findings are rated by rule and show the line to check'),
          lazy_gettext('A Gitleaks finding from the generic API key rule is now Medium and every other rule is High, '
                       'where every one used to be Critical. The finding shows the redacted line it matched, the '
                       'rule and the commit, so you can judge it without opening the repository. Reimporting the '
                       'same report updates the severity of findings you already have.'),
          icon='key-round'),
    # REG-CA-01 parts 1 and 2, release 0.8.23. For admin and sec_admin, who write the Package registries profiles.
    # The build sandbox and image scans use the CA with the next runner image, so the text does not say it is live.
    Entry('0.8.23', lazy_gettext('Registry profiles can carry your corporate CA'),
          lazy_gettext('A Package registries profile has a Corporate CA (PEM) field for a Nexus, Artifactory or GitLab '
                       'signed by your own certificate authority. The page shows each CA\'s expiry and fingerprint '
                       'and warns before it runs out. The Verify TLS switch is gone: a profile always verifies. A '
                       'profile saved earlier with it off keeps working and is marked until you save it again. The '
                       'build sandbox and image scans use the CA once the next runner image is installed.'),
          icon='lock', link_endpoint='config.package_registries', roles=('admin', 'sec_admin')),
    # SBOM-01 K13 pilot, release 0.8.23. For admin and sec_admin: Retroactive actions is theirs; the switch stays off.
    Entry('0.8.23', lazy_gettext('Try Inventory Watch on one project first'),
          lazy_gettext('Retroactive actions can now preview and apply Inventory Watch for a single Project or '
                       'Environment while its switch is still off, so you can try it on one project before turning '
                       'it on. Applying for everything stays refused until the switch is on.'),
          icon='history', link_endpoint='config_retro.index', roles=('admin', 'sec_admin')),
    # Project management, New Product (owner request), release 0.8.22. For admin and sec_admin: creating a Product is
    # their action (Project management is config_viewer_required, the button is theirs). The removed dedup settings
    # are folded in here: they lived on the same screens.
    Entry('0.8.22', lazy_gettext('Create a Product right from Project management'),
          lazy_gettext('Project management has a New Product button: give the Product a name and, if you like, a '
                       'description, and you become its owner. When you create a Project, the Product list also has '
                       'New Product…, which creates the Product and the Project together. The two duplicate '
                       'settings that never did anything, Delete Duplicates and Max Duplicates, are gone from the '
                       'Project forms.'),
          icon='plus', link_endpoint='config.config_products', roles=('admin', 'sec_admin'),
          doc='projects/project-management#creating-a-product'),
    # Project page header (UX audit, owner decision), release 0.8.22. For every role that sees the project page; the
    # Report menu itself shows only to people who may request scan reports.
    Entry('0.8.22', lazy_gettext('A tidier project page header'),
          lazy_gettext('The project page header now has a Report menu with Generate report, Project report, Compare '
                       'and Schedule report, so the Environments card keeps only its own Generate report. The '
                       'button that queues a manual scan is now called Schedule scan, so nobody mistakes it for '
                       'scheduling a report, and the less-used links (repository, Developer Guide and the export '
                       'files) sit in a More menu.'),
          icon='layers', doc='projects/product-and-project-pages#project-page'),
    # Auto risk rule preview (UX audit M5), release 0.8.22. For admin and sec_admin: the rules page is theirs.
    Entry('0.8.22', lazy_gettext('See what an automatic risk rule would accept before you save it'),
          lazy_gettext('The Add and Edit windows for automatic risk rules now say, under the criteria, how many open '
                       'findings the rule would accept, with up to five examples. The number updates as you type and '
                       'uses the same checks as the rule itself, so it cannot promise more than the rule does. If '
                       'the rule is incomplete, it tells you what is missing.'),
          icon='shield-check', link_endpoint='config.config_rules', roles=('admin', 'sec_admin'),
          doc='governance/automatic-risk-rules#adding-a-rule'),
    # CVP-12-F1, release 0.8.22. For every role: the CVE and advisory pages are open to all.
    Entry('0.8.22', lazy_gettext('OSV advisory pages show the advisory text and "Also known as"'),
          lazy_gettext('The page of an OSV advisory that names no CVE, such as a malicious package record, now shows '
                       'the advisory\'s own description and an "Also known as" list with its other ids. You no longer '
                       'have to go to OSV to read what it says. The details appear after the next nightly advisory '
                       'sync.'),
          icon='file-text', doc='governance/standards-and-cve-pages#cve-page'),
    # Scan report fixes (found in SR-2026-000001), release 0.8.22. For the roles that can hold an owner grant on a
    # project, as the other scan report entries (K1: the grant decides, not the role).
    Entry('0.8.22', lazy_gettext('Scan reports are shorter and read more cleanly'),
          lazy_gettext('A scan report now lists each scan stream once, with its newest run and how many runs it '
                       'covers, and names each scanner once, with its version when it is known. Dependency findings '
                       'are filed under OWASP Top 10 2025 A03, Software Supply Chain Failures, instead of "Not '
                       'mapped". The approval block says that Reviewed by and Approved by are filled in by hand and '
                       'has lines to sign on. An unfilled [FIXED_VERSION] in an advisory text is now replaced by the '
                       'real fix version or left out.'),
          icon='file-spreadsheet', link_endpoint='reports.scan_reports', roles=('admin', 'sec_admin', 'po', 'user'),
          doc='notifications/scan-reports'),
    # UI hygiene, Turkish uppercase sweep, release 0.8.22. For every role: it is the look of every page.
    Entry('0.8.22', lazy_gettext('Turkish labels keep their letters'),
          lazy_gettext('Table headings and labels are no longer forced into capitals, which used to turn the Turkish '
                       'i into a plain I. They now read as written.'),
          icon='sparkles'),
    # CVP-12 (owner request 2026-10-22), release 0.8.21. For every role: the CVE and advisory pages are open to all.
    Entry('0.8.21', lazy_gettext('Unknown CVE, CWE and advisory ids say so, and OSV advisories have their own page'),
          lazy_gettext('Opening a CVE, CWE or advisory id this install knows nothing about now says so plainly, with '
                       'links to the public records, instead of showing an empty page. OSV advisory ids such as MAL, '
                       'PYSEC, GO and RUSTSEC open a page of their own with the affected packages, the open findings '
                       'that carry them and a link to OSV. A malicious package record (MAL) also says what to do: '
                       'remove the package, rotate the secrets it could read, and check the lockfile and history.'),
          icon='file-text', doc='governance/standards-and-cve-pages#cve-page'),
    # Manual scan branch warning (owner request 2026-10-22), release 0.8.21. For every role: the run form opens for
    # everyone signed in and checks each Environment's access itself.
    Entry('0.8.21', lazy_gettext('Manual scans ask for a branch and warn before mixing branches'),
          lazy_gettext('The run form no longer fills in a branch for you: choose a branch, tag or commit first, and '
                       'the Queue the scan section appears. If the Environment was last scanned on another branch, '
                       'the form warns you that both branches would share one scan stream, so each new scan would '
                       'close the findings the other one reported. You can still scan; pick another Environment for '
                       'the other branch.'),
          icon='git-branch', link_endpoint='manual_scans.run_scan_form'),
    # INTG test before save (owner request 2026-10-22), release 0.8.21. For admin: the integration pages are
    # admin_required.
    Entry('0.8.21', lazy_gettext('Test an integration before saving it'),
          lazy_gettext('On the integration form the Test button is there from the start and turns on as soon as the '
                       'required fields are filled; until then it lists what is missing. The test uses the values on '
                       'the form and saves nothing. When you edit a saved connection, Test without saving checks your '
                       'changes first, and a changed address needs the credential typed again.'),
          icon='plug', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    # UX audit batch 1 (owner decision 2026-10-22), release 0.8.21. For admin and sec_admin: repository discovery is
    # security_config_required.
    Entry('0.8.21', lazy_gettext('Repository import is easier to review'),
          lazy_gettext('On the repository import review, the Environment field suggests the Project\'s existing '
                       'Environments, the new product name appears only when you choose a new product, errors are '
                       'listed at the top with links to their rows, and any repository can be left out of the '
                       'import. The list has a select-all box, and without a repository source the page says how to '
                       'connect one.'),
          icon='folder-open', link_endpoint='config.discover_projects', roles=('admin', 'sec_admin')),
    # UX audit batches 2 to 4 and the secret field fix (owner decision 2026-10-22), release 0.8.21. For admin and
    # sec_admin: the pages are config_viewer_required or security_config_required.
    Entry('0.8.21', lazy_gettext('Clearer administration pages'),
          lazy_gettext('Administration pages now carry the same titles as the sidebar. Creating a Project asks only '
                       'for its name, description, product and duplicate handling; the rest is on Edit, with help '
                       'text. A user\'s role changes with Apply, and deactivating someone is a separate step with its '
                       'own confirmation. The audit log has a filter bar with an Advanced section. Secret settings '
                       'show whether they are set: leave the field blank to keep the value, or tick Clear to remove '
                       'it.'),
          icon='settings', roles=('admin', 'sec_admin')),
    # CVP-11 (owner decision 2026-10-22), release 0.8.21. For every role: the CVE page is open to all.
    Entry('0.8.21', lazy_gettext('The CVE page shows what is known before a scanner reports the CVE'),
          lazy_gettext('A CVE page no longer stays empty when none of your scans has reported the CVE yet. It now '
                       'shows what this install already holds: the CISA KEV name, vendor, product and notes, the '
                       'NVD record\'s dates, status and affected products, and the advisory text, each marked with '
                       'its source. A brand-new CVE that none of these sources has described still has no '
                       'description or score until one of them does.'),
          icon='file-text', doc='governance/standards-and-cve-pages#cve-page'),
    # ARG-7 Phase 2 (owner decision 2026-10-19), release 0.8.21. For admin and sec_admin: the ones who write global
    # rules and run them retroactively.
    Entry('0.8.21', lazy_gettext('Automatic risk rules never accept secrets or licence findings'),
          lazy_gettext('An automatic risk acceptance rule now needs a CVE, a component name, or both, so a rule can no '
                       'longer accept every finding in its scope. Secret and licence findings are never accepted by a '
                       'rule, even when its CVE or component matches: a leaked credential needs rotating, not '
                       'accepting. The global scope now reads "Global (All Projects)".'),
          icon='shield-check', link_endpoint='config.config_rules', roles=('admin', 'sec_admin'),
          doc='governance/automatic-risk-rules#guardrails-and-execution'),
    # ARG-6 (SAST-05 for Semgrep JSON, Bandit and Gosec), release 0.8.21. For every role: all of them see false
    # positives, and the False Positives list is open to all.
    Entry('0.8.21', lazy_gettext('A false positive now stays put when its code moves'),
          lazy_gettext('When you mark a code finding as a false positive, that decision now follows the code if its '
                       'line moves in a later scan, for Semgrep JSON, Bandit and Gosec reports too. The finding '
                       'moves to its new line instead of coming back as a new one that needs triage again. If the '
                       'line itself changes, it is reviewed as a new finding.'),
          icon='shield-check', link_endpoint='projects.false_positives_list'),
    # ARG-2 Phase 2 (owner decision 2026-10-18), release 0.8.21. For admin and sec_admin: /config/job-health is gated
    # by @security_config_required.
    Entry('0.8.21', lazy_gettext('Delivery queue on the Job Health panel'),
          lazy_gettext('The Job Health page now includes a Delivery queue card that shows pending, processing, '
                       'failed, and dead-letter counts per destination along with the age of the oldest pending '
                       'item, and highlights any queue that has failed items, items waiting longer than 15 minutes, '
                       'or an unconsumed destination.'),
          icon='inbox', link_endpoint='config.job_health', roles=('admin', 'sec_admin')),
    # AI-BULK-01 (owner decision 2026-10-18), release 0.8.20. For the roles that can mark findings in bulk: admin and
    # sec_admin, and the user and po roles on a Project they hold developer access to.
    Entry('0.8.20', lazy_gettext('A bulk false positive now goes to AI review where the AI saw it differently'),
          lazy_gettext("When you mark several findings as false positives at once, the AI now reviews the decisions it "
                       "has not backed: a finding the AI earlier judged valid, or could not decide, or never "
                       "reviewed. A finding the AI already called a false positive is not reviewed again. The "
                       "reviews run in the background, so a large selection can take a few minutes, and the page "
                       "tells you how many findings were sent. The AI reads the reason you typed and, as for a "
                       "finding marked on its own page, reopens the finding if it finds the decision unsafe."),
          icon='shield-check', roles=('admin', 'sec_admin', 'po', 'user')),
    # FPRA-LIST-01 (owner question 2026-10-18), release 0.8.20. For every role: both lists are open to all of them.
    Entry('0.8.20', lazy_gettext('Filter False Positives and Risk Acceptances by Product and Project'),
          lazy_gettext('The False Positives and Risk Acceptances pages now have a Product and a Project filter. '
                       'Choose one or both and press Apply; the status tabs and the page numbers keep your choice. '
                       'The Project list offers only the Projects you can read, and a bundle that also covers a '
                       'Project you cannot read shows "n of m findings".'),
          icon='funnel', link_endpoint='projects.false_positives_list'),
    # A security admin grants and revokes on a Project's access panel (owner decision SEC-ADMIN-PROJECT-PANEL
    # 2026-10-18), release 0.8.19. For sec_admin only: an admin already could, and the panel's other readers never could.
    Entry('0.8.19', lazy_gettext('You can manage who has access to a Project'),
          lazy_gettext('As a security admin you can now grant and revoke user and team access on a Project\'s access '
                       'panel, the same way you already could for a Product. Open a Project and choose Manage Access. '
                       'Every change is recorded in the audit log.'),
          icon='users-round', roles=('sec_admin',)),
    # The finding page's assessment panel, decluttered (owner feedback 2026-10-18), release 0.8.19. For every role: the
    # panel is on every finding page.
    Entry('0.8.19', lazy_gettext('The finding assessment panel is shorter'),
          lazy_gettext('On a finding page, the advisory and CPE checks now show their verdict and the main reason, and '
                       'keep the supporting evidence under Details and the explanation under Why?. A package that '
                       'several advisories name is listed once. The buttons to agree or disagree, and the reason box, '
                       'are where they were.'),
          icon='shield-check'),
    # Deactivated creators' API tokens (owner decision 2026-10-18, "warn and offer revocation"), release 0.8.19. For admin
    # and sec_admin, who manage API tokens.
    Entry('0.8.19', lazy_gettext("Deactivating a person now warns you about the API tokens they created"),
          lazy_gettext("An API token keeps working after the person who created it is deactivated. The Users page now "
                       "lists the active tokens of deactivated users, with the projects each one reaches and when it "
                       "was last used, and you can revoke one token or all of a person's tokens. Nothing is revoked "
                       "automatically. The API Tokens page marks these tokens \"Creator deactivated\", so you can "
                       "find them later."),
          icon='key', link_endpoint='config.users', roles=('admin', 'sec_admin')),
    # I18N-11 first-sign-in language dialog, release 0.8.19. For every role: it is shown to whoever never chose a language.
    Entry('0.8.19', lazy_gettext('We ask which language you want, once'),
          lazy_gettext('If you have never picked an interface language, a small dialog now offers it when you sign '
                       'in, with the language your browser asks for already selected. Save keeps your choice; '
                       'closing it changes nothing and it asks again at your next sign-in. You can still switch '
                       'language at any time with the globe button at the foot of the sidebar.'),
          icon='globe'),
    # MS-07C image registry credential (owner decision t58), release 0.8.18. For admin and sec_admin, who write the
    # Package Registries profile, and hidden until container image scans are turned on (the profile does nothing before).
    Entry('0.8.18', lazy_gettext('Image scans can log in to a private registry'),
          lazy_gettext("Package Registries has a new profile type, Container image registry (OCI). Add the address of a "
                       "private registry and the credential of a read-only account, and a Trivy Image scan of an image "
                       "on that registry logs in with it. The credential is written once and cannot be read back, "
                       "reaches only the image scan as a file, and is deleted when the scan ends. If the registry does "
                       "not serve the image, the failed scan now says so and names the registry."),
          icon='server', link_endpoint='config.package_registries', roles=('admin', 'sec_admin'),
          enabled_by='MANUAL_SCAN_IMAGE_SCAN_ENABLED', doc='scans/manual-scans#private-registry'),
    # ADV-28 SLA start (owner decision t53), release 0.8.18. For admin and sec_admin, as the derived findings are, and
    # hidden until derived findings are turned on.
    Entry('0.8.18', lazy_gettext('Derived findings start their SLA on the day they appear'),
          lazy_gettext("A derived finding opened for a package that is in no scan of the project is dated on the day "
                       "the content check closed the findings it came from, but its SLA deadline now counts from the "
                       "day the derived finding is opened. After a backlog or a few missed nights, such findings no "
                       "longer appear already past their deadline, in the breach counts or in the first SLA digest."),
          icon='clock', roles=('admin', 'sec_admin'), enabled_by='ADV_DERIVED_FINDINGS_ENABLED',
          doc='governance/relocated-risk#derived-findings-lifecycle'),
    # MCON-06 links (Posture totals and Flow's New + Onboarding open their findings list), release 0.8.18. For everyone:
    # both pages are open to every signed-in role; the lists show only what the viewer may see.
    Entry('0.8.18', lazy_gettext('Posture and Flow totals open the findings they count'),
          lazy_gettext("The numbers at the top of Security Posture, such as Open findings, Critical and Past SLA, now "
                       "open the findings list with the same scope, so the list holds exactly the findings that were "
                       "counted. On Security Flow, New + Onboarding does the same for the date range you chose. A note "
                       "on both pages says what is left out of these totals: licence findings, duplicates and projects "
                       "excluded from metrics."),
          icon='chart-line', link_endpoint='dashboard.metrics_posture'),
    # Export cap of the project page's Export button (owner decision Q1, 2026-10-17), release 0.8.18. For everyone: the
    # button is shown to every role with a viewer grant on the project.
    Entry('0.8.18', lazy_gettext('A very large export asks you to narrow it'),
          lazy_gettext("The Export button on a project page now refuses an export of more than 5,000 findings and "
                       "says how many it would have held, instead of building one very large file. Choose fewer "
                       "findings under \"Which findings?\", or turn off \"Include resolved/mitigated findings\", "
                       "and export again. Smaller exports work as before."),
          icon='download'),
    # Two more token-API lists are read a page at a time and two diagnostics refuse a bad limit (owner decisions Q2 and
    # Q3, 2026-10-17), release 0.8.18. For admin and sec_admin: they manage the tokens scripts read with. The text names
    # no API version or path, because What's new is copied into the user guide (GEN-03); the page behind the link
    # (help.api_v2_findings) names the endpoints.
    Entry('0.8.18', lazy_gettext('Scripts that read the project findings list or the scan list get pages of 1,000'),
          lazy_gettext("A script that reads the findings of one project, or the list of scans, with an API token and "
                       "sends no limit now gets the first 1,000 rows, not all of them, and a Link header with "
                       "rel=\"next\" for the rest. Follow that link, or send limit and offset, to read on. Scripts "
                       "that already send a limit are not affected. The two lists that report inconsistent or "
                       "orphaned risk-accepted findings now answer a limit outside 1 to 1000 with a 400, where 0 "
                       "used to mean no limit. The page behind the link below names the endpoints and shows the "
                       "details."),
          icon='list', link_endpoint='help.api_v2_findings', roles=('admin', 'sec_admin')),
    # The findings list of API v2 is read a page at a time (owner decision t63), release 0.8.17. For admin and sec_admin:
    # they manage the API tokens that scripts read it with. The entry opens the page "Reading findings (API v2)"
    # (help.api_v2_findings); the Import API page describes v3 only.
    Entry('0.8.17', lazy_gettext('Scripts that list findings with an API token get pages of 1,000'),
          lazy_gettext("A script that lists findings with an API token and sends no limit now gets the first "
                       "1,000 findings, not all of them, and a Link header with rel=\"next\" for the rest. Follow "
                       "that link, or send limit and offset, to read on. Scripts that already send a limit are "
                       "not affected. The page behind the link below names the endpoint and shows the details."),
          icon='list', link_endpoint='help.api_v2_findings', roles=('admin', 'sec_admin')),
    # Job Health shows a successful run's note (release 0.8.17). Job Health is admin and sec_admin's.
    Entry('0.8.17', lazy_gettext('Job Health shows notes from successful runs'),
          lazy_gettext("A job that finishes well can still have something to tell you, for example that a private "
                       "package registry refused the dashboard's read with HTTP 401, so those packages were not "
                       "checked that night. Job Health now shows that text behind a Note button on the job's last "
                       "run, in plain grey. It is information, not an error: the red View Error button stays for "
                       "failed and partial runs."),
          icon='activity', link_endpoint='config.job_health', roles=('admin', 'sec_admin')),
    # CVP-09 (the /cwe/<n> page), release 0.8.17. For everyone: any signed-in user can open it. No link_endpoint: the
    # page needs a number, and a plain url_for cannot name one; the guide page is the way in. The page counts only the
    # viewer's Projects and makes no outside request.
    Entry('0.8.17', lazy_gettext('CWE numbers open a page of their own'),
          lazy_gettext("Select a CWE number on a finding, a CVE page or a standards guide and you land on a page that "
                       "explains the weakness, shows its OWASP Top 10 2025 category and lists your open code findings "
                       "that carry it. The counts cover only the Projects you can access. It all comes from the "
                       "dashboard itself, so nothing is fetched from the internet."),
          icon='shield-alert', doc='governance/cwe-page'),
    # KC-NEST (role groups nested in Keycloak, role change touches only the groups the panel resolves), release 0.8.17.
    # For admin and sec_admin: the Users page is theirs (only an admin changes a role). Checked on Keycloak 26.5.3,
    # the version production runs.
    Entry('0.8.17', lazy_gettext('Role changes work with nested Keycloak groups'),
          lazy_gettext("If your Keycloak realm keeps the role groups below another group, such as /Dashboard/admin, "
                       "Add user and role changes now find them. A role change only touches the role groups the "
                       "dashboard itself resolves. If the person is also in another application's group with a role "
                       "name, such as /GitLab/admin, nothing is changed: the Users page shows you those groups and "
                       "the audit log records the refusal, so nobody keeps admin by accident."),
          icon='users', link_endpoint='config.users', roles=('admin', 'sec_admin'),
          doc='administration/users-and-authentication#updating-roles-and-deactivating-accounts'),
    # PARSE-12-F1 (Trivy Kubernetes reports), release 0.8.17. For admin and sec_admin: the ones who set up the pipelines
    # and uploads that close old findings. Live with no switch (a parser fix). Shown as a fix, not as a feature: nothing
    # to open, the guide's Closing old findings section is the way in.
    Entry('0.8.17', lazy_gettext('Kubernetes cluster scans no longer close image findings by mistake'),
          lazy_gettext("A Trivy Kubernetes scan run with --skip-images used to look like an image scan, so an upload "
                       "that closes old findings could close the cluster's open image vulnerabilities. It no longer "
                       "does. A secret found in a manifest also keeps its identity from one upload to the next, so a "
                       "new upload updates the finding instead of opening a new one and closing the old."),
          icon='shield-check', roles=('admin', 'sec_admin'), doc='scans/getting-scans-in#closing-old-findings'),
    # SEC-09-F2 check 3 (the close candidates list reads Semgrep path exclusions like Semgrep), release 0.8.17. For
    # everyone who can open a scan page, as the 0.8.6 close-candidates entry; hidden while manual scans are off.
    Entry('0.8.17', lazy_gettext('The close candidates list reads path exclusions like Semgrep'),
          lazy_gettext("If your installation skips paths in Semgrep scans, the list of findings a full scan did not "
                       "report now reads those patterns the way Semgrep does. A path anchored with a leading slash, "
                       "such as /docs, no longer offers a finding Semgrep never scanned for closing, and a pattern "
                       "like tests/* no longer hides findings Semgrep did scan."),
          icon='folder-tree', link_endpoint='manual_scans.list_jobs', enabled_by='MANUAL_SCAN_ENABLED',
          doc='scans/following-scans#closing-findings'),
    # CISCAN-01 (Sonatype OSS Index note in the generated Dependency-Check pipelines), release 0.8.16. For everyone: any
    # signed-in user can open the CI wizard. Nothing is stored; the user adds the options and variables to their pipeline.
    Entry('0.8.16', lazy_gettext('Generated Dependency-Check pipelines mention Sonatype OSS Index'),
          lazy_gettext("The pipelines the CI wizard generates for Dependency-Check now carry a note about Sonatype OSS "
                       "Index, an extra source for matching Java libraries. It needs an account with Sonatype. Keep "
                       "the credentials in masked CI variables named OSS_INDEX_USERNAME and OSS_INDEX_TOKEN. Without "
                       "them that source stays off. The generated command is unchanged and the dashboard stores no "
                       "credential."),
          icon='code', link_endpoint='integration.wizard', doc='scans/getting-scans-in#dependency-check-oss-index'),
    # Connected features, Semgrep rules row (PROD-02-F2-4 follow-up), release 0.8.16. For admin and sec_admin: the page
    # is theirs (see the INT-09 entry).
    Entry('0.8.16', lazy_gettext('Connected features names the hosts Semgrep rules come from'),
          lazy_gettext("The Semgrep rules row now names semgrep.dev only when one of the rule sets in use is hosted by "
                       "Semgrep. The host of each rules URL on your own server is listed too, so the row shows where a "
                       "scan really fetches its rules from."),
          icon='plug', link_endpoint='config.connected_features', roles=('admin', 'sec_admin'),
          doc='integrations/overview#connected-features'),
    # legacy_api_key_used audit entry, release 0.8.16. For admin and sec_admin: the audit log and the API tokens are
    # theirs; the shared key is removed in a later release.
    Entry('0.8.16', lazy_gettext('See whether the shared API key is still used'),
          lazy_gettext("Every request that is authenticated with the shared API key is now logged, and the audit log "
                       "gets a Legacy Api Key Used entry that says how many requests used it. Each application process "
                       "writes at most one an hour, so you may see a few entries an hour. "
                       "The key will be removed, so give each client its own API token before then."),
          icon='key-round', roles=('admin', 'sec_admin'),
          doc='administration/api-tokens#deprecated-shared-api-key'),
    # ADV-28-F1, release 0.8.16 (held back from 0.8.15 so train 2's first sweep is read alone). For admin and sec_admin:
    # the advisory checks and their closures are theirs. The renamed findings appear at each stream's next import.
    Entry('0.8.16', lazy_gettext('Maven findings follow the jar that was scanned'),
          lazy_gettext("Dependency-Check sometimes gives every jar of a library family the name of one of them, for "
                       "example spring-core for spring-aop. Such a finding now carries the name of the jar that was "
                       "scanned, from the stream's next import on, and the advisory content check compares that jar. "
                       "Exports and reports show the new name. No finding is opened or closed by the rename."),
          icon='package-open', roles=('admin', 'sec_admin'), doc='threat-intel/advisory-and-cpe-checks'),
    # INTG-12 part E, the release that turns Open issues by rule on. For admin and sec_admin: they write the product rules and
    # the switch is theirs; a project's owners find the same rules in Project Settings. Hidden until the switch is on.
    Entry('0.8.15', lazy_gettext('Issues open themselves, by rule'),
          lazy_gettext("Write a rule once and the dashboard opens an issue for every finding that matches it, in each "
                       "project's issue tracker. A new rule starts in dry run, so you read what it would open before it "
                       "opens anything. A rule can also put all the findings of one library version into a single issue."),
          icon='list-checks', link_endpoint='issue_rules.list_rules', roles=('admin', 'sec_admin'),
          enabled_by='ISSUE_RULES_ENABLED', doc='integrations/issue-rules'),
    # ADV-28 train 2, release 0.8.15. For admin and sec_admin: the advisory checks and their closures are theirs. Live
    # with the content check (on in production).
    Entry('0.8.15', lazy_gettext('The content check compares the jar that was scanned'),
          lazy_gettext("Dependency-Check sometimes gives every jar of a library family the name of one of them, for "
                       "example spring-core for spring-aop. The advisory content check now compares the jar that was "
                       "scanned, so such a finding is no longer closed on the strength of another jar's code."),
          icon='package-open', roles=('admin', 'sec_admin'), doc='threat-intel/advisory-and-cpe-checks'),
    # CPE-02-F4 (product history on the CPE card), shipped dark in 0.8.8 while CPE_CHECK_ENABLED was off; the switch is
    # on in production since 2026-10-09, so the entry goes out with 0.8.15 (CPE-02-F4-F2). No link: the finding page
    # needs a finding id, and an entry's link takes no arguments; the body says where it is. Follows the switch.
    Entry('0.8.15', lazy_gettext("See what a product's other CVEs say about it"),
          lazy_gettext("On a Dependency-Check finding, the CPE check card now has a Product history line. It looks at "
                       "the other CVEs NVD ties to the same product and says which ecosystems their advisories "
                       "name, for example only Go packages for a product your Python package was matched to. It is "
                       "background about the product, not proof about this CVE, and it never changes the "
                       "result. The AI review reads it the same way."),
          icon='history', enabled_by='CPE_CHECK_ENABLED'),
    # CPE-EXTRAS-01, release 0.8.15. For admin and sec_admin: they read the CPE check's verdicts. Follows the switch.
    Entry('0.8.15', lazy_gettext('CPE matches made from pip extras names are shown as such'),
          lazy_gettext("For a requirement such as examplepkg[elasticsearch,google-drive], Dependency-Check builds CPEs from "
                       "the extras names and NVD then matches them to other products' CVEs. The CPE check card now "
                       "says when a match came from an extras name, and such a match no longer counts as the "
                       "dependency's own CPE."),
          icon='search', roles=('admin', 'sec_admin'), enabled_by='CPE_CHECK_ENABLED'),
    # ADV-28 train 2 part 7 (class G). Hidden until an administrator turns derived findings on.
    Entry('0.8.15', lazy_gettext('A closed CVE stays visible on the package it belongs to'),
          lazy_gettext("When the content check closes a finding because the scanned jar does not carry the "
                       "vulnerable code, and the package the advisory names is in no scan of the project, the "
                       "dashboard now opens a derived finding for that package at the same version, so the CVE does "
                       "not disappear. At most 100 are opened a night."),
          icon='git-branch', roles=('admin', 'sec_admin'), enabled_by='ADV_DERIVED_FINDINGS_ENABLED',
          doc='threat-intel/advisory-and-cpe-checks'),
    # PROD-02-F2-4 (Semgrep bundled rules by default), release 0.8.15. For admin only: the setting is theirs (sec_admin reads it). No link:
    # the settings page needs its category in the URL, which an entry's link cannot carry; the body says where it is.
    Entry('0.8.15', lazy_gettext('Semgrep starts with open rules'),
          lazy_gettext("Semgrep scans now run the open rules that come with the scan runner, not the Semgrep Registry's "
                       "p/default. They are far fewer, so a scan with no findings is not a clean bill. If your instance "
                       "used p/default, scans keep running, just on the bundled rules, until you turn on Semgrep "
                       "Registry rules in Settings, Scans, Runner. That setting shows the licence terms you accept by "
                       "turning it on."),
          icon='shield-check', roles=('admin',), doc='scans/manual-scans#semgrep-rules'),
    # FEED-ENRICH-01 parts 3 and 5, release 0.8.14. For admin and sec_admin: the advisory data and its checks are theirs.
    Entry('0.8.14', lazy_gettext('Reviewed advisory enrichment'),
          lazy_gettext("Advisory checks now also know which registry package an NVD product is, and which packages are "
                       "renames or forks of each other. This data was reviewed by people before it was loaded, and it "
                       "can only keep a finding open: it never closes one or marks it a false positive."),
          icon='shield-check', roles=('admin', 'sec_admin')),
    # ADV-28 train 1 (the content check reads the scanned jar), release 0.8.13. For admin and sec_admin: the Advisory tab,
    # the dry run and the retroactive action are theirs.
    Entry('0.8.13', lazy_gettext('Automatic false positives check the real jar'),
          lazy_gettext("When a scanner names a jar after another artifact of the same group, the advisory check now "
                       "looks at the file it actually scanned. A finding whose file is the advisory's own package is no "
                       "longer closed as a false positive, and a new retroactive action reopens such closures from "
                       "before. The Advisory tab names the scanned file."),
          icon='shield-check', link_endpoint='config_retro.index', roles=('admin', 'sec_admin')),
    # KC-03 follow-ups, release 0.8.12. For admin and sec_admin: they set roles on the Users page and read Job Health.
    Entry('0.8.12', lazy_gettext('A missing Keycloak group is named'),
          lazy_gettext("When a role cannot be set because its Keycloak group does not exist, the Users page now says "
                       "which group to create. The Keycloak sync on Job Health warns about a missing group too, and "
                       "managers can now read the scan history."),
          icon='users', link_endpoint='config.users', roles=('admin', 'sec_admin')),
    # Hints shown again (the What's new window no longer holds them off for a day), release 0.8.11. For everyone: every
    # role gets hints.
    Entry('0.8.11', lazy_gettext('Page hints now appear'),
          lazy_gettext("Short hints about the page you are on were held back for a day after this window, which in "
                       "practice meant they never showed. Now a hint can appear on the next page you open. You can "
                       "change how often you get them, or turn them off, in Preferences."),
          icon='lightbulb', link_endpoint='profile.index'),
    # Scan coverage partial state (0.8.10 small fixes). For admin and sec_admin: the coverage page is theirs.
    Entry('0.8.10', lazy_gettext('Scan coverage tells partial from not applicable'),
          lazy_gettext("When a project's environments are not all in the same state, the scan coverage page now says "
                       "Partial instead of N/A, so you can tell a gap from a scan that does not apply."),
          icon='shield-check', link_endpoint='config.scan_coverage', roles=('admin', 'sec_admin')),
    # KC-03 (the read-only manager role), release 0.8.10. For admin and sec_admin: they put people in the group (admin
    # sets the group's name). The manager's own welcome is not an entry: they see the menu, and the guide has the page.
    Entry('0.8.10', lazy_gettext('A read-only role for managers'),
          lazy_gettext("Put someone in the manager group and they see every project without being able to change "
                       "anything. The weekly manager report comes to them by itself. The Users page shows the new "
                       "role, and the group's name is in Settings, Authentication."),
          icon='eye', roles=('admin', 'sec_admin'), link_endpoint='config.users', doc='start/roles-and-access'),
    # DOCS-03..112 (the user guide's left-hand menu and its new pages), release 0.8.9. For everyone: any signed-in user
    # can open the guide.
    Entry('0.8.9', lazy_gettext('The user guide covers much more'),
          lazy_gettext("The guide now has a menu on the left with a section for every area, and many new pages: "
                       "integrations, notifications and SLA, AI review, false positives, scan streams, administration "
                       "and a troubleshooting page. Every page was checked against this release, in English and "
                       "Turkish."),
          icon='circle-help', link_endpoint='userdocs.home', doc='index'),
    # Create issue gate (binding decides), release 0.8.9. For everyone who can open a Project: the button shows where
    # the Project's issues go to a Jira, GitHub, Azure DevOps or saved GitLab connection.
    Entry('0.8.9', lazy_gettext('Create issue works with every connected tracker'),
          lazy_gettext("If your Project sends its issues to Jira, GitHub, Azure DevOps or a GitLab connection, you "
                       "now see Create issue on the finding page and in the Project's bulk actions. Before, it only "
                       "showed with the old GitLab token."),
          icon='square-pen', doc='findings/changing-a-status'),
    # DASH-01, DASH-02 and the manual finding form fix, release 0.8.9. For everyone.
    Entry('0.8.9', lazy_gettext('Projects page numbers you can trust'),
          lazy_gettext("Mitigated 30d now counts the last 30 days, not every fix ever, and the Product, Project and "
                       "Person pickers list only what the table can show. Saving a manual finding with Create "
                       "Finding works again."),
          icon='folder-tree', link_endpoint='dashboard.index', doc='start/home-pages#projects-overview'),
    # DOCS-INFRA-01/03 (the user guide and the Help button in the top bar), release 0.8.8. For everyone: any signed-in
    # user can open the guide. The guide has a first set of pages; Help opens the page for the page you are on, or the
    # start page where the guide has none.
    Entry('0.8.8', lazy_gettext('A user guide, one click away'),
          lazy_gettext("The new Help button in the top bar opens the user guide for the page you are on. The guide "
                       "starts with a first set of pages that explain what each page shows, who can do what, and how "
                       "to get a task done, in English and Turkish. Search works offline, and nothing is loaded from "
                       "another site."),
          icon='circle-help', link_endpoint='userdocs.home', doc='index'),
    # CIGEN-04 part 2 (the instructions file for a coding agent, step 4 of the CI wizard), release 0.8.8. For everyone:
    # any signed-in user can open the wizard. It is written for the release that ships it.
    Entry('0.8.8', lazy_gettext('Hand the setup to your AI coding agent'),
          lazy_gettext("Step 4 of CI integration has a new card, Use it with your AI coding agent. It makes one "
                       "Markdown file for Claude Code, Cursor or Copilot: your names and ids, the scan stream to "
                       "continue and the rules the agent has to follow. The token is never in it. Copy it or download "
                       "it without opening the card."),
          icon='bot', link_endpoint='integration.wizard', doc='agents/secops-agent'),
    # CIGEN-05 (platform scans through API v3: start, status and logs), release 0.8.8. For admin and sec_admin: they
    # issue the API tokens with the scan scopes and own the scan setup. The page is Scans > API integration.
    Entry('0.8.8', lazy_gettext('Start and follow scans from your pipeline'),
          lazy_gettext("Your pipeline or your own tools can now ask the dashboard to run a scan and follow it to the "
                       "end, with an API token that has the scan and read scopes. Terminal output needs the separate "
                       "scan_logs scope. The API integration page under Scans shows the calls with examples you can "
                       "copy. Each token only reaches the Projects you give it."),
          icon='code', link_endpoint='manual_scans.api_guide', roles=('admin', 'sec_admin')),

    # INT-09 part 8 (the intel feed as the single source), the release that opens the feed (INT-03-F1). The version below
    # is a placeholder and not a version number, so `_version()` returns None and the entry never shows. The organizer
    # replaces 'INT-09-OPENING' with the opening release's version ('x.y.z') in the same train that moves [Unreleased]
    # under that heading (internal plan INT-09, İlerleme, 2026-10-10 "Parça 8 açılış paketi").
    Entry('INT-09-OPENING', lazy_gettext('One address for all threat intelligence'),
          lazy_gettext("With the intel feed on, you only have to let one address through your firewall for threat "
                       "intelligence: EPSS, KEV, advisories and package versions all come from it. Connected features "
                       "marks every path as coming from the feed or not, so you can see what still reaches another "
                       "host. AI review reads advisories from your own database and no longer asks GitHub."),
          icon='plug', link_endpoint='config.connected_features', roles=('admin', 'sec_admin')),
    # RPT-03 (electronic seal of the scan report PDFs), release 0.8.7. The card is on Integrations > Mail, which needs its
    # tab in the URL, so there is no link (as for the retention entry); an admin installs the key, sec_admin sees it.
    Entry('0.8.7', lazy_gettext('Seal your scan report PDFs'),
          lazy_gettext("Your customer can now tell that a scan report PDF really came from you and was not changed "
                       "afterwards. An admin installs your organisation's seal key (a .p12 or .pfx file) on the new "
                       "Electronic seal card in Settings, Mail, and every PDF made from then on is sealed. The report "
                       "list marks sealed reports, and the report page shows who sealed it and when. Saving the key "
                       "checks it first, so a wrong password or an expired certificate is turned away with a reason. "
                       "Word and CSV files are not sealed."),
          icon='shield-check', roles=('admin', 'sec_admin')),
    # STREAM-11 (cutover streams retired after one sibling run), release 0.8.7. Admin and sec_admin: they own scan
    # streams and read the close reason.
    Entry('0.8.7', lazy_gettext('Old scan streams close sooner'),
          lazy_gettext('Findings left on the scan streams from the August cutover used to stay open until three newer '
                       'uploads had come in. Now they close after one good run of the stream that replaced them, with '
                       'the reason "Scan stream retired" in the history. A finding the new stream still reports keeps '
                       'its tracker issue, which moves along with it, and a manual scan never counts as that run.'),
          icon='archive', roles=('admin', 'sec_admin')),
    # CIGEN-03-F3 (CI wizard stream list), release 0.8.6. For everyone: any signed-in user can open the CI wizard.
    Entry('0.8.6', lazy_gettext('The CI wizard shows your scan streams right away'),
          lazy_gettext('Pick a project and an environment in the CI wizard and the scan streams that environment '
                       'already has for your scanner are listed at once. The newest is selected, and Start a new '
                       'stream comes last. Scan title and Service now sit under Advanced: name of the stream. Service '
                       'tells apart two streams of the same scanner in one environment, such as two services of a '
                       'monorepo, so most pipelines can leave it as it is.'),
          icon='list-checks', link_endpoint='integration.wizard'),
    # SEC-09-F1 (open findings a whole-repository manual scan did not report), release 0.8.6. For everyone: the
    # scan page is open to whoever can see the scan; closing needs the bulk-action right, which the page checks.
    Entry('0.8.6', lazy_gettext('See what a full manual scan no longer finds, and close it'),
          lazy_gettext('After a manual scan of the whole repository finishes, its page lists the open findings the '
                       'scan did not report, with the file, line and when each was last seen. Tick the ones that are '
                       'really fixed and use Close selected as fixed; the closing is recorded in the audit log. '
                       'Select all skips findings last seen on another ref, and you can still tick them yourself. '
                       'You need the right to change the project to close them. Nothing is closed on its own.'),
          icon='circle-check', link_endpoint='manual_scans.list_jobs'),
    # Project Settings window (fits any screen, compact; no ticket id), release 0.8.6. Whoever can open it: admin,
    # sec_admin, and a project's owners and maintainers, whatever their role, so the entry is not narrowed by role.
    Entry('0.8.6', lazy_gettext('Project Settings fits your screen'),
          lazy_gettext('On a laptop screen the Project Settings window used to run past the bottom, and Save '
                       'Changes could be out of reach. It now fits the screen: the title and the Save button stay '
                       'where you can see them, and only the middle scrolls. The sections are tighter too, so you '
                       'see more settings at once, and it works on a phone-sized screen. Nothing was renamed or '
                       'moved to another place.'),
          icon='sliders'),
    # INT-02-F5 (a failed advisory ecosystem in Job Health), release 0.8.6. Job Health is admin and sec_admin's.
    Entry('0.8.6', lazy_gettext('Job Health shows a failed advisory download'),
          lazy_gettext("The daily advisory download goes on to the next ecosystem when one fails, and Job Health used "
                       "to call that a success. Now the run shows as Partial when some ecosystems arrived and as "
                       "Failed when none did, and it names the ecosystems that failed with a short reason, such as "
                       "npm (http_status). If an ecosystem has not updated for days, you will see it there."),
          icon='activity', link_endpoint='config.job_health', roles=('admin', 'sec_admin')),
    # RPT-02 part 3 (scan report file retention), release 0.8.6. Admin only: the setting is admin's (K6 a).
    Entry('0.8.6', lazy_gettext('Decide how long scan report files are kept'),
          lazy_gettext("In Settings, Mail, Scan reports you can now set how many days a scan report's file is kept, "
                       "from 30 to 3650. Each night older files are removed, and the report itself stays with its "
                       "number, counts and SHA-256, so a copy your customer holds can still be verified. It stays off "
                       "until you set it, and before you save, the confirmation tells you how many files the first "
                       "run removes."),
          # No link: the settings page needs its tab in the URL, and an entry's link takes no arguments; the body
          # says where the setting is.
          icon='archive', roles=('admin',)),
    # RPT-02 part 1 (CSV for every scan report), release 0.8.6. The roles of the scan report itself (K1: an owner grant
    # is independent of the role). The Word format is a later part and is not announced here.
    Entry('0.8.6', lazy_gettext('Get a scan report as a CSV file for your spreadsheet'),
          lazy_gettext("When you request a report, Format now lets you choose CSV next to PDF. An environment report "
                       "gives one line per finding, a comparison adds its group (new, fixed, changed, ongoing) and "
                       "the state at the baseline, and a project or product report gives one line per environment, "
                       "with the report number on every line. Excel and LibreOffice open it with the Turkish "
                       "characters right; if Excel shows one column, use Data, then From Text/CSV. The report's page "
                       "shows the file's SHA-256, and the verification page accepts the CSV file like the PDF."),
          icon='file-spreadsheet', link_endpoint='reports.scan_reports', roles=('admin', 'sec_admin', 'po', 'user')),
    # RPT-08 (project and product scan reports; parts 1-4), release 0.8.6. The roles that can hold an owner grant on a
    # project or a Product (K1: the grant decides, not the role).
    Entry('0.8.6', lazy_gettext('One report for a whole project or product'),
          lazy_gettext("Next to Generate report, a project's Environments card now has Project report, and a product's "
                       "page has Product report: one PDF for every environment, for a manager or a customer. It puts "
                       "the riskiest environments first, with the rule it ranks them by, shows the OWASP Top 10 2025 "
                       "over all of them and the findings that matter most, and lists an environment nobody scanned "
                       "as such. A product report is yours if you own the product or every one of its projects. As "
                       "with the other reports, you get an e-mail with a link when it is ready."),
          icon='layers', link_endpoint='reports.scan_reports', roles=('admin', 'sec_admin', 'po', 'user')),
    # RPT-06 (comparison report; parts 1-4), release 0.8.6. The roles of the scan report itself (K1: an owner grant is
    # independent of the role).
    Entry('0.8.6', lazy_gettext('Compare two scan reports'),
          lazy_gettext("If you own a project, its Environments card now has Compare. Pick an earlier report or scan "
                       "run of an environment and compare it with now, or with a later report or run. You get a PDF "
                       "that lists what is new, what was fixed, what changed status (risk accepted, false positive) "
                       "and what is still open, by severity and by OWASP Top 10 2025 category. A finding the later "
                       "scan did not report is never counted as fixed unless it was closed. You can also start a "
                       "comparison from a ready report's page or from a row of the import history."),
          icon='history', link_endpoint='reports.scan_reports', roles=('admin', 'sec_admin', 'po', 'user')),
    # RPT-04 (scheduled scan reports; parts 1-3), release 0.8.6. The roles of the scan report itself (K1: an owner grant
    # is independent of the role).
    Entry('0.8.6', lazy_gettext('Scan reports on a schedule'),
          lazy_gettext("If you own a project, its Environments card now has Schedule next to Generate report. Choose an "
                       "environment, weekly or monthly and the day, and the same options as for a single report: on "
                       "that day the report is made in the morning and a link to it goes by e-mail to the project's "
                       "owners, each in their own language. If nothing has changed since the last report, they get a "
                       "short note instead of a new PDF. Report schedules in the Analytics menu lists your schedules; "
                       "you can change one or turn it off there."),
          icon='calendar-days', link_endpoint='reports.scan_report_schedules',
          roles=('admin', 'sec_admin', 'po', 'user')),
    # RPT-04-F1 (report e-mails switch on My preferences), release 0.8.6. The people who can be a schedule's recipients.
    Entry('0.8.6', lazy_gettext('You choose whether scheduled report e-mails reach you'),
          lazy_gettext("If you do not want the e-mail that comes with a scheduled scan report, open My preferences and "
                       "turn off E-mail me scheduled scan reports. Turn it on again whenever you like; your other "
                       "e-mails stay as they are."),
          icon='mail', link_endpoint='profile.index', roles=('admin', 'sec_admin', 'po', 'user')),
    # RPT-07 (compliance mapping appendix of the scan report), release 0.8.6. The roles of the scan report itself.
    Entry('0.8.6', lazy_gettext('Scan reports can relate findings to PCI DSS and ISO/IEC 27001'),
          lazy_gettext("When you generate a scan report, tick Appendix: compliance mapping. The report then lists, for "
                       "each PCI DSS v4.0.1 requirement and each ISO/IEC 27001:2022 control, how many findings relate "
                       "to it and which are the most severe, and each finding's details name its requirements. A "
                       "second option adds the provisions of the BDDK regulation, the SPK communiqué and the Digital "
                       "Transformation Office guide that ask for scanning and code review. The appendix is for "
                       "information only: it is not a statement of compliance, and a finding can count under several "
                       "requirements."),
          icon='file-text', link_endpoint='reports.scan_reports', roles=('admin', 'sec_admin', 'po', 'user')),
    # PARSE-14 parts 3 and 4, release 0.8.6: the parser builder's AI proposal (admins only, K3 b) and the safer coded
    # parser request (admin and sec_admin). The entry names who gets the AI step, so sec_admin reads it correctly.
    Entry('0.8.6', lazy_gettext('The parser builder can ask AI for a first draft'),
          lazy_gettext('If you are an administrator and AI review is on, the parser builder can now ask your AI '
                       'provider to draft the definition of a new scanner for you. Before you ask, you see exactly '
                       'what would be sent: the structure of the report with a few example values, anything sensitive '
                       'hidden, never the file itself. The draft is checked and given a dry run before it reaches the '
                       'editor; you review it and activate it as usual. For everyone who builds parsers, the coded '
                       'parser request no longer carries the file name or any value from the report.'),
          icon='sparkles', link_endpoint='config.parser_builder', roles=('admin', 'sec_admin')),
    # DISC-02 and DISC-02-F1, release 0.8.5 (DISC-02 itself went to production on 2026-10-07): admins and the
    # security team, who run repository discovery.
    Entry('0.8.5', lazy_gettext('Repository discovery: tabs, a filter and a lookup by path'),
          lazy_gettext('Repository discovery now splits the list into Importable and Already imported, with a filter by '
                       'path, name or project and a count of what you selected. GitLab lists every project the '
                       "connection's token can see, not only its memberships. A repository that is still not in the "
                       'list can be looked up by its path or its address on the connection, for GitLab, GitHub, Azure '
                       'DevOps and Bitbucket; if the provider does not show it, the page says which access the '
                       "connection's account needs."),
          icon='folder-open', link_endpoint='config.discover_projects', roles=('admin', 'sec_admin')),
    # RPT-01 (scan reports; parts 1-6) and RPT-05, release 0.8.5. Every role that can
    # hold a project's owner grant: the grant is independent of the role (K1), so admin, sec_admin, po and user.
    Entry('0.8.5', lazy_gettext('Scan reports for customers and auditors'),
          lazy_gettext("If you own a project, its page now has Generate report in the Environments card, and each row of "
                       "the import history a Report link. Choose an environment, a scanner, the latest run, one run or "
                       "the current state, the finding states, a minimum severity and English or Turkish, and the "
                       "dashboard makes a PDF in the background: a cover, document control with a report number, a "
                       "summary with an overall risk level and priority recommendations, scope and method (scanner "
                       "version, rule packs, files and lines scanned when the scan recorded them), an OWASP Top 10 "
                       "2025 breakdown, the issues by category, the findings and their details. You get an e-mail "
                       "with a link when it is "
                       "ready; the PDF itself is downloaded from the report's page, never sent by e-mail. Scan reports "
                       "in the Analytics menu lists them, and anyone signed in can check a file against its report "
                       "number on the verification page."),
          icon='file-text', link_endpoint='reports.scan_reports', roles=('admin', 'sec_admin', 'po', 'user')),
    # INTG-14 (SCM token scopes; parts A-E, F1), release 0.8.5. Admins and the
    # security team: the connection form and the discovery page are theirs.
    Entry('0.8.5', lazy_gettext("Connection test shows the token's scopes and what each feature needs"),
          lazy_gettext("A connection's form now has a \"What this token needs\" card for GitLab, GitHub, Azure DevOps "
                       "and Bitbucket: the scopes or permissions to tick, the role the account needs, and what stops "
                       "working without each, with a Copy button. Test connection reads what the provider says about "
                       "the token (GitLab and GitHub classic: its scopes and expiry date) and lists each feature as "
                       "available, missing or not confirmed; where a provider cannot say, as for a fine-grained GitHub "
                       "token or an Azure DevOps personal access token, it says so instead of guessing. A token with "
                       "more than it needs, or one about to expire, gets a warning; nothing is refused. In GitLab "
                       "repository discovery, the review step shows the account's role in each project (Reporter is "
                       "the one the dashboard needs). docs/gitlab-setup.md is new."),
          icon='key-round', link_endpoint='config.discover_projects', roles=('admin', 'sec_admin')),
    # PARSE-14 part 2 (release 0.8.5; it did not ride 0.8.4): the parser builder, for admin and sec_admin. No AI.
    Entry('0.8.5', lazy_gettext('Add a scanner from one of its reports'),
          lazy_gettext('A scanner the dashboard does not know can now be added from a sample report: upload one run, '
                       'map its fields (the builder makes a first guess from the key names), check the result with a '
                       'dry run that shows counts, field coverage, severity words and whether finding identities '
                       'repeat between two runs, then activate it. From then on uploads with that scanner name '
                       'import through it. Every saved version is kept and can be rolled back; a change that would '
                       'alter how findings are identified is refused while active findings exist. No AI is involved '
                       'yet; a format a definition cannot express becomes a request for a coded parser.'),
          icon='sparkles', link_endpoint='config.parser_builder', roles=('admin', 'sec_admin')),
    # LOGIN-04 (user decisions D1a-D3a, 2026-10-05): only what people see. No identity provider is named.
    Entry('0.8.4', lazy_gettext('Clearer words after you sign out'),
          lazy_gettext('After you sign out, the page now says that your organisation\'s sign-in provider may still '
                       'remember you, and what to do to sign in as someone else. An account that has been switched '
                       'off here is also signed out of the sign-in service at once, and the page tells you the same.'),
          icon='log-out'),
    # INTG-11 (release 0.8.4). For everyone: any signed-in user can open the CI wizard.
    Entry('0.8.4', lazy_gettext('CI wizard: Bitbucket Pipelines and the repository address'),
          lazy_gettext("The CI wizard now writes a Bitbucket Pipelines file too, next to GitLab, GitHub, Azure DevOps "
                       "and Jenkins; like Azure DevOps and Jenkins, it is marked as not tried in a real pipeline yet. "
                       "The code it writes for every CI tool now also sends the repository's web address with each "
                       "upload, taken from the CI itself and never with a password or token in it, so a project's "
                       "repository link can fill in by itself. When a project already has another address, the "
                       "project page offers the new one as a proposal instead of changing it."),
          icon='git-branch', link_endpoint='integration.wizard'),
    # SAST-06 (shipped in 0.8.2; retitled and opened to every role in 0.8.4, so the roles that never saw it get it).
    # For everyone: the route and its button need an explicit project grant (any level) or admin/sec_admin
    # (`has_explicit_project_access`), which a user of any role can hold, so the entry is not narrowed by role.
    Entry('0.8.4', lazy_gettext('Fortify: a filter file from your false positives'),
          lazy_gettext('A Fortify finding now shows its instance ID with a copy button, and the findings JSON '
                       'export carries it. On a project with Fortify findings, "Fortify filter" downloads lines for '
                       'fortify-filter.txt: one instance ID for each finding marked false positive here, with the '
                       'reason above it. Anyone with a grant on the project can download it, and so can '
                       'administrators and the security team. Mark the finding false positive first and filter it '
                       'after: an open finding that disappears from a scan is closed as mitigated.'),
          icon='funnel'),
    # INTG-09 part C (plan §3.11: "Tracker state read-back", for everyone). Released in 0.8.4.
    Entry('0.8.4', lazy_gettext('Tracker state read-back'),
          lazy_gettext("When someone closes or reopens a linked issue by hand in GitLab, GitHub, Jira or Azure Boards, "
                       "the finding page now says so under the issue button, with the tracker's own time and when it "
                       "was last read; when the tracker agrees, one quiet line says what it has. The finding itself "
                       "never changes because of the tracker. Administrators, the security team and a project's "
                       "owners can check an issue now. The project page's linked issues and the Issues report have a "
                       "Tracker column, the report a \"Differ from tracker\" count and filter, and the findings "
                       "lists an Issue filter."),
          icon='refresh-cw', link_endpoint='reports.issues'),
    # INTG-09 parts D and E (K32 a: the path and the scan switch ship switched off). Released in 0.8.4.
    # Admins: the switch and the connection page are theirs.
    Entry('0.8.4', lazy_gettext('Inbound webhooks (off by default)'),
          lazy_gettext("Your issue trackers can now tell the dashboard about an issue the moment it changes: each "
                       "connection's page has a Webhooks card with a URL and a secret shown once, and GitLab, GitHub, "
                       "Jira Cloud, Bitbucket and Azure DevOps deliveries are verified, counted and read back from the "
                       "tracker within a minute. The path is off in this installation: the switch "
                       "INTEGRATION_WEBHOOKS_ENABLED (Integrations › SCM integration › Inbound webhooks) and each "
                       "connection's own switch must both be on, and opening the dashboard to the providers is a "
                       "deployment decision. Until then polling covers the same ground every 10 minutes. A "
                       "connection's scan switch, off by default, also starts a scan on a push or a new tag: the "
                       "Environments last scanned on that branch, or on a tag, at most 20 scans an hour, and only "
                       "while Manual scans are on."),
          icon='radio', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    # INTG-09 part B. Released in 0.8.4. Admins: the Integrations page and
    # the connection page are theirs.
    Entry('0.8.4', lazy_gettext('Tracker state polling'),
          lazy_gettext("Every 10 minutes the dashboard now reads what your issue trackers say about the issues it "
                       "opened, connection by connection and in batches, within an hourly request budget of its own. "
                       "The Integrations page has a Sync column with each connection's last poll, and a connection's "
                       "page has a Polling card: the last poll, the links it reads, the requests this hour, why it is "
                       "paused, a switch to turn it off and Poll now. What the tracker says is shown, never applied to "
                       "the finding."),
          icon='refresh-cw', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    # LOGIN-05 (release 0.8.4). Job Health is for admins and the security team (security_config_required).
    Entry('0.8.4', lazy_gettext('Sign-in health on Job Health'),
          lazy_gettext('Job Health now has a Sign-in card. Every 15 minutes the dashboard checks, without signing '
                       'anyone in, that Continue still reaches your organisation\'s sign-in provider, and the card '
                       'shows the result with the reason when it does not. It also shows the sign-ins of the last 24 '
                       'hours and when the last one was, refused sign-ins of deactivated accounts, sign-ins that '
                       'failed on the way back, by reason, and the identity provider Continue goes to.'),
          icon='log-in', link_endpoint='config.job_health', roles=('admin', 'sec_admin')),
    # SEC-14 (release 0.8.4).
    Entry('0.8.4', lazy_gettext('Repository addresses are protected'),
          lazy_gettext('Only a project owner, an admin or a security admin can now point an Environment at a repository '
                       'on a connected host, because that address decides where the connection\'s credential is used. '
                       'Maintainers still edit everything else. When a CI upload reports a different repository, the '
                       'stored address stays and the project page shows the new one as a proposal to accept or '
                       'dismiss; the upload itself works as before.'),
          icon='lock'),
    # LOGIN-02 hotfix (0.8.3, user 2026-10-05).
    Entry('0.8.3', lazy_gettext('Signing in skips a step'),
          lazy_gettext('Continue on the sign-in page now takes you straight to your organisation\'s sign-in provider, '
                       'without a second sign-in page in between. The e-mail field is gone. An account that signs in '
                       'with its own password uses "Other sign-in options" under Continue.'),
          icon='log-in'),
    # LOGIN-02.
    Entry('0.8.2', lazy_gettext('A sign-in page of our own'),
          lazy_gettext('Signing in now starts on a page of ours, with your organisation\'s name and logo. If something '
                       'goes wrong, the page tells you what happened and what to do next, and after you sign out it '
                       'says so instead of dropping you on a bare sign-in form.'),
          icon='log-in'),
    # KC-02 (release 0.8.2 notes, organizer).
    Entry('0.8.2', lazy_gettext('People are shown by their names'),
          lazy_gettext('Where the application names a person (notes, status changes, approvals, the user list), it now '
                       'shows the name Keycloak holds for them instead of their login name, from that person\'s next '
                       'sign-in. People are matched by e-mail only, so two people with the same name are never mixed '
                       'up.'),
          icon='user'),
    # Fortify severity (internal plan).
    Entry('0.8.2', lazy_gettext('Fortify severities now match Fortify'),
          lazy_gettext("A Fortify finding's severity is now Fortify's own priority: the same Critical, High, Medium or "
                       "Low you see in Fortify's report and in Audit Workbench. The finding page shows how Fortify "
                       'got there, from impact and likelihood. Many findings move a step down, and their SLA '
                       "deadline follows the new severity, still counted from when the finding's SLA started. "
                       'Findings you already have follow at your next Fortify import; one whose severity changes '
                       'gets a note saying what it was before.'),
          icon='shield-check'),
    # INTG-05 part A.
    Entry('0.8.2', lazy_gettext('Each project chooses where its issues go'),
          lazy_gettext("A project's settings now have an Issue tracker target: the GitLab project, GitHub "
                       'repository, Jira project or Azure DevOps project its issues are opened in. Administrators, '
                       "the security team and the project's owners pick a connection and a target, validate it and "
                       'save; maintainers see it there too. From now on the Create issue form uses that target and '
                       'nothing else, so nobody types a path by hand any more. A project mapping you already have '
                       'keeps working until you convert it with one click, and issues you already opened stay where '
                       'they are.'),
          icon='bug'),
    # INTG-02 part C. Where an issue may be opened is the INTG-05 part A entry's ("Each project chooses ...").
    Entry('0.8.2', lazy_gettext('Issues: what the tracker says, and who can see them'),
          lazy_gettext('The finding page now shows when its issue was closed or reopened by hand on the tracker '
                       '(the finding itself does not change), when the tracker no longer has the issue (you can '
                       'create a new one), and why the last update failed. New GitLab issues are confidential, and '
                       'none are opened in a public GitHub repository.'),
          icon='bug'),
    # INTG-05 part E (the plan's second entry, after parts B, C and D).
    Entry('0.8.2', lazy_gettext('GitHub, Jira and Azure Boards keep up with GitLab'),
          lazy_gettext('Issues on GitHub, Jira and Azure Boards now work the way GitLab issues always have: they '
                       'close when the finding is fixed or dismissed, reopen when it comes back, get the comments a '
                       'risk acceptance writes, and the issue sync notices when someone closes or reopens one by '
                       "hand. Where a tracker cannot take something, like a due date on GitHub or Azure Boards, the "
                       'finding page tells you.'),
          icon='list-checks'),
    # INTG-05 part B.
    Entry('0.8.2', lazy_gettext('Open issues in GitHub repositories'),
          lazy_gettext("You can now send a project's issues to a private GitHub repository: turn Issues on for its "
                       "GitHub connection, then pick the repository in the project's settings. A public repository "
                       'is refused, and you are warned when the connection cannot push there, since GitHub then '
                       'drops labels and assignees. A fixed finding closes its issue as "completed", a false '
                       'positive or an accepted risk as "not planned", and a finding that comes back reopens its '
                       'issue.'),
          icon='github'),
    # INTG-05 part C.
    Entry('0.8.2', lazy_gettext('Open issues in Jira Cloud'),
          lazy_gettext("You can now send a project's issues to Jira Cloud: add a Jira connection with your bot "
                       "account's e-mail and API token in Integrations › Connections, then enter the project key in the "
                       "project's settings. Validate lists the issue types, priorities and security levels that Jira "
                       'project offers, so you pick them instead of guessing. Each issue links back to its finding, '
                       "closes through the project's Done status and reopens when the finding comes back."),
          icon='circle-dot'),
    # INTG-06 part A2.
    Entry('0.8.2', lazy_gettext('Choose how Jira closes and reopens your issues'),
          lazy_gettext("A Jira target's settings now have a Workflow block: pick the transition that closes or "
                       'reopens an issue, the resolution for each reason a finding closes, and a value for any other '
                       'field a transition requires. Give it a reference issue and press Check workflow to see what '
                       'would happen before a finding closes anything; nothing is changed in Jira. Left alone, an '
                       'issue still closes through the Done category.'),
          icon='git-fork'),
    # INTG-05 part D.
    Entry('0.8.2', lazy_gettext('Open issues in Azure Boards'),
          lazy_gettext("You can now send a project's issues to Azure Boards: turn Issues on for your Azure DevOps "
                       "connection, then enter the project name in the project's settings. Validate lists the work "
                       'item types, checks your area and iteration paths with Azure DevOps without creating anything, '
                       'and shows which states close and reopen a work item, whatever process the project uses. Each '
                       'work item links back to its finding, carries the severity as its priority and closes and '
                       'reopens with the finding. Work items you already opened with the old token keep working.'),
          icon='clipboard-list'),
    # INTG-04 part D.
    Entry('0.8.2', lazy_gettext('Jump from a finding to its code'),
          lazy_gettext('A code finding now has an "Open in GitLab" or "Open in GitHub" link next to its file. It '
                       'opens the line the scanner named, at the commit that was scanned when the scan recorded one, '
                       'so you read the code the scanner read.'),
          icon='external-link'),
    # INTG-07 part D. For everyone: the code link is on the finding page and the Dependency updates page is scoped to
    # the reader's Projects (INTG-13).
    Entry('0.8.2', lazy_gettext('Azure DevOps: code links and dependency updates'),
          lazy_gettext('A code finding in an Azure DevOps repository now has an "Open in Azure DevOps" link next to '
                       'its file. It opens the line the scanner named in Azure Repos, at the commit that was scanned '
                       'when the scan recorded one. The Dependency updates page also lists the Renovate and '
                       'Dependabot pull requests of your Azure DevOps repositories, next to GitHub and GitLab.'),
          icon='cloud', link_endpoint='renovate.renovate_dashboard'),
    # INTG-04 part D and INTG-13 (the page is scoped to the reader's Projects, so it is for everyone).
    Entry('0.8.2', lazy_gettext('Dependency updates: Dependabot too'),
          lazy_gettext('The Renovate page is now called Dependency updates: it lists Renovate and Dependabot pull '
                       'requests from GitHub next to the GitLab merge requests, shows which bot opened each one, and '
                       'no longer stops at the first 100 per project. It shows the updates of the Projects you have '
                       'access to, and everyone finds it under Analytics in the menu.'),
          icon='git-merge', link_endpoint='renovate.renovate_dashboard', roles=()),
    # CIGEN-03 part 2.
    Entry('0.8.2', lazy_gettext('CI integration: your pipeline in four steps'),
          lazy_gettext('Under Scans, "CI integration" asks which CI tool you use (GitLab, GitHub Actions, Azure '
                       'DevOps, Jenkins, a shell script or curl), which scanner, and which project and environment, '
                       'then gives you the code that runs the scan and uploads the report. Copy it or download it. '
                       'The code never holds a token: the page tells you where to put one, and administrators can '
                       'create it right there.'),
          icon='git-branch', link_endpoint='integration.wizard'),
    # CIGEN-03 parts 3 and 4.
    Entry('0.8.2', lazy_gettext('A page for every scanner and CI tool'),
          lazy_gettext('Each scanner now has a documentation page with the image, the command, the report it '
                       'uploads, what it closes and a ready example for every CI tool, and each CI tool has one with '
                       'its variables and how the generated code behaves. The examples come from the same code as '
                       'the wizard. The Import API document reads in Turkish when your language is Turkish.'),
          icon='file-text', link_endpoint='integration.scanner_index'),
    # ADV-23 and ADV-23b (the list filter).
    Entry('0.8.2', lazy_gettext('OS packages show what their distribution says'),
          lazy_gettext('A finding on an operating-system package now shows the distribution and release it came '
                       'from, and the distribution\'s own word on the vulnerability as the scanner reported it: '
                       'will not fix, fix deferred, not affected, end of life, and so on. Its advisory verdict says '
                       '"No advisory source" instead of "Ecosystem unknown": no distribution\'s advisories are '
                       'loaded, so these packages are not compared with one. Nothing is closed or accepted because '
                       'of it. Older findings get the status at the next scan import. On the findings lists you can '
                       'filter by it under More filters, Distribution fix status.'),
          icon='linux'),
    # ADV-19 K2 (release 0.8.2 notes). For everyone: the advisory card is on every finding page a reader can open.
    Entry('0.8.2', lazy_gettext('Advisories that point at another ecosystem'),
          lazy_gettext("When a CVE's advisories name only packages of other ecosystems (a Go server for a Python "
                       'client, say), the finding page now shows a mismatch candidate with the packages they name '
                       'instead of "No local advisory". You decide it: Agree marks the finding false positive, '
                       'Disagree keeps it and records why. Nothing closes by itself. The findings list has a new '
                       'Advisory filter, "Mismatch candidate (other ecosystems)".'),
          icon='triangle-alert', link_endpoint='dashboard.all_findings'),
    # OWASP-09b and its licence note (release 0.8.2 notes, organizer).
    Entry('0.8.2', lazy_gettext('The OWASP guide, in Turkish and with scenarios'),
          lazy_gettext('The OWASP Top 10 and API Security Top 10 guide pages now read in Turkish when your language is '
                       'Turkish, and every 2025 category has three attack scenarios. The pages say where the text comes '
                       'from and under which licence.'),
          icon='globe', link_endpoint='standards.owasp_index'),
    # INT-07.
    Entry('0.8.2', lazy_gettext('See where the data comes from'),
          lazy_gettext('The new Data sources page, in the sidebar footer, lists the open data behind your '
                       'findings: KEV, EPSS, the advisory databases and the reference data. For each one you see who '
                       'publishes it, its licence, the credit it asks for, and when it was last updated.'),
          icon='scroll', link_endpoint='data_sources.index'),
    # INTG-03 parts B and C2; SEC-082b L2 (an address change asks for the credential again).
    Entry('0.8.2', lazy_gettext('Integrations: connect more than one GitLab'),
          lazy_gettext('Settings has a new Integrations page. Add a connection for each GitLab you use, gitlab.com or '
                       'your own: its address, a token that is never shown again, an optional company CA, and what '
                       'it is used for. Test it from the page and disable it when you need to. Your current GitLab '
                       'settings keep working and are listed there too, until you save a connection for the same '
                       'GitLab, which then takes over. If you move a connection to another host or port, it asks for '
                       'the token or key again.'),
          icon='plug', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    # INTG-04 part A.
    Entry('0.8.2', lazy_gettext('Connect GitHub'),
          lazy_gettext('The Integrations page now takes GitHub too: github.com, GHE.com or your own GitHub Enterprise '
                       'Server. Connect it with a GitHub App (recommended: short-lived tokens, limited to the '
                       'repositories you pick) or a fine-grained personal access token, and test it right there. The '
                       "App's private key is checked when you save it and never shown again."),
          icon='github', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    # INTG-07 part A2.
    Entry('0.8.2', lazy_gettext('Connect Azure DevOps'),
          lazy_gettext('The Integrations page now takes Azure DevOps too: Azure DevOps Services (dev.azure.com) or '
                       'your own Azure DevOps Server collection. On Services, connect it with a Microsoft Entra '
                       'service principal (a client secret or a certificate: short-lived tokens, not tied to a person) '
                       'or a personal access token; on Server, with a personal access token. Test it right there: you '
                       'see each step. The secret, the certificate and the token are never shown again. Turn Issues '
                       'on to open Azure Boards work items through it too.'),
          icon='cloud', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    # INTG-08 part A.
    Entry('0.8.2', lazy_gettext('Connect Bitbucket'),
          lazy_gettext('The Integrations page now takes Bitbucket too: Bitbucket Cloud (your workspace on '
                       'bitbucket.org) with an API token or an access token, or your own Bitbucket Data Center with an '
                       'HTTP access token. Test it right there: you see each step, and Data Center tells you its '
                       'version. The token is never shown again. Bitbucket has no issue tracker, so issues for its '
                       'projects go to a Jira connection.'),
          icon='git-branch', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    # INTG-06 part B.
    Entry('0.8.2', lazy_gettext('Connect Jira Data Center'),
          lazy_gettext('The Integrations page now takes your own Jira Data Center (8.14 or later) next to Jira Cloud: '
                       'give its address, with its context path if it has one, and a personal access token of a bot '
                       'user. Test it right there: you see its version, who the token signs in as and whether a '
                       'project is visible. Issues then open, close through your workflow and reopen in it just as in '
                       'Jira Cloud. The token is never shown again.'),
          icon='server', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    # INTG-06 part C.
    Entry('0.8.2', lazy_gettext('Scoped Jira tokens and service accounts'),
          lazy_gettext('A Jira Cloud connection can now use a scoped API token or a service account instead of a '
                       "person's token. Pick Scoped API token / service account on the form: the dashboard asks your "
                       'Jira site for its cloud id once and talks to Atlassian through api.atlassian.com. Test '
                       'connection shows the cloud id and tells you when a token\'s scopes are too narrow.'),
          icon='key-round', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    # INTG-03 part D; SEC-082b L3 (plain http and another port are refused).
    Entry('0.8.2', lazy_gettext('Scans can clone from any connected GitLab'),
          lazy_gettext("A scan now clones through the connection of its repository's host, with that connection's "
                       'token and its company CA if it has one, so scans work on every GitLab you connect in '
                       'Integrations › Connections. A repository on a host with no connection, or with a disabled one, '
                       'is refused with a sentence that says so, and scan readiness shows the same reason. An '
                       "Environment address on plain http, or on a port other than its connection's, is refused too: "
                       "the token only ever goes to the connection's own address."),
          icon='git-branch', link_endpoint='integration_connections.list_connections', roles=('admin',)),
    # INTG-04 part B.
    Entry('0.8.2', lazy_gettext('Bring in your GitHub repositories'),
          lazy_gettext('Repository discovery (it used to be called GitLab discovery) now lists what a GitHub '
                       'connection can see, as well as GitLab projects. You see at a glance whether each repository '
                       'is private, internal or public, and a repository renamed since you imported it is recognised '
                       'instead of showing up as new. Pick the ones you want, check the suggested product and '
                       'project names, and import them in one go. A public repository can be imported and scanned; '
                       'issues are never opened in it.'),
          icon='github', link_endpoint='config.discover_projects', roles=('admin', 'sec_admin')),
    # INTG-07 part B.
    Entry('0.8.2', lazy_gettext('Bring in your Azure DevOps repositories'),
          lazy_gettext('Repository discovery now lists what an Azure DevOps connection can see, project by project, '
                       'next to your GitLab and GitHub repositories. You see each repository\'s project and whether '
                       'that project is private or public, and a repository renamed since you imported it is '
                       'recognised instead of showing up as new. Pick the ones you want, check the suggested product '
                       'and project names, and import them in one go. A public project can be imported and scanned; '
                       'issues are never opened in it.'),
          icon='cloud', link_endpoint='config.discover_projects', roles=('admin', 'sec_admin')),
    # INTG-08 part B.
    Entry('0.8.2', lazy_gettext('Bring in your Bitbucket repositories'),
          lazy_gettext('Repository discovery now lists what a Bitbucket connection can see, next to your GitLab, '
                       'GitHub and Azure DevOps repositories: a Bitbucket Cloud workspace or a Bitbucket Data Center '
                       'installation. You see each repository\'s project, its visibility and its default branch, '
                       'and a repository renamed since you imported it is recognised instead of showing up as new. '
                       'Pick the ones you want, check the suggested product and project names (they come from the '
                       'Bitbucket project, not from the workspace), and import them in one go. A public repository '
                       'can be imported and scanned; issues are never opened in it.'),
          icon='git-branch', link_endpoint='config.discover_projects', roles=('admin', 'sec_admin')),
    # KC-01.
    Entry('0.8.2', lazy_gettext('Add people from User Management'),
          lazy_gettext('You no longer have to wait for someone\'s first sign-in. Add user creates the account in '
                       'Keycloak and here, with the role you pick, and shows you a temporary password once. Each '
                       'row also has Reset password. Tick "OTP setup required" and the person sets up an '
                       'authenticator app when they sign in.'),
          icon='user-plus', link_endpoint='config.users', roles=('admin',)),
    # DAST-04 parts 1-5 (part 5: sources sent from CI). Admin and security admin only: the Product maintainers and
    # owners who also see the tab have no role of their own to name here.
    Entry('0.8.2', lazy_gettext('DAST routing: suggested rules'),
          lazy_gettext("A Product's DAST routing page now has a Suggestions tab. The findings no rule routes are "
                       'grouped by host and path prefix, and when a path or host name matches one of your Projects the '
                       'suggestion names it, with how sure the match is and why. You can also load a Kubernetes '
                       "Ingress or HTTPRoute list or an OpenAPI document, read them from a Project's repository at "
                       'a branch or tag, or have your CI send them: each suggestion then shows the line it comes '
                       'from, says when the sources agree on the Project or disagree, and lists the hosts no scan has '
                       'reached yet. Accept opens the rule form prefilled; the rule is created only when you save it. '
                       'Dismiss hides a host and prefix until you restore it.'),
          icon='lightbulb', link_endpoint='dashboard.list_products', roles=('admin', 'sec_admin')),
    # STREAM-10 (release 0.8.2 notes, organizer): it changes what the nightly close does.
    Entry('0.8.2', lazy_gettext('Replaced scan streams close more carefully'),
          lazy_gettext('When a scan stream is replaced by a new one, its findings are closed only after the new stream '
                       'has run three times (the "Stream presumed stopped after" setting). The queue digest tells you '
                       'which streams are waiting and when the close is due, so you can stop it first. The close now '
                       'follows its own switch, whether or not automatic adoption is on.'),
          icon='history', roles=('admin', 'sec_admin')),
    # ADV-25.
    Entry('0.8.2', lazy_gettext('Kernel CVEs on linux-libc-dev in container images'),
          lazy_gettext('Trivy reports Linux kernel vulnerabilities on linux-libc-dev, a package that holds only the '
                       "kernel's headers; a container runs on its host's kernel. A new rule marks these findings "
                       'false positive with a written, sourced justification. Run it first under Retroactive '
                       'actions, where you see the count before anything changes and can undo it; then turn on '
                       'its switch on the Advisory settings page for new scans. KEV and urgent findings stay open '
                       'with a note that the fix is on the host.'),
          icon='cpu', link_endpoint='config_retro.index', roles=('admin', 'sec_admin')),
    # ADV-14 phases 2-5. The switch is off by default, so the entry says what an admin can turn on, not that findings
    # are being opened.
    Entry('0.8.2', lazy_gettext('Relocated risk: CVEs a scanner put on the wrong package'),
          lazy_gettext('A new page lists the CVEs a scanner reported on the wrong package while the package the '
                       'advisory names sits in the same scan with no finding of it, with the findings that point '
                       'there. An admin can turn on derived findings (Settings → Advisory, off by default): the '
                       'application then opens a finding on the right package, closes it when the package is '
                       'upgraded, and lists it on the page, where it can be withdrawn. Retroactive actions previews '
                       'them first.'),
          icon='package-open', link_endpoint='relocated_risk.index', roles=('admin', 'sec_admin')),
    # PERF-02. The version is the next release's; the organizer sets it at release time.
    Entry('0.8.1', lazy_gettext('Faster pages'),
          lazy_gettext('The dashboard, the findings lists, the metrics pages, the developer profiles and Job Health '
                       'open faster: they ask the database far fewer questions, and the slowest ones are answered '
                       'by new indexes.'),
          icon='zap'),
    # ADV-17, ADV-18, ADV-20.
    Entry('0.8.1', lazy_gettext('More findings get an advisory verdict'),
          lazy_gettext('Findings that name only a GitHub advisory (GHSA-…) and no CVE, and Python packages from '
                       'older Trivy reports, now get an advisory verdict on the finding page, so you can see '
                       'whether the vulnerability belongs to the package at all. The advisory data now covers '
                       'Rust, Ruby and PHP packages too. The package content check closes these findings the way '
                       'it closes the others, with the same safeguards.'),
          icon='shield-check'),
    # ADV-15 (steps c and e), ADV-16.
    Entry('0.8.1', lazy_gettext('The package content check decides more often, and more carefully'),
          lazy_gettext('A Maven coordinate that carries no code, and a vulnerable version the registry has '
                       'deleted, no longer stop the content check. A jar with web resources, scripts or native '
                       'libraries is never taken as holding no code, and neither is an empty file list nobody '
                       'checked. A scan upload can bring its own content index, so the check also works without '
                       'internet access.'),
          icon='layers', roles=('admin', 'sec_admin')),
    # ADV-22 (and the ADV-21 repair).
    Entry('0.8.1', lazy_gettext('"Machine verified" means verified today'),
          lazy_gettext('The AI review card says "Machine verified" only while the advisory data still confirms '
                       'the package mismatch today. When the data has changed since the review, the card says so '
                       'instead, and the automatic false positive no longer applies that suggestion.'),
          icon='badge-check'),
    # PARSE-11, PARSE-12.
    Entry('0.8.1', lazy_gettext('CycloneDX XML and Trivy Kubernetes reports'),
          lazy_gettext("CycloneDX SBOMs in XML are read like the JSON ones, and Trivy's Kubernetes report "
                       '(trivy k8s --format json) can be uploaded as Trivy Scan. Operating system packages in an '
                       'SBOM are told apart from libraries.'),
          icon='boxes', roles=('admin', 'sec_admin', 'po')),
    # OPS-02.
    Entry('0.8.1', lazy_gettext('Night jobs run one after the other, and report times are a Mail setting'),
          lazy_gettext("The threat intelligence jobs run at night in a fixed order, KEV first. The weekly "
                       "reports' day and time are set on the Mail settings page, and stale-scan warnings go out "
                       'only between 08:00 and 18:00 Turkey time.'),
          icon='moon', roles=('admin',)),
    # INTG-02 part B. The version is the next release's; the organizer sets it at release time.
    Entry('0.8.1', lazy_gettext('Issue updates are queued, paced and retried'),
          lazy_gettext('When a finding closes or reopens, when a risk acceptance is approved or ends, and when you '
                       'create issues for many findings at once, the updates to the tracker now go through a '
                       'queue: a job delivers them within a minute, at a pace the tracker accepts, and retries one '
                       'the tracker refused instead of losing it. Approving a risk acceptance no longer waits for '
                       'the tracker, and a bulk creation carries on after a restart.'),
          icon='send'),
    # INTG-02 part A. The version is the next release's; the organizer sets it at release time.
    Entry('0.8.1', lazy_gettext('One finding, one issue, even when two people click at once'),
          lazy_gettext('Creating an issue now reserves the finding before the tracker is called, so a double '
                       'click, a bulk creation running at the same time or a second person cannot open a second '
                       'issue: the later request says that one is being created, or shows the existing link. '
                       'While it is being created the finding page says so. An issue the tracker created but the '
                       'application could not record (a restart in between) is found again and linked, instead of '
                       'a second one being opened.'),
          icon='bug'),
    # INTG-01. The version is the next release's; the organizer sets it at release time.
    Entry('0.8.1', lazy_gettext('Issue Tracking shows your projects, and every tracker'),
          lazy_gettext('The Issue Tracking page now lists the linked issues of the projects you have access to, '
                       'and shows each issue with its own tracker and number, whether it is on GitLab, GitHub, '
                       'Jira or Azure DevOps. Admins still see every project.'),
          icon='list-todo', link_endpoint='reports.issues'),
    Entry('0.8.0', lazy_gettext('What your scanner silenced arrives as a false positive'),
          lazy_gettext('When a scan report says the scanner itself suppressed a result (a SARIF suppression, a '
                       'Checkov skip, a Gosec or Semgrep result marked as ignored), that finding now arrives as a '
                       'false positive with its reason, instead of as an open finding. When the suppression is gone '
                       'from a later report, that scan reopens the finding.'),
          icon='eye-off'),
    Entry('0.8.0', lazy_gettext('Snyk Code has its own scanner'),
          lazy_gettext('Reports from snyk code test --sarif now import as the built-in Snyk Code Scan, with no custom '
                       'parser to set up. Each finding takes its severity from the level Snyk gives the result.'),
          icon='shield-check', link_endpoint='config.list_parsers', roles=('admin', 'sec_admin')),
    Entry('0.8.0', lazy_gettext('Turkish or English, your choice'),
          lazy_gettext('The language menu at the foot of the sidebar switches the interface between English and '
                       'Turkish, for you alone. Until you choose, you get the default an admin sets, which stays '
                       'English. Scan pages now show their errors in your language too.'),
          icon='globe'),
    Entry('0.8.0', lazy_gettext('Easier on a phone'),
          lazy_gettext('The overview, the project page and the sign-in page now fit a phone screen: the figures wrap '
                       'into rows, and the filter tabs scroll sideways instead of pushing the page wider.'),
          icon='house', link_endpoint='dashboard.index'),
    Entry('0.8.0', lazy_gettext('Everything that reaches the internet, on one page'),
          lazy_gettext('Connected features lists each feature that contacts another host: whether it is on, where it '
                       'goes, and what to use instead without internet access. On the settings pages, each switch '
                       'that goes out now names the hosts it needs.'),
          icon='plug', link_endpoint='config.connected_features', roles=('admin', 'sec_admin')),
    Entry('0.8.0', lazy_gettext('API tokens act only on their projects'),
          lazy_gettext('A new token names its projects or products, or all projects; a token that starts scans or '
                       'reads scan logs always needs projects. Heads-up: the shared API key still reads, imports and '
                       'gates, but can no longer start scans. Give each pipeline that starts scans its own token.'),
          icon='key-round', link_endpoint='config.api_tokens', roles=('admin', 'sec_admin')),
    Entry('0.8.0', lazy_gettext('Settings have readable names'),
          lazy_gettext('Each field on the Settings pages now shows a short name in your language, with its key '
                       'below it for setting it in the deployment\'s environment.'),
          icon='tags', roles=('admin', 'sec_admin')),
    Entry('0.7.9', lazy_gettext('Upload scan reports from any pipeline'),
          lazy_gettext('The Import API page (Scans, Import API) shows how to send a scan report from a CI pipeline '
                       'or any shell: the fields, the errors and a ready curl example. Tools can read the same '
                       'contract as OpenAPI.'),
          icon='file-up', link_endpoint='help.api_v3'),
    Entry('0.7.8', lazy_gettext('Parsers that read wrongly now show'),
          lazy_gettext('The Parsers page checks each scanner daily for the traces a misreading parser leaves: every '
                       'finding the same severity, an expected field missing, severity words no mapping knows. The '
                       'Operations page marks such a scanner, so it no longer takes months to notice.'),
          icon='activity', link_endpoint='config.list_parsers', roles=('admin', 'sec_admin')),
    Entry('0.7.8', lazy_gettext('See the scans that never arrived'),
          lazy_gettext("A project's Scan coverage panel now marks a scan stream whose CI upload was refused, with the "
                       'reason, and a regular stream that has gone quiet well past its usual rhythm. Admins see both '
                       'for every project on the Operations page, and get an email when something new shows up.'),
          icon='clock'),
    Entry('0.7.8', lazy_gettext('Libraries inside an archive get their own name'),
          lazy_gettext('When Dependency-Check finds a file inside another archive, such as swagger-ui in a WebJar, the '
                       'finding named the archive as the component and the inner file as its version. It now names '
                       'the library and its version, on existing findings too.'),
          icon='boxes'),
    Entry('0.7.8', lazy_gettext('Risk acceptances ask for a review before they end'),
          lazy_gettext('Two weeks before a risk acceptance runs out, a case now opens in the review queue for its '
                       'owner, to confirm the reasoning still holds. It was meant to since 0.4.0 but never ran.'),
          icon='clipboard-check'),
    Entry('0.7.8', lazy_gettext('More settings on the Settings page'),
          lazy_gettext("Scan import limits, the scan runner and each scanner's container resources, and the AI review "
                       'budgets and prompt limits are now on the Settings page instead of the deployment\'s '
                       'environment. Saving checks the limits against each other, for example a request above its '
                       'limit.'),
          icon='sliders-horizontal', roles=('admin', 'sec_admin')),
    Entry('0.7.7', lazy_gettext('18 more kinds of scan report'),
          lazy_gettext('Semgrep (JSON), Bandit, Gosec, SonarQube, Anchore Grype, npm audit, pip-audit, Checkov, KICS, '
                       'Nuclei, Burp Suite, Tenable Nessus, OpenVAS and GitLab\'s security reports (SAST, dependency, '
                       'container, secret detection and DAST) now have their own built-in readers, each checked '
                       'against real reports. No custom parser to set up.'),
          icon='file-up'),
    Entry('0.7.7', lazy_gettext('Each Dependency-Check advisory is its own finding'),
          lazy_gettext('Advisories without a CVE on the same package version used to share one finding, and its '
                       'severity kept changing. Each one now has its own finding, so after the next scan you may see '
                       'a few new findings on your projects: they were hidden before, not new. When a finding\'s '
                       'severity really changes, its deadline now follows the new severity, and the finding says why.'),
          icon='boxes'),
    Entry('0.7.7', lazy_gettext('Semgrep findings get the severity their rule gives'),
          lazy_gettext('Semgrep results that did not state their own level all read as Medium. They now take their '
                       'rule\'s level, so the next time Semgrep results come in, some findings move up or down, and '
                       'their priority and deadline with them.'),
          icon='code-xml'),
    Entry('0.7.7', lazy_gettext('The CVE page says whose score is whose'),
          lazy_gettext('The Severity card no longer shows a GitHub advisory\'s score as the CVE\'s own. Only NVD\'s '
                       'score is marked primary, a score worked out from a vector says "computed", and each score '
                       'names the advisories behind it.'),
          icon='list-checks'),
    Entry('0.7.7', lazy_gettext('Findings with only a GitHub advisory id count too'),
          lazy_gettext('Some scanners name a vulnerability only by its GitHub advisory id (GHSA-…). We now find its '
                       'CVE in our own advisory data, so these findings get EPSS and KEV like the rest, and the '
                       'finding page shows where the CVE came from. An advisory without a CVE opens its own page '
                       'right here.'),
          icon='shield-alert'),
    Entry('0.7.6', lazy_gettext('See what the AI compared'),
          lazy_gettext('When the AI suggests a false positive because the advisory names another package, the card '
                       'now shows both: the package this finding is on and the packages the advisory affects, with '
                       'their versions. "Advisory details" opens the CVE page right here, not GitHub.'),
          icon='bot'),
    Entry('0.7.6', lazy_gettext('Error pages that speak our language'),
          lazy_gettext("A page that doesn't exist, one you can't open, or an error on our side now shows a page in "
                       "the app's own style, with a way back. When something breaks, it gives you a reference to "
                       'pass on to your admin.'),
          icon='circle-alert'),
    Entry('0.7.6', lazy_gettext('Settings: tabs on top, and Save says what changed'),
          lazy_gettext('Each settings page now shows its sections as tabs above the content, opening on the first. '
                       'Save writes only what you changed and names it, and the audit log lists those settings with '
                       'their old and new values (never a secret\'s value).'),
          icon='sliders-horizontal', link_endpoint='config.index', roles=('admin', 'sec_admin')),
    Entry('0.7.5', lazy_gettext('Project SLA days stay as you set them'),
          lazy_gettext("Saving a project's settings, on its own page or on its product's, keeps the SLA days you "
                       'gave it and stores only the ones that differ from what it inherits. The prioritization '
                       'engine page opens again, too.'),
          icon='clock', link_endpoint='config.prioritization_engines', roles=('admin', 'sec_admin')),
    Entry('0.7.4', lazy_gettext('Little hints, now and then'),
          lazy_gettext('On the findings, queue, triage, finding and scan pages, a small card now and then shares a '
                       'tip: a use case, an edge case or a solution. How often, which kinds, or none at all: you '
                       'decide on the new My preferences page.'),
          icon='lightbulb', link_endpoint='profile.index'),
    Entry('0.7.4', lazy_gettext('What you might have missed'),
          lazy_gettext("The What's new page now also lists features that have been here for a while, and this "
                       'window picks one of them for you in every release.'),
          icon='sparkles', link_endpoint='whats_new.page'),
    Entry('0.7.4', lazy_gettext('Errors that say what went wrong'),
          lazy_gettext('When an EPSS, KEV or OSV upload does not fit, the message says which file it expects. The '
                       'package registry Test button names the problem (timeout, TLS, rejected credentials, not '
                       'found) and gives a reference you can look up in the logs.'),
          icon='circle-alert', link_endpoint='config.config_vuln_intel', roles=('admin', 'sec_admin')),
    Entry('0.7.4', lazy_gettext('The audit log names who really did it'),
          lazy_gettext("A finding's status change now records the real role of whoever made it, and every risk "
                       'acceptance that expires leaves its own row.'),
          icon='history', link_endpoint='config.audit_log', roles=('admin', 'sec_admin')),
    Entry('0.7.3', lazy_gettext('See what is waiting for you'),
          lazy_gettext('The "My queue" link in the sidebar now shows how many open findings are waiting for you.'),
          icon='inbox', link_endpoint='dashboard.my_queue'),
    Entry('0.7.3', lazy_gettext('Check GitLab projects before you import them'),
          lazy_gettext('Before anything comes in from GitLab, you can adjust the product, project and environment '
                       'names. Imported projects keep their GitLab address, and later CI uploads land right in them.'),
          icon='gitlab', link_endpoint='config.discover_projects', roles=('admin', 'sec_admin')),
    Entry('0.7.3', lazy_gettext('Is automatic false-positive marking working?'),
          lazy_gettext('The AI review settings page now tells you whether automatic false-positive marking is at '
                       'work, and if it is not, why.'),
          icon='bot', roles=('admin', 'sec_admin')),
    Entry('0.7.2', lazy_gettext('We speak Turkish now'),
          lazy_gettext('Menus, the findings list and the finding page are now in Turkish. Make yourself at home.'),
          icon='globe'),
    Entry('0.7.2', lazy_gettext('A fresh finding page'),
          lazy_gettext('What matters comes first: what the finding is, whether it can really be exploited and what '
                       'to do now. The technical details are right below.'),
          icon='file-text'),
    Entry('0.7.2', lazy_gettext('OWASP guides, right here'),
          lazy_gettext('OWASP Top 10 links now open our own guide pages: every CWE in the category, with your open '
                       'findings next to each.'),
          icon='shield', link_endpoint='standards.owasp_index'),
    Entry('0.7.2', lazy_gettext('Filter findings by CWE'),
          lazy_gettext('You can filter the findings list by CWE, and the counts on the OWASP pages take you straight '
                       'there.'),
          icon='funnel', link_endpoint='dashboard.all_findings'),
)


@dataclass(frozen=True)
class Highlight:
    """A feature that has been here for a while (WN-05). `key` is stable and never translated: the card pick uses it."""
    key: str
    title: object
    body: object
    icon: str
    link_endpoint: Optional[str] = None
    roles: tuple = ()
    # A settings key that switches the feature on for this install. Off (or unreadable) hides the highlight: a card
    # for a feature this install has switched off is misleading, which is the on-prem and air-gapped case.
    enabled_by: Optional[str] = None
    doc: Optional[str] = None         # a guide page, as on Entry (DOCS-INFRA-03)


# Only what exists, verified in the code (WN-05, 2026-09-29). Written in the same voice as ENTRIES.
HIGHLIGHTS = (
    Highlight('manual-scan', lazy_gettext('Run a scan whenever you need one'),
              lazy_gettext('Start a scan for an environment\'s branch or tag, or put one on a schedule. The results '
                           'arrive like any other import.'),
              icon='target', link_endpoint='manual_scans.run_scan_form', enabled_by='MANUAL_SCAN_ENABLED'),
    Highlight('ai-review', lazy_gettext('A second opinion from AI'),
              lazy_gettext('On the finding page, AI review weighs whether a finding is real and exploitable and shows '
                           'its reasoning. You can tell it whether you agree.'),
              icon='bot', enabled_by='AI_REVIEW_ENABLED'),
    Highlight('risk-acceptance', lazy_gettext('Accept a risk, with a second pair of eyes'),
              lazy_gettext('Request a risk acceptance from a finding; someone else approves it, and you can follow it '
                           'under Risk acceptances.'),
              icon='gavel', link_endpoint='projects.risk_acceptances_list'),
    Highlight('false-positives', lazy_gettext('All false positives in one place'),
              lazy_gettext('Every finding marked as a false positive is listed together, so nothing disappears '
                           'quietly.'),
              icon='ban', link_endpoint='projects.false_positives_list'),
    Highlight('threat-intel', lazy_gettext('See what attackers actually use'),
              lazy_gettext('KEV and EPSS badges show which findings are exploited in the wild or likely to be. The '
                           '"KEV / High EPSS" preset lists only those.'),
              icon='flame', link_endpoint='dashboard.all_findings'),
    Highlight('priority', lazy_gettext('Start with what matters most'),
              lazy_gettext('Every finding gets a priority from 0 to 1000, built from its severity, exploitability and '
                           'the project\'s context. Sort by it and start at the top.'),
              icon='arrow-down-narrow-wide', link_endpoint='dashboard.all_findings'),
    Highlight('sla', lazy_gettext('Deadlines in plain sight'),
              lazy_gettext('Findings under an SLA policy carry a deadline, and the "SLA breached" preset shows what is '
                           'overdue.'),
              icon='timer', link_endpoint='dashboard.all_findings'),
    Highlight('gitlab-issue', lazy_gettext('Turn a finding into a GitLab issue'),
              lazy_gettext('If you have developer access to the project, you can open a GitLab issue for the team '
                           'straight from the finding page.'),
              icon='git-branch'),
    Highlight('triage', lazy_gettext('Triage with presets'),
              lazy_gettext('The triage queue gathers what needs a decision; presets such as "SLA breached" and "Needs '
                           'triage" narrow it down.'),
              icon='list-checks', link_endpoint='dashboard.triage_queue', roles=('admin', 'sec_admin', 'po')),
    Highlight('review-queue', lazy_gettext('Work that needs a person'),
              lazy_gettext('The review queue lists what needs a human decision, with an owner and a due date.'),
              icon='clipboard-list', link_endpoint='dashboard.review_queue'),
    Highlight('metrics', lazy_gettext('The big picture'),
              lazy_gettext('Security posture and security flow show where you stand and how findings move over time.'),
              icon='chart-line', link_endpoint='dashboard.metrics_posture'),
    Highlight('leaderboard', lazy_gettext('How the people are doing'),
              lazy_gettext('The performance leaderboard ranks people by a score built from how well they close findings '
                           'and keep to their deadlines.'),
              icon='trophy', link_endpoint='performance.leaderboard_page'),
    Highlight('search', lazy_gettext('Find anything with Ctrl+K'),
              lazy_gettext('Projects, developers, findings: press Ctrl+K on any page and start typing.'),
              icon='search'),
    Highlight('weekly-pdf', lazy_gettext('A PDF summary every Monday'),
              lazy_gettext('Add addresses in the mail settings and managers get a PDF summary every Monday morning.'),
              icon='file-down', roles=('admin',)),
)


def highlights_for(role, highlights=None, settings=None):
    """The highlights this role can use on this install: role filter first, then each one's `enabled_by` switch."""
    highlights = HIGHLIGHTS if highlights is None else highlights
    visible = [h for h in highlights if not h.roles or role in h.roles]
    switches = {h.enabled_by for h in visible if h.enabled_by}
    if not switches:
        return visible
    switched_on = switches_on(switches, settings)
    return [h for h in visible if not h.enabled_by or h.enabled_by in switched_on]


def switches_on(keys, settings=None):
    """The keys among `keys` whose setting is on. Without a settings service every switch counts as off."""
    if settings is None:
        from flask import current_app, has_app_context
        if not has_app_context():
            return set()
        settings = current_app.config.get('SETTINGS_SERVICE')
    if settings is None:
        return set()
    keys = sorted(set(keys))
    get_many = getattr(settings, 'get_many', None)
    if callable(get_many):
        # One query for every switch (and the request memo is filled), not one per gated entry: the number of SELECTs a page
        # with the What's new window costs must not grow with each release's entries. Same database-then-environment
        # answer as `get()`, read as an on/off value the way `get_bool(key, False)` reads it.
        from services.settings_service import parse_bool
        values = get_many(keys)
        return {key for key in keys if parse_bool(values.get(key), False, key=key)}
    return {key for key in keys if settings.get_bool(key, False)}


def card_for(user_id, role, current, highlights=None, settings=None):
    """The one "Did you know?" highlight for this user in this release, or None.

    Deterministic, no storage: a stable per-user offset plus the release's position, so the same user sees the same
    card all release long and the next release (0.7.3 -> 0.7.4) always moves to the next card. The index runs over
    the visible list only (role and switches applied), so it always lands on a highlight this user can use; switching
    a feature on or off can move the card within a release.
    """
    import hashlib
    visible = highlights_for(role, highlights, settings)
    cur = _version(current)
    if not visible or cur is None:
        return None
    offset = int(hashlib.sha256(str(user_id).encode('utf-8')).hexdigest(), 16)
    step = cur.major * 10000 + cur.minor * 100 + cur.micro
    return visible[(offset + step) % len(visible)]


def _version(value):
    try:
        return Version(str(value))
    except (InvalidVersion, TypeError):
        return None


def numbered_entries(entries=None):
    """The entries whose version is a number. A placeholder version ('INT-09-OPENING') is not one and has no place in
    anything that lists versions (the user guide's inventory and release notes); the app itself never shows it."""
    return [e for e in (ENTRIES if entries is None else entries) if _version(e.version) is not None]


def _visible_to(entry, role):
    return not entry.roles or role in entry.roles


def _shown(entries, role, settings=None):
    """The entries this role sees on this install: role first, then each one's `enabled_by` switch."""
    visible = [e for e in entries if _visible_to(e, role)]
    switches = {e.enabled_by for e in visible if e.enabled_by}
    if not switches:
        return visible
    switched_on = switches_on(switches, settings)
    return [e for e in visible if not e.enabled_by or e.enabled_by in switched_on]


def version_for_new_account():
    """The `whats_new_dismissed_version` a new account row starts with (ONBOARD-01 S1): the running release, so
    the window never shows releases older than the account. None (nothing stored, BASELINE applies) when the version
    cannot be read or is not one after BASELINE, which is also what `get_app_version`'s fallback looks like. Never
    raises: an account is created either way."""
    try:
        from utils.helpers import get_app_version
        current = get_app_version()
        parsed = _version(current)
        if parsed is None or parsed <= Version(BASELINE) or len(current) > _DISMISSED_VERSION_MAX:
            return None
        return current
    except Exception as exc:
        logger.warning("What's new: the version for a new account could not be read (%s)", type(exc).__name__)
        return None


def pending(role, dismissed, current, entries=None, settings=None):
    """[(version, [entries])] the window shows, newest version first; [] when there is nothing to show."""
    entries = ENTRIES if entries is None else entries
    cur = _version(current)
    if cur is None:
        return []
    floor = _version(dismissed or BASELINE)
    grouped = {}
    for entry in _shown(entries, role, settings):
        v = _version(entry.version)
        if v is None or v > cur:
            continue
        if floor is not None and v <= floor:
            continue
        grouped.setdefault(v, []).append(entry)
    return [(str(v), grouped[v]) for v in sorted(grouped, reverse=True)][:MAX_VERSIONS]


def more_than_shown(role, dismissed, current, entries=None, settings=None):
    """True when older undismissed versions did not fit in the window."""
    entries = ENTRIES if entries is None else entries
    cur, floor = _version(current), _version(dismissed or BASELINE)
    if cur is None or floor is None:
        return False
    versions = {_version(e.version) for e in _shown(entries, role, settings)}
    return len([v for v in versions if v is not None and floor < v <= cur]) > MAX_VERSIONS


def released(role, current, entries=None, settings=None):
    """Every released version's entries for this role, newest first, for the "All what's new" page."""
    entries = ENTRIES if entries is None else entries
    cur = _version(current)
    grouped = {}
    for entry in _shown(entries, role, settings):
        v = _version(entry.version)
        if v is None or (cur is not None and v > cur):
            continue
        grouped.setdefault(v, []).append(entry)
    return [(str(v), grouped[v]) for v in sorted(grouped, reverse=True)]
