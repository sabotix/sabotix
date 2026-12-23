"""What the shared account of a public demo may open and send (services/demo_mode.py asks; deploy/demo/README.md).

The account is signed in to by anybody on the internet, so everything is closed until it is named here:

- `OPEN_PAGES`: the endpoints whose GET it may open. On these pages it reads as a security administrator does.
- `CLOSED_PAGES`: every other GET endpoint, with the reason. The table decides nothing at run time (an endpoint missing
  from both is refused); it is here so that a new route is looked at once: tests/test_site_01_demo_access.py fails until
  the route is in one of the two.
- `OPEN_WRITES`: the endpoints that take a POST from it. Nothing else does, whatever the method.

A page belongs in `CLOSED_PAGES` when reading it writes a row, reaches another host, builds a large file, or shows a
credential, an internal address, a raw log or what other people did.
"""

#: State-changing requests the shared account may send: into a session, out of it, and the language of this visitor's own
#: session. No row of the database changes.
OPEN_WRITES = frozenset({'auth.start', 'auth.logout', 'preferences.set_locale'})

OPEN_PAGES = frozenset({
    # Signing in again with an old session, and what every page loads.
    'auth.login', 'auth.callback', 'branding.get_favicon', 'branding.get_logo', 'health', 'ready', 'static',
    'locale_prompt.fragment', 'whats_new.page', 'whats_new.window',
    # Work and inventory.
    'dashboard.activity_center_data', 'dashboard.all_findings', 'dashboard.changelog', 'dashboard.developer_home',
    'dashboard.index', 'dashboard.list_products', 'dashboard.metrics', 'dashboard.metrics_flow',
    'dashboard.metrics_legacy_tab', 'dashboard.metrics_operations', 'dashboard.metrics_posture', 'dashboard.my_queue',
    'dashboard.product_detail', 'dashboard.review_queue', 'dashboard.search_api', 'dashboard.secadmin_brief',
    'dashboard.triage_queue',
    'projects.edit_finding', 'projects.edit_risk_acceptance', 'projects.false_positives_list',
    'projects.finding_details', 'projects.new_finding', 'projects.new_risk_acceptance', 'projects.project_page',
    'projects.risk_acceptances_list',
    'notes.delete_finding_note_route', 'notes.edit_finding_note_route',      # their GET only leads back to the finding
    'components.component_coverage', 'components.component_search', 'components.project_components',
    'upgrade_plan.project_upgrade_plan', 'cve.cve_detail', 'cwe.cwe_alias', 'cwe.cwe_detail', 'relocated_risk.index',
    'performance.leaderboard_page', 'developer.developer_list', 'developer.developer_profile',
    'profile.index', 'preferences.index', 'scope.options',
    'profile.person_profile',       # an invented person's only (INVENTED_PERSON)
    # Scans.
    'manual_scans.api_guide', 'manual_scans.list_jobs', 'manual_scans.run_dast_form', 'manual_scans.run_scan_form',
    'manual_scans.schedules',
    # Every scan of a demo is sample data: none can run (deploy/demo/README.md).
    'manual_scans.job_attempts_json', 'manual_scans.job_detail', 'manual_scans.job_live_json',
    'manual_scans.job_logs_json',
    'scan_definitions.definition_history', 'scan_definitions.edit_definition', 'scan_definitions.edit_template',
    'scan_definitions.new_definition', 'scan_definitions.new_template', 'scan_definitions.product_templates',
    'scan_definitions.project_definitions', 'scan_definitions.template_history', 'scan_deletion.preview',
    'dast_routing.edit_rule', 'dast_routing.index', 'dast_routing.new_rule', 'dast_routing.preview',
    'dast_routing.scan_move', 'dast_routing.scan_moves',
    'integration.agent_file', 'integration.ci_doc', 'integration.ci_index', 'integration.download',
    'integration.scanner_doc', 'integration.scanner_index', 'integration.streams', 'integration.wizard',
    'help.api_v2_findings', 'help.api_v3',
    'onboarding.ci', 'onboarding.definitions', 'onboarding.index', 'onboarding.product', 'onboarding.result',
    # Operations.
    'ci_upload_health.project_uploads', 'ci_upload_health.uploads', 'config.job_health', 'config.scan_coverage',
    'config.scan_streams',
    # Reports: the lists and the forms, not the files.
    'reports.issues', 'reports.scan_evidence_pack_new', 'reports.scan_portfolio_report_new',
    'reports.scan_project_report_new', 'reports.scan_report_delta_new', 'reports.scan_report_detail',
    'reports.scan_report_new', 'reports.scan_report_schedule_edit', 'reports.scan_report_schedule_new',
    'reports.scan_report_schedule_start', 'reports.scan_report_schedules', 'reports.scan_report_status',
    'reports.scan_report_verify', 'reports.scan_reports',
    # Governance.
    'config.config_rules', 'config.edit_prioritization_engine', 'config.exclusion_inventory',
    'config.no_fix_auto_ra_dashboard', 'config.prioritization_engines', 'config.sla_index',
    'internal_advisories.detail', 'internal_advisories.edit', 'internal_advisories.index', 'internal_advisories.new',
    'issue_rules.edit_rule', 'issue_rules.list_rules', 'issue_rules.new_rule', 'issue_rules.preview_rule',
    'issue_rules.project_section', 'issue_rules.rule_detail',
    'oss_licence_policy.config', 'oss_licence_policy.packages', 'oss_licence_policy.project_licences',
    'standards.owasp_detail', 'standards.owasp_index', 'standards.standards_redirect', 'data_sources.index',
    # Settings (only the categories in OPEN_SETTINGS), projects, access and teams.
    'config.settings', 'config.config_vuln_intel', 'config.edit_parser', 'config.list_parsers', 'config.new_parser',
    'config.parser_builder', 'config.parser_revisions',
    'config.config_engagement_environments', 'config.config_environments', 'config.config_products',
    'config.config_projects', 'config.ownership', 'config.product_access',
    'config.product_type_access', 'teams.list_teams', 'teams.team_detail',
    'userdocs.home', 'userdocs.page',
})

#: `config.settings` is one endpoint for every category. The others hold the addresses of the sign-in service, the mail
#: server, the SIEM and the scan runner, or belong to an administrator.
OPEN_SETTINGS = frozenset({'application', 'advisory', 'ai-review'})

#: How the id of an invented person starts (deploy/demo/load.py). No Keycloak account has such an id, so a profile with
#: it is never a real account's.
INVENTED_PERSON = 'demo-'

#: Query arguments that make an open page ask another host: the Run scan form resolves the branch it is given at the
#: repository's host.
CLOSED_ARGUMENTS = {'manual_scans.run_scan_form': frozenset({'ref'})}

_ADMIN = 'administrator page'
_API = 'the API is for tokens; this account has none'
_WRITES = 'opening it writes a row'
_EXPORT = 'an export: writes an audit row and builds a file'
_OUTBOUND = 'asks another host'
_LOG = 'a file or an API answer of a scan job; the job has its page'

CLOSED_PAGES = {
    **dict.fromkeys((
        'config.users', 'config.test_manager_report', 'integration_connections.edit_connection',
        'integration_connections.list_connections', 'integration_connections.new_connection',
        'scan_runners.delete_runner', 'scan_runners.edit_runner', 'scan_runners.list_runners', 'scan_runners.new_runner',
        'scan_runners.reset_runner_token'), _ADMIN),
    **dict.fromkeys((
        'api.finding_lifecycle_events', 'api.get_product', 'api.get_product_findings', 'api.health',
        'api.inconsistent_finding_flags', 'api.list_products', 'api.metrics_summary',
        'api.orphaned_risk_accepted_findings', 'api.product_sla_status', 'api.sla_summary',
        'api_v2.api_manual_scan_logs', 'api_v2.api_manual_scan_status', 'api_v2.api_scan_readiness',
        'api_v2.evaluate_policy_gate', 'api_v2.get_environments', 'api_v2.get_findings', 'api_v2.get_products',
        'api_v2.get_projects', 'api_v2.get_test_types', 'api_v2.get_tests',
        'api_v3.openapi_json', 'api_v3.scan_definitions', 'api_v3.scan_logs', 'api_v3.scan_readiness',
        'api_v3.scan_status'), _API),
    **dict.fromkeys((
        'auth.dev_login', 'config.config_findings', 'config.config_product_notifications',
        'config.config_product_risk_approval', 'config_retro.index', 'onboarding.ci_file'),
        _WRITES),
    **dict.fromkeys((
        'ci_upload_health.uploads_csv', 'components.component_export', 'components.environment_sbom',
        'components.stream_sbom', 'oss_licence_policy.packages_csv', 'projects.export_dependency_check_suppression',
        'projects.export_findings_json', 'projects.export_fortify_filter', 'reports.scan_report_download',
        'reports.scan_report_preview', 'upgrade_plan.project_upgrade_plan_csv'), _EXPORT),
    **dict.fromkeys((
        'config.discover_projects', 'config.index', 'manual_scans.scan_readiness_json', 'onboarding.repository',
        'renovate.renovate_dashboard'), _OUTBOUND),
    **dict.fromkeys((
        'manual_scans.download_report', 'manual_scans.job_logs_text', 'manual_scans.job_status_json'), _LOG),
    'config.api_tokens': 'names, prefixes and use of every token',
    'config.audit_log': 'who did what, with e-mail and client addresses',
    'config.export_audit_log': 'who did what, with e-mail and client addresses',
    'config.connected_features': 'the addresses of the mail server, the SIEM and the other services in use',
    'config.package_registries': 'addresses and accounts of internal registries',
    'internal_advisories.pending': 'matches the whole inventory for one answer',
    'internal_advisories.preview': 'writes in a transaction it then rolls back, over the whole inventory',
    'issue_target_preview.page': 'the issue trackers each project writes to, and their addresses',
    'licence.page': 'the licence of the installation',
    'onboarding.token': 'makes a token',
    'setup.index': 'what the installation has not set up yet',
    'userdocs.offline_zip': 'a large file; the user guide is open page by page',
}
