"""SET-04: the keys the code reads that are not in a settings registry, and why each of them is fine.

A key the application reads is accounted for in exactly one place:

- a registry an admin sees: `services/setting_registry.py` (SET-02) or `SETTINGS_META` in `routes/config.py`. A family
  the code builds the key of at run time (one per scanner) is named in `REGISTERED_FAMILIES` below, and the test checks
  that the registry has its members;
- `ENV_ONLY` below: it stays in the environment, for the reason given;
- `APP_STATE`: not a setting at all, but state the application keeps in `system_setting`;
- `OWN_EDITOR`: stored in `system_setting` and edited on the page of the thing it belongs to (an upload, a project's
  token), not as a registry setting;
- `LEGACY`: an old name or a read nothing sets, still in the code; the fix is to delete the read;
- `KNOWN_GAPS`: a real setting with no registry entry. The SET-04 findings: the test stays green while the gap is
  listed here, and goes red when the key is registered (take it out of this list) or no longer read. The two it
  started with (the Threat Intel page's EPSS/KEV and No-Fix switches) are registered, and so are the intel feed's
  address and licence key that INT-03 part 3 listed here (INT-03 part 2; the key is the registry's write-only
  `secret` type), and ADV-14's derived-findings switch was registered with its phase 5. The list is empty.

`tests/test_set_04_settings_key_guard.py` scans the code for every key it reads (`tests/settings_key_scan.py` says how)
and fails when a key is in none of these places, or when an entry here is no longer true. A key with `{}` in it names
a family whose varying part is the `{}` (`CLONE_TOKEN_PROJECT_{}`). MT-05's planned scope column (`env`, `dead`) can
take its values from these lists.

Adding a key that is read from the code? Register it, so an admin can see where its value comes from. Put it here only
when it cannot be one, and write one line saying why.

The generic settings form (`routes/config.py` `update_settings`) refuses every `OWN_EDITOR` and `ENV_ONLY` name
(`listed_in`), so a crafted request cannot write past the thing's own editor or into the environment's place.
"""
import re
from functools import lru_cache

#: Stays in the environment. Bootstrap (read before the database can be), secrets, deployment wiring, process and
#: test flags, and what the platform injects.
ENV_ONLY = {
    'CACHE_REDIS_URL': 'Second name of the cache/lock connection (VALKEY_URL, then this, then REDIS_URL), opened at '
                       'boot; may carry a password.',
    'DATABASE_URL': 'The database itself: read before there is a database to hold settings, and a credential.',
    'DEMO_SHARED_ACCOUNT': 'SITE-01: the shared account of a public demo, set by the Helm chart (demo.sharedAccount) and '
                           'nowhere else; deployment wiring, not something to change in a running demo.',
    'DEMO_LINKEDIN_URL': 'SITE-01: the post a public demo links to when it asks a visitor for a comment, set by the Helm '
                         'chart (demo.linkedinUrl); read only together with DEMO_SHARED_ACCOUNT.',
    'DEMO_REQUEST_URL': 'SITE-01: where a public demo sends somebody who asks for a demo of their own, set by the Helm '
                        'chart (demo.requestUrl); read only together with DEMO_SHARED_ACCOUNT.',
    'DB_MAX_OVERFLOW': 'Connection pool size, fixed when the engine is built at boot (OPS-01); pod sizing that nobody '
                       'tunes on a running system.',
    'DB_POOL_SIZE': 'Connection pool size, fixed when the engine is built at boot (OPS-01); pod sizing that nobody '
                    'tunes on a running system.',
    'DB_POOL_TIMEOUT': 'Connection pool wait, fixed when the engine is built at boot (OPS-01); pod sizing that nobody '
                       'tunes on a running system.',
    'DISABLE_SCHEDULER': 'Process flag read at boot: keeps tests, one-off commands and the web pods of a deployment '
                         'that runs the scheduler in its own process (OPS-03) from starting APScheduler.',
    'FLASK_SECRET_KEY': 'Signs sessions and is read at boot, before the database; a secret that production refuses '
                        'to start without.',
    'GUNICORN_WORKERS': "What .docker/entrypoint.sh gives gunicorn; the application reads it only to show the pool "
                        "ceiling in Job Health (OPS-01).",
    'KUBERNETES_SERVICE_HOST': 'Injected into every pod by Kubernetes; the scan runner\'s in-cluster client falls back '
                               'to it when MANUAL_SCAN_K8S_API_URL is empty.',
    'KUBERNETES_SERVICE_PORT': 'Injected into every pod by Kubernetes; the scan runner\'s in-cluster client falls back '
                               'to it when MANUAL_SCAN_K8S_API_URL is empty.',
    'MANUAL_SCAN_CLONE_TOKEN': 'A secret, and the user\'s decision of 2026-09-28: it stays in the environment and the '
                               'page shows only whether it is set.',
    'MANUAL_SCAN_IMAGE__{}': 'Per-scanner runner image: deploy configuration, pinned by digest and not a UI choice '
                             '(user decision 2026-09-29, SET-02); ZAP alone is a registry setting '
                             '(ENV_ONLY_EXCEPTIONS, ZAP-IMAGE-UI-01).',
    'MANUAL_SCAN_IMAGE_DIGEST__{}': 'Per-scanner runner image digest: deploy configuration that goes with the image '
                                    '(user decision 2026-09-29, SET-02); ZAP alone is a registry setting '
                                    '(ENV_ONLY_EXCEPTIONS, ZAP-IMAGE-UI-01).',
    'MANUAL_SCAN_K8S_API_URL': 'Address of the cluster API the runner Jobs are created through: wiring that goes with '
                               'the token and CA files.',
    'MANUAL_SCAN_K8S_CA_CERT_FILE': 'Path of the cluster CA file mounted into the pod: deployment wiring.',
    'MANUAL_SCAN_K8S_TOKEN_FILE': 'Path of the mounted cluster token; it is read from a file so that the token never '
                                  'enters system_setting.',
    'MANUAL_SCAN_SERVICE_TAG': 'The service name manual scans import under; changing it forks every scan stream.',
    'OIDC_VERIFY_SSL': 'Turns off TLS verification of the login provider: a security relaxation read once at login '
                       'setup, kept off the settings page on purpose (SET-01).',
    'PROXY_FIX_X_FOR': 'Trusted proxy hops, decided at boot and never relaxed from the page (SEC-03): default 0, '
                       'production 1.',
    'PROXY_FIX_X_PROTO': 'Trusted proxy hops for the scheme, decided at boot and never relaxed from the page (SEC-03): '
                         'default 0, production 1.',
    'PYTEST_CURRENT_TEST': 'Set by pytest itself; the audit-actor guard raises only under test '
                           '(finding_state_service).',
    'REDIS_URL': 'Third name of the cache/lock connection (VALKEY_URL, CACHE_REDIS_URL, then this), opened at boot; '
                 'may carry a password.',
    'SECOPS_LICENCE_REQUIRED': "Deployment flag (INT-03, user decision K1 = 2): the customer's chart sets it to make "
                               'a licence required. A page must not be able to turn off a commercial control, so it '
                               'is read from the environment only (licence_service.licence_required).',
    'SECOPS_SKIP_DOTENV': 'Process flag read before anything else: skip loading a local .env. The test suite sets it.',
    'SETTINGS_ENCRYPTION_KEY': 'SEC-24: the key that seals the secret rows of system_setting (services/secret_seal.py). '
                               'It must never be stored in the database it protects.',
    'SETTINGS_ENCRYPTION_KEY_PREVIOUS': 'SEC-24: the key before a rotation, still accepted for opening sealed values '
                                        '(never for sealing); kept out of the database like the key itself.',
    'SKIP_MIGRATIONS': 'Process flag: skip the boot-time migration run, for scripts and tests.',
    'TESTING': 'Test-run flag: migrations skip their database-wide lock. Set by the test suite, never in production.',
    'VALKEY_URL': 'The cache, session and scheduler-lock connection, opened at boot; may carry a password.',
}

#: Names a family entry of `ENV_ONLY` does not cover, because they are settings after all. ZAP-IMAGE-UI-01 (owner decision
#: 2026-10-25, release 0.9.2.1) changed the 2026-09-29 SET-02 decision for ZAP only: its image and digest are a Settings
#: Runner choice (`setting_registry`), admin only and audited. Every other `MANUAL_SCAN_IMAGE__<SCANNER>` stays env-only.
ENV_ONLY_EXCEPTIONS = frozenset({'MANUAL_SCAN_IMAGE__ZAP', 'MANUAL_SCAN_IMAGE_DIGEST__ZAP'})

#: Not a setting: state the application keeps in `system_setting`, written by the code and read back by it.
APP_STATE = {
    'INTEL_LICENCE_LAST_SEEN': 'PROD-05 clock check: the latest server time seen while the installed licence was in '
                               'place, capped at its end; written by the licence check, never edited.',
    'LICENCE_TRUSTED_TIME': 'PROD-05 clock check: the latest time signed licence or feed data has named; written by '
                            'the licence check, never edited.',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL': 'The legacy global quota-cooldown time, still written for a rolling deploy; the '
                                      'per-provider keys replaced it.',
    'AI_GATEWAY_ACKNOWLEDGED_AT': 'When an administrator accepted the included AI service\'s data notice (INT-06-G), written '
                                  'with the switch.',
    'AI_GATEWAY_INSTALLATION_ID': 'A random UUID made once by the installation for the AI gateway\'s Idempotency-Key '
                                  '(INT-06-G). Not a secret; it names nothing about the customer.',
    'AI_GATEWAY_NOTICE_VERSION': 'The version of the included AI service\'s data notice that was accepted (INT-06-G); a '
                                 'newer notice needs a new acceptance.',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__{}': 'Per-provider quota-cooldown time, written when a provider reports that its '
                                          'quota is exhausted.',
    'NO_FIX_ROUTE_REQUEUE_CURSOR': 'Where the No-Fix route-requeue pass resumes.',
    'NO_FIX_ROUTE_REQUEUE_CURSOR:{}': 'Where the No-Fix route-requeue pass resumes, per registry route.',
    'PACKAGE_REGISTRY_ROUTING_REVISION': 'Counter bumped when a registry route changes; it invalidates No-Fix checks '
                                         'that are in flight.',
    'PARSER_HEALTH_SNAPSHOT': 'The last parser-health snapshot (JSON), cached between page views.',
    'REVIEW_CASE_RA_SWEEP_CURSOR': 'Where the daily review-case risk-acceptance sweep resumes.',
    'REVIEW_CASE_STALE_SWEEP_CURSOR': 'Where the daily review-case stale sweep resumes.',
    'SCAN_STREAM_QUEUE_DIGEST_FINGERPRINT': 'Fingerprint of the last operator-queue digest, so an unchanged queue does '
                                            'not notify again.',
    'THREAT_INTEL_DOWNLOADS_DECISION': 'INTEL-ON-01: that an administrator answered the threat intelligence question, '
                                       'and how (on or off); written once with the answer, never edited.',
    'UPLOAD_HEALTH_DIGEST_STATE': 'What the last upload-health digest reported (JSON).',
    'VULN_INTEL_KEV_LAST_CATALOG_VERSION': 'The last KEV catalog version fetched.',
}

#: Stored in `system_setting` and edited on the page of the thing it belongs to, not as a registry setting.
OWN_EDITOR = {
    'CLONE_TOKEN_PRODUCT_{}': "A product's own clone token, set on the product page (update_product_detail): a secret "
                              "that belongs to the object.",
    'CLONE_TOKEN_PROJECT_{}': "A project's own clone token, set on the project page (update_project_settings): a "
                              "secret that belongs to the object.",
    'FAVICON_BASE64': 'Branding upload: an image, not a value, with its own upload and reset endpoints '
                      '(/config/branding/*).',
    'FAVICON_MIME': 'Branding upload: the favicon\'s type, written with the image by /config/branding/*.',
    'AI_GATEWAY_ENABLED': 'The included AI service switch (INT-06-G): it sends reviews, with source code, to a third party, '
                          'so it is turned on only by services/ai_gateway_service.enable (the data notice accepted and '
                          'recorded with it, one audited commit) and off by disable. The generic settings form refuses it.',
    'AI_GATEWAY_PRIORITY': 'The included AI service\'s place in the provider order (INT-06): set on the admin card of the '
                           'AI Review tab (services/ai_gateway_service.set_priority, audited), because putting the '
                           'gateway ahead of the customer\'s own provider is the administrator\'s decision, like the switch.',
    'AZURE_DEVOPS_TOKEN': 'Older GitLab, GitHub, Jira and Azure DevOps setting (INTG-03; the SCM Integration tab left in INTG-SCM-TAB-RETIRE-01 part D): no field writes it any more. The environment or an earlier save holds the value, the legacy bridge (connections.legacy_virtual_connections) reads it, and an administrator clears a database copy on Integrations › Connections, Legacy settings (clear_legacy_setting).',
    'GITHUB_API_TOKEN': 'Older GitLab, GitHub, Jira and Azure DevOps setting (INTG-03; the SCM Integration tab left in INTG-SCM-TAB-RETIRE-01 part D): no field writes it any more. The environment or an earlier save holds the value, the legacy bridge (connections.legacy_virtual_connections) reads it, and an administrator clears a database copy on Integrations › Connections, Legacy settings (clear_legacy_setting).',
    'GITLAB_API_TOKEN': 'Older GitLab, GitHub, Jira and Azure DevOps setting (INTG-03; the SCM Integration tab left in INTG-SCM-TAB-RETIRE-01 part D): no field writes it any more. The environment or an earlier save holds the value, the legacy bridge (connections.legacy_virtual_connections) reads it, and an administrator clears a database copy on Integrations › Connections, Legacy settings (clear_legacy_setting).',
    'GITLAB_URL': 'Older GitLab, GitHub, Jira and Azure DevOps setting (INTG-03; the SCM Integration tab left in INTG-SCM-TAB-RETIRE-01 part D): no field writes it any more. The environment or an earlier save holds the value, the legacy bridge (connections.legacy_virtual_connections) reads it, and an administrator clears a database copy on Integrations › Connections, Legacy settings (clear_legacy_setting).',
    'JIRA_API_TOKEN': 'Older GitLab, GitHub, Jira and Azure DevOps setting (INTG-03; the SCM Integration tab left in INTG-SCM-TAB-RETIRE-01 part D): no field writes it any more. The environment or an earlier save holds the value, the legacy bridge (connections.legacy_virtual_connections) reads it, and an administrator clears a database copy on Integrations › Connections, Legacy settings (clear_legacy_setting).',
    'JIRA_EMAIL': 'Older GitLab, GitHub, Jira and Azure DevOps setting (INTG-03; the SCM Integration tab left in INTG-SCM-TAB-RETIRE-01 part D): no field writes it any more. The environment or an earlier save holds the value, the legacy bridge (connections.legacy_virtual_connections) reads it, and an administrator clears a database copy on Integrations › Connections, Legacy settings (clear_legacy_setting).',
    'JIRA_URL': 'Older GitLab, GitHub, Jira and Azure DevOps setting (INTG-03; the SCM Integration tab left in INTG-SCM-TAB-RETIRE-01 part D): no field writes it any more. The environment or an earlier save holds the value, the legacy bridge (connections.legacy_virtual_connections) reads it, and an administrator clears a database copy on Integrations › Connections, Legacy settings (clear_legacy_setting).',
    'INTEGRATION_CONNECTION_{}_SECRET': "An integration connection's credential (INTG-03), write-only: set and "
                                        "cleared on Integrations › Connections only (connections.store_secret and "
                                        "drop_secret, through routes/integration_connections.py, save_azure_devops, "
                                        "save_bitbucket and save_jira).",
    'INTEGRATION_CONNECTION_{}_WEBHOOK_SECRET': "An integration connection's inbound webhook secret (INTG-09 part D), "
                                                "write-only: generated and rotated on the connection page only "
                                                "(connections.store_webhook_secret and drop_webhook_secret, through "
                                                "routes/integration_connections.py), shown once, read by the "
                                                "webhook endpoint's verifier.",
    'INTEGRATION_CONNECTION_{}_WEBHOOK_SIGNING_TOKEN': "The signing token GitLab generated for a connection's "
                                                       "inbound webhook (INTG-09 follow-up), write-only: pasted and "
                                                       "cleared on the connection page's Webhooks card only "
                                                       "(connections.store_webhook_signing_token and "
                                                       "drop_webhook_signing_token, through "
                                                       "routes/integration_connections.py), never shown again, read "
                                                       "by the webhook endpoint's verifier.",
    'INTEL_LICENCE': 'The installed licence file (INT-03): a signed document, not a value. Only '
                     'licence_service.install_licence writes it, for the licence form on the Vuln Intelligence card '
                     '(INT-03 part 2) and the renewal from the feed service (part 4).',
    'PACKAGE_REGISTRY_{}_SECRET': "A package registry profile's credential, saved with the profile under Package "
                                  "registries (save_package_registry).",
    'DAST_LOGIN_{}_SECRET': "A DAST scan login's secret (DAST-20-D: the client secret or the scan user's password), "
                            "write-only: written and replaced on the Hosts tab of a product's DAST routing page "
                            "(dast_login_service.add_login and replace_secret), deleted with the login, read only "
                            "by dast_login_service.dispatch_material into the attempt's Kubernetes Secret.",
    'SCAN_REPORT_SIGNING_CERT_INFO': "The scan report signing key's certificate summary (RPT-03), public: written "
                                     "with the key by scan_report_signing.install_signing_key only.",
    'SCAN_REPORT_SIGNING_PASSWORD': "The scan report signing key's password (RPT-03), write-only: set and cleared "
                                    "with the key on the Electronic seal card (scan_report_signing.install_signing_key "
                                    "and remove_signing_key), or from the environment.",
    'SCAN_REPORT_SIGNING_PKCS12': "The scan report signing key (RPT-03): a PKCS#12 file, not a value, write-only. "
                                  "Only the Electronic seal card's upload (scan_report_signing.install_signing_key) "
                                  "writes it; it may come from the environment instead.",
    'SITE_LOGO_BASE64': 'Branding upload: an image, not a value, with its own upload and reset endpoints '
                        '(/config/branding/*).',
    'SITE_LOGO_MIME': 'Branding upload: the logo\'s type, written with the image by /config/branding/*.',
}

#: Old names still read as a fallback, and reads that nothing sets (SET-01 "dead"). Delete the read.
LEGACY = {
    'MAIL_DEFAULT_SENDER': 'Read from the environment at boot and replaced by MAIL_USERNAME on every send '
                           '(email_service): the value never reaches a mail.',
    'OPENROUTER_API_KEY': 'Old name of OPENAI_API_KEY, read as a fallback by ai_review_service.openrouter_api_key '
                          '(not when the stored OPENAI_API_KEY cannot be read, SEC-24); the page writes only the new '
                          'name.',
    'SIEM_SYSLOG_HOST': 'Old name of SIEM_HOST, read as a fallback (siem_service, outbound_registry).',
    'SIEM_SYSLOG_MODE': 'Old name of SIEM_PROTOCOL, read as a fallback (siem_service, outbound_registry).',
    'SIEM_SYSLOG_PORT': 'Old name of SIEM_PORT, read as a fallback (siem_service, outbound_registry).',
}

#: KNOWN GAPS, SET-04 findings: real settings with no registry entry. Register one, then delete its line here.
#: Both it started with, NO_FIX_AUTO_RA_ENABLED and VULN_INTEL_AUTO_FETCH_ENABLED, are registered (SET-02 follow-up,
#: 2026-09-30); the Threat Intel page no longer writes them itself. INTEL_FEED_URL and INTEL_FEED_LICENCE_KEY (INT-03
#: part 3) are registered too (INT-03 part 2).
KNOWN_GAPS = {}

#: Keys the code builds at run time whose members are all in the registry: one SettingSpec per scanner and field.
REGISTERED_FAMILIES = {
    f'MANUAL_SCAN_RESOURCES__{{}}__{field}': 'Registered once per scanner and for the build sandbox: '
                                             'setting_registry.RESOURCE_FIELDS x RESOURCE_ROWS (resource_key).'
    for field in ('CPU_REQUEST', 'CPU_LIMIT', 'MEMORY_REQUEST', 'MEMORY_LIMIT', 'STORAGE_REQUEST', 'STORAGE_LIMIT')
}

#: Places that look a key up by a name the scan cannot read off the code, acknowledged by (file, function). Each one
#: is bounded by a table that is itself checked: the registries, or the declarations the scan reads (`enabled_by`,
#: `settings_keys`).
DYNAMIC_READERS = {
    ('routes/config.py', 'delete_package_registry'): 'The registry profile\'s own secret, PACKAGE_REGISTRY_{}_SECRET '
                                                     '(OWN_EDITOR).',
    ('routes/config.py', 'reset_registry_setting'): 'Resets one registry key; setting_registry.reset refuses a key the '
                                                    'registry does not own.',
    ('routes/config.py', 'reveal_setting'): 'Shows one SETTINGS_META secret by key; any other key, a registry '
                                            'secret included, is refused.',
    ('routes/config.py', 'save_package_registry'): 'The registry profile\'s own secret, PACKAGE_REGISTRY_{}_SECRET '
                                                   '(OWN_EDITOR).',
    ('routes/config.py', 'settings'): 'The settings page walks SETTINGS_META: its keys are the registered ones.',
    ('routes/integration_connections.py', 'clear_legacy_setting'): 'Clears one of the seven legacy SCM settings '
                                                                    '(connections.LEGACY_SETTING_KEYS); any other key '
                                                                    'answers 404.',
    ('services/integrations/connections.py', 'legacy_setting_rows'): 'Reads the seven legacy SCM settings '
                                                                      '(LEGACY_SETTING_KEYS) in one query for the '
                                                                      'Legacy settings card.',
    ('services/scan_report_signing.py', '_stored_many'): 'Reads the signing key and its password '
                                                         '(SCAN_REPORT_SIGNING_PKCS12, SCAN_REPORT_SIGNING_PASSWORD) in '
                                                         'one statement, so a rotation never pairs the old file with '
                                                         'the new password (RPT-03 review fixes).',
    ('routes/config.py', 'update_settings'): 'Saves only the SETTINGS_META fields the form carries: a key the '
                                             'registry owns is skipped, and any other key (OWN_EDITOR and ENV_ONLY '
                                             'names included) is ignored and logged.',
    ('services/branding_service.py', 'BrandingService.get_branding_context'): 'Reads its seven keys (SITE_NAME, '
                                                                               'HEADER_TEXT, FOOTER_TEXT, '
                                                                               'SITE_LOGO_MIME, FAVICON_MIME, '
                                                                               'DEFAULT_LOCALE, SOURCE_CODE_URL) '
                                                                               'and the sidebar\'s '
                                                                               'RENOVATE_REFRESH_ENABLED in one '
                                                                               'get_many().',
    ('routes/dashboard.py', '_prefetch_metrics_settings'): 'Reads in one get_many() the keys the three metrics '
                                                           'pages go on to read one by one (each is named at its '
                                                           'own get(); this only fills the per-request memo).',
    ('services/intel_onboarding_service.py', '_prefetch'): 'Reads in one get_many() the decision (APP_STATE) and the '
                                                           'registry keys the threat intelligence card reads by name '
                                                           'right after it.',
    ('routes/projects.py', 'finding_details'): 'Reads in one get_many() the FINDING_PAGE_SETTING_KEYS the finding '
                                                'page goes on to read one by one (each is named at its own get(); '
                                                'this only fills the per-request memo).',
    ('routes/dashboard.py', '_prefetch_workbench_settings'): 'Reads in one get_many() the four keys a findings '
                                                             'workbench load goes on to read one by one '
                                                             '(EPSS_THRESHOLD, EXCLUDED_TYPES, INCLUDED_PROJECTS, '
                                                             'CPE_CHECK_ENABLED); it only fills the per-request '
                                                             'memo.',
    ('services/findings_service.py', 'FindingsService.get_grading_settings'): 'Reads the fourteen grading keys of '
                                                                               'GRADING_SETTING_DEFAULTS (all in '
                                                                               'SETTINGS_META) in one get_many().',
    ('services/intel_feed_client.py', '_read_enabled_snapshot'): 'Reads the three FEED_SETTING_KEYS in one '
                                                                  'get_many(), so the get() calls of feed_enabled() '
                                                                  'are answered from the request memo.',
    ('services/coverage_service.py', 'read_coverage_policy'): 'Reads the two Coverage policy keys, COVERAGE_FRESHNESS_DAYS '
                                                              'and COVERAGE_EXPECTED_CATEGORIES (FRESHNESS_KEY and '
                                                              'EXPECTED_KEY, both registry keys), in one get_many(), '
                                                              'so a report spends one statement on them (AUD-01).',
    ('services/integrations/connections.py', 'webhook_secret_of'):"A connection's inbound webhook secret, its own "
                                                                 'INTEGRATION_CONNECTION_{}_WEBHOOK_SECRET '
                                                                 '(OWN_EDITOR), named by the row\'s '
                                                                 'webhook_secret_setting_key (INTG-09 part D).',
    ('services/integrations/connections.py', 'secret_of'): "A connection's credential: a saved one's own "
                                                         'INTEGRATION_CONNECTION_{}_SECRET (OWN_EDITOR), or a virtual '
                                                         "one's legacy key, which connections.LEGACY_SETTING_KEYS "
                                                         'names literally (GITLAB_API_TOKEN, GITHUB_API_TOKEN, '
                                                         'JIRA_API_TOKEN, AZURE_DEVOPS_TOKEN).',
    ('services/integrations/connections.py', 'secret_source'): 'Whether the credential secret_of reads is set, and '
                                                             'where (database row or environment): the same keys, '
                                                             'never their value.',
    ('services/package_registry_service.py', 'RegistryCatalog._target'): 'The registry profile\'s own secret, '
                                                                          'PACKAGE_REGISTRY_{}_SECRET (OWN_EDITOR).',
    ('services/integrations/connections.py', 'secret_state'): 'Whether the credential secret_of reads is set, unset '
                                                            'or stored but unreadable (SEC-24): the same keys, '
                                                            'never their value.',
    ('routes/config.py', 'test_package_registry'): 'Whether the registry profile\'s own secret, '
                                                   'PACKAGE_REGISTRY_{}_SECRET (OWN_EDITOR), is stored but '
                                                   'unreadable, before its Test sends anything (SEC-24).',
    ('services/scan_runner_service.py', '_build_sandbox_for'): 'The login of the Maven and NuGet registry profiles a '
                                                              'scan froze, PACKAGE_REGISTRY_{}_SECRET (OWN_EDITOR), '
                                                              'named by the profile; read through '
                                                              'manual_scan_service.scan_credential, which refuses '
                                                              'the scan when it cannot be opened (SEC-24).',
    ('services/scan_runner_service.py', '_image_registry_for'): 'The login of the image registry profile a scan '
                                                               'froze, PACKAGE_REGISTRY_{}_SECRET (OWN_EDITOR), named '
                                                               'by the profile; read through '
                                                               'manual_scan_service.scan_credential (SEC-24).',
    ('services/retro_service.py', 'settings_snapshot'): 'Reads the keys a retroactive action declares in '
                                                        '`settings_keys`, which the scan reads as declarations.',
    ('services/setting_registry.py', 'current'): 'The registry reads its own registered keys.',
    ('services/setting_registry.py', 'save'): 'The registry reads and writes its own registered keys.',
    ('services/setting_registry.py', 'section_view'): 'The registry reads its own registered keys.',
    ('services/whats_new.py', 'switches_on'): 'Reads the keys a highlight or hint names in `enabled_by`, which the '
                                              'scan reads as declarations.',
}

#: name -> entries, in the order the guard test reports them.
CATEGORIES = {
    'REGISTERED_FAMILIES': REGISTERED_FAMILIES,
    'ENV_ONLY': ENV_ONLY,
    'APP_STATE': APP_STATE,
    'OWN_EDITOR': OWN_EDITOR,
    'LEGACY': LEGACY,
    'KNOWN_GAPS': KNOWN_GAPS,
}


@lru_cache(maxsize=None)
def _family(template):
    """`PACKAGE_REGISTRY_{}_SECRET` as a regular expression over its members (the `{}` part is never empty)."""
    return re.compile(re.escape(template).replace(re.escape('{}'), '.+'))


def listed_in(key, *categories):
    """Whether `key` is an entry of one of `categories` (this module's lists): by name, or as a member of a family
    entry, so `PACKAGE_REGISTRY_7_SECRET` is listed through `PACKAGE_REGISTRY_{}_SECRET`. A name in
    `ENV_ONLY_EXCEPTIONS` (ZAP's image) is not listed in `ENV_ONLY`, whatever family it would match."""
    return any((key in entries or any(_family(t).fullmatch(key) for t in entries if '{}' in t))
               and not (entries is ENV_ONLY and key in ENV_ONLY_EXCEPTIONS)
               for entries in categories)


#: SEC-24: the `system_setting` rows that hold a secret, by name. Together with SECRET_FAMILIES this is the one list of
#: them; `routes/config.py` `SECRET_SETTING_KEYS`, `setting_registry.SECRET_KEYS` and
#: `connections.LEGACY_SECRET_KEYS` are subsets of it (tests/test_set_04_settings_key_guard.py checks).
SECRET_NAMES = frozenset({
    # The older settings page (routes/config.py SECRET_SETTING_KEYS).
    'API_KEY', 'AZURE_DEVOPS_TOKEN', 'CUSTOM_OPENAI_API_KEY', 'GITHUB_API_TOKEN', 'GITLAB_API_TOKEN',
    'GOOGLE_AI_STUDIO_API_KEY', 'JIRA_API_TOKEN', 'KEYCLOAK_CLIENT_SECRET', 'MAIL_PASSWORD', 'OPENAI_API_KEY',
    # The registry's `secret` type (setting_registry.SECRET_KEYS).
    'INTEL_FEED_LICENCE_KEY', 'NVD_API_KEY', 'SCAN_REPORT_TSA_PASSWORD',
    # The Electronic seal card (scan_report_signing): the key file and its password. Its certificate summary,
    # SCAN_REPORT_SIGNING_CERT_INFO, is public and is not here.
    'SCAN_REPORT_SIGNING_PKCS12', 'SCAN_REPORT_SIGNING_PASSWORD',
    # Written only by migration 005 from the environment; nothing reads it, a row may exist.
    'GITLAB_CLIENT_SECRET',
    # Old name of OPENAI_API_KEY (LEGACY): still read through SettingsService, so a row from an earlier save may exist.
    'OPENROUTER_API_KEY',
})

#: SEC-24: families of secret rows; `{}` is the varying part (an id). Each is an OWN_EDITOR family.
SECRET_FAMILIES = (
    'INTEGRATION_CONNECTION_{}_SECRET',
    'INTEGRATION_CONNECTION_{}_WEBHOOK_SECRET',
    'INTEGRATION_CONNECTION_{}_WEBHOOK_SIGNING_TOKEN',
    'PACKAGE_REGISTRY_{}_SECRET',
    'DAST_LOGIN_{}_SECRET',
    'CLONE_TOKEN_PRODUCT_{}',
    'CLONE_TOKEN_PROJECT_{}',
)


def is_secret_key(key):
    """Whether the `system_setting` row `key` holds a secret by its name (SEC-24). A row whose `is_secret` column is
    true counts as secret too; that is the caller's half of the rule. `INTEL_LICENCE` (a signed document) and
    `SCAN_REPORT_SIGNING_CERT_INFO` (a public summary) are not secrets."""
    return isinstance(key, str) and (key in SECRET_NAMES or any(_family(t).fullmatch(key) for t in SECRET_FAMILIES))
