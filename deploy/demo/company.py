"""The fictitious company of the public demo: who exists, what they run and what happened to it in six months.

Everything here is invented. No company, product, person, repository or host is real; every address is on example.com.
The vulnerabilities the stories use are real and live in `catalog.py`.

Times are "days ago", counted from the day of the reset, so the demo never gets old.
"""

COMPANY = 'Wobblewick Freight'

#: (name, description, criticality, data classification, internet accessible, compliance scope)
PRODUCTS = (
    ('Parcel Platform', 'Books, labels and tracks every parcel of the fictitious carrier Wobblewick Freight.',
     'critical', 'confidential', True, ['pci']),
    ('Customer Portal', 'Where senders order pick-ups and follow their parcels.', 'high', 'confidential', True, []),
    ('Warehouse Operations', 'Scanners, sorters and the warehouse API behind them.', 'medium', 'internal', False, []),
    ('Back Office', 'Billing, staff portal and reporting.', 'medium', 'internal', False, []),
)

#: Where people with a named account may upload their own reports. Emptied by every reset.
TRIAL_PRODUCT = ('Trial Sandbox', 'Try your own reports here. Everybody who signs in to this demo can read what you '
                                  'upload, and it is deleted every night. Never upload real data.',
                 'low', 'public', False, [])
TRIAL_PROJECT_NAME = 'trial-sandbox-{number}'

#: (project, product, description)
PROJECTS = (
    ('parcel-api', 'Parcel Platform', 'Booking and tracking REST API (Java).'),
    ('parcel-tracking-web', 'Parcel Platform', 'Public tracking page (JavaScript).'),
    ('parcel-label-service', 'Parcel Platform', 'Prints shipping labels (Java).'),
    ('portal-web', 'Customer Portal', 'Customer portal front end (React).'),
    ('portal-bff', 'Customer Portal', 'Back end for the portal front end (Node.js).'),
    ('portal-notify', 'Customer Portal', 'E-mail and text message notifications (Python).'),
    ('warehouse-api', 'Warehouse Operations', 'Stock and shelf API (Java, Spring).'),
    ('warehouse-scanner-app', 'Warehouse Operations', 'Hand scanner web app (JavaScript).'),
    ('warehouse-sorter', 'Warehouse Operations', 'Conveyor sorter control (Python).'),
    ('office-billing', 'Back Office', 'Monthly invoicing (Java), shipped as a container image.'),
    ('office-hr-portal', 'Back Office', 'Staff portal (Python). Its pipeline stopped uploading.'),
    ('office-reports', 'Back Office', 'Scheduled business reports (Python).'),
)

#: (key, name, role, team). `key` is the local part of the address; the id is `demo-<key>`, which no Keycloak account
#: has, so none of these people can sign in.
PEOPLE = (
    ('tansy.brambleworth', 'Tansy Brambleworth', 'sec_admin', 'Security Guild'),
    ('cosmo.thistlewaite', 'Cosmo Thistlewaite', 'user', 'Security Guild'),
    ('odo.fizzlewick', 'Odo Fizzlewick', 'po', 'Parcel Crew'),
    ('juniper.noodleman', 'Juniper Noodleman', 'user', 'Parcel Crew'),
    ('barnaby.crumpet', 'Barnaby Crumpet', 'user', 'Parcel Crew'),
    ('wren.gigglesford', 'Wren Gigglesford', 'po', 'Portal Crew'),
    ('elif.bulutgezer', 'Elif Bulutgezer', 'user', 'Portal Crew'),
    ('ferris.marmalade', 'Ferris Marmalade', 'po', 'Warehouse Crew'),
    ('ines.pepperpot', 'Ines Pepperpot', 'user', 'Warehouse Crew'),
    ('mert.zerdalioglu', 'Mert Zerdalioglu', 'user', 'Back Office Crew'),
    ('dilara.kumquat', 'Dilara Kumquat', 'po', 'Back Office Crew'),
)

TEAMS = (
    ('Security Guild', 'Reviews findings and approves risk acceptances.'),
    ('Parcel Crew', 'Builds and runs the Parcel Platform.'),
    ('Portal Crew', 'Builds and runs the Customer Portal.'),
    ('Warehouse Crew', 'Builds and runs Warehouse Operations.'),
    ('Back Office Crew', 'Builds and runs the Back Office.'),
)

#: Product -> (owner of the product, developer of every project in it, team)
PRODUCT_PEOPLE = {
    'Parcel Platform': ('odo.fizzlewick', 'juniper.noodleman', 'Parcel Crew'),
    'Customer Portal': ('wren.gigglesford', 'elif.bulutgezer', 'Portal Crew'),
    'Warehouse Operations': ('ferris.marmalade', 'ines.pepperpot', 'Warehouse Crew'),
    'Back Office': ('dilara.kumquat', 'mert.zerdalioglu', 'Back Office Crew'),
}

# -- the scan streams and their findings --------------------------------------------------------------------------

#: The days a stream uploads on, before its own small offset. The last one is at most three days old.
CADENCE = (178, 150, 122, 96, 76, 62, 48, 34, 20, 9, 2)
#: office-hr-portal's pipeline broke: nothing after this many days ago.
STOPPED_DAYS_AGO = 75

#: (project, environment, scanner). One stream each. Scanner: trivy, trivy-image, grype, dependency-check, semgrep,
#: gitleaks, zap, cyclonedx.
STREAMS = (
    ('parcel-api', 'main', 'trivy'),
    ('parcel-api', 'main', 'semgrep'),
    ('parcel-api', 'release', 'grype'),
    ('parcel-tracking-web', 'main', 'trivy'),
    ('parcel-tracking-web', 'main', 'zap'),
    ('parcel-label-service', 'main', 'dependency-check'),
    ('parcel-label-service', 'main', 'gitleaks'),
    ('portal-web', 'main', 'trivy'),
    ('portal-web', 'main', 'semgrep'),
    ('portal-web', 'main', 'zap'),
    ('portal-bff', 'main', 'trivy'),
    ('portal-notify', 'main', 'trivy'),
    ('portal-notify', 'main', 'gitleaks'),
    ('warehouse-api', 'main', 'trivy'),
    ('warehouse-api', 'main', 'semgrep'),
    ('warehouse-scanner-app', 'main', 'trivy'),
    ('warehouse-scanner-app', 'main', 'cyclonedx'),
    ('warehouse-sorter', 'main', 'trivy'),
    ('warehouse-sorter', 'main', 'semgrep'),
    ('office-billing', 'main', 'trivy'),
    ('office-billing', 'release', 'grype'),
    ('office-hr-portal', 'main', 'trivy'),
    ('office-hr-portal', 'main', 'gitleaks'),
    ('office-reports', 'main', 'trivy'),
    ('office-reports', 'release', 'trivy-image'),
)


def life(item, first, until=None, back=None):
    """One finding's life in a stream: present from the upload `first` days ago; gone from the first upload `until`
    days ago or later (None: still there); present again from `back` days ago (None: it stayed away)."""
    return {'item': item, 'first': first, 'until': until, 'back': back}


#: The stories of the demo, by stream. `item` is a key of catalog.VULNERABILITIES, catalog.CODE_RULES, SECRETS,
#: ALERTS or LICENCES. Everything else in a stream is filled in by the generator.
STORIES = {
    # React2Shell: found days ago, known to be exploited, still open.
    ('portal-web', 'main', 'trivy'): [
        life('react2shell', 5), life('next-middleware', 130, until=96), life('lodash-template', 29),
    ],
    # Log4Shell inside a container image: open for weeks, well past its deadline.
    ('office-billing', 'release', 'grype'): [
        life('log4shell', 48), life('log4j-incomplete', 48), life('zlib-minizip', 122), life('expat-overflow', 62),
    ],
    # Spring4Shell.
    ('warehouse-api', 'main', 'trivy'): [
        life('spring4shell', 9), life('protobuf-dos', 34), life('text4shell', 150, until=62),
    ],
    # One library in many Projects: lodash (also portal-web above).
    ('parcel-tracking-web', 'main', 'trivy'): [life('lodash-template', 29), life('lodash-redos', 96)],
    ('portal-bff', 'main', 'trivy'): [life('lodash-template', 29), life('express-redirect', 122)],
    ('warehouse-scanner-app', 'main', 'trivy'): [life('lodash-template', 29), life('minimist-pollution', 96, until=20)],
    # A finding that was fixed and came back.
    ('warehouse-sorter', 'main', 'trivy'): [life('jinja-attribute', 150, until=96, back=20), life('urllib3-redirect', 62)],
    # Fixed ones.
    ('parcel-label-service', 'main', 'dependency-check'): [
        life('text4shell', 178, until=34), life('commons-io-dos', 76), life('jackson-nesting', 62),
        # The scanner's mistakes: the advisory of each names another package.
        life('log4shell-wrong-jar', 5), life('snakeyaml-wrong-jar', 20),
    ],
    ('parcel-api', 'main', 'trivy'): [
        life('log4shell', 178, until=150), life('snakeyaml-deserialise', 150, until=48), life('jackson-nesting', 62),
    ],
    # False alarms: a test fixture and a fake key in a test.
    ('parcel-api', 'main', 'semgrep'): [life('sql-format-test', 122), life('sql-format', 34)],
    ('portal-notify', 'main', 'gitleaks'): [life('test-credential', 122), life('webhook-url', 96, until=76)],
    # Licence policy.
    ('portal-notify', 'main', 'trivy'): [
        life('licence-mysql-connector', 122), life('licence-psycopg2', 122), life('requests-verify', 76),
    ],
    ('office-reports', 'main', 'trivy'): [
        life('licence-unidecode', 96), life('werkzeug-debugger', 62), life('pillow-eval', 5),
    ],
    # A pipeline that stopped: its findings are as old as its last upload.
    ('office-hr-portal', 'main', 'trivy'): [
        life('gunicorn-smuggling', 150), life('certifi-root', 150), life('pyyaml-load', 122),
    ],
}

#: (rule id, rule name, file, line, seed fingerprint) for Gitleaks. The secret itself is never written: the report
#: says REDACTED, as `gitleaks --redact` does.
SECRETS = {
    'test-credential': ('generic-api-key', 'Generic API Key', 'tests/fixtures/fake_credentials.py', 12),
    'webhook-url': ('slack-webhook-url', 'Slack Webhook', 'deploy/notify.env.sample', 4),
    'label-key': ('generic-api-key', 'Generic API Key', 'src/main/resources/application-dev.properties', 21),
    'hr-cloud-key': ('aws-access-token', 'AWS Access Key ID', 'scripts/backup.sh', 9),
}

#: (ZAP plugin id, name, risk code, CWE, path, method, parameter)
ALERTS = {
    'csp-missing': ('10038', 'Content Security Policy (CSP) Header Not Set', 2, '693', '/', 'GET', ''),
    'frame-options': ('10020', 'Missing Anti-clickjacking Header', 2, '1021', '/track', 'GET', 'x-frame-options'),
    'csrf-token': ('10202', 'Absence of Anti-CSRF Tokens', 2, '352', '/login', 'GET', ''),
    'cookie-httponly': ('10010', 'Cookie No HttpOnly Flag', 1, '1004', '/session', 'POST', 'sid'),
    'nosniff': ('10021', 'X-Content-Type-Options Header Missing', 1, '693', '/static/app.js', 'GET',
                'x-content-type-options'),
    'reflected-xss': ('40012', 'Cross Site Scripting (Reflected)', 3, '79', '/search', 'GET', 'q'),
}

#: (project, package, version, licence name, Trivy category)
LICENCES = {
    'licence-mysql-connector': ('mysql-connector-python', '8.0.33', 'GPL-2.0', 'restricted'),
    'licence-unidecode': ('Unidecode', '1.3.6', 'GPL-2.0-or-later', 'restricted'),
    'licence-psycopg2': ('psycopg2', '2.9.9', 'LGPL-3.0', 'restricted'),
}

#: (licence id, verdict, note)
LICENCE_POLICY = (
    ('GPL-2.0', 'deny', 'Not in anything we ship to customers.'),
    ('GPL-2.0-or-later', 'deny', 'Not in anything we ship to customers.'),
    ('LGPL-3.0', 'review', 'Allowed when linked dynamically; ask the Security Guild.'),
    ('MIT', 'allow', ''),
    ('Apache-2.0', 'allow', ''),
)

# -- decisions people took ----------------------------------------------------------------------------------------

#: False alarms: (project, scanner, item, days ago, by, reason)
FALSE_POSITIVES = (
    ('parcel-api', 'semgrep', 'sql-format-test', 90, 'tansy.brambleworth',
     'The query is built in a unit test fixture that is never deployed.'),
    ('portal-notify', 'gitleaks', 'test-credential', 70, 'cosmo.thistlewaite',
     'A made-up value used by the tests. It opens nothing.'),
)

#: Risk acceptances. Requested and approved by two different people. `expires_in` counts from the day of the reset.
#: `decided` None: still waiting for an approver.
RISK_ACCEPTANCES = (
    {'project': 'office-billing', 'scanner': 'grype', 'item': 'zlib-minizip', 'requested': 40, 'decided': 38,
     'expires_in': 90, 'requester': 'mert.zerdalioglu', 'approver': 'tansy.brambleworth',
     'name': 'zlib in the billing image: no fix from the distribution',
     'proof': 'The image never opens ZIP files; minizip is not called. Debian publishes no fixed package.',
     'recommendation': 'Move to a base image without minizip at the next rebuild.'},
    {'project': 'portal-bff', 'scanner': 'trivy', 'item': 'express-redirect', 'requested': 87, 'decided': 85,
     'expires_in': 5, 'requester': 'elif.bulutgezer', 'approver': 'tansy.brambleworth',
     'name': 'express open redirect until the gateway upgrade',
     'proof': 'Redirect targets come from a fixed list; no user input reaches them.',
     'recommendation': 'Upgrade express with the gateway migration.'},
    {'project': 'warehouse-api', 'scanner': 'trivy', 'item': 'protobuf-dos', 'requested': 2, 'decided': None,
     'expires_in': 60, 'requester': 'ines.pepperpot', 'approver': None,
     'name': 'protobuf-java until the next warehouse release',
     'proof': 'Only messages of our own sorter are parsed, inside the warehouse network.',
     'recommendation': 'Upgrade protobuf-java in the next release.'},
)
