"""PROD-03 seam: the product identifiers that are NOT the admin-set site name, in one place.

`BrandingService.DEFAULT_SITE_NAME` stays the only default for the name a person sees on a page. What lives here is the rest of the product's own name: strings that code puts on the wire or into
a vendor header, where an installation's `SITE_NAME` has no say. A rename changes this file (and the machine contracts
the rebrand plan keeps, which are deliberately not here), not a dozen call sites.

Rules for this module:

* Plain constants and tiny pure builders. No Flask, no database, no settings: any caller, a script included, may import it.
* Every value is today's, byte for byte. `tests/test_prod_03_product_identity.py` pins each one and the call sites
  that read it.
* A machine contract does not belong here: the finding marker in tracker issues, the session and lock keys, the
  Kubernetes labels, the system actor addresses, the signed feed and licence format names, the CI variable names.
  The rebrand inventory (PROD-03) fences them off ("machine_contracts", "feed_format_names"), and changing one is a
  migration, not a rename.
"""

#: SIEM header fields (CEF and LEEF): what a customer's SIEM rules match on. A change is a breaking change for them.
CEF_VENDOR = 'Sabotix'
CEF_PRODUCT = 'SecOpsDashboard'
#: The APP-NAME field of the RFC 5424 syslog header that carries every SIEM line.
SYSLOG_APP_NAME = 'secops-center'

#: User-Agent of the intel feed client: `<FEED_CLIENT_NAME>/<application version> <FEED_CLIENT_PROTOCOL>`.
FEED_CLIENT_NAME = 'secops-center'
FEED_CLIENT_PROTOCOL = 'intel-feed/1'

#: User-Agent of the other outbound lookups the application makes.
THREAT_INTEL_USER_AGENT = 'SecOps-Center-Threat-Intel'

#: OpenRouter's optional attribution headers (`HTTP-Referer` and `X-Title`).
OPENROUTER_REFERER = 'https://secops-dashboard.local'
OPENROUTER_TITLE_CONNECTION_TEST = 'SecOps Dashboard Connection Test'
OPENROUTER_TITLE_AI_REVIEW = 'SecOps Dashboard AI Review'

#: The licence the product is published under, as the page footer names it (AGPL section 13: every user of a network
#: service gets a link to the source of the version they use).
LICENCE_NAME = 'AGPL-3.0'
#: The upstream source repository, filled in by the public export (rename entry `repo-url`). Until then it stays a
#: placeholder, which `source_code_url` does not take for an address: the footer names the licence and shows no link.
SOURCE_REPOSITORY_URL = 'https://github.com/sabotix/sabotix'
#: The product's website, linked by default from the page header, the footer and the sign-in page. Filled in by the
#: public export like the line above (rename entry `site-url`); until then `website_url` takes it for no address.
PRODUCT_WEBSITE_URL = 'https://sabotix.app'


def source_code_url(configured=None) -> str:
    """The address the footer's "Source code" link points at, or '' when there is none to show.

    The operator's own address (the SOURCE_CODE_URL setting; an installation that runs a modified version points it at
    that version's source) wins over `SOURCE_REPOSITORY_URL`. A value counts only when it is an http(s) address with a
    host: a placeholder, an empty value or any other scheme gives ''. The configured value is also checked here
    because it can arrive from the environment, which the settings page never validated.
    """
    return _first_web_address(configured, SOURCE_REPOSITORY_URL)


def website_url(configured=None) -> str:
    """The address the website link (header, footer, sign-in page) points at, or '' when there is none to show.

    The operator's own address (the WEBSITE_URL setting) wins over `PRODUCT_WEBSITE_URL`; what counts as an address is
    the same as for `source_code_url`.
    """
    return _first_web_address(configured, PRODUCT_WEBSITE_URL)


def _first_web_address(*candidates) -> str:
    for candidate in candidates:
        address = _web_address(candidate)
        if address:
            return address
    return ''


def _web_address(value) -> str:
    from urllib.parse import urlsplit
    text = value.strip() if isinstance(value, str) else ''
    if not text or len(text) > 2048 or any(ch.isspace() or ord(ch) < 32 for ch in text):
        return ''
    try:
        parts = urlsplit(text)
        host = parts.hostname
    except ValueError:
        return ''
    if parts.scheme.lower() not in ('http', 'https') or not host or parts.username or parts.password:
        return ''
    return text


def feed_client_user_agent(version_token: str) -> str:
    """The intel feed client's User-Agent for an application version already reduced to header-safe characters."""
    return f'{FEED_CLIENT_NAME}/{version_token} {FEED_CLIENT_PROTOCOL}'
