"""INT-07: the Data sources page -- every open data source the application uses, with its licence and attribution.

CC BY 4.0 (section 3(a)) asks for attribution where the data is used, so the page is for every signed-in user, not
only administrators. It reads local tables and the outbound registry only; it makes no outbound call and adds no
setting.

- Whether a source is connected now comes from `outbound_registry.evaluate()`, the same answer Connected features
  gives; this module has no state logic of its own.
- The last update is the newest `n_vuln_intel_ingest_log` row of the source, the applied intel feed package, the
  newest successful `scheduled_job_run` of the job that asks the source, or the database date the last scan recorded.
- Licences were read at each publisher's primary source on 2026-10-04 (the table "Lisans doğrulaması" in
  internal plan INT-07 quotes every sentence relied on, with its URL); `verified=False` marks
  what could not be confirmed there (Trivy DB's data; an OSV prefix missing from PREFIXES). A licence name stays as
  published ("CC BY 4.0") in every language; the attribution text is the publisher's own wording, so it stays in
  English too.
- OSV is an aggregator: its records keep the licence of the database they come from, which the advisory id prefix
  names. One GROUP BY over `n_advisory_intel` counts them; the result is cached for five minutes (raw values only).
"""
import logging
from dataclasses import dataclass
from typing import Optional

from flask import current_app
from flask_babel import lazy_gettext
from sqlalchemy import func, literal_column
from services.advisory_intel_sources import feed_rows

logger = logging.getLogger(__name__)

CACHE_TTL = 300
_COUNTS_CACHE_NAME = 'data_sources:counts'

CC_BY_URL = 'https://creativecommons.org/licenses/by/4.0/'
CC0_URL = 'https://creativecommons.org/publicdomain/zero/1.0/'
CC_BY_SA_URL = 'https://creativecommons.org/licenses/by-sa/4.0/'
APACHE_URL = 'https://www.apache.org/licenses/LICENSE-2.0'
OSV_DATA_URL = 'https://google.github.io/osv.dev/data/'


@dataclass(frozen=True)
class Licence:
    name: object                    # as published, never translated ("CC BY 4.0"); a description is lazy_gettext
    url: Optional[str] = None
    #: False: the name is what an aggregator lists, or what we know second hand; not checked at the publisher.
    verified: bool = True
    share_alike: bool = False


CC_BY = Licence('CC BY 4.0', CC_BY_URL)
CC0 = Licence('CC0 1.0', CC0_URL)
CC_BY_SA = Licence('CC BY-SA 4.0', CC_BY_SA_URL, share_alike=True)


@dataclass(frozen=True)
class Source:
    key: str
    group: str
    name: object                    # a proper name, not translated; lazy_gettext only for our own feature
    publisher: str
    url: str
    takes: object                   # lazy_gettext: what the application takes from it
    licence: Licence
    attribution: str = ''           # the publisher's requested wording, in English
    paths: tuple = ()               # outbound_registry keys whose state the row shows
    count: Optional[str] = None     # which record count the row shows (see _counts)


#: Group key -> heading, in page order. `scanner_data` shows only while manual scans are enabled.
GROUPS = (
    ('threat_intel', lazy_gettext('Threat intelligence')),
    ('packages', lazy_gettext('Package registries')),
    ('scanner_data', lazy_gettext('Scan runner databases')),
)

SOURCES = (
    Source('kev', 'threat_intel', 'CISA Known Exploited Vulnerabilities Catalog',
           'Cybersecurity and Infrastructure Security Agency (CISA)',
           'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
           lazy_gettext('Which CVEs are exploited in the wild, with the date they were added and the remediation '
                        'deadline. A KEV listing makes a finding urgent.'),
           Licence('CC0 1.0 Universal', CC0_URL),
           paths=('kev', 'intel_feed'), count='kev'),
    Source('epss', 'threat_intel', 'Exploit Prediction Scoring System (EPSS)', 'FIRST',
           'https://www.first.org/epss',
           lazy_gettext('The probability that a CVE is exploited in the next 30 days, used in the priority score.'),
           Licence(lazy_gettext('EPSS usage agreement (attribution requested)'), 'https://www.first.org/epss/faq'),
           attribution='EPSS data provided by FIRST (https://www.first.org/epss)',
           paths=('epss', 'intel_feed'), count='epss'),
    Source('osv', 'threat_intel', 'OSV.dev', 'Google LLC and the OSV sources', 'https://osv.dev',
           lazy_gettext('Package advisories: which package versions a vulnerability affects and where it is '
                        'fixed. They decide the advisory verdict on a finding.'),
           Licence(lazy_gettext('Per record, as set by each OSV source'), OSV_DATA_URL),
           paths=('osv_advisories', 'intel_feed'), count='advisories'),
    # CPE-02 part 13: the NVD records the CPE check reads (the per-CVE API, an uploaded NVD file, or the intel feed's
    # nvd-cve section, which carries a reduced copy). The licence and the notice are the ones of the scan runner row
    # below (read 2026-10-04); the Terms of Use add that content modified after retrieval may not be attributed to the
    # NVD, which is why the feed's attribution says the copy is reduced.
    Source('nvd_cve_records', 'threat_intel', 'NVD CVE records', 'National Institute of Standards and Technology (NIST)',
           'https://nvd.nist.gov',
           lazy_gettext('Which products and versions NVD says a CVE applies to, for the CVEs the CPE check looks at, '
                        'and, while the NVD content download is on, the description, CVSS, CWE and references the CVE '
                        'pages show. The intel feed carries the products reduced; the daily NVD downloads are off '
                        'while it does.'),
           Licence(lazy_gettext('Public domain (U.S. government work)'), 'https://nvd.nist.gov/developers/terms-of-use'),
           attribution='This product uses the NVD API but is not endorsed or certified by the NVD.',
           # CVP-11: the content download is the same source, through the same API, under the same terms.
           paths=('nvd_cve_api', 'nvd_cve_content', 'intel_feed')),
    # The CNA's package lists come only through the intel feed's nvd-cve section. The licence is the CVE Program's
    # Terms of Use as the producer quotes them; it was not read at the publisher for this row (egress was denied when
    # this was written), so the row says so until it is.
    Source('cve_list', 'threat_intel', 'CVE List V5 (CVE Program)', 'The MITRE Corporation for the CVE Program',
           'https://github.com/CVEProject/cvelistV5',
           lazy_gettext('The package names, repositories and fixed versions that a CVE\'s numbering authority states. '
                        'Only the intel feed carries them.'),
           Licence('CVE Terms of Use', 'https://www.cve.org/Legal/TermsOfUse', verified=False),
           attribution='Copyright (c) 1999-2026, The MITRE Corporation. CVE and the CVE logo are registered '
                       'trademarks of The MITRE Corporation.',
           paths=('intel_feed',)),
    Source('intel_feed', 'threat_intel', lazy_gettext('Intel feed'), '', '',
           lazy_gettext('The sources above in one signed package, instead of downloading each of them. Every '
                        'source in it keeps its own licence; the applied package lists them below.'),
           Licence(lazy_gettext('Per source, as listed in the package')),
           paths=('intel_feed',)),
    Source('registries', 'packages', 'PyPI, npm, Maven Central, NuGet',
           'Python Software Foundation, GitHub (npm), Sonatype, Microsoft (.NET Foundation)',
           'https://pypi.org',
           lazy_gettext('Whether a fixed version of a package exists (No-Fix release check), and the files of a '
                        'flagged package (package content check). Your own registry profiles replace them.'),
           # Read 2026-10-04: PyPI Terms of Service (2025-02-25) and Acceptable Use Policy; npm Open Source Terms
           # (2022-03-10); Central Repository Terms of Service (2026-03-31); nuget.org Terms of Use (January 2025).
           # None grants a licence on the metadata; each allows reads through its public API within its usage limits.
           Licence(lazy_gettext("Each registry's terms of use")),
           paths=('no_fix_registries', 'package_content', 'registry_profiles')),
    Source('trivy_db', 'scanner_data', 'Trivy DB and Trivy Java DB', 'Aqua Security',
           'https://github.com/aquasecurity/trivy-db',
           lazy_gettext('The vulnerability database each Trivy scan reads.'),
           Licence(lazy_gettext('Not stated for the data (the code is Apache 2.0)'), 'https://github.com/aquasecurity/trivy-db',
                   verified=False),
           paths=('trivy_db',)),
    Source('semgrep_rules', 'scanner_data', 'Semgrep Registry rules', 'Semgrep, Inc.',
           'https://github.com/semgrep/semgrep-rules',
           lazy_gettext('The rule sets each Semgrep scan runs.'),
           Licence('Semgrep Rules License v1.0', 'https://github.com/semgrep/semgrep-rules/blob/develop/LICENSE'),
           paths=('semgrep_rules',)),
    Source('osv_scanner_db', 'scanner_data', 'OSV-Scanner offline database', 'Google LLC and the OSV sources',
           'https://osv.dev',
           lazy_gettext('The OSV records each OSV-Scanner scan reads; the same sources as OSV.dev above.'),
           Licence(lazy_gettext('Per record, as set by each OSV source'), OSV_DATA_URL),
           paths=('osv_scanner_db',)),
    Source('nvd', 'scanner_data', 'National Vulnerability Database (NVD)',
           'National Institute of Standards and Technology (NIST)', 'https://nvd.nist.gov',
           lazy_gettext('The CVE and CPE data build-based dependency scans (Dependency-Check) download.'),
           # nvd.nist.gov/developers, "Getting Started" (read 2026-10-04): "All NIST publications are available in the
           # public domain according to Title 17 of the United States Code, however services which utilize or access
           # the NVD are asked to display the following notice prominently within the application". The notice below
           # is the sentence of the NVD API Terms of Use ("uses the NVD API", read 2026-10-16, TERMS-CHECK NVD-02;
           # owner decision 2026-10-17, INT-06-F1 A4); the Terms of Use add that content
           # modified after retrieval may not be attributed to the NVD.
           Licence(lazy_gettext('Public domain (U.S. government work)'), 'https://nvd.nist.gov/developers/terms-of-use'),
           attribution='This product uses the NVD API but is not endorsed or certified by the NVD.',
           paths=('nvd',)),
    # INT-09 part 9: Dependency-Check's two other data sets. With the feed on (or the scanner database volume set) they
    # come from the feed's retirejs and dc-suppressions sections, which the updater builds into the database; the
    # licence is the repository's (each file states none of its own), so the rows are marked not verified for the data.
    Source('retirejs', 'scanner_data', 'Retire.js vulnerability repository', 'The Retire.js project',
           'https://github.com/RetireJS/retire.js',
           lazy_gettext('The vulnerable JavaScript library versions build-based dependency scans (Dependency-Check) '
                        'look for.'),
           Licence('Apache 2.0', APACHE_URL, verified=False),
           paths=('nvd',)),
    Source('dc_suppressions', 'scanner_data', 'Dependency-Check published suppressions',
           'OWASP Dependency-Check contributors', 'https://github.com/dependency-check/DependencyCheck',
           lazy_gettext('The known false positive matches build-based dependency scans (Dependency-Check) leave out of '
                        'their report.'),
           Licence('Apache 2.0', APACHE_URL, verified=False),
           paths=('nvd',)),
)

#: Which database of OSV an advisory id prefix names (OSV's data sources page), each with the licence its repository's
#: LICENSE states (MAL- and OSV- read there 2026-10-04: Apache License 2.0; Attribution 4.0 International). A prefix
#: missing here renders as "Unknown", marked as not verified.
PREFIXES = {
    'GHSA': ('GitHub Advisory Database', 'https://github.com/github/advisory-database', CC_BY),
    'PYSEC': ('PyPI Advisory Database', 'https://github.com/pypa/advisory-database', CC_BY),
    'GO': ('Go Vulnerability Database', 'https://github.com/golang/vulndb', CC_BY),
    'MAL': ('OpenSSF Malicious Packages', 'https://github.com/ossf/malicious-packages', Licence('Apache 2.0', APACHE_URL)),
    'RUSTSEC': ('Rust Advisory Database', 'https://github.com/RustSec/advisory-db', CC0),
    'OSV': ('OSS-Fuzz', 'https://github.com/google/oss-fuzz-vulns', CC_BY),
    'EEF': ('Erlang Ecosystem Foundation CNA', 'https://cna.erlef.org/', CC_BY),
    'GSD': ('Global Security Database', 'https://github.com/cloudsecurityalliance/gsd-database', CC0),
    'PSF': ('Python Software Foundation Database', 'https://github.com/psf/advisory-database', CC_BY),
}
#: The order of the known prefixes on the page; any other prefix follows, by count.
PREFIX_ORDER = ('GHSA', 'PYSEC', 'GO', 'MAL', 'RUSTSEC', 'OSV', 'EEF', 'GSD', 'PSF')

#: Bundled reference data: shipped with the release, never downloaded.
STATIC_SOURCES = (
    Source('cwe', 'static', 'CWE (Common Weakness Enumeration)', 'The MITRE Corporation', 'https://cwe.mitre.org',
           lazy_gettext('Weakness names and descriptions on findings, the CVE page and the standards pages.'),
           Licence('CWE Terms of Use', 'https://cwe.mitre.org/about/termsofuse.html'), count='cwe'),
    Source('owasp_top10', 'static', 'OWASP Top 10 (2025 and 2021)', 'OWASP Foundation', 'https://owasp.org/Top10/',
           lazy_gettext('The categories and the CWE mapping of the Security standards pages.'),
           CC_BY_SA, attribution='OWASP Top 10, OWASP Foundation, CC BY-SA 4.0'),
    Source('owasp_api_top10', 'static', 'OWASP API Security Top 10 (2023)', 'OWASP Foundation',
           'https://owasp.org/API-Security/',
           lazy_gettext('The API categories and their CWE mapping on the Security standards pages.'),
           CC_BY_SA, attribution='OWASP API Security Top 10 2023, OWASP Foundation, CC BY-SA 4.0'),
)

#: The ingest log's source for a row's last update.
_INGEST_SOURCES = {'kev': 'kev', 'epss': 'epss', 'osv': 'advisory'}
#: The jobs whose last success is a row's last update (`scheduled_job_run.job_name`).
_JOB_SOURCES = {'registries': ('no_fix_auto_ra', 'advisory_content_sweep')}
#: The scan family whose recorded database date is a row's last update.
_SCAN_DB_SOURCES = {'trivy_db': 'Trivy', 'osv_scanner_db': 'OSV-Scanner', 'nvd': 'Dependency-Check'}


# -- reads ----------------------------------------------------------------------------------------------------------

def _cache():
    try:
        return current_app.config.get('CACHE')
    except RuntimeError:
        return None


def _query_counts(session):
    """EPSS and KEV counts in one query over `n_vuln_intel`; advisories per (ecosystem, prefix) in one GROUP BY over
    `n_advisory_intel`. Distinct advisory ids: a record that names several packages or ranges is one advisory."""
    from models.native import NativeAdvisoryIntel, NativeVulnIntel
    epss, kev = session.query(func.count(NativeVulnIntel.epss_score),
                              func.count().filter(NativeVulnIntel.kev_listed.is_(True))).one()
    # The separator and the field number are literals, not parameters: the same expression in SELECT and GROUP BY
    # must render identically, or PostgreSQL refuses the grouping.
    prefix = func.upper(func.split_part(NativeAdvisoryIntel.advisory_id, literal_column("'-'"), literal_column('1')))
    rows = (session.query(NativeAdvisoryIntel.ecosystem, prefix, func.count(func.distinct(NativeAdvisoryIntel.advisory_id)))
            .filter(feed_rows())   # INV-03: the feeds' counts; internal advisories are not a data source
            .group_by(NativeAdvisoryIntel.ecosystem, prefix).all())
    return {'epss': int(epss or 0), 'kev': int(kev or 0),
            'advisories': [[str(eco or ''), str(pre or ''), int(n or 0)] for eco, pre, n in rows]}


def _counts(session):
    """The record counts, from the shared cache when it holds them (five minutes; raw values, keyed per database)."""
    cache = _cache()
    key = None
    if cache is not None:
        from services.cache_scope_service import scoped_cache_key
        key = scoped_cache_key(_COUNTS_CACHE_NAME, session)
        try:
            cached = cache.get(key)
        except Exception:
            logger.warning('Data sources: the cache could not be read', exc_info=True)
            cached = None
        if isinstance(cached, dict):
            return cached
    counts = _query_counts(session)
    if key is not None:
        try:
            cache.set(key, counts, timeout=CACHE_TTL)
        except Exception:
            logger.warning('Data sources: the cache could not be written', exc_info=True)
    return counts


def _ingest_times(session):
    from models.native import NativeVulnIntelIngestLog as Log
    return dict(session.query(Log.source, func.max(Log.created_at))
                .filter(Log.source.in_(tuple(_INGEST_SOURCES.values()))).group_by(Log.source).all())


def _job_times(session):
    from models.dashboard import ScheduledJobRun as Run
    names = tuple(name for names in _JOB_SOURCES.values() for name in names)
    return dict(session.query(Run.job_name, func.max(Run.finished_at))
                .filter(Run.job_name.in_(names), Run.status == 'success').group_by(Run.job_name).all())


def _osv_section(settings, counts):
    """One entry per ecosystem the advisory download is set to, then any other ecosystem the table holds rows of;
    and the advisory databases present, by id prefix, each with its licence."""
    from services.advisory_ecosystems import canonical_ecosystem, osv_ecosystem_name
    from services.setting_registry import default_of
    configured_value = str(settings.get('VULN_INTEL_ADVISORY_ECOSYSTEMS') or default_of('VULN_INTEL_ADVISORY_ECOSYSTEMS'))
    configured = []
    for part in configured_value.split(','):
        name = canonical_ecosystem(part)
        if name and name not in configured:
            configured.append(name)
    by_ecosystem, by_prefix = {}, {}
    for ecosystem, prefix, number in counts['advisories']:
        name = canonical_ecosystem(ecosystem) or ecosystem
        by_ecosystem.setdefault(name, {})
        by_ecosystem[name][prefix] = by_ecosystem[name].get(prefix, 0) + number
        by_prefix[prefix] = by_prefix.get(prefix, 0) + number

    def ecosystem_row(name, is_configured):
        prefixes = by_ecosystem.get(name, {})
        return {'name': osv_ecosystem_name(name), 'configured': is_configured, 'count': sum(prefixes.values()),
                'prefixes': sorted(prefixes.items(), key=_prefix_sort_key)}

    ecosystems = [ecosystem_row(name, True) for name in configured]
    ecosystems += [ecosystem_row(name, False) for name in sorted(by_ecosystem) if name not in configured]
    prefixes = []
    for prefix, number in sorted(by_prefix.items(), key=_prefix_sort_key):
        name, url, licence = PREFIXES.get(prefix, (None, None, None))
        prefixes.append({'prefix': prefix, 'name': name, 'url': url, 'licence': licence, 'count': number})
    return {'ecosystems': ecosystems, 'prefixes': prefixes}


def _prefix_sort_key(item):
    prefix, number = item
    known = prefix in PREFIX_ORDER
    return (0 if known else 1, PREFIX_ORDER.index(prefix) if known else -number, prefix)


def _feed(session):
    """The applied intel feed package and its sources as the producer wrote them; None when none is applied."""
    from services.intel_feed_service import feed_status
    status = feed_status(session)
    if status.get('applied') is None:
        return None
    return {'applied': status['applied'], 'attribution': [entry for entry in status.get('attribution') or []
                                                          if isinstance(entry, dict)]}


def _scans_enabled(settings):
    from services.manual_scan_service import ManualScanSettings
    return ManualScanSettings(settings).enabled


def build_page(session, settings) -> dict:
    """The page's view model: groups of source rows, the OSV breakdown, the applied feed's sources and the static
    data. Raw values only; the template translates."""
    from services.outbound_registry import COVERED, evaluate, in_feed_mode
    from services.scan_readiness_service import depcheck_database_date, scanner_database_dates
    from services import cwe_catalog

    scans_enabled = _scans_enabled(settings)
    shown = [source for source in SOURCES if source.group != 'scanner_data' or scans_enabled]
    keys = {key for source in shown for key in source.paths}
    states = {row['key']: row for row in evaluate(settings, keys=keys)}
    counts = _counts(session)
    ingest = _ingest_times(session)
    jobs = _job_times(session)
    feed = _feed(session)
    feed_mode = in_feed_mode(settings)
    scan_dates = scanner_database_dates(session) if scans_enabled else {}
    if scans_enabled:
        scan_dates['Dependency-Check'] = depcheck_database_date(session)     # INT-09 part 9: the NVD data's date

    def last_update(source):
        if source.key in _INGEST_SOURCES:
            return ingest.get(_INGEST_SOURCES[source.key])
        if source.key == 'intel_feed':
            return feed['applied']['finished_at'] if feed else None
        if source.key in _JOB_SOURCES:
            times = [jobs[name] for name in _JOB_SOURCES[source.key] if jobs.get(name)]
            return max(times) if times else None
        if source.key in _SCAN_DB_SOURCES:
            return scan_dates.get(_SCAN_DB_SOURCES[source.key])
        return None

    def count(source):
        if source.count == 'epss':
            return counts['epss']
        if source.count == 'kev':
            return counts['kev']
        if source.count == 'advisories':
            return sum(number for _eco, _prefix, number in counts['advisories'])
        if source.count == 'cwe':
            return cwe_catalog.entry_count()
        return None

    def row(source):
        return {'key': source.key, 'name': source.name, 'publisher': source.publisher, 'url': source.url,
                'takes': source.takes, 'licence': source.licence,
                'attribution': cwe_catalog.attribution() if source.key == 'cwe' else source.attribution,
                # INT-09 part 2: `from_feed` is true for a covered path while the feed is on (the state is OFF then).
                'paths': [{'key': key, 'label': states[key]['label'], 'state': states[key]['state'],
                           'from_feed': bool(feed_mode and states[key]['feed']
                                             and states[key]['feed']['kind'] == COVERED)}
                          for key in source.paths if key in states],
                'last_update': last_update(source), 'count_kind': source.count, 'count': count(source)}

    groups = [(key, title, [row(source) for source in shown if source.group == key])
              for key, title in GROUPS]
    groups = [(key, title, rows) for key, title, rows in groups if rows]
    cwe_version, cwe_date = cwe_catalog.version()
    return {
        'groups': groups,
        'osv': _osv_section(settings, counts),
        'feed': feed,
        'feed_mode': feed_mode,
        'scans_enabled': scans_enabled,
        'static': [row(source) for source in STATIC_SOURCES],
        'cwe': {'version': cwe_version, 'date': cwe_date},
    }
