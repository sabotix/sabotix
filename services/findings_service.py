import logging
import re
from services.sla_service import SLAService
from sqlalchemy import func, and_, or_, not_, case, desc, false
from sqlalchemy.orm import joinedload, load_only
from models import (
    db, NativeProject, NativeFinding, NativeEnvironment, NativeTest, NativeTestImport,
    NativeAppUser, NativeNote, NativeEngagement, NativeScanTool, NativeProduct,
    NativeNoFixAutoRA
)
from datetime import datetime, date, timedelta, timezone
from services.settings_service import parse_bool
from services import no_fix_evidence_view
from services.advisory_identity import effective_cve, effective_cve_expr, effective_cve_equals
from utils.display_name import split_display_name
from services.user_identity import normalize_email
from services.locale_service import import_status_key
from services.fortify_filter_service import fortify_instance_id, fortify_priority_detail, is_fortify_tool

logger = logging.getLogger(__name__)


def find_native_user_by_email(session, email):
    """The n_app_user with this e-mail (case-insensitive, lowest id first), or None.

    KC-02: the only way a person is matched to an n_app_user row. Not by `username`: that column
    holds a login key or, on older rows, a display name, and two people can share a display name.
    """
    text = normalize_email(email)  # LOGIN-07-F1: the one normaliser the sign-in and sync use
    if not text:
        return None
    return (session.query(NativeAppUser)
            .filter(func.lower(NativeAppUser.email) == text)
            .order_by(NativeAppUser.id)
            .first())

#: (product name, host) pairs whose foreign SCM address `resolve_gitlab_path` has already logged, once per process:
#: AI review resolves the path for every finding it reviews, and the same project would fill the log.
_FOREIGN_SCM_HOSTS_LOGGED = set()


def _configured_gitlab_host():
    """The host name of the GitLab the legacy settings name (`GITLAB_URL`, then the address the process was started
    with), or None. INTG-03 part C2: `connections.legacy_gitlab_host`; kept under this name for its callers."""
    from flask import has_app_context
    if not has_app_context():
        return None
    from services.integrations.connections import legacy_gitlab_host
    return legacy_gitlab_host()


def _gitlab_scm_hosts():
    """{host: connection} of the GitLab connections a repository path may be read through (enabled, SCM on, saved or
    virtual), plus the legacy `GITLAB_URL` host when it has none (an address without a scheme names a host but makes
    no connection): a path on it is still a GitLab path, as it always was, though nothing can read it."""
    from flask import has_app_context
    if not has_app_context():
        return {}
    from services.integrations import connections
    hosts = {}
    for connection in connections.enabled('scm', provider='gitlab'):
        for host in connection.hosts:
            hosts.setdefault(host, connection)
    legacy = connections.legacy_gitlab_host()
    if legacy and legacy not in hosts and connections.saved_by_host(legacy) is None:
        hosts[legacy] = None
    return hosts


class ResolvedRepository:
    """A Project's repository: the connection it is read through (None when no connection can read it) and its
    path on that host, as `resolve_gitlab_path` gives it (`.git` kept)."""

    __slots__ = ('connection', 'path')

    def __init__(self, connection, path):
        self.connection = connection
        self.path = path

    def __iter__(self):
        return iter((self.connection, self.path))

    def __repr__(self):
        return f'<ResolvedRepository {self.path!r} via {getattr(self.connection, "key", None)!r}>'


_PACKAGE_INDICATORS = [
    'type: python-pkg', 'type: gem', 'type: npm', 'type: maven', 
    'type: pypi', 'type: go-module', 'type: nuget', 'type: composer',
    'type: jar', 'type: war', 'type: ear', 'type: gobinary', 'type: rust-binary',
    'pypi', 'maven', 'npm', 'rubygems', 'nuget', 'gobinary', 'packagist', 'cargo',
    'gemfile', 'requirements.txt'
]
_PACKAGE_INDICATOR_RE = re.compile(
    r'\b(?:' + '|'.join(re.escape(i) for i in _PACKAGE_INDICATORS) + r')\b',
    re.IGNORECASE
)

#: Scanners whose `file_path` is not a path into reviewable source code, or
#: whose findings are not static analysis even when it is. Checked before the
#: source-extension test in _determine_auto_classification_values.
_DAST_TOOLS = ('zap', 'dast', 'burp', 'nikto', 'nuclei')
_DAST_TAGS = ('dast', 'zap', 'burp', 'nikto', 'nuclei')

_SECRET_TOOLS = ('gitleaks', 'trufflehog', 'secret')
_SECRET_TAGS = ('secret', 'secrets', 'gitleaks', 'trufflehog')

_LICENSE_TAGS = ('license', 'trivy-license')

_NON_SOURCE_READING_TOOLS = (
    'zap', 'dast', 'burp', 'nikto', 'nuclei', 'gitleaks', 'trufflehog',
    'secret', 'trivy', 'grype', 'dependency', 'snyk', 'clair',
)

_SAST_TOOLS = (
    'semgrep', 'sarif', 'codeql', 'bandit', 'sonarqube',
    'checkmarx', 'sast', 'flawfinder', 'brakeman', 'gosec', 'fortify',
    # IaC scanners report a file and a line in the repository, like SAST.
    'checkov', 'kics',
)

_SAST_TAGS = ('sast', 'semgrep', 'codeql', 'bandit', 'sonarqube', 'fortify', 'iac')

#: Snyk Code reads first-party source, but the word "snyk" in a scanner's name means Snyk Open Source (a package
#: scanner) to the tests below. Asked first, so a Snyk Code finding is not a package finding (PARSE-13): that also
#: decided whether its CWE may add an OWASP tag.
_SNYK_CODE_TOOLS = ('snyk code', 'snykcode')

#: Parsers whose own dependency tags are read before any guess (PARSE-12 follow-ups), each named by the tag it writes on
#: every finding. A parser that knows what a package is tags its finding `os-package` (a package an OS package manager
#: installed) or `sca` (a library), which is better evidence than anything below can infer from `file_path`, the
#: description and the component: a cluster report puts the resource in `file_path`, not the target, an image report's
#: target names a manifest only for some package types, and an SBOM has no path at all. Each parser decides it from:
#:   trivy      the result's `Class` (`os-pkgs` is an OS package); before Trivy 0.20, which wrote no `Class`, its `Type`;
#:   cyclonedx  the type of the PURL (`base.OS_PURL_TYPES`: deb, rpm, apk...), the component's or else the `ref`'s;
#:   grype      Syft's package type or the PURL's type, the same OS types;
#:   gitlab     Container Scanning reports OS packages (the parser reads all of them so), Dependency Scanning libraries.
#: `os-package` and `sca` mean the same in all four. Not listed: OSV, whose `sca` also stands for a distribution's
#: packages, and every parser that writes only `sca`, which has nothing to add to the inference.
_TAG_VERDICT_PARSERS = ('trivy', 'cyclonedx', 'grype', 'gitlab')
_OS_PACKAGE_TAG = 'os-package'
_LIBRARY_TAG = 'sca'

#: A Trivy OS result's target, `<image> (<os family> <version>)`: `debian (debian 10.8)`, `app:1.0 (alpine 3.19.1)`,
#: `app (amazon 2 (Karoo))`. The parser tagged every Trivy vulnerability `sca`, an OS package too, until it learned
#: `os-package` (committed 2026-09-02), and a reimport adds a tag to a stored finding without taking one away, so a
#: stored finding can carry `sca` alone: a `sca` finding on such a target is left to the inference, which has always
#: called it `os`. (A finding that has `os-package` as well needs no help: that tag is read first.) The parser now
#: writes `os-package` for these (also with no `Class`, before Trivy 0.20).
#: Used with `match`, and built from parts that cannot overlap, so a target a report makes up cannot make it slow.
_OS_TARGET_RE = re.compile(r'[^ ]+ \([a-z][\w.+-]* [^()]*(?:\([^()]*\))?\)$', re.IGNORECASE)

#: Absolute locations on the OS filesystem. A scanner reporting a path under
#: one of these is describing the installed system, not a checked-out
#: repository, whatever the scanner is called.
_OS_PATH_PREFIXES = (
    '/usr/', '/etc/', '/var/', '/lib/', '/lib64/', '/bin/', '/sbin/',
    '/opt/', '/boot/', '/proc/', '/root/', '/srv/',
    'usr/', 'etc/', 'var/', 'lib/', 'bin/', 'sbin/',
)

_SOURCE_EXTENSIONS = (
    '.py', '.js', '.jsx', '.ts', '.tsx', '.go', '.java', '.c', '.cpp',
    '.h', '.hpp', '.cs', '.php', '.rb', '.rs', '.swift', '.kt', '.scala',
    '.sh', '.bash', '.vue', '.sql', '.html', '.groovy', '.gradle',
)


def _with_trend_labels(raw):
    """The trend chart's payload with labels in the viewer's language, built from a cached raw series.

    Only this function formats: the cache holds ISO start dates (docs/i18n.md, "Caches"). A day reads "Sep 27" /
    "27 Eyl"; a week reads "W39 Sep" / "H39 Eyl" (the ISO week number and its first day's month).
    """
    from flask_babel import gettext
    from services.locale_service import format_ldate
    labels = []
    for start in raw['bucket_starts']:
        day = date.fromisoformat(start)
        if raw['bucket_kind'] == 'day':
            labels.append(format_ldate(day, 'MMMd'))
        else:
            labels.append(gettext('W%(week)s %(month)s', week=day.isocalendar()[1], month=format_ldate(day, 'MMM')))
    return {'labels': labels, 'datasets': {k: list(v) for k, v in raw['datasets'].items()}}


def tests_of_projects(project_ids):
    """SQL criterion: a NativeTest of one of `project_ids` (NativeProject ids), through NativeEnvironment.product_id,
    never the engagement hop. A subquery, so it adds no join to the caller's query (TOK-01 lists)."""
    from sqlalchemy import select
    return NativeTest.environment_id.in_(
        select(NativeEnvironment.id).where(NativeEnvironment.product_id.in_(list(project_ids))))


def findings_of_projects(project_ids):
    """SQL criterion: a NativeFinding of one of `project_ids`; see tests_of_projects."""
    from sqlalchemy import select
    return NativeFinding.test_id.in_(select(NativeTest.id).where(tests_of_projects(project_ids)))


def _parser_verdict(tag_list, file_path):
    """'os' or 'package' when the parser of a finding has said which it is in its tags, else None (PARSE-12 follow-ups).

    Derived findings also supply a verdict: a known language ecosystem or `sca` means package, while
    Inventory Watch's OS-package tag wins. Non-derived findings are read only for the parsers in
    `_TAG_VERDICT_PARSERS`. `os-package` is an OS package and wins when both tags are there: a
    reimport adds the report's tags to a stored finding's and removes none, so a finding with both is an older parser's
    `sca` beside the `os-package` the parser writes today, which is the current judgement (AI review and No-Fix Auto-RA
    read `os-package` first as well). The OWASP dependency filter (`FindingsService._dependency_finding_filter`) keeps
    its own approved rule for that finding, both tags counted once as a library. `sca` alone is a library, except a
    Trivy finding stored as `sca` that is an OS package (see `_OS_TARGET_RE`): on an OS target the verdict is left to
    the inference.
    """
    from services.advisory_ecosystems import LANGUAGE_ECOSYSTEMS
    from services.derived_finding_service import DERIVED_TAG

    if DERIVED_TAG in tag_list:
        from services.inventory_match_service import OS_PACKAGE_TAG
        if OS_PACKAGE_TAG in tag_list:
            return 'os'
        if _LIBRARY_TAG in tag_list or any(f'ecosystem:{ecosystem}' in tag_list
                                            for ecosystem in LANGUAGE_ECOSYSTEMS):
            return 'package'

    if not any(parser in tag_list for parser in _TAG_VERDICT_PARSERS):
        return None
    if _OS_PACKAGE_TAG in tag_list:
        return 'os'
    if _LIBRARY_TAG in tag_list:
        return None if _OS_TARGET_RE.match(file_path) else 'package'
    return None


# Finding ids per statement in `FindingsService.false_positive_decisions`.
FALSE_POSITIVE_DECISION_CHUNK = 1000


class AgentExportTooLarge(Exception):
    """The agent export would hold more rows than the cap; ``rows`` is how many, ``limit`` the cap."""

    def __init__(self, rows, limit):
        super().__init__(f"{rows} rows, limit {limit}")
        self.rows = rows
        self.limit = limit


class FindingsService:
    def __init__(self, session):
        self.session = session

    def get_product_by_id(self, product_id):
        return self.session.query(NativeProject).filter(NativeProject.id == product_id).first()

    get_project_by_id = get_product_by_id

    def _exclude_out_of_development(self, query):
        """Drop findings belonging to out-of-development projects.

        A correlated NOT EXISTS, deliberately, not a join: the findings summary queries
        outerjoin NativeTest and so count findings whose test_id is NULL. An
        inner join down to NativeEnvironment.product_id would silently drop those
        and move every total -- a worse bug than the one this fixes. It also means
        callers with no product join at all (get_trend_data) need no new join and
        no signature change.

        Resolves the project through NativeEnvironment.product_id, canonical since
        migration 061 -- not NativeEngagement.product_id, which two older call
        sites still use and which misses environments created without an
        engagement row.
        """
        from services.scope_service import out_of_development_product_ids
        ood_ids = out_of_development_product_ids(self.session)
        if not ood_ids:
            return query

        flagged = self.session.query(NativeTest.id)\
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
            .filter(
                NativeTest.id == NativeFinding.test_id,
                NativeEnvironment.product_id.in_(ood_ids),
            )
        return query.filter(~flagged.exists())

    @staticmethod
    def _utc_today():
        """Today's UTC date as a SQL expression, whatever TimeZone the database session runs in.

        `current_date` is the session's local date; ages are measured against UTC (`utils.helpers.calculate_age`).
        """
        from sqlalchemy import Date, cast
        return cast(func.timezone('UTC', func.now()), Date)

    @staticmethod
    def _robust_active_filter():
        """Canonical 'truly active' filter. Must be used everywhere active findings are counted."""
        return and_(
            NativeFinding.active == True,
            NativeFinding.mitigated == None,
            NativeFinding.false_p == False,
            NativeFinding.duplicate == False,
            NativeFinding.out_of_scope == False,
            NativeFinding.risk_accepted == False
        )

    @staticmethod
    def is_robust_active(finding):
        """`_robust_active_filter()` for one finding already loaded: the Python twin of the SQL filter.

        `finding` is a `NativeFinding`, a query row or a dict that carries the six fields (`active`, `mitigated`,
        `false_p`, `duplicate`, `out_of_scope`, `risk_accepted`). Every one is NOT NULL in the table (`mitigated`
        aside, which is tested for NULL), so truthiness is the same answer as the SQL's `== True` / `== False`.
        `tests/test_robust_active_readers.py` pins the two to each other.
        """
        get = finding.get if isinstance(finding, dict) else (lambda name: getattr(finding, name))
        return bool(get('active') and get('mitigated') is None and not get('false_p') and not get('duplicate')
                    and not get('out_of_scope') and not get('risk_accepted'))

    #: The window of the "Mitigated 30d" figures (DASH-01).
    MITIGATED_RECENTLY_DAYS = 30

    @staticmethod
    def _mitigated_recently_filter(now=None):
        """Findings mitigated within the last MITIGATED_RECENTLY_DAYS days (DASH-01).

        Same "mitigated" meaning as the all-time count (mitigated set, finding closed). `NativeFinding.mitigated` is a
        naive DateTime that holds UTC, so the cut-off is the current UTC time with its tzinfo dropped.
        """
        now = now or datetime.now(timezone.utc)
        cutoff = now.replace(tzinfo=None) - timedelta(days=FindingsService.MITIGATED_RECENTLY_DAYS)
        return and_(NativeFinding.mitigated != None, NativeFinding.active == False,
                    NativeFinding.mitigated >= cutoff)

    #: Dependency finding kinds (OWASP-07), each defined by the tag the parser
    #: writes on the finding itself. Not by scan type: one Trivy report carries
    #: library, OS-package, secret, misconfiguration and licence findings.
    DEPENDENCY_KINDS = ('library', 'os_package')

    #: `/findings?category=` values → dependency kind.
    DEPENDENCY_CATEGORIES = {'sca': 'library', 'os_package': 'os_package'}
    #: `/findings?category=code`: everything that is not a dependency finding,
    #: the standards pages' code scope (OWASP-07), so their counts link to a list
    #: of the same findings.
    CODE_CATEGORY = 'code'
    #: `/findings?category=vulnerability` (MCON-06 links): what the Posture and Flow totals count as a vulnerability,
    #: i.e. neither a licence obligation (FDI-00 decision 7) nor a duplicate. The list's own default is unchanged.
    VULNERABILITY_CATEGORY = 'vulnerability'
    #: The OWASP Top 10 edition the standards pages and `/findings?owasp=` read (OWASP-07: 2025 only).
    OWASP_EDITION = '2025'
    #: Where OWASP 2025 files a vulnerable third-party component, a library or an OS package: A03:2025 Software Supply
    #: Chain Failures. The standards page (`routes/standards.py`) and the scan report both read this one value.
    DEPENDENCY_OWASP_CODE = 'A03'

    @classmethod
    def owasp_code_filter(cls, code, version=None):
        """Code findings in an OWASP category: by its tag, its tag in the description, or a CWE the official mapping
        files under it. Never a dependency finding (OWASP-07: their CWE describes a library, and they are counted under
        A03 in the dependency scope). None when the category does not exist or has nothing to match.

        OWASP-08: the one condition behind the standards pages' code counts and `/findings?owasp=`, so a count and the
        list its link opens are the same set. The tag carries this category's own edition: category numbers are reused
        across editions with different meanings (2017's A01 is Injection, 2025's is Broken Access Control), so a
        version-agnostic `OWASP-<code>:%` match filed findings under the wrong category.
        """
        from services.standards_data import get_cwes_for_category, get_owasp_category
        version = version or cls.OWASP_EDITION
        guide = get_owasp_category(version, code) or {}
        tag_str = guide.get('tag', '')
        conditions = []
        if tag_str:
            conditions.append(NativeFinding.tags.cast(db.String).ilike(f"%{tag_str}%"))
            conditions.append(NativeFinding.description.ilike(f"%{tag_str}%"))
        cwes = get_cwes_for_category(version, code) if guide else []
        if cwes:
            conditions.append(cls._cwe_filter(cwes))
        if not conditions:
            return None
        return and_(or_(*conditions), not_(cls._dependency_finding_filter(None)))

    @staticmethod
    def _cwe_filter(numbers):
        """Findings whose CWE is one of `numbers` (integers).

        The one definition shared by `/findings?cwe=` and the standards pages'
        counts, so a count and the list it links to cannot disagree. `cwe` is a
        string column and scanners write either "89" or "CWE-89".
        """
        values = []
        for n in numbers:
            values += [str(n), f'CWE-{n}']
        return NativeFinding.cwe.in_(values)

    @staticmethod
    def _has_tag(tag):
        # `tags` is a JSON list; the quotes make this a whole-element match.
        return NativeFinding.tags.cast(db.String).ilike(f'%"{tag}"%')

    @staticmethod
    def _dependency_finding_filter(kind='library'):
        """The one definition of a dependency finding, by kind (OWASP-07).

        `library` is the `sca` tag. `os_package` is `os-package` without `sca`,
        so a finding carrying both is counted once, as a library. Pass
        `kind=None` for any kind -- what code views exclude. Callers add
        `_robust_active_filter()` themselves; this says what, not whether open.
        """
        library = FindingsService._has_tag('sca')
        if kind == 'library':
            return library
        os_package = and_(FindingsService._has_tag('os-package'), not_(library))
        if kind == 'os_package':
            return os_package
        if kind is None:
            return or_(library, os_package)
        raise ValueError(f'unknown dependency finding kind: {kind!r}')

    @staticmethod
    def is_dependency_tags(tags):
        """Python form of `_dependency_finding_filter(None)`: a finding is a dependency finding (a library or an OS
        package) when its `tags` carry `sca` or `os-package`. The scan report maps such a finding to
        `DEPENDENCY_OWASP_CODE` with this, so the report and the standards page agree on what a dependency is."""
        return any(isinstance(t, str) and t.lower() in (_LIBRARY_TAG, _OS_PACKAGE_TAG) for t in (tags or []))

    @staticmethod
    def _not_license_filter():
        """Canonical 'not a licence obligation' filter, for vulnerability counts.

        FDI-00 Decision 7: a licence is not a vulnerability. It stays visible in
        the finding list — that is why this is deliberately NOT folded into
        `_robust_active_filter`, which the list queries use — but every
        vulnerability *account* must exclude it: Posture/Flow metrics, SLA
        breach counts and priority scoring. Showing the AI/EPSS fields as empty
        on the page was never the same thing as keeping licence rows out of the
        numbers, and they were being counted as open risk.

        Reads the finding's own `tags`, which the parser always writes, rather
        than the classification row, which is created lazily on first read — a
        finding whose classification has never been asked for would otherwise
        be counted while looking reclassified on its page.
        """
        from sqlalchemy import or_, text
        # NULL tags are not a licence; SQL's `~NULL` is NULL, which would drop
        # every untagged finding out of the metrics entirely.
        return or_(
            NativeFinding.tags.is_(None),
            text("NOT (n_finding.tags::jsonb @> '[\"license\"]'::jsonb)"),
        )

    @staticmethod
    def _vulnerability_filter():
        """Active AND not a licence — the filter every vulnerability count uses."""
        return and_(FindingsService._robust_active_filter(),
                    FindingsService._not_license_filter())

    def get_all_product_trends(self, weeks=8):
        """Fetch weekly active finding averages for all products in bulk."""
        from models.dashboard import ProductSnapshot, SyncSnapshot
        from collections import defaultdict
        from flask import current_app, has_app_context
        from services.cache_scope_service import scoped_cache_key
        cache = current_app.config.get('CACHE') if has_app_context() else None
        cache_key = scoped_cache_key(f'product-trends:{weeks}', self.session) if cache else None
        if cache:
            try:
                cached = cache.get(cache_key)
                if cached is not None:
                    return cached
            except Exception:
                pass
        
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(weeks=weeks)
        from services.snapshot_rollup_service import weekly_active_rows
        rolled = weekly_active_rows(self.session, cutoff, now=now)
        trends_map = defaultdict(list)
        if rolled is None:
            # Migration 235 deliberately creates an empty table.  Until the first nightly fill, retain the exact old
            # query so a fresh installation never loses its history.
            week_expr = func.to_char(SyncSnapshot.timestamp, 'IYYY-IW')
            results = self.session.query(
                ProductSnapshot.product_id,
                week_expr.label('week'),
                func.avg(ProductSnapshot.active).label('avg_active')
            ).join(SyncSnapshot, ProductSnapshot.snapshot_id == SyncSnapshot.id)\
             .filter(SyncSnapshot.timestamp >= cutoff)\
             .group_by(ProductSnapshot.product_id, week_expr)\
             .order_by(ProductSnapshot.product_id, week_expr).all()
            for row in results:
                trends_map[row.product_id].append(int(row.avg_active or 0))
        else:
            for product_id, _week, average in rolled:
                trends_map[product_id].append(int(average or 0))
            
        if cache:
            try:
                cache.set(cache_key, dict(trends_map), timeout=900)
            except Exception:
                pass
        return trends_map

    def _project_counts_subquery(self, light=False, with_oldest=False):
        """Per-project finding counts: the `stats` block of `get_all_products()` and the grade built on it.

        One definition for the full product list and the metrics pages' light index, so a grade cannot be computed
        from two different count rules.

        ``light``: only the six counts a grade reads (active, critical, high, medium, low, breaches), over the open
        findings only. Every one of them already requires `_robust_active_filter()`, so the numbers are the same as in
        the full form; the statement reads the open findings through their partial index instead of every finding
        (17,525 of 133,000 rows on the benchmark data). A project with no open finding has no row, which readers
        take as zeros.

        ``with_oldest``: also the date of the project's oldest open finding (`oldest_date`), from the same pass; the
        product list used to read every finding a second time for it.
        """
        robust_active = self._robust_active_filter()
        # The breach count reads the SLA policy through a join (SLAService.enabled_pairs_table), not `IN (subquery)`.
        pairs = SLAService.enabled_pairs_table()
        columns = [
            NativeEnvironment.product_id,
            func.count(case((robust_active, NativeFinding.id), else_=None)).label('active_count'),
            func.count(case((and_(NativeFinding.severity == 'Critical', robust_active), NativeFinding.id), else_=None)).label('crit_count'),
            func.count(case((and_(NativeFinding.severity == 'High', robust_active), NativeFinding.id), else_=None)).label('high_count'),
            func.count(case((and_(NativeFinding.severity == 'Medium', robust_active), NativeFinding.id), else_=None)).label('med_count'),
            func.count(case((and_(NativeFinding.severity == 'Low', robust_active), NativeFinding.id), else_=None)).label('low_count'),
            func.count(case((SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity, pairs=pairs), NativeFinding.id), else_=None)).label('breach_count'),
        ]
        if not light:
            columns += [
                func.count(case((and_(NativeFinding.mitigated != None, NativeFinding.active == False), NativeFinding.id), else_=None)).label('mitigated_count'),
                func.count(case((self._mitigated_recently_filter(), NativeFinding.id), else_=None)).label('mitigated_30d_count'),
                func.count(case((and_(NativeFinding.active == False, NativeFinding.false_p == True), NativeFinding.id), else_=None)).label('false_p_count'),
                func.count(case((and_(NativeFinding.active == False, NativeFinding.risk_accepted == True), NativeFinding.id), else_=None)).label('risk_accepted_count'),
            ]
        if with_oldest:
            columns.append(func.min(case((robust_active, NativeFinding.date), else_=None)).label('oldest_date'))
        query = self.session.query(*columns).select_from(NativeFinding)\
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)\
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
            .outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id, NativeFinding.severity))
        if light:
            query = query.filter(robust_active)
        return query.group_by(NativeEnvironment.product_id).subquery()

    def get_all_products(self, excluded_types=None, included_projects=None, gitlab_url="", user=None, product_ids=None, **kwargs):
        if product_ids is not None and not product_ids:
            return []
        robust_active = self._robust_active_filter()

        # Subquery for finding counts
        counts_sub = self._project_counts_subquery(with_oldest=True)

        # Subquery for KEV-listed active finding counts. Joined against
        # NativeVulnIntel live (not NativeFinding.kev_listed, which is only
        # opportunistically set at import time and can go stale the same way
        # priority/risk_level did before migration 056) so this always
        # reflects the current KEV catalog.
        from models.native import NativeVulnIntel
        kev_sub = self.session.query(
            NativeEnvironment.product_id,
            func.count(NativeFinding.id).label('kev_count')
        ).select_from(NativeFinding)\
         .join(NativeTest, NativeFinding.test_id == NativeTest.id)\
         .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
         .join(NativeVulnIntel, effective_cve_expr() == NativeVulnIntel.cve)\
         .filter(robust_active, NativeVulnIntel.kev_listed == True)\
         .group_by(NativeEnvironment.product_id).subquery()

        # Subquery for latest scan date (a DAST-02 move's twin row is not a scan)
        scan_sub = self.session.query(
            NativeEnvironment.product_id,
            func.max(NativeTestImport.created).label('latest_scan')
        ).select_from(NativeTestImport)\
         .join(NativeTest, NativeTestImport.test_id == NativeTest.id)\
         .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
         .filter(NativeTestImport.is_scan())\
         .group_by(NativeEnvironment.product_id).subquery()

        # The oldest active finding's date is a column of counts_sub (one pass over the findings, not two).

        query = self.session.query(
            NativeProject,
            counts_sub.c.active_count,
            counts_sub.c.mitigated_count,
            counts_sub.c.crit_count,
            counts_sub.c.high_count,
            counts_sub.c.med_count,
            counts_sub.c.low_count,
            counts_sub.c.breach_count,
            counts_sub.c.false_p_count,
            counts_sub.c.risk_accepted_count,
            kev_sub.c.kev_count,
            scan_sub.c.latest_scan,
            counts_sub.c.oldest_date,
            counts_sub.c.mitigated_30d_count
        ).select_from(NativeProject)\
         .outerjoin(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)\
         .outerjoin(counts_sub, NativeProject.id == counts_sub.c.product_id)\
         .outerjoin(kev_sub, NativeProject.id == kev_sub.c.product_id)\
         .outerjoin(scan_sub, NativeProject.id == scan_sub.c.product_id)
        
        if excluded_types:
            from services.project_policy_service import ProjectPolicyService
            query = query.filter(ProjectPolicyService.active_project_filter(excluded_types, included_projects))
        
        if product_ids is not None:
            query = query.filter(NativeProject.id.in_(product_ids))

        query = query.options(
            joinedload(NativeProject.product),
            joinedload(NativeProject.product_manager),
            joinedload(NativeProject.technical_contact)
        )

        try:
            results = query.order_by(NativeProject.name).all()
            project_ids = [p.id for p, *data in results]

            from models import ProjectMapping
            all_mappings = self.session.query(ProjectMapping).all()
            mapping_cache = {m.product_name: m.gitlab_path for m in all_mappings}

            trends_map = self.get_all_product_trends(weeks=8)

            # 1. Bulk SCM URI resolution (1-2 queries instead of 2N queries)
            scm_map = {}
            if project_ids:
                env_scms = self.session.query(NativeEnvironment.product_id, NativeEnvironment.source_code_management_uri)\
                    .filter(NativeEnvironment.product_id.in_(project_ids),
                            NativeEnvironment.source_code_management_uri.isnot(None),
                            NativeEnvironment.source_code_management_uri != '')\
                    .order_by(NativeEnvironment.id).all()
                for pid, uri in env_scms:
                    if pid and pid not in scm_map:
                        scm_map[pid] = uri

                missing_scms = [pid for pid in project_ids if pid not in scm_map]
                if missing_scms:
                    eng_scms = self.session.query(NativeEngagement.product_id, NativeEngagement.source_code_management_uri)\
                        .filter(NativeEngagement.product_id.in_(missing_scms),
                                NativeEngagement.source_code_management_uri.isnot(None),
                                NativeEngagement.source_code_management_uri != '')\
                        .order_by(NativeEngagement.id).all()
                    for pid, uri in eng_scms:
                        if pid and pid not in scm_map:
                            scm_map[pid] = uri

            # 2. Bulk Primary Contacts resolution (fixed queries instead of 5N-10N queries)
            from services.access_service import get_primary_contacts_bulk
            primary_contacts_map = get_primary_contacts_bulk(project_ids) if project_ids else {}

            # 3. Pre-fetch grading settings once (1-14 queries instead of 14N queries)
            grading_settings = self.get_grading_settings()

            processed = []
            for p, *data in results:
                counts = [None] + list(data[:9])
                kev_count = data[9] or 0
                last_import = data[10]
                oldest_date = data[11]

                p_dict = self._enrich_product(
                    p, counts, last_import, oldest_date,
                    gitlab_url=gitlab_url, mapping_cache=mapping_cache,
                    scm_map=scm_map, primary_contacts_map=primary_contacts_map,
                    grading_settings=grading_settings, mitigated_30d=data[12],
                    gitlab_fallback=kwargs.get('gitlab_fallback')
                )
                p_dict['stats']['kev_count'] = kev_count
                p_dict['stats']['trend'] = trends_map.get(p.id, [])
                processed.append(p_dict)
                
            # Filter by user access unless the role reads every project (admin, sec_admin, manager: KC-03)
            from utils.roles import reads_everything
            if user and not reads_everything(user):
                from services.access_service import get_all_product_access_levels
                access_map = get_all_product_access_levels(user)
                processed = [p for p in processed if access_map.get(p['info']['id']) is not None]

            return processed
        except Exception as e:
            logger.error(f"Error fetching all products: {e}")
            self.session.rollback()
            return []

    def get_metrics_project_index(self, excluded_types=None, included_projects=None, product_ids=None,
                                  with_grade=False):
        """The projects a metrics page filters and labels by, in one query (MCON-07).

        The same rows, order and filters as `get_all_products()` -- the portfolio exclusion, the project list of the
        caller's scope (`None` = no restriction, `[]` = nothing) -- but only what the three metrics pages read:
        `info.id`, `info.name`, `info.type`, `info.type_id` (the Product's id, None without one), `info.out_of_development` and, `with_grade`, `stats.grade` (Posture's
        grade column). The full list also resolves owners, SCM links, mappings and trends: about a dozen more
        SELECTs per page that nothing on these pages showed.
        """
        if product_ids is not None and not product_ids:
            return []
        cols = [NativeProject.id, NativeProject.name, NativeProduct.id, NativeProduct.name,
                NativeProject.out_of_development]
        counts_sub = None
        if with_grade:
            counts_sub = self._project_counts_subquery(light=True)
            cols += [NativeProject.grading_enabled, counts_sub.c.active_count, counts_sub.c.crit_count,
                     counts_sub.c.high_count, counts_sub.c.med_count, counts_sub.c.low_count,
                     counts_sub.c.breach_count]
        query = self.session.query(*cols).select_from(NativeProject)\
            .outerjoin(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)
        if counts_sub is not None:
            query = query.outerjoin(counts_sub, NativeProject.id == counts_sub.c.product_id)
        if excluded_types:
            from services.project_policy_service import ProjectPolicyService
            query = query.filter(ProjectPolicyService.active_project_filter(excluded_types, included_projects))
        if product_ids is not None:
            query = query.filter(NativeProject.id.in_(product_ids))
        try:
            rows = query.order_by(NativeProject.name).all()
            grading_settings = self.get_grading_settings() if with_grade else None
            out = []
            for row in rows:
                pid, name, portfolio_id, portfolio_name, ood = row[:5]
                entry = {'info': {'id': pid, 'name': name,
                                  'type': portfolio_name if portfolio_id is not None else "Unknown",
                                  'type_id': portfolio_id,
                                  'out_of_development': bool(ood)},
                         'stats': {}}
                if with_grade:
                    grading_enabled, active, crit, high, med, low, breaches = row[5:]
                    stats = {'active': active or 0, 'critical': crit or 0, 'high': high or 0,
                             'medium': med or 0, 'low': low or 0, 'breaches': breaches or 0}
                    grade, grade_class = self.calculate_security_grade(
                        stats, product_grading_enabled=grading_enabled, grading_settings=grading_settings)
                    entry['stats'] = {'grade': grade, 'grade_class': grade_class}
                out.append(entry)
            return out
        except Exception as e:
            logger.error(f"Error fetching the metrics project index: {e}")
            self.session.rollback()
            return []

    def resolve_gitlab_path(self, product_name, mapping_cache=None):
        """The project's path on its GitLab instance (`group/project`), or None.

        CI sends source_code_management_uri on every scan import (GitLab's own unambiguous project URL): it wins
        over the admin's ProjectMapping and over the name guess at the end, since it is current rather than a
        one-time entry or a lossy guess. Environments are read in id order, then the legacy engagements. Since
        SEC-14 a CI upload only fills an empty address, and an address on a connection's host is changed only by the
        Project's owner, an admin or a sec_admin; a CI upload's different address waits as the environment's
        proposal, which nothing here reads.

        Only an address on a GitLab host is a GitLab path (INTG-01, H8): since INTG-03 part C2 the host of any
        enabled GitLab connection with SCM (saved, or the legacy settings' virtual one), and the legacy `GITLAB_URL`
        host. An address on another host is logged once per project and host, and passed over; a project whose
        addresses are all elsewhere gets no name guess either (it lives elsewhere), but the admin's explicit mapping
        still counts. `resolve_repository` adds the connection the path is read through.
        """
        found = self._resolve_repository_path(product_name, mapping_cache)
        return found[1] if found is not None else None

    def resolve_repository(self, product_name, mapping_cache=None):
        """The Project's repository as a `ResolvedRepository` (connection, path), or None when it has none.

        On top of `resolve_gitlab_path` (the path, by its rules): the connection is the one whose host has that path
        among the Project's addresses, else -- a mapping or the name guess -- the GitLab connection the legacy
        settings name, or the only one there is (`connections.select`). `connection` is None when no connection can
        read it (GitLab not configured, its connection disabled, or several and none chosen): nothing is read then.
        A Project with no GitLab path whose address is on a GitHub, Azure DevOps or Bitbucket connection gets that
        connection and the repository's path there (INTG-04 / INTG-07 / INTG-08 part C, `_connection_repository`).
        """
        path = self.resolve_gitlab_path(product_name, mapping_cache=mapping_cache)
        if not path:
            return self._connection_repository(product_name)
        return ResolvedRepository(self._repository_connection(product_name, path), path)

    #: The providers whose repositories only an address names (`_connection_repository`).
    ADDRESS_ONLY_PROVIDERS = ('github', 'azure_devops', 'bitbucket')

    def _connection_repository(self, product_name):
        """INTG-04 / INTG-07 / INTG-08 part C: a Project with no GitLab path whose address is on an enabled GitHub,
        Azure DevOps or Bitbucket connection with SCM, as a `ResolvedRepository` of that connection; else None. The
        path is GitHub's `owner/repo` (`.git` off), Azure DevOps' `<org or collection>/<project>/_git/<repo>` in the
        connection's own organization or collection (`azure_devops.canonical_path`; the legacy
        `{org}.visualstudio.com` host included), or Bitbucket's `<workspace>/<repo>` (Cloud) or `<KEY>/<slug>` /
        `~<user>/<slug>` (Data Center) of the connection's own workspace or context path (`bitbucket.canonical_path`).
        Only an address names such a repository: there is no mapping and no name guess, so a wrong repository is
        never read. Addresses are read in `resolve_gitlab_path`'s order (Environments by id, then the engagements)."""
        from flask import has_app_context
        if not has_app_context():
            return None
        from services.integrations import connections
        from services.integrations.urls import try_repository_ref
        hosts = {}
        for provider in self.ADDRESS_ONLY_PROVIDERS:
            for connection in connections.enabled('scm', provider=provider):
                for host in connection.hosts:
                    hosts.setdefault(host, connection)
        if not hosts:
            return None
        for address in self._repository_addresses(product_name):
            ref = try_repository_ref(address) if address else None
            if ref is None or ref.host not in hosts:
                continue
            connection = hosts[ref.host]
            if connection.provider == 'github':
                if ref.path.count('/') == 1:
                    return ResolvedRepository(connection, ref.path)
                continue
            if connection.provider == 'bitbucket':
                from services.integrations.scm.bitbucket import canonical_path
            else:
                from services.integrations.scm.azure_devops import canonical_path
            path = canonical_path(connection, ref.path, ref.host)
            if path is not None:
                return ResolvedRepository(connection, path)
        return None

    def _repository_connection(self, product_name, path):
        from urllib.parse import urlparse
        hosts = _gitlab_scm_hosts()
        for address in self._repository_addresses(product_name):
            if not address:
                continue
            parsed = urlparse(address)
            if parsed.path.strip('/') == path and parsed.hostname in hosts and hosts[parsed.hostname] is not None:
                return hosts[parsed.hostname]
        from flask import has_app_context
        if not has_app_context():
            return None
        from services.integrations import connections
        connection, _reason = connections.select('gitlab', 'scm')
        return connection

    def _repository_addresses(self, product_name):
        product = self.session.query(NativeProject).filter_by(name=product_name).first()
        if not product:
            return []
        from models.native import NativeEnvironment
        envs = (self.session.query(NativeEnvironment).filter_by(product_id=product.id)
                .order_by(NativeEnvironment.id).all())
        return [env.source_code_management_uri for env in envs] + \
               [proj.source_code_management_uri for proj in product.engagements]

    def _resolve_repository_path(self, product_name, mapping_cache=None):
        """(connection or None, path) by `resolve_gitlab_path`'s rules, or None."""
        from urllib.parse import urlparse
        hosts = _gitlab_scm_hosts()
        elsewhere = False
        for address in self._repository_addresses(product_name):
            if not address:
                continue
            parsed = urlparse(address)
            path = parsed.path.strip('/')
            if not path:
                continue
            if parsed.hostname in hosts:
                return hosts[parsed.hostname], path
            elsewhere = True
            key = (product_name, parsed.hostname)
            if key not in _FOREIGN_SCM_HOSTS_LOGGED:
                _FOREIGN_SCM_HOSTS_LOGGED.add(key)
                logger.warning("resolve_gitlab_path: the SCM address of %r is on %r, not on a GitLab connection's "
                               "host (%s); no GitLab path is resolved from it.",
                               product_name, parsed.hostname, ', '.join(repr(h) for h in sorted(hosts)) or 'none')

        if mapping_cache is not None:
            path = mapping_cache.get(product_name)
            if path: return None, path
        else:
            from models import ProjectMapping
            mapping = self.session.query(ProjectMapping).filter_by(product_name=product_name).first()
            if mapping: return None, mapping.gitlab_path
        if elsewhere:
            return None
        return None, (product_name.replace('-', '/', 1) if '-' in product_name else product_name)

    GRADING_SETTING_DEFAULTS = {
        'GRADING_ENABLED': 'True',
        'GRADE_CAP_CRITICAL': '40', 'GRADE_CAP_HIGH': '60', 'GRADE_CAP_MEDIUM': '80', 'GRADE_CAP_LOW': '95',
        'GRADE_PENALTY_CRITICAL': '5', 'GRADE_PENALTY_HIGH': '3', 'GRADE_PENALTY_MEDIUM': '2',
        'GRADE_PENALTY_LOW': '1', 'GRADE_PENALTY_BREACH': '3',
        'GRADE_THRESHOLD_A': '90', 'GRADE_THRESHOLD_B': '75', 'GRADE_THRESHOLD_C': '60', 'GRADE_THRESHOLD_D': '40',
    }

    @staticmethod
    def get_grading_settings() -> dict:
        from services.settings_service import SettingsService
        # PERF-02: the fourteen keys in one query (they were fourteen, on every product list and every grade).
        defaults = FindingsService.GRADING_SETTING_DEFAULTS
        values = SettingsService().get_many(defaults, defaults=defaults)
        return {key: (value if key == 'GRADING_ENABLED' else int(value))
                for key, value in values.items()}

    @staticmethod
    def calculate_security_grade(stats: dict, product_grading_enabled: bool = True, grading_settings: dict | None = None) -> tuple[str, str]:
        if not product_grading_enabled:
            return '—', 'secondary'

        cfg = grading_settings if grading_settings is not None else FindingsService.get_grading_settings()

        # The settings UI writes this as '1'/'0' (same as AI_REVIEW_ENABLED),
        # not 'true'/'false' — only the migration seed uses 'True'. Accept both
        # so saving any other Application setting doesn't silently disable grading.
        if not parse_bool(cfg.get('GRADING_ENABLED'), True, key='GRADING_ENABLED'):
            return '—', 'secondary'

        critical = stats.get('critical', 0)
        high = stats.get('high', 0)
        medium = stats.get('medium', 0)
        low = stats.get('low', 0)
        breaches = stats.get('breaches', 0)
        active = stats.get('active', critical + high + medium + low)

        if active == 0:
            return 'A+', 'success'

        # Step 1: Apply severity cap
        score = 100
        if critical > 0:
            score = min(score, int(cfg.get('GRADE_CAP_CRITICAL', 40)))
        elif high > 0:
            score = min(score, int(cfg.get('GRADE_CAP_HIGH', 60)))
        elif medium > 0:
            score = min(score, int(cfg.get('GRADE_CAP_MEDIUM', 80)))
        elif low > 0:
            score = min(score, int(cfg.get('GRADE_CAP_LOW', 95)))

        # Step 2: Per-finding penalties
        penalty = (
            critical * int(cfg.get('GRADE_PENALTY_CRITICAL', 5)) +
            high     * int(cfg.get('GRADE_PENALTY_HIGH', 3)) +
            medium   * int(cfg.get('GRADE_PENALTY_MEDIUM', 2)) +
            low      * int(cfg.get('GRADE_PENALTY_LOW', 1)) +
            breaches * int(cfg.get('GRADE_PENALTY_BREACH', 3))
        )
        score = max(0, score - penalty)

        # Step 3: Letter grade from thresholds
        t_a = int(cfg.get('GRADE_THRESHOLD_A', 90))
        t_b = int(cfg.get('GRADE_THRESHOLD_B', 75))
        t_c = int(cfg.get('GRADE_THRESHOLD_C', 60))
        t_d = int(cfg.get('GRADE_THRESHOLD_D', 40))

        if score >= t_a:
            return 'A', 'success'
        elif score >= t_b:
            return 'B', 'info'
        elif score >= t_c:
            return 'C', 'warning'
        elif score >= t_d:
            return 'D', 'danger'
        else:
            return 'F', 'danger'

    @staticmethod
    def _detect_scm(url: str) -> tuple[str, str]:
        """Returns (lucide_icon_name, label).

        Names must exist in static/icons/lucide.svg. Lucide carries no
        Bitbucket or Microsoft glyph, so those fall back to git-branch.
        """
        if not url:
            return ("", "")
        u = url.lower()
        if "gitlab" in u:
            return ("gitlab", "GitLab")
        if "github" in u:
            return ("github", "GitHub")
        if "bitbucket" in u:
            return ("git-branch", "Bitbucket")
        if "azure" in u or "dev.azure" in u:
            return ("cloud", "Azure DevOps")
        return ("git-branch", "Repository")

    def get_project_stats(self, project_id, environment_id=None):
        """Compute KPI aggregates for a single project, optionally scoped to one environment.

        Returns a dict with the same keys as the ``stats`` block produced by
        ``_enrich_product``: active, mitigated, critical, high, medium, low,
        breaches, false_positive, risk_accepted, total, rate, score, grade,
        grade_class.

        When *environment_id* is ``None`` the query covers the whole project.
        When set, only findings reachable through that environment are counted.
        This is intentionally a per-request query (not cached) — it targets a
        single project and runs in ~5-20 ms; caching per (project, environment)
        would fragment the cache for marginal gain.
        """
        robust_active = self._robust_active_filter()

        env_filter = (NativeEnvironment.id == environment_id) if environment_id \
            else (NativeEnvironment.product_id == project_id)
        pairs = SLAService.enabled_pairs_table()

        row = self.session.query(
            func.count(case((robust_active, NativeFinding.id), else_=None)).label('active_count'),
            func.count(case((and_(NativeFinding.mitigated != None, NativeFinding.active == False), NativeFinding.id), else_=None)).label('mitigated_count'),
            func.count(case((self._mitigated_recently_filter(), NativeFinding.id), else_=None)).label('mitigated_30d_count'),
            func.count(case((and_(NativeFinding.severity == 'Critical', robust_active), NativeFinding.id), else_=None)).label('crit_count'),
            func.count(case((and_(NativeFinding.severity == 'High', robust_active), NativeFinding.id), else_=None)).label('high_count'),
            func.count(case((and_(NativeFinding.severity == 'Medium', robust_active), NativeFinding.id), else_=None)).label('med_count'),
            func.count(case((and_(NativeFinding.severity == 'Low', robust_active), NativeFinding.id), else_=None)).label('low_count'),
            func.count(case((SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity, pairs=pairs),
                             NativeFinding.id), else_=None)).label('breach_count'),
            func.count(case((and_(NativeFinding.active == False, NativeFinding.false_p == True), NativeFinding.id), else_=None)).label('false_p_count'),
            func.count(case((and_(NativeFinding.active == False, NativeFinding.risk_accepted == True), NativeFinding.id), else_=None)).label('risk_accepted_count'),
        ).select_from(NativeFinding)\
         .join(NativeTest, NativeFinding.test_id == NativeTest.id)\
         .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
         .outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id, NativeFinding.severity))\
         .filter(env_filter)\
         .first()

        active = row.active_count or 0 if row else 0
        mitigated = row.mitigated_count or 0 if row else 0
        mitigated_30d = row.mitigated_30d_count or 0 if row else 0
        crit = row.crit_count or 0 if row else 0
        high = row.high_count or 0 if row else 0
        medium = row.med_count or 0 if row else 0
        low = row.low_count or 0 if row else 0
        breaches = row.breach_count or 0 if row else 0
        false_positive = row.false_p_count or 0 if row else 0
        risk_accepted = row.risk_accepted_count or 0 if row else 0
        total = active + mitigated

        stats = {
            'active': active,
            'mitigated': mitigated,
            'mitigated_30d': mitigated_30d,
            'critical': crit,
            'high': high,
            'medium': medium,
            'low': low,
            'breaches': breaches,
            'false_positive': false_positive,
            'risk_accepted': risk_accepted,
            'total': total,
            'rate': round(mitigated / total * 100, 1) if total > 0 else 100.0,
            'score': (crit * 10) + (high * 5),
        }

        product = self.session.get(NativeProject, project_id)
        product_grading_enabled = getattr(product, 'grading_enabled', True) if product else True
        grade, grade_class = self.calculate_security_grade(
            stats, product_grading_enabled=product_grading_enabled)
        stats['grade'] = grade
        stats['grade_class'] = grade_class

        return stats

    def _enrich_product(self, p, counts, last_import, oldest_date, gitlab_url="", mapping_cache=None,
                        scm_map=None, primary_contacts_map=None, grading_settings=None, mitigated_30d=None, **kwargs):

        active = counts[1] or 0
        mitigated = counts[2] or 0
        total = active + mitigated

        # One call, one answer: the effective context is resolved on the model
        # and spread into `info` below, so nothing here can drift from what the
        # prioritization engine scores.
        effective_ctx = (p.get_effective_risk_context()
                         if hasattr(p, 'get_effective_risk_context') else {
                             'criticality': getattr(p, 'criticality', None) or 'none',
                             'data_classification': getattr(p, 'data_classification', None) or 'internal',
                             'compliance_scope': getattr(p, 'compliance_scope', None) or [],
                             'has_auth': bool(getattr(p, 'has_auth', False)),
                             'external_audience': bool(getattr(p, 'external_audience', False)),
                             'internet_accessible': bool(getattr(p, 'internet_accessible', False)),
                         })
        crit = counts[3] or 0
        high = counts[4] or 0
        
        # A product can have multiple projects; use the first one with a real
        # URI rather than blindly p.projects[0] (no guaranteed ordering --
        # products/environments named "Tag Release" alongside a real
        # "Development" project could put the URI-less one first, hiding a
        # link that genuinely exists elsewhere on the same product). Falls
        # back to an admin-configured ProjectMapping override when no
        # project has ever reported a real URI (no scan with
        # source_code_management_uri set yet) -- deliberately not falling
        # further back to resolve_gitlab_path()'s last-resort name-guess
        # here, since a wrong guessed link on the dashboard is worse than no
        # link at all.
        scm_url = None
        if scm_map is not None:
            scm_url = scm_map.get(p.id)
        if not scm_url and scm_map is None:
            from models.native import NativeEnvironment
            envs = self.session.query(NativeEnvironment).filter_by(product_id=p.id).all()
            for env in envs:
                if env.source_code_management_uri:
                    scm_url = env.source_code_management_uri
                    break
            if not scm_url:
                for proj in p.projects:
                    if proj.source_code_management_uri:
                        scm_url = proj.source_code_management_uri
                        break
        gitlab_fallback = kwargs.get('gitlab_fallback')
        if not scm_url and (gitlab_url or gitlab_fallback):
            path = mapping_cache.get(p.name) if mapping_cache is not None else None
            if path is None and mapping_cache is None:
                from models import ProjectMapping
                mapping = self.session.query(ProjectMapping).filter_by(product_name=p.name).first()
                path = mapping.gitlab_path if mapping else None
            # The fallback address (the saved GitLab connection's) is read only here, for a project that has a mapping.
            link_base = gitlab_url or (gitlab_fallback() if path and gitlab_fallback else '')
            if path and link_base:
                scm_url = f"{link_base.rstrip('/')}/{path}"
        scm_icon, scm_label = self._detect_scm(scm_url)
        
        stats = {
            'active': active,
            'mitigated': mitigated,
            # Findings closed in the last 30 days: the home page's "Mitigated 30d" (DASH-01). `mitigated` stays the
            # all-time count that `rate`, the snapshots and the reports are built on. A caller that does not read
            # the 30-day column (the developer view) gets 0, not a wrong number.
            'mitigated_30d': mitigated_30d or 0,
            'critical': crit,
            'high': high,
            'medium': counts[5] or 0,
            'low': counts[6] or 0,
            'breaches': counts[7] or 0,
            'false_positive': counts[8] or 0,
            'risk_accepted': counts[9] or 0,
            'total': total,
            'rate': round(mitigated / total * 100, 1) if total > 0 else 100.0,
            'score': (crit * 10) + (high * 5),
            'oldest_finding_date': oldest_date.isoformat() if oldest_date else None
        }
        
        product_grading_enabled = getattr(p, 'grading_enabled', True)
        grade, grade_class = self.calculate_security_grade(
            stats,
            product_grading_enabled=product_grading_enabled,
            grading_settings=grading_settings
        )
        stats['grade'] = grade
        stats['grade_class'] = grade_class
            
        # Resolve contacts via RBAC primary contacts, fallback to product_manager/technical_contact
        manager_name = f"{p.product_manager.first_name} {p.product_manager.last_name}" if getattr(p, 'product_manager', None) else "Unassigned"
        manager_id = getattr(p, 'product_manager_id', None)
        tech_name = f"{p.technical_contact.first_name} {p.technical_contact.last_name}" if getattr(p, 'technical_contact', None) else "Unassigned"
        tech_id = getattr(p, 'technical_contact_id', None)

        if primary_contacts_map is not None:
            rbac_contacts = primary_contacts_map.get(p.id)
            if rbac_contacts:
                if rbac_contacts.get('owner_id'):
                    manager_name = rbac_contacts['owner_name']
                    manager_id = rbac_contacts['owner_id']
                if rbac_contacts.get('technical_id'):
                    tech_name = rbac_contacts['technical_name']
                    tech_id = rbac_contacts['technical_id']
        else:
            try:
                from services.access_service import get_primary_contacts_for_product
                rbac_contacts = get_primary_contacts_for_product(p.id)
                if rbac_contacts['owner_id']:
                    manager_name = rbac_contacts['owner_name']
                    manager_id = rbac_contacts['owner_id']
                if rbac_contacts['technical_id']:
                    tech_name = rbac_contacts['technical_name']
                    tech_id = rbac_contacts['technical_id']
            except Exception:
                pass

        return {
            'info': {
                'id': p.id,
                'name': p.name,
                'type': p.product_type.name if p.product_type else "Unknown",
                'created': p.created,
                'contacts': {
                    'manager': manager_name,
                    'manager_id': manager_id,
                    'technical': tech_name,
                    'technical_id': tech_id
                },
                'last_scan': last_import.strftime('%d %b %y') if last_import else "Never",
                'last_scan_date': last_import,
                'last_scan_iso': last_import.isoformat() if last_import else "",
                'scm_url': scm_url,
                'scm_icon': scm_icon,
                'scm_label': scm_label,
                'dedup_enabled': p.dedup_enabled,
                'dedup_scope': p.dedup_scope,
                'ai_review_enabled': p.ai_review_enabled,
                'out_of_development': bool(getattr(p, 'out_of_development', False)),
                'product_manager_id': p.product_manager_id,
                'technical_contact_id': p.technical_contact_id,
                # Risk context for prioritization engine (with inheritance support)
                'inherit_risk_context': bool(getattr(p, 'inherit_risk_context', False)),
                'raw_criticality': p.criticality or 'none',
                'raw_data_classification': p.data_classification or 'internal',
                'raw_compliance_scope': p.compliance_scope or [],
                'raw_has_auth': bool(p.has_auth),
                'raw_external_audience': bool(p.external_audience),
                'raw_internet_accessible': bool(p.internet_accessible),
                # `raw_*` above is what the project actually stores and what the
                # settings form must bind to; these are what the engine scores
                # and what read-only displays should show. Binding a form field
                # to the effective value writes the parent's context over the
                # child's own on the next save, with no way back.
                **effective_ctx,
                'inherited_risk_fields': sorted(
                    p.risk_context_inherited_fields()
                    if hasattr(p, 'risk_context_inherited_fields') else []),
            },
            'stats': stats
        }

    def get_mttr_stats(self, product_id=None, start_date=None, end_date=None,
                       exclude_out_of_development=True, product_ids=None, environment_id=None):
        """Mean and percentile time to remediate for technical closures, optionally narrowed by scope.

        `product_ids` exists because the Remediation tab has a *scope*, not a single
        selection: a viewer may be entitled to several projects and none of them
        selected. Passing an empty list means the caller may see nothing and must get
        zeros -- treating it as "no filter" would answer "no access" with the
        organisation-wide MTTR, which is the defect MET-01 closed.

        Calculates average, median (percentile_cont 0.5), and P90 (percentile_cont 0.9) days
        along with sample counts. Restricts to genuine technical closures (excludes false
        positives, duplicates, out-of-scope, and risk acceptances).
        """
        diff_expr = func.extract('epoch', NativeFinding.mitigated - NativeFinding.date) / 86400

        def _calc_mttr(s_date, e_date):
            # Only count genuine technical closures (exclude FP, duplicate, out-of-scope, RA)
            filters = [
                NativeFinding.mitigated != None,
                NativeFinding.date != None,
                NativeFinding.false_p == False,
                NativeFinding.duplicate == False,
                NativeFinding.out_of_scope == False,
                NativeFinding.risk_accepted == False
            ]
            if s_date:
                filters.append(NativeFinding.mitigated >= s_date)
            if e_date:
                if isinstance(e_date, date) and not isinstance(e_date, datetime):
                    end_dt = datetime.combine(e_date, datetime.max.time())
                else:
                    end_dt = e_date
                filters.append(NativeFinding.mitigated <= end_dt)

            global_q = self.session.query(
                func.avg(diff_expr).label('avg_days'),
                func.percentile_cont(0.5).within_group(diff_expr.asc()).label('median_days'),
                func.percentile_cont(0.9).within_group(diff_expr.asc()).label('p90_days'),
                func.count(NativeFinding.id).label('cnt')
            ).filter(*filters)

            sev_q = self.session.query(
                NativeFinding.severity,
                func.avg(diff_expr).label('avg_days'),
                func.percentile_cont(0.5).within_group(diff_expr.asc()).label('median_days'),
                func.count(NativeFinding.id).label('cnt')
            ).filter(*filters)

            if environment_id is not None:
                restriction = NativeEnvironment.id == environment_id
                global_q = global_q.join(NativeTest).join(NativeEnvironment).filter(restriction)
                sev_q = sev_q.join(NativeTest).join(NativeEnvironment).filter(restriction)
            elif product_id or product_ids is not None:
                # NativeEnvironment.product_id, not the NativeEngagement hop: the
                # latter drops environments created without an engagement row.
                if product_id:
                    restriction = NativeEnvironment.product_id == product_id
                elif product_ids:
                    restriction = NativeEnvironment.product_id.in_(sorted(product_ids))
                else:
                    # An empty scope: no project is visible, so no finding can match.
                    restriction = false()
                global_q = global_q.join(NativeTest).join(NativeEnvironment).filter(restriction)
                sev_q = sev_q.join(NativeTest).join(NativeEnvironment).filter(restriction)
            elif exclude_out_of_development:
                global_q = self._exclude_out_of_development(global_q)
                sev_q = self._exclude_out_of_development(sev_q)

            global_res = global_q.first()
            g_cnt = global_res.cnt if global_res else 0
            g_mttr = round(float(global_res.avg_days), 1) if (global_res and global_res.avg_days is not None) else None
            g_median = round(float(global_res.median_days), 1) if (global_res and global_res.median_days is not None) else None
            g_p90 = round(float(global_res.p90_days), 1) if (global_res and global_res.p90_days is not None) else None

            sev_res = sev_q.group_by(NativeFinding.severity).all()
            by_sev = {}
            by_sev_median = {}
            by_sev_cnt = {}
            for sev, avg_d, med_d, s_cnt in sev_res:
                if sev:
                    cap = sev.capitalize()
                    by_sev[cap] = round(float(avg_d), 1) if avg_d is not None else None
                    by_sev_median[cap] = round(float(med_d), 1) if med_d is not None else None
                    by_sev_cnt[cap] = s_cnt or 0

            return g_mttr, g_median, g_p90, g_cnt, by_sev, by_sev_median, by_sev_cnt

        curr_mttr, curr_median, curr_p90, curr_cnt, by_severity, by_sev_median, by_sev_cnt = _calc_mttr(start_date, end_date)

        prev_mttr = None
        prev_median = None
        delta = None
        delta_median = None
        if start_date and end_date:
            period_days = (end_date - start_date).days or 1
            prev_start = start_date - timedelta(days=period_days)
            prev_end = start_date
            prev_mttr, prev_median, _, prev_cnt, _, _, _ = _calc_mttr(prev_start, prev_end)
            if prev_cnt > 0 and curr_mttr is not None and prev_mttr is not None:
                delta = round(curr_mttr - prev_mttr, 1)
            if prev_cnt > 0 and curr_median is not None and prev_median is not None:
                delta_median = round(curr_median - prev_median, 1)

        return {
            'global': curr_mttr,
            'median': curr_median,
            'p90': curr_p90,
            'has_data': curr_cnt > 0,
            'sample_count': curr_cnt,
            'by_severity': by_severity,
            'by_severity_median': by_sev_median,
            'by_severity_counts': by_sev_cnt,
            'prev_global': prev_mttr,
            'prev_median': prev_median,
            'prev_sample_count': prev_cnt if (start_date and end_date) else 0,
            'delta': delta,
            'delta_median': delta_median
        }

    def get_mttr_stats_bulk(self, product_ids, start_date=None, end_date=None):
        """Per-product global MTTR (weighted average, mitigated-date filtered)
        for a set of product_ids in a single grouped query — avoids the N+1
        of calling get_mttr_stats(product_id=...) once per product.
        Excludes false positives, duplicates, out-of-scope, and risk acceptances."""
        if not product_ids:
            return {}

        diff_expr = func.extract('epoch', NativeFinding.mitigated - NativeFinding.date) / 86400

        filters = [
            NativeFinding.mitigated != None,
            NativeFinding.date != None,
            NativeFinding.false_p == False,
            NativeFinding.duplicate == False,
            NativeFinding.out_of_scope == False,
            NativeFinding.risk_accepted == False,
            NativeEnvironment.product_id.in_(product_ids)
        ]
        if start_date:
            filters.append(NativeFinding.mitigated >= start_date)
        if end_date:
            if isinstance(end_date, date) and not isinstance(end_date, datetime):
                end_dt = datetime.combine(end_date, datetime.max.time())
            else:
                end_dt = end_date
            filters.append(NativeFinding.mitigated <= end_dt)

        results = self.session.query(
            NativeEnvironment.product_id,
            func.avg(diff_expr).label('avg_days')
        ).join(NativeTest, NativeFinding.test_id == NativeTest.id)\
         .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
         .filter(*filters)\
         .group_by(NativeEnvironment.product_id).all()

        return {pid: round(float(avg_d), 1) if avg_d is not None else 0.0 for pid, avg_d in results}

    def get_remediation_movements(self, start_date, end_date, product_ids=None, environment_id=None):
        """Discovered, technical fix, reopen, risk accepted, and false positive period movements.

        Evaluates lifecycle movements strictly within [start_date, end_date) for the given scope.
        Separates technical closures from RA/FP decisions, avoiding conflation of administrative
        acceptance with technical remediation.
        """
        if product_ids is not None and not product_ids:
            return {
                'new_findings': 0, 'technical_fixes': 0, 'reopened': 0,
                'risk_accepted': 0, 'false_positives': 0, 'net_change': 0
            }

        if isinstance(end_date, date) and not isinstance(end_date, datetime):
            end_dt = datetime.combine(end_date, datetime.max.time())
        else:
            end_dt = end_date

        def _apply_scope(q, join_f=False):
            if join_f:
                q = q.join(NativeFinding, NativeFinding.id == NativeFindingLifecycleEvent.finding_id)
            q = q.join(NativeTest, NativeTest.id == NativeFinding.test_id)\
                 .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            if environment_id is not None:
                return q.filter(NativeEnvironment.id == environment_id)
            elif product_ids is not None:
                return q.filter(NativeEnvironment.product_id.in_(sorted(product_ids)))
            return q

        # 1. New findings discovered in [start_date, end_date)
        new_q = self.session.query(func.count(NativeFinding.id)).filter(
            NativeFinding.date >= start_date,
            NativeFinding.date < end_date
        )
        new_cnt = _apply_scope(new_q).scalar() or 0

        # 2. Technical fixes in period: mitigated within window, not FP/RA/duplicate/out_of_scope
        fix_q = self.session.query(func.count(NativeFinding.id)).filter(
            NativeFinding.mitigated != None,
            NativeFinding.mitigated >= start_date,
            NativeFinding.mitigated <= end_dt,
            NativeFinding.active == False,
            NativeFinding.false_p == False,
            NativeFinding.duplicate == False,
            NativeFinding.out_of_scope == False,
            NativeFinding.risk_accepted == False
        )
        fix_cnt = _apply_scope(fix_q).scalar() or 0

        # 3. Reopened in period: lifecycle events of type reopened / ra_expired_reopened
        from models.native import NativeFindingLifecycleEvent
        reopen_q = self.session.query(
            func.count(func.distinct(NativeFindingLifecycleEvent.finding_id))
        ).filter(
            NativeFindingLifecycleEvent.event_type.in_(['reopened', 'ra_expired_reopened']),
            NativeFindingLifecycleEvent.created_at >= start_date,
            NativeFindingLifecycleEvent.created_at <= end_dt
        )
        reopen_cnt = _apply_scope(reopen_q, join_f=True).scalar() or 0

        # 4. Risk accepted in period: lifecycle event 'risk_accepted' or RA created in period
        ra_q = self.session.query(
            func.count(func.distinct(NativeFindingLifecycleEvent.finding_id))
        ).filter(
            NativeFindingLifecycleEvent.event_type == 'risk_accepted',
            NativeFindingLifecycleEvent.created_at >= start_date,
            NativeFindingLifecycleEvent.created_at <= end_dt
        )
        ra_cnt = _apply_scope(ra_q, join_f=True).scalar() or 0
        if ra_cnt == 0:
            from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
            ra_sub_q = self.session.query(func.count(func.distinct(NativeRiskAcceptanceFinding.finding_id)))\
                .join(NativeRiskAcceptance, NativeRiskAcceptance.id == NativeRiskAcceptanceFinding.risk_acceptance_id)\
                .join(NativeFinding, NativeFinding.id == NativeRiskAcceptanceFinding.finding_id)\
                .filter(
                    NativeRiskAcceptance.created_at >= start_date,
                    NativeRiskAcceptance.created_at <= end_dt,
                    NativeFinding.risk_accepted == True
                )
            ra_cnt = _apply_scope(ra_sub_q).scalar() or 0

        # 5. False positives in period: lifecycle event 'false_positive'
        fp_q = self.session.query(
            func.count(func.distinct(NativeFindingLifecycleEvent.finding_id))
        ).filter(
            NativeFindingLifecycleEvent.event_type == 'false_positive',
            NativeFindingLifecycleEvent.created_at >= start_date,
            NativeFindingLifecycleEvent.created_at <= end_dt
        )
        fp_cnt = _apply_scope(fp_q, join_f=True).scalar() or 0
        if fp_cnt == 0:
            fp_fallback_q = self.session.query(func.count(NativeFinding.id)).filter(
                NativeFinding.false_p == True,
                NativeFinding.created >= start_date,
                NativeFinding.created <= end_dt
            )
            fp_cnt = _apply_scope(fp_fallback_q).scalar() or 0

        net_change = (new_cnt + reopen_cnt) - (fix_cnt + ra_cnt + fp_cnt)

        return {
            'new_findings': new_cnt,
            'technical_fixes': fix_cnt,
            'reopened': reopen_cnt,
            'risk_accepted': ra_cnt,
            'false_positives': fp_cnt,
            'net_change': net_change
        }

    def get_governance_metrics(self, product_ids=None, environment_id=None, severity=None):
        """Risk acceptance container counts, affected finding counts, aging,
        approaching expirations, and upstream recheck due tracking.

        Distinguishes the acceptance container (NativeRiskAcceptance) from the
        actual finding count (NativeFinding) in multi-finding / multi-project bundles.
        """
        from models.native import (
            NativeRiskAcceptance, NativeRiskAcceptanceFinding,
            NativeNoFixAutoRA, NativeFinding, NativeTest, NativeEnvironment
        )
        from sqlalchemy import func, distinct, or_, literal, null

        today = date.today()
        now = datetime.now(timezone.utc)
        thirty_days_ahead = today + timedelta(days=30)

        empty = {
            'pending_containers': 0, 'pending_findings': 0, 'oldest_pending_age_days': 0,
            'active_containers': 0, 'active_findings': 0,
            'expiring_containers': 0, 'expiring_findings': 0,
            'expired_containers': 0, 'expired_findings': 0,
            'origin': {
                'human': {'containers': 0, 'findings': 0},
                'auto_rule': {'containers': 0, 'findings': 0},
                'no_fix': {'containers': 0, 'findings': 0}
            },
            'no_fix_recheck_due': 0
        }
        if product_ids is not None and not product_ids:
            return empty

        # Subquery of finding IDs in scope
        finding_scope_q = self.session.query(NativeFinding.id)\
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)\
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
        if environment_id is not None:
            finding_scope_q = finding_scope_q.filter(NativeEnvironment.id == environment_id)
        elif product_ids is not None:
            finding_scope_q = finding_scope_q.filter(NativeEnvironment.product_id.in_(sorted(product_ids)))
        if severity:
            if isinstance(severity, (list, tuple, set)):
                finding_scope_q = finding_scope_q.filter(NativeFinding.severity.in_(list(severity)))
            else:
                finding_scope_q = finding_scope_q.filter(NativeFinding.severity == severity)

        in_scope_findings = finding_scope_q.subquery()

        ra_base = self.session.query(
            literal('ra').label('kind'),
            NativeRiskAcceptance.id.label('ra_id'),
            NativeRiskAcceptance.status.label('status'),
            NativeRiskAcceptance.origin.label('origin'),
            NativeRiskAcceptance.expiration_date.label('expiration_date'),
            NativeRiskAcceptance.created_at.label('created_at'),
            NativeRiskAcceptanceFinding.finding_id.label('finding_id')
        ).join(
            NativeRiskAcceptanceFinding,
            NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id
        ).join(
            in_scope_findings,
            in_scope_findings.c.id == NativeRiskAcceptanceFinding.finding_id
        )

        # The no-fix recheck count rides along as one more row of the same statement (MCON-07 step 6): its count sits
        # in the `ra_id` column, the other columns NULL.
        recheck_q = self.session.query(
            literal('recheck'), func.count(distinct(NativeNoFixAutoRA.finding_id)),
            null(), null(), null(), null(), null())\
            .select_from(NativeNoFixAutoRA)\
            .join(in_scope_findings, in_scope_findings.c.id == NativeNoFixAutoRA.finding_id)\
            .filter(
                NativeNoFixAutoRA.status == 'active',
                or_(
                    NativeNoFixAutoRA.next_check_at == None,
                    NativeNoFixAutoRA.next_check_at <= now
                )
            )

        recheck_due = 0
        rows = []
        for r in ra_base.union_all(recheck_q).all():
            if r.kind == 'recheck':
                recheck_due = r.ra_id or 0
            else:
                rows.append(r)

        pending_ras = set()
        pending_findings = set()
        oldest_pending_created = None

        active_ras = set()
        active_findings = set()

        expiring_ras = set()
        expiring_findings = set()

        expired_ras = set()
        expired_findings = set()

        origin_data = {
            'human': {'ras': set(), 'findings': set()},
            'auto_rule': {'ras': set(), 'findings': set()},
            'no_fix': {'ras': set(), 'findings': set()}
        }

        for r in rows:
            ra_id = r.ra_id
            fid = r.finding_id
            st = r.status
            exp = r.expiration_date
            cat = r.origin if r.origin in origin_data else 'human'

            if st == 'pending':
                pending_ras.add(ra_id)
                pending_findings.add(fid)
                if r.created_at:
                    if oldest_pending_created is None or r.created_at < oldest_pending_created:
                        oldest_pending_created = r.created_at

            elif st == 'approved':
                if exp and exp < today:
                    expired_ras.add(ra_id)
                    expired_findings.add(fid)
                else:
                    active_ras.add(ra_id)
                    active_findings.add(fid)
                    origin_data[cat]['ras'].add(ra_id)
                    origin_data[cat]['findings'].add(fid)

                    if exp and exp <= thirty_days_ahead:
                        expiring_ras.add(ra_id)
                        expiring_findings.add(fid)

        oldest_pending_age = 0
        if oldest_pending_created:
            if oldest_pending_created.tzinfo is None:
                oldest_pending_created = oldest_pending_created.replace(tzinfo=timezone.utc)
            oldest_pending_age = max(0, (now - oldest_pending_created).days)

        return {
            'pending_containers': len(pending_ras),
            'pending_findings': len(pending_findings),
            'oldest_pending_age_days': oldest_pending_age,
            'active_containers': len(active_ras),
            'active_findings': len(active_findings),
            'expiring_containers': len(expiring_ras),
            'expiring_findings': len(expiring_findings),
            'expired_containers': len(expired_ras),
            'expired_findings': len(expired_findings),
            'origin': {
                k: {'containers': len(v['ras']), 'findings': len(v['findings'])}
                for k, v in origin_data.items()
            },
            'no_fix_recheck_due': recheck_due
        }

    def get_product_engagements(self, product_id):
        envs = self.session.query(NativeEnvironment)\
            .filter(NativeEnvironment.product_id == product_id)\
            .order_by(NativeEnvironment.created.desc()).limit(20).all()
            
        processed = []
        for e in envs:
            processed.append(type('EnvProxy', (object,), {
                'id': e.id,
                'name': e.name,
                'status': e.status,
                'target_start': e.start_date,
                'target_end': e.end_date,
                'engagement_type': e.type,
                # INTG-04: False = a public repository, True = private or internal, None = unknown. Read as stored.
                'scm_repository_private': e.scm_repository_private,
            })())
        return processed

    @staticmethod
    def _import_eager_options():
        """What ``_import_stats`` reads off an import: its test, that test's tool and its environment.

        Without these every import cost three lazy loads (335 statements on the biggest project, PERF latency
        report 5.7); with them the page's import history is one statement per list.
        """
        return (joinedload(NativeTestImport.test).joinedload(NativeTest.scan_tool),
                joinedload(NativeTestImport.test).joinedload(NativeTest.environment))

    def get_active_by_stream(self, product_id, environment_id=None):
        """``_active_by_stream`` for a project or environment, so a page that needs both the import history and
        the stream coverage computes it once and hands it to both."""
        return self._active_by_stream(self._import_env_filter(product_id, environment_id))

    def get_test_imports(self, product_id, environment_id=None, active_by_stream=None):
        env_filter = self._import_env_filter(product_id, environment_id)
        # Scans only: a DAST-02 move's twin row is bookkeeping, not an import.
        imports = self.session.query(NativeTestImport).join(NativeTest).join(NativeEnvironment)\
            .options(*self._import_eager_options())\
            .filter(env_filter, NativeTestImport.is_scan())\
            .order_by(NativeTestImport.created.desc()).limit(20).all()
            
        if not imports: return []
        if active_by_stream is None:
            active_by_stream = self._active_by_stream(env_filter)
        return [self._import_stats(i, active_by_stream) for i in imports]

    def get_stream_coverage(self, product_id, environment_id=None, active_by_stream=None):
        """One row per scan stream: that stream's latest import.

        The coverage panel used to show the five most recent *imports*, so a
        stream that imported twice took two rows (dev's OWASP Dependency Check,
        2026-09-24) while a stream that had not imported lately did not appear
        at all -- under a note saying it counts each stream's latest import.
        """
        env_filter = self._import_env_filter(product_id, environment_id)
        latest = (
            self.session.query(NativeTestImport.id)
            .join(NativeTest).join(NativeEnvironment)
            .filter(env_filter, NativeTestImport.is_scan())   # a DAST-02 move's twin row is not an import
            .distinct(NativeTest.environment_id, NativeTest.scan_tool_id,
                      func.coalesce(NativeTest.title, ''),
                      func.coalesce(NativeTest.service, ''))
            .order_by(NativeTest.environment_id, NativeTest.scan_tool_id,
                      func.coalesce(NativeTest.title, ''),
                      func.coalesce(NativeTest.service, ''),
                      NativeTestImport.created.desc(), NativeTestImport.id.desc())
            .subquery()
        )
        imports = (self.session.query(NativeTestImport)
                   .options(*self._import_eager_options())
                   .filter(NativeTestImport.id.in_(self.session.query(latest.c.id)))
                   .order_by(NativeTestImport.created.desc())
                   .all())
        if not imports:
            return []
        if active_by_stream is None:
            active_by_stream = self._active_by_stream(env_filter)
        return [self._import_stats(i, active_by_stream) for i in imports]

    @staticmethod
    def _import_env_filter(product_id, environment_id):
        return (NativeEnvironment.id == environment_id) if environment_id \
            else (NativeEnvironment.product_id == product_id)

    def _active_by_stream(self, env_filter):
        # A NativeTest row represents an individual upload today, while a
        # finding remains attached to the upload where it was first created.
        # Aggregate active findings by the stable logical scan stream rather
        # than by the latest upload's test_id; otherwise a reimport that only
        # reactivates/keeps findings reports Active=0 in this history table.
        active_rows = (
            self.session.query(
                NativeTest.environment_id,
                NativeTest.scan_tool_id,
                NativeTest.title,
                NativeTest.service,
                NativeFinding.severity,
                func.count(NativeFinding.id),
            )
            .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .filter(
                env_filter,
                self._robust_active_filter(),
            )
            .group_by(
                NativeTest.environment_id,
                NativeTest.scan_tool_id,
                NativeTest.title,
                NativeTest.service,
                NativeFinding.severity,
            )
            .all()
        )
        active_by_stream = {}
        for environment_id, scan_tool_id, title, service, severity, count in active_rows:
            stream = (environment_id, scan_tool_id, title or None, service or None)
            active_by_stream.setdefault(stream, {})[severity] = count
        return active_by_stream

    @staticmethod
    def _import_stats(i, active_by_stream):
        stream = (
            i.test.environment_id,
            i.test.scan_tool_id,
            i.test.title or None,
            i.test.service or None,
        )
        severity_counts = active_by_stream.get(stream, {})
        scan_type = i.test.scan_tool.name if i.test.scan_tool else "Generic"
        # Manual scans import under a fixed "Manual Scan (<scanner>)" title so
        # the stream survives reruns; that title is an identity, not a tool
        # name. Show the tool, and say where the import came from separately.
        is_manual = 'manual-scan' in (i.test.tags or [])
        return {
            'id': i.id, 
            'import_time': i.created, 
            'import_type': scan_type,
            'test_id': i.test_id, 
            'tool_name': i.test.title or scan_type,
            'display_name': scan_type if is_manual else (i.test.title or scan_type),
            'is_manual_scan': is_manual,
            'scan_type': scan_type,
            'engagement_name': i.test.environment.name,
            # The stream's identity, for matching refused uploads to it (SCANS-10).
            'environment_id': i.test.environment_id,
            'scan_tool_id': i.test.scan_tool_id,
            'test_title': i.test.title,
            'service': i.test.service,
            'active_count': sum(severity_counts.values()),
            'new_count': i.findings_new or 0, 
            'mitigated_count': i.findings_closed or 0, 
            'reactivated_count': i.findings_reactivated or 0,
            'untouched_count': i.findings_untouched or 0,
            'crit_count': severity_counts.get('Critical', 0),
            'high_count': severity_counts.get('High', 0),
            'med_count': severity_counts.get('Medium', 0),
            'low_count': severity_counts.get('Low', 0),
            'status': i.status,
            'status_label_key': import_status_key(i.status, i.scan_metadata),
            'import_channel': i.import_channel,
            'initiator_type': i.initiator_type,
            'initiator_name': i.initiator_name,
            'initiator_email': i.initiator_email,
            'api_token_id': i.api_token_id,
            'api_token_prefix': i.api_token_prefix,
            'executor_name': i.executor_name,
            'branch_tag': i.test.branch_tag,
            'commit_hash': i.test.commit_hash,
            'build_id': i.test.build_id,
        }

    def _agent_export_base(self, product_id, active_only, engagement_id):
        """The rows an agent export reads, as a query on ``NativeFinding`` joined to its test and environment."""
        query = self.session.query(NativeFinding).join(NativeTest).join(NativeEnvironment)\
            .filter(NativeEnvironment.product_id == product_id)
        if engagement_id:
            query = query.filter(NativeEnvironment.id == engagement_id)
        if active_only:
            query = query.filter(self._robust_active_filter())
        return query

    def _agent_export_source_ids(self, product_id, active_only, engagement_id, source_type):
        """Ids of the export's rows whose source classification is ``source_type``, from a few small columns.

        The classification is decided in Python (a stored one wins, else the heuristic), so a source filter cannot be
        a WHERE clause. This reads only what the heuristic reads, so the filter is known before the heavy load."""
        from models.dashboard import FindingClassification
        rows = (
            self._agent_export_base(product_id, active_only, engagement_id)
            .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
            .outerjoin(FindingClassification, FindingClassification.finding_id == NativeFinding.id)
            .with_entities(NativeFinding.id, FindingClassification.source_type, NativeScanTool.name,
                           NativeFinding.description, NativeFinding.file_path, NativeFinding.component_name,
                           NativeFinding.tags)
            .all()
        )
        ids = []
        for fid, stored, tool_name, description, file_path, component_name, tags in rows:
            source = stored or self._determine_auto_classification_values(
                test_type=tool_name or "", description=description, file_path=file_path,
                component_name=component_name, tags=tags)
            if source == source_type:
                ids.append(fid)
        return ids

    def get_findings_for_agent_export(self, product_id, active_only=True, engagement_id=None, source_type=None,
                                      max_rows=None):
        """Rich per-finding export (description/mitigation/location/identifiers)
        for handing findings off to a coding agent to remediate. Separate from
        get_findings_for_product() because that one deliberately omits these
        heavier text fields (not needed for list/table views).

        source_type: optional 'os' | 'package' | 'sast' filter — the same split
        used by the project page's Source Filter dropdown (system packages vs.
        language/dependency packages vs. first-party source code)."""
        from models.dashboard import FindingClassification

        # max_rows: the count comes first and a larger export is refused before any row is loaded. A source filter
        # is part of that count (it is decided from a few columns), so narrowing by source really shrinks the load.
        source_ids = None
        if source_type:
            source_ids = self._agent_export_source_ids(product_id, active_only, engagement_id, source_type)
            rows = len(source_ids)
        elif max_rows is not None:
            rows = (self._agent_export_base(product_id, active_only, engagement_id)
                    .with_entities(func.count(NativeFinding.id)).scalar() or 0)
        else:
            rows = 0
        if max_rows is not None and rows > max_rows:
            raise AgentExportTooLarge(rows, max_rows)

        query = self._agent_export_base(product_id, active_only, engagement_id).options(
            joinedload(NativeFinding.test).joinedload(NativeTest.scan_tool),
            joinedload(NativeFinding.test).joinedload(NativeTest.environment).joinedload(NativeEnvironment.engagement),
        )
        if source_ids is not None:
            query = query.filter(NativeFinding.id.in_(source_ids))

        findings = query.order_by(
            desc(NativeFinding.priority).nulls_last(),
            NativeFinding.severity.asc(),
            NativeFinding.date.desc()
        ).all()

        classification_map = {}
        false_positive_map = {}
        ai_review_map = {}
        fortify_evidence_map = {}
        if findings:
            finding_ids = [f.id for f in findings]
            classifications = self.session.query(FindingClassification).filter(FindingClassification.finding_id.in_(finding_ids)).all()
            classification_map = {c.finding_id: c.source_type for c in classifications}
            false_positive_map = self.false_positive_decisions(finding_ids)
            ai_review_map = self._latest_ai_reviews(finding_ids)
            # Fortify Priority Order inputs (fortify-severity-priority): only the `fortify` part of the deferred
            # evidence column, only for Fortify findings, in one statement.
            fortify_ids = [f.id for f in findings
                           if f.test and f.test.scan_tool and is_fortify_tool(f.test.scan_tool.name)]
            if fortify_ids:
                fortify_evidence_map = {
                    fid: ({'fortify': part} if part is not None else None)
                    for fid, part in self.session.query(
                        NativeFinding.id, NativeFinding.scanner_evidence['fortify'])
                    .filter(NativeFinding.id.in_(fortify_ids)).all()}

        # Live EPSS/KEV from NativeVulnIntel, one query. The finding's own
        # epss_score is the first-found value (FDI-10), not today's.
        from services.priority_service import bulk_lookup_vuln_intel
        from services.threat_intel_service import resolve_intel, SOURCE_NONE
        vuln_intel_map = bulk_lookup_vuln_intel((effective_cve(f) for f in findings), with_authority=False)

        results = []
        for f in findings:
            source = classification_map.get(f.id) or self._determine_auto_classification(f)
            if source_type and source != source_type:
                continue
            intel = resolve_intel(f, vuln_intel_map=vuln_intel_map)

            test = f.test
            env = test.environment if test else None
            results.append({
                'id': f.id,
                'title': f.title,
                'severity': f.severity,
                'priority': f.priority,
                'risk_level': f.risk_level,
                'active': FindingsService.is_robust_active(f),
                'verified': f.verified,
                'risk_accepted': f.risk_accepted,
                'source': source,
                'description': f.description,
                'mitigation': f.mitigation,
                'impact': f.impact,
                'steps_to_reproduce': f.steps_to_reproduce,
                'references': f.refs,
                'severity_justification': f.severity_justification,
                'cve': f.cve,
                'resolved_cve': f.resolved_cve, 'advisory_id': f.advisory_id,
                'cwe': f.cwe,
                'cvssv3_score': f.cvssv3_score,
                'epss_score': intel.epss if intel.epss_source != SOURCE_NONE else None,
                'epss_first_found': f.epss_score,
                'kev_listed': intel.kev,
                'component_name': f.component_name,
                'component_version': f.component_version,
                'file_path': f.file_path,
                'line': f.line,
                'tags': f.tags if f.tags else [],
                'date_found': f.date.isoformat() if f.date else None,
                'sla_expiration_date': f.sla_expiration_date.isoformat() if f.sla_expiration_date else None,
                'tool': test.scan_tool.name if (test and test.scan_tool) else 'Generic',
                # SAST-06: what a fortify-filter.txt line takes; null when absent or not a Fortify finding.
                'fortify_instance_id': fortify_instance_id(
                    test.scan_tool.name if (test and test.scan_tool) else None, f.unique_id_from_tool),
                # Fortify Priority Order and its inputs, as numbers; null when not Fortify or not recorded yet.
                'fortify_priority': fortify_priority_detail(
                    test.scan_tool.name if (test and test.scan_tool) else None, fortify_evidence_map.get(f.id)),
                'scan_date': test.scan_date.isoformat() if (test and test.scan_date) else None,
                'repository_url': env.source_code_management_uri if env else None,
                'branch': test.branch_tag if test else None,
                'commit_hash': test.commit_hash if test else None,
                'engagement': env.name if env else None,
                # Why a finding was dismissed is the part a reader cannot
                # reconstruct from the finding row: `false_p` says a person
                # decided, not what they decided on. Same for the AI's own
                # reasoning, which otherwise lives only on the detail page.
                'false_positive': {
                    'is_false_positive': bool(f.false_p),
                    'decisions': false_positive_map.get(f.id, []),
                },
                'ai_review': ai_review_map.get(f.id),
            })
        return results

    def false_positive_decisions(self, finding_ids):
        """Live false-positive decisions per finding, batched.

        Retired bundles are a withdrawn decision and are excluded, matching
        `finding_state_service.live_false_positive_bundles` — the export must
        not quote a justification the author has since taken back.
        """
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding

        # Only the five columns the result uses, not the two whole rows; one statement per chunk of ids, so the
        # count is bounded by len(ids) / chunk size and no IN list grows without limit.
        ids = list(dict.fromkeys(finding_ids))        # a repeated id must not repeat its decisions across chunks
        decisions = {}
        for start in range(0, len(ids), FALSE_POSITIVE_DECISION_CHUNK):
            part = ids[start:start + FALSE_POSITIVE_DECISION_CHUNK]
            rows = (
                self.session.query(NativeFalsePositiveFinding.finding_id,
                                   NativeFalsePositive.justification,
                                   NativeFalsePositive.created_at,
                                   NativeFalsePositive.review_date,
                                   NativeAppUser.email)
                .join(NativeFalsePositive,
                      NativeFalsePositive.id == NativeFalsePositiveFinding.false_positive_id)
                .outerjoin(NativeAppUser, NativeAppUser.id == NativeFalsePositive.created_by_id)
                .filter(NativeFalsePositiveFinding.finding_id.in_(part),
                        NativeFalsePositive.retired_at.is_(None))
                .order_by(NativeFalsePositive.created_at.desc(), NativeFalsePositive.id.desc())
                .all()
            )
            for finding_id, justification, created_at, review_date, author_email in rows:
                decisions.setdefault(finding_id, []).append({
                    'justification': justification,
                    'decided_by': author_email,
                    'decided_at': created_at.isoformat() if created_at else None,
                    'review_due': review_date.isoformat() if review_date else None,
                })
        return decisions

    def _latest_ai_reviews(self, finding_ids):
        """The newest COMPLETED AI review per finding, batched.

        'Completed' is the same set the finding page shows: the sweep keeps
        re-dispatching after a failure, so the newest row is often a `failed`
        or `pending` placeholder sitting on top of the review that actually
        produced a verdict.

        `verdict` alone is not reportable — it means opposite things on the
        AUTO_TRIAGE and false_p/risk_accepted flows — so the label from
        `describe_ai_assessment` is exported alongside it, and the flow
        (`status_type`) with it.
        """
        from models.dashboard import AIReview
        from services.ai_review_service import describe_ai_assessment, advisory_flags_by_finding

        # DISTINCT ON keeps one row per finding in the database rather than
        # loading every review a finding has ever had and discarding all but
        # the newest in Python: a single finding can carry a dozen rows, most
        # of them the sweep's retries.
        rows = (
            self.session.query(AIReview)
            .filter(AIReview.finding_id.in_(finding_ids),
                    AIReview.verdict.in_(['confirmed', 'flagged', 'needs_review',
                                          'agree', 'disagree']))
            .distinct(AIReview.finding_id)
            .order_by(AIReview.finding_id, desc(AIReview.created_at), desc(AIReview.id))
            .all()
        )
        advisory = advisory_flags_by_finding(self.session, rows)
        reviews = {}
        for r in rows:
            described = describe_ai_assessment(r.status_type, r.verdict, r.reverted)
            reviews[r.finding_id] = {
                'assessment': described['label'] if described else None,
                'verdict': r.verdict,
                'flow': r.status_type,
                'reasoning': r.reasoning,
                'confidence': r.confidence,
                'evidence_quality': r.evidence_quality,
                'reason_code': r.reason_code,
                # True only when our own advisory data backs the call, not
                # when the model merely said so — see AMB-03. ADV-22: and backs
                # it today. The stamp stored at review time is kept beside it,
                # so a reader can see that the data changed since.
                'machine_verified': advisory[r.finding_id]['machine_verified'],
                'machine_verified_when_reviewed': bool(r.machine_verified),
                # ADV-24b: beside machine_verified, because "verified" is not "safe to dismiss". Null when nothing
                # blocks a false positive; 'risk_would_be_untracked' when this finding is its CVE's only record in
                # the test; 'not_evaluated_yet' when the daily sweep has not stored the check for it.
                'fp_blocked': advisory[r.finding_id]['fp_blocked'],
                'named_package_state': advisory[r.finding_id]['named_package_state'],
                'reverted': bool(r.reverted),
                'model': r.model_used,
                'reviewed_at': r.created_at.isoformat() if r.created_at else None,
                'human_assessment': r.human_assessment,
            }
        return reviews

    def get_tools_for_product(self, product_id):
        """Fetch distinct scan tool names associated with a product's tests."""
        rows = self.session.query(NativeScanTool.name)\
            .join(NativeTest, NativeTest.scan_tool_id == NativeScanTool.id)\
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
            .filter(NativeEnvironment.product_id == product_id)\
            .distinct().order_by(NativeScanTool.name).all()
        return [r[0] for r in rows if r[0]]

    def get_findings_for_product(self, product_id, active_only=False, start_date=None, end_date=None, 
                                 deduplicate=True, engagement_id=None, page=None, per_page=50,
                                 severity=None, status_filter=None, tool_name=None, source_filter=None,
                                 search_query=None, sort_by='priority', return_total=False, limit=None, offset=0):
        # limit/offset: one window of the sorted rows (the token API's v1 list). The sort gets `id` as its last key
        # then, so two windows never overlap or skip a row that ties on the other keys. `page` is the other way to
        # window (a whole page number) and takes precedence.
        # Lean load: the row dicts built below are the only output, so only the columns they read are loaded
        # (`_PRODUCT_ROW_COLUMNS`), and only the three joined columns the test, scan tool and environment add. The
        # old `engagement` joinedload was read by nothing.
        query = self.session.query(NativeFinding).options(
            load_only(*(getattr(NativeFinding, name) for name in self._PRODUCT_ROW_COLUMNS)),
            joinedload(NativeFinding.test).load_only(NativeTest.id, NativeTest.scan_tool_id, NativeTest.environment_id),
            joinedload(NativeFinding.test).joinedload(NativeTest.scan_tool).load_only(NativeScanTool.name),
            joinedload(NativeFinding.test).joinedload(NativeTest.environment).load_only(
                NativeEnvironment.id, NativeEnvironment.name, NativeEnvironment.product_id),
        ).join(NativeTest).join(NativeEnvironment)\
            .filter(NativeEnvironment.product_id == product_id)
        
        if engagement_id:
            query = query.filter(NativeEnvironment.id == engagement_id)
            
        # Status filtering
        if status_filter == 'Active' or active_only:
            query = query.filter(self._robust_active_filter())
        elif status_filter == 'Mitigated':
            query = query.filter(NativeFinding.mitigated.isnot(None))
        elif status_filter == 'False Positive':
            query = query.filter(NativeFinding.false_p == True)
        elif status_filter == 'Risk Accepted':
            query = query.filter(NativeFinding.risk_accepted == True)
        elif status_filter == 'Duplicate':
            query = query.filter(NativeFinding.duplicate == True)
        
        if severity and severity != 'All':
            query = query.filter(NativeFinding.severity == severity)

        # Source classification is partly persisted (analyst overrides in
        # FindingClassification) and partly derived from finding metadata, so
        # it cannot be represented by one reliable SQL predicate. Resolve the
        # candidate IDs before count/offset/limit: filtering the already-paged
        # result would produce short pages and an incorrect total.
        if source_filter in ('os', 'package', 'sast'):
            from models.dashboard import FindingClassification

            candidates = query.enable_eagerloads(False).with_entities(
                NativeFinding.id,
                NativeFinding.description,
                NativeFinding.file_path,
                NativeFinding.component_name,
                NativeFinding.tags,
                NativeScanTool.name.label('scan_tool_name'),
                FindingClassification.source_type.label('stored_source_type'),
            ).outerjoin(
                NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id
            ).outerjoin(
                FindingClassification,
                FindingClassification.finding_id == NativeFinding.id,
            ).all()

            matching_ids = [
                row.id for row in candidates
                if (
                    row.stored_source_type
                    or self._determine_auto_classification_values(
                        test_type=row.scan_tool_name,
                        description=row.description,
                        file_path=row.file_path,
                        component_name=row.component_name,
                        tags=row.tags,
                    )
                ) == source_filter
            ]
            query = query.filter(NativeFinding.id.in_(matching_ids))
            
        if tool_name and tool_name != 'All':
            query = query.join(NativeTest.scan_tool).filter(NativeScanTool.name == tool_name)
            
        if search_query:
            st = f"%{search_query}%"
            query = query.filter(or_(
                NativeFinding.title.ilike(st),
                NativeFinding.component_name.ilike(st),
                NativeFinding.file_path.ilike(st),   # DC-TITLE-01-F1: a scanned file name (`swagger-ui-5.10.3.jar`) finds its finding
                NativeFinding.cve.ilike(st),
                NativeFinding.resolved_cve.ilike(st),
                NativeFinding.description.ilike(st),
                NativeFinding.tags.cast(db.String).ilike(st)
            ))

        if start_date:
            query = query.filter(NativeFinding.date >= start_date)
        if end_date:
            query = query.filter(NativeFinding.date <= end_date)

        windowed = limit is not None and page is None
        total_count = query.count() if (page is not None or (return_total and not windowed)) else None
        unwindowed = query

        # Sort order
        if sort_by == 'age':
            query = query.order_by(NativeFinding.date.asc(), desc(NativeFinding.priority).nulls_last())
        elif sort_by == '-age':
            query = query.order_by(NativeFinding.date.desc(), desc(NativeFinding.priority).nulls_last())
        elif sort_by == 'severity':
            sev_order = case(
                (NativeFinding.severity == 'Critical', 4),
                (NativeFinding.severity == 'High', 3),
                (NativeFinding.severity == 'Medium', 2),
                (NativeFinding.severity == 'Low', 1),
                else_=0
            )
            query = query.order_by(sev_order.desc(), desc(NativeFinding.priority).nulls_last())
        elif sort_by == '-severity':
            sev_order = case(
                (NativeFinding.severity == 'Critical', 4),
                (NativeFinding.severity == 'High', 3),
                (NativeFinding.severity == 'Medium', 2),
                (NativeFinding.severity == 'Low', 1),
                else_=0
            )
            query = query.order_by(sev_order.asc(), desc(NativeFinding.priority).nulls_last())
        elif sort_by == 'date':
            query = query.order_by(NativeFinding.date.desc())
        elif sort_by == '-date':
            query = query.order_by(NativeFinding.date.asc())
        elif sort_by == '-priority':
            query = query.order_by(
                NativeFinding.active.desc(),
                NativeFinding.priority.asc().nulls_last(),
                NativeFinding.date.desc()
            )
        else: # default 'priority'
            query = query.order_by(
                NativeFinding.active.desc(), 
                desc(NativeFinding.priority).nulls_last(), 
                NativeFinding.date.desc()
            )

        if page is not None and per_page:
            query = query.offset((page - 1) * per_page).limit(per_page)
        elif limit is not None:
            query = query.order_by(NativeFinding.id).offset(offset).limit(limit)

        findings = query.all()

        if windowed and return_total:
            # A short last page, or an empty first one, says the total itself; only a full page needs a count.
            if 0 < len(findings) < limit or (not findings and offset == 0):
                total_count = offset + len(findings)
            else:
                total_count = unwindowed.count()

        from models.dashboard import FindingClassification
        from models.native import NativeNoFixAutoRA, NativeVulnIntel
        classification_map = {}
        no_fix_map = {}
        intel_map = {}
        if findings:
            # One statement per 1,000 ids (or CVEs), never one per row; each reads only what the dicts use.
            finding_ids = [f.id for f in findings]
            for chunk in self._chunks(finding_ids):
                for finding_id, source_type in self.session.query(
                        FindingClassification.finding_id, FindingClassification.source_type
                ).filter(FindingClassification.finding_id.in_(chunk)):
                    classification_map[finding_id] = source_type
                # The active row object goes out whole: the project page reads attributes off it.
                for r in self.session.query(NativeNoFixAutoRA).filter(
                        NativeNoFixAutoRA.finding_id.in_(chunk),
                        NativeNoFixAutoRA.status == 'active'):
                    no_fix_map[r.finding_id] = r

            # Threat intel comes from NativeVulnIntel, not NativeFinding's own
            # kev_listed/epss_score columns: those are set opportunistically at
            # import time and go stale, and exploitable_only above already
            # filters on the live table. Reading the stale columns here would
            # give a page where the filter and the badges disagree.
            cves = {effective_cve(f) for f in findings} - {None}
            for chunk in self._chunks(sorted(cves)):
                for r in self.session.query(
                        NativeVulnIntel.cve, NativeVulnIntel.kev_listed, NativeVulnIntel.epss_score
                ).filter(NativeVulnIntel.cve.in_(chunk)):
                    intel_map[r.cve] = r

        processed = []
        for f in findings:
            intel = intel_map.get(effective_cve(f))
            source = classification_map.get(f.id)
            if not source:
                source = self._determine_auto_classification(f)

            is_robust_active = FindingsService.is_robust_active(f)

            processed.append({
                'id': f.id, 'title': f.title, 'severity': f.severity, 'active': is_robust_active,
                'mitigated': f.mitigated, 'date': f.date, 'component_name': f.component_name,
                'component_version': f.component_version, 'sla_expiration_date': f.sla_expiration_date,
                'tool_name': f.test.scan_tool.name if (f.test and f.test.scan_tool) else "Generic",
                'verified': f.verified, 'false_p': f.false_p,
                'duplicate': f.duplicate, 'out_of_scope': f.out_of_scope, 'risk_accepted': f.risk_accepted,
                'source': source,
                'no_fix_auto_ra': no_fix_map.get(f.id),
                'priority': f.priority,
                'risk_level': f.risk_level,
                'cve': f.cve, 'cvssv3_score': f.cvssv3_score,
                'resolved_cve': f.resolved_cve, 'advisory_id': f.advisory_id,
                'tags': f.tags if f.tags else [],
                'product_id': f.test.environment.product_id if (f.test and f.test.environment) else None,
                'project_id': f.test.environment.id if (f.test and f.test.environment) else None,
                'project_name': f.test.environment.name if (f.test and f.test.environment) else "Generic",
                # Threat-intel flags, absent before: project.html reads
                # f.kev_listed / f.epss_score, so its finding rows rendered
                # no KEV or EPSS badge at all.
                'kev_listed': bool(intel.kev_listed) if intel else False,
                'epss_score': intel.epss_score if intel else None,
            })

        if page is not None or return_total:
            return processed, (total_count or 0)
        return processed

    #: The `NativeFinding` columns a `get_findings_for_product()` row dict reads, the foreign key its test needs, and
    #: what `_determine_auto_classification` and `effective_cve` read (`description`, `file_path`, `tags`, `cve`,
    #: `resolved_cve`). Attribute names of `NativeFinding`.
    _PRODUCT_ROW_COLUMNS = (
        'id', 'test_id', 'title', 'severity', 'active', 'mitigated', 'date', 'component_name', 'component_version',
        'sla_expiration_date', 'verified', 'false_p', 'duplicate', 'out_of_scope', 'risk_accepted', 'priority',
        'risk_level', 'cve', 'cvssv3_score', 'resolved_cve', 'advisory_id', 'tags', 'description', 'file_path',
    )

    #: Ids per `IN (...)` statement for the lookups behind a findings list.
    _LOOKUP_CHUNK = 1000

    @classmethod
    def _chunks(cls, items):
        """`items` (a list) in slices of `_LOOKUP_CHUNK`."""
        for i in range(0, len(items), cls._LOOKUP_CHUNK):
            yield items[i:i + cls._LOOKUP_CHUNK]

    #: The `NativeFinding` columns a `get_all_findings(with_source=False)` row dict reads (the workbench list), the
    #: foreign key the joined test needs and `cve`/`resolved_cve` for the intel lookup. Attribute names of
    #: `NativeFinding`.
    _PAGE_ROW_COLUMNS = (
        'id', 'test_id', 'title', 'severity', 'active', 'mitigated', 'date', 'component_name', 'component_version',
        'sla_expiration_date', 'verified', 'false_p', 'duplicate', 'out_of_scope', 'risk_accepted', 'priority',
        'risk_level', 'under_review', 'cve', 'resolved_cve', 'tags', 'license_name',
    )

    def get_all_findings(self, active_only=False, start_date=None, end_date=None, limit=1000, sort_by='priority',
                         severity=None, product_id=None, tool_name=None, breached_only=False,
                         verified=None, false_p=None, age_bucket=None, exploitable_only=False,
                         search_query=None, page=None, per_page=50, return_total=False,
                         product_ids=None, risk_level=None, preset=None, unreviewed_only=False,
                         status=None, with_source=True, known_total=None, **kwargs):
        """The filtered findings as row dicts (one page of them with `page`).

        PERF-03, for a caller that needs less: `with_source=False` skips the two lookups behind `source` (the stored
        classification) and `no_fix_auto_ra` and leaves both None; `known_total` is the total the caller already
        counted for this same filtered set, and the COUNT is skipped.
        """
        from models.native import NativeTest, NativeScanTool, NativeEnvironment, NativeEngagement, NativeProject, NativeVulnIntel
        from sqlalchemy import desc

        query = self._build_findings_query(
            active_only=active_only, start_date=start_date, end_date=end_date, sort_by=sort_by,
            severity=severity, product_id=product_id, tool_name=tool_name, breached_only=breached_only,
            verified=verified, false_p=false_p, age_bucket=age_bucket, exploitable_only=exploitable_only,
            search_query=search_query, product_ids=product_ids, risk_level=risk_level, preset=preset,
            unreviewed_only=unreviewed_only, status=status, **kwargs
        )

        # Total count before limit/offset, executed without joinedload overhead
        total_count = known_total if known_total is not None else query.order_by(None).count()

        if sort_by == 'age':
            query = query.order_by(NativeFinding.date.asc())
        else:
            query = query.order_by(desc(NativeFinding.priority).nulls_last(), NativeFinding.date.desc())

        page_options = [
            joinedload(NativeFinding.test).joinedload(NativeTest.scan_tool),
            joinedload(NativeFinding.test).joinedload(NativeTest.environment).joinedload(NativeEnvironment.product),
        ]
        if not with_source:
            # Latency report fix 5: the workbench page (the only `with_source=False` caller) reads these columns and no
            # others; the row's description, mitigation, steps, references, tags and the rest of the ~1.8 kB row stay
            # in the table. A column read later is still loaded on access (one extra SELECT), never missing.
            page_options.append(load_only(*(getattr(NativeFinding, name) for name in self._PAGE_ROW_COLUMNS)))

        if page is not None and page >= 1:
            per_page = per_page or 50
            findings = self._load_page(query, page_options, (page - 1) * per_page, per_page)
        else:
            findings_q = query.options(*page_options)
            findings = findings_q.limit(limit).all() if limit else findings_q.all()

        from models.dashboard import FindingClassification
        from models.native import NativeNoFixAutoRA
        classification_map = {}
        no_fix_map = {}
        intel_map = {}
        if findings:
            finding_ids = [f.id for f in findings]
            if with_source:
                classifications = self.session.query(FindingClassification).filter(FindingClassification.finding_id.in_(finding_ids)).all()
                classification_map = {c.finding_id: c.source_type for c in classifications}
                no_fix_rows = self.session.query(NativeNoFixAutoRA).filter(
                    NativeNoFixAutoRA.finding_id.in_(finding_ids),
                    NativeNoFixAutoRA.status == 'active'
                ).all()
                no_fix_map = {r.finding_id: r for r in no_fix_rows}

            # Threat intel comes from NativeVulnIntel, not NativeFinding's own
            # kev_listed / epss_score columns: those are set opportunistically
            # at import time and go stale (see the kev_sub comment above), and
            # the exploitable_only filter already queries the live table.
            # Reading the stale columns would give a page whose filter and
            # badges disagree. Omitting them entirely, as this did, meant
            # /findings rendered no KEV or EPSS badge on any row — on the page
            # whose headline preset is "KEV / High EPSS".
            cves = {effective_cve(f) for f in findings} - {None}
            if cves:
                intel_rows = self.session.query(NativeVulnIntel).filter(
                    NativeVulnIntel.cve.in_(cves)
                ).all()
                intel_map = {r.cve: r for r in intel_rows}

        processed = []
        for f in findings:
            intel = intel_map.get(effective_cve(f))
            source = classification_map.get(f.id)
            if not source and with_source:
                 source = self._determine_auto_classification(f)

            prod_name = "Unknown"
            prod_id = None
            try:
                prod = f.test.environment.product
                prod_name = prod.name
                prod_id = prod.id
            except Exception:
                pass

            processed.append({
                'id': f.id, 'title': f.title, 'severity': f.severity,
                # The robust flag (open), as the product and detail rows carry it: a finding that is `active` but
                # accepted, a false positive, a duplicate or out of scope is not open (the workbench draws this).
                'active': FindingsService.is_robust_active(f),
                'mitigated': f.mitigated, 'date': f.date, 'component_name': f.component_name,
                'component_version': f.component_version, 'sla_expiration_date': f.sla_expiration_date,
                'tool_name': f.test.scan_tool.name if f.test and f.test.scan_tool else "Generic", 
                'verified': f.verified, 'false_p': f.false_p,
                'duplicate': f.duplicate, 'out_of_scope': f.out_of_scope,
                'risk_accepted': f.risk_accepted, 'source': source,
                # Dropped by the get_finding_counts() aggregation refactor while
                # the batch query that feeds it stayed — the lookup above was
                # still paying for no_fix_map and then throwing it away. A
                # missing key is silent in Jinja (a known trap),
                # so nothing failed loudly; only the contract test caught it.
                'no_fix_auto_ra': no_fix_map.get(f.id),
                'product_name': prod_name, 'product_id': prod_id,
                'priority': f.priority, 'risk_level': f.risk_level,
                'under_review': f.under_review,
                # LIC-01 part 2: what the policy badge of a licence finding reads (`verdicts_for_findings`).
                'tags': f.tags if f.tags else [], 'license_name': f.license_name,
                'project_name': f.test.environment.name if (f.test and f.test.environment) else "Generic",
                'kev_listed': bool(intel.kev_listed) if intel else False,
                'epss_score': intel.epss_score if intel else None,
            })

        if page is not None or return_total:
            return processed, total_count
        return processed

    def _load_page(self, query, page_options, offset_val, per_page):
        """One page of the ordered, filtered `query` as NativeFinding rows (with `page_options` loaded).

        PERF (findings workbench): the page is chosen on the narrow rows and only then loaded. One statement did both,
        so PostgreSQL joined the test, environment, project and tool (and read the 3.5 kB row) for every finding the
        filters matched before it sorted them and kept 50: 138 ms for `status=all`, 100 ms for `breached=true`. The ids
        come in the same order, from the same filters and the same LIMIT / OFFSET; a finding the filters' joins
        repeated is one row of the page, as it was when the ORM de-duplicated the single statement's rows.
        """
        page_ids = list(dict.fromkeys(
            row[0] for row in query.with_entities(NativeFinding.id).offset(offset_val).limit(per_page).all()))
        if not page_ids:
            return []
        by_id = {f.id: f for f in (self.session.query(NativeFinding).options(*page_options)
                                   .filter(NativeFinding.id.in_(page_ids)).all())}
        return [by_id[i] for i in page_ids if i in by_id]

    def _build_findings_query(self, active_only=False, start_date=None, end_date=None, sort_by='priority',
                             severity=None, product_id=None, tool_name=None, breached_only=False,
                             verified=None, false_p=None, age_bucket=None, exploitable_only=False,
                             search_query=None, product_ids=None, risk_level=None, preset=None, unreviewed_only=False,
                             status=None, _joined=None, **kwargs):
        """The filtered query of NativeFinding. `_joined`: an optional dict the builder fills with `intel`, `test` and
        `env` (True when it joined n_vuln_intel / NativeTest / NativeEnvironment itself), for `get_finding_counts()` to
        reuse those joins."""
        from models.native import NativeTest, NativeScanTool, NativeEnvironment, NativeVulnIntel
        from sqlalchemy import or_, String

        query = self.session.query(NativeFinding)

        if active_only:
            query = query.filter(self._robust_active_filter())
        elif status in ('mitigated', 'resolved'):
            query = query.filter(NativeFinding.mitigated.isnot(None))
        # METRICS-ALLTIME: `closed=` is one exclusive state of the all-time card; the card counts with the same condition.
        closed_state = kwargs.get('closed')
        if closed_state:
            from services.finding_ledger_service import list_filter
            query = query.filter(list_filter(closed_state))
        if start_date:
            query = query.filter(NativeFinding.date >= start_date)
        if end_date:
            query = query.filter(NativeFinding.date <= end_date)

        # Preset Handling
        if preset == 'sla_breached':
            breached_only = True
        elif preset == 'exploitable':
            exploitable_only = True
        elif preset == 'needs_triage':
            # Needs triage: active findings that are unverified, under_review, or urgent/needs_action risk
            query = query.filter(
                self._robust_active_filter(),
                or_(
                    NativeFinding.verified == False,
                    NativeFinding.under_review == True,
                    NativeFinding.risk_level.in_(['urgent', 'needs_action'])
                )
            )

        kev_only_param = kwargs.get('kev_only')
        high_epss_only_param = kwargs.get('high_epss_only')
        kev_param = kwargs.get('kev_listed') or kwargs.get('kev')
        high_epss_param = kwargs.get('high_epss')

        # One reader of the cut-off (SET-02): the metrics snapshot's, with the registry default.
        from services.metrics_snapshot_service import epss_threshold
        epss_cutoff = epss_threshold()

        if kev_only_param:
            query = query.join(NativeVulnIntel, effective_cve_expr() == NativeVulnIntel.cve)\
                         .filter(self._robust_active_filter(), NativeVulnIntel.kev_listed.is_(True),
                                 or_(NativeVulnIntel.epss_score.is_(None), NativeVulnIntel.epss_score < epss_cutoff))
        elif high_epss_only_param:
            query = query.join(NativeVulnIntel, effective_cve_expr() == NativeVulnIntel.cve)\
                         .filter(self._robust_active_filter(), NativeVulnIntel.epss_score >= epss_cutoff,
                                 func.coalesce(NativeVulnIntel.kev_listed, False).is_(False))
        elif kev_param:
            query = query.join(NativeVulnIntel, effective_cve_expr() == NativeVulnIntel.cve)\
                         .filter(self._robust_active_filter(), NativeVulnIntel.kev_listed.is_(True))
        elif high_epss_param:
            query = query.join(NativeVulnIntel, effective_cve_expr() == NativeVulnIntel.cve)\
                         .filter(self._robust_active_filter(), NativeVulnIntel.epss_score >= epss_cutoff)
        elif exploitable_only:
            query = query.join(NativeVulnIntel, effective_cve_expr() == NativeVulnIntel.cve)\
                         .filter(self._robust_active_filter(), or_(NativeVulnIntel.kev_listed == True, NativeVulnIntel.epss_score >= epss_cutoff))
        if _joined is not None:
            # `get_finding_counts()` reads the KEV column off this join when it is there.
            _joined['intel'] = bool(kev_only_param or high_epss_only_param or kev_param or high_epss_param or exploitable_only)

        if severity:
            query = query.filter(NativeFinding.severity.ilike(severity))
        if risk_level:
            if risk_level == 'none':
                query = query.filter(NativeFinding.risk_level == None)
            else:
                query = query.filter(NativeFinding.risk_level == risk_level)
        if unreviewed_only:
            query = query.filter(NativeFinding.under_review == True)

        environment_id = kwargs.get('environment_id')
        product_type = kwargs.get('product_type')
        product_type_id = kwargs.get('product_type_id') or kwargs.get('prod_type_id')
        needs_test = bool(product_id or tool_name or product_ids is not None or breached_only or environment_id or product_type or product_type_id)
        if needs_test:
            query = query.join(NativeTest, NativeFinding.test_id == NativeTest.id)
        needs_env = bool(product_id or (product_ids is not None and product_ids) or breached_only or environment_id or product_type or product_type_id)
        if _joined is not None:
            _joined['test'], _joined['env'] = needs_test, needs_env
        if needs_env:
            query = query.join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
        if product_ids is not None:
            if not product_ids:
                # Empty set of products
                query = query.filter(False)
            else:
                query = query.filter(NativeEnvironment.product_id.in_(product_ids))
        if product_id:
            query = query.filter(NativeEnvironment.product_id == product_id)
        if (product_type_id or product_type) and product_ids is None:
            from models.native import NativeProject, NativeProduct
            query = query.join(NativeProject, NativeEnvironment.product_id == NativeProject.id)\
                         .join(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)
            if product_type_id is not None:
                query = query.filter(NativeProduct.id == product_type_id)
            else:
                query = query.filter(NativeProduct.name == str(product_type))
        if environment_id:
            query = query.filter(NativeEnvironment.id == environment_id)
        if tool_name:
            query = query.join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)\
                         .filter(NativeScanTool.name.ilike(tool_name))
        if breached_only:
            # The policy is joined as a derived table, not tested with `IN (subquery)`: see SLAService.enabled_pairs_table().
            pairs = SLAService.enabled_pairs_table()
            query = (query.outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id, NativeFinding.severity))
                     .filter(SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity, pairs=pairs)))
        if verified is not None:
            query = query.filter(NativeFinding.verified == verified)
        if false_p is not None:
            query = query.filter(NativeFinding.false_p == false_p)
        if age_bucket:
            today_d = date.today()
            if age_bucket == '0-30':
                query = query.filter(NativeFinding.date >= today_d - timedelta(days=30))
            elif age_bucket == '30-60':
                query = query.filter(NativeFinding.date < today_d - timedelta(days=30), NativeFinding.date >= today_d - timedelta(days=60))
            elif age_bucket == '60-90':
                query = query.filter(NativeFinding.date < today_d - timedelta(days=60), NativeFinding.date >= today_d - timedelta(days=90))
            elif age_bucket == '90+':
                query = query.filter(NativeFinding.date < today_d - timedelta(days=90))

        if search_query:
            pattern = f"%{search_query}%"
            query = query.filter(
                or_(
                    NativeFinding.title.ilike(pattern),
                    NativeFinding.cve.ilike(pattern),
                    NativeFinding.resolved_cve.ilike(pattern),
                    NativeFinding.component_name.ilike(pattern),
                    NativeFinding.component_version.ilike(pattern),
                    NativeFinding.file_path.ilike(pattern),   # DC-TITLE-01-F1
                    NativeFinding.tags.cast(String).ilike(pattern),
                    NativeFinding.description.ilike(pattern)
                )
            )

        # Exact CVE, unlike the free-text search above: the equality the CVE
        # page counts with, so its "View N open findings" lists those N. ADV-12:
        # the effective CVE (a GHSA-only finding's resolved one counts), and a
        # GHSA id matches the advisory id, as the advisory page counts.
        cve = kwargs.get('cve')
        if cve:
            from services.advisory_identity import normalize_advisory_id
            advisory = normalize_advisory_id(cve)     # CVP-12: a GHSA id or one of OSV's own ids (MAL-, PYSEC-, ...)
            query = query.filter(NativeFinding.advisory_id == advisory if advisory else effective_cve_equals(cve))

        # `category=sca|os_package`: the standards page's two dependency rows,
        # so each row's "view all" lists exactly its count; `code` is its code
        # scope (not a dependency finding); `vulnerability` is the metrics
        # pages' scope (not a licence, not a duplicate). Any other value lists nothing
        # rather than silently dropping the filter.
        category = kwargs.get('category')
        if category == self.CODE_CATEGORY:
            query = query.filter(not_(self._dependency_finding_filter(None)))
        elif category == self.VULNERABILITY_CATEGORY:
            query = query.filter(self._not_license_filter(), NativeFinding.duplicate.is_(False))
        elif category:
            kind = self.DEPENDENCY_CATEGORIES.get(category)
            query = query.filter(self._dependency_finding_filter(kind) if kind else false())

        # `cwe=<n>`: exact CWE number, normalised by read_finding_filters().
        cwe = kwargs.get('cwe')
        if cwe is not None:
            query = query.filter(self._cwe_filter([cwe]))

        # `owasp=A0x` (OWASP-08): the code findings the standards page counts under that category. A code with no
        # category lists nothing rather than dropping the filter.
        owasp = kwargs.get('owasp')
        if owasp:
            condition = self.owasp_code_filter(owasp)
            query = query.filter(condition if condition is not None else false())

        advisory_verdict = kwargs.get('advisory_verdict')
        if advisory_verdict:
            from models.native import NativeFindingAdvisoryVerdict
            from services.advisory_verdict_service import CROSS_ECOSYSTEM, CROSS_ECOSYSTEM_CANDIDATE_FILTER
            query = query.join(
                NativeFindingAdvisoryVerdict,
                NativeFinding.id == NativeFindingAdvisoryVerdict.finding_id
            )
            if advisory_verdict == CROSS_ECOSYSTEM_CANDIDATE_FILTER:
                # ADV-19: not a verdict value but a `no_local_advisory` row whose ADV-09 status carries the candidate
                # (`cross_ecosystem_candidate`, the same rule the finding page and the list chip read).
                # `named_package_status` is a JSON (not JSONB) column; `json_extract_path_text` reads it directly.
                reason = func.json_extract_path_text(NativeFindingAdvisoryVerdict.named_package_status, 'reason')
                query = query.filter(NativeFindingAdvisoryVerdict.verdict == 'no_local_advisory',
                                     reason == CROSS_ECOSYSTEM)
            else:
                query = query.filter(NativeFindingAdvisoryVerdict.verdict == advisory_verdict)

        # ADV-13: `advisory_content=` from read_finding_filters(). An EXISTS, so it composes with the verdict join.
        advisory_content = kwargs.get('advisory_content')
        if advisory_content:
            from sqlalchemy.orm import aliased
            from models.native import NativeFindingAdvisoryVerdict
            # Aliased: `advisory_verdict=` joins the same table, and an unaliased EXISTS would auto-correlate to it
            # and raise "returned no FROM clauses due to auto-correlation" when the two filters are combined.
            _ContentVerdict = aliased(NativeFindingAdvisoryVerdict)
            condition = (_ContentVerdict.auto_action == 'dismissed_fp' if advisory_content == 'auto_dismissed'
                         else _ContentVerdict.content_result == advisory_content)
            query = query.filter(self.session.query(_ContentVerdict.finding_id).filter(
                _ContentVerdict.finding_id == NativeFinding.id, condition).exists())

        # ADV-23b: `vendor_status=` from read_finding_filters(), a group of os_identity.VENDOR_STATUS_GROUPS. A value
        # that is no group lists nothing instead of dropping the filter (the reader already refuses one with a 400).
        vendor_status = kwargs.get('vendor_status')
        if vendor_status:
            from services.os_identity import VENDOR_STATUS_GROUPS, VENDOR_STATUS_UNSTATED_GROUP
            words = VENDOR_STATUS_GROUPS.get(vendor_status)
            if words is None:
                query = query.filter(false())
            else:
                condition = NativeFinding.vendor_fix_status.in_(words)
                if vendor_status == VENDOR_STATUS_UNSTATED_GROUP:
                    condition = or_(condition, NativeFinding.vendor_fix_status.is_(None),
                                    NativeFinding.vendor_fix_status == '')
                query = query.filter(condition)

        # CPE-02 part 8: `cpe_result=` from read_finding_filters(), the CPE check's stored result. An EXISTS, like the
        # content filter, so it composes with the verdict join. A value that is no result lists nothing.
        cpe_result = kwargs.get('cpe_result')
        if cpe_result:
            from sqlalchemy.orm import aliased
            from models.native import NativeFindingAdvisoryVerdict
            from services.cpe_check_service import RESULTS as _CPE_RESULTS
            # Aliased: `advisory_verdict=` joins the same table, and an unaliased EXISTS would correlate to it.
            _CpeVerdict = aliased(NativeFindingAdvisoryVerdict)
            if cpe_result not in _CPE_RESULTS:
                query = query.filter(false())
            else:
                query = query.filter(self.session.query(_CpeVerdict.finding_id).filter(
                    _CpeVerdict.finding_id == NativeFinding.id, _CpeVerdict.cpe_result == cpe_result).exists())

        # INTG-09 part C (K37 a): `issue=` from read_finding_filters(), the finding's linked tracker issue. An EXISTS on
        # `issue_link` (one row per finding), so it composes with every other filter. `drift` is
        # `IssueLink.tracker_drift` in SQL: a linked issue the tracker last read as `opened`/`closed` while the
        # application applied the other. A value that is no filter lists nothing.
        issue = kwargs.get('issue')
        if issue:
            from models.dashboard import IssueLink, LINK_LINKED
            linked = self.session.query(IssueLink.id).filter(IssueLink.finding_id == NativeFinding.id,
                                                             IssueLink.link_state == LINK_LINKED)
            # INTG-12 part D: a member of an SCA group has the group's issue (an EXISTS on the membership).
            from services.issue_group_reader_service import member_link_exists
            if issue == 'linked':
                query = query.filter(or_(linked.exists(), member_link_exists(NativeFinding)))
            elif issue == 'none':
                query = query.filter(~linked.exists(), ~member_link_exists(NativeFinding))
            elif issue == 'drift':
                query = query.filter(or_(linked.filter(
                    IssueLink.tracker_state.in_(('opened', 'closed')),
                    IssueLink.tracker_state != func.coalesce(IssueLink.status, 'opened')).exists(),
                    member_link_exists(NativeFinding, drift=True)))
            else:
                query = query.filter(false())

        # DAST-01: `dast_route=` from read_finding_filters(); only findings of a Product with routing rules carry it.
        dast_route = kwargs.get('dast_route')
        if dast_route:
            query = query.filter(NativeFinding.dast_route_state == dast_route)
        # DAST-02: `dast_prefix=` (normalised by read_finding_filters): the URL under a host and path prefix, by the
        # rules' own match. Applied last, on the query the other filters already narrowed.
        dast_prefix = kwargs.get('dast_prefix')
        if dast_prefix:
            from services.dast_route_service import narrow_to_url_prefix, parse_url_prefix
            query = narrow_to_url_prefix(query, parse_url_prefix(dast_prefix))

        # INV-08: `component=(ecosystem, package key, version)` (read_finding_filters): the findings a Components page's
        # open-findings count counts, by the same key rule (`sql_finding_key`, the SQL twin of `component_key`) and the
        # exact version. The environment narrows through `environment_id` above.
        component = kwargs.get('component')
        if component:
            from sqlalchemy import literal
            from services.component_inventory_service import sql_finding_key
            ecosystem, package, version = component
            query = query.filter(NativeFinding.component_name.isnot(None),
                                 sql_finding_key(literal(ecosystem), NativeFinding.component_name) == package,
                                 NativeFinding.component_version == version)

        if sort_by == 'age' and false_p is None and status not in ('all', 'mitigated', 'resolved'):
            query = query.filter(self._robust_active_filter())

        return query

    def count_findings(self, **filter_kwargs):
        """`get_all_findings(**filter_kwargs)`'s total, without loading a page: the same query builder, one COUNT."""
        filter_kwargs = dict(filter_kwargs)
        for key in ('page', 'per_page', 'limit', 'return_total'):
            filter_kwargs.pop(key, None)
        return self._build_findings_query(**filter_kwargs).order_by(None).count()

    def get_finding_counts(self, **filter_kwargs):
        """Risk-level and status counts for a filtered set, in one pass in SQL.

        The three workbench tabs share a KPI strip, so they need counts over
        the whole matching set rather than the 50 rows on the current page.
        Instead of loading the entire matching table into Python memory with limit=None,
        this computes aggregate counts directly in the database engine.
        """
        from models.native import NativeFinding, NativeVulnIntel
        from sqlalchemy import func, case, or_, select

        filter_kwargs = dict(filter_kwargs)
        filter_kwargs.pop('page', None)
        filter_kwargs.pop('per_page', None)
        filter_kwargs.pop('sort_by', None)
        filter_kwargs.pop('limit', None)
        filter_kwargs.pop('return_total', None)

        joined = {}
        base_q = self._build_findings_query(_joined=joined, **filter_kwargs)

        # The KEV count: off the filters' own join of n_vuln_intel when an intel filter made one; otherwise from a LEFT
        # JOIN of the KEV-listed CVEs only, not of the whole n_vuln_intel table (a hash of ~390,000 rows on every page
        # load). `cve` is the primary key, so the join matches at most one row and `kev_cves.cve IS NOT NULL` is the
        # old `n_vuln_intel.kev_listed IS true`.
        q_intel = base_q
        if joined.get('intel'):
            kev_listed = NativeVulnIntel.kev_listed.is_(True)
        else:
            kev_cves = select(NativeVulnIntel.cve).where(NativeVulnIntel.kev_listed.is_(True)).subquery('kev_cves')
            q_intel = q_intel.outerjoin(kev_cves, effective_cve_expr() == kev_cves.c.cve)
            kev_listed = kev_cves.c.cve.isnot(None)

        # PERF-03: the SLA breach count is a column of this query instead of a second COUNT over the same filters with
        # `breached_only=True`. It needs the finding's project, so the test and the environment are joined (the filters
        # may have joined them already, and then the same join is used; otherwise under an alias); both foreign keys
        # are NOT NULL, so the joins keep every row, and the condition is the one `breached_only` filters with.
        from sqlalchemy.orm import aliased
        from models.native import NativeTest, NativeEnvironment
        if joined.get('test'):
            breach_test = NativeTest
        else:
            breach_test = aliased(NativeTest)
            q_intel = q_intel.join(breach_test, NativeFinding.test_id == breach_test.id)
        if joined.get('env'):
            breach_env = NativeEnvironment
        else:
            breach_env = aliased(NativeEnvironment)
            q_intel = q_intel.join(breach_env, breach_test.environment_id == breach_env.id)
        # The policy is a LEFT JOIN of the enabled pairs (one row per project and severity at most, so no row repeats), not
        # `IN (subquery)`: see SLAService.enabled_pairs_table(). Its own name: `breached_only` may have joined the default one.
        pairs = SLAService.enabled_pairs_table('sla_enabled_pairs_counts')
        q_intel = q_intel.outerjoin(pairs, SLAService.pairs_join_condition(pairs, breach_env.product_id, NativeFinding.severity))

        counts_row = q_intel.with_entities(
            func.count(NativeFinding.id).label('total'),
            func.count(case((NativeFinding.risk_level == 'urgent', 1))).label('urgent'),
            func.count(case((NativeFinding.risk_level == 'needs_action', 1))).label('needs_action'),
            func.count(case((NativeFinding.risk_level == 'medium', 1))).label('medium'),
            func.count(case((NativeFinding.risk_level == 'low', 1))).label('low'),
            func.count(case((or_(NativeFinding.risk_level.is_(None), ~NativeFinding.risk_level.in_(['urgent', 'needs_action', 'medium', 'low'])), 1))).label('no_score'),
            func.count(case((kev_listed, 1))).label('kev'),
            func.count(case((NativeFinding.under_review.is_(True), 1))).label('unreviewed'),
            func.count(case((SLAService.breach_filter(breach_env.product_id, NativeFinding.severity, pairs=pairs), 1))
                       ).label('sla_breached'),
        ).first()
        sla_breached = counts_row.sla_breached if counts_row else 0

        return {
            'total': counts_row.total if counts_row else 0,
            'urgent': counts_row.urgent if counts_row else 0,
            'needs_action': counts_row.needs_action if counts_row else 0,
            'medium': counts_row.medium if counts_row else 0,
            'low': counts_row.low if counts_row else 0,
            'no_score': counts_row.no_score if counts_row else 0,
            'sla_breached': sla_breached,
            'kev': counts_row.kev if counts_row else 0,
            'unreviewed': counts_row.unreviewed if counts_row else 0,
        }

    def get_finding_by_id(self, finding_id):
        f = self.session.query(NativeFinding).filter(NativeFinding.id == finding_id).first()
        if not f: return None
        
        prod = f.test.environment.product
        from utils.helpers import calculate_age
        age = calculate_age(f.date)
        
        # Robust active calculation
        is_robust_active = FindingsService.is_robust_active(f)
        
        # SLA status
        sla_status = "Compliant"
        if SLAService.finding_breached(f, prod.id, session=self.session):
            sla_status = "Breached"
            
        remediation_age = None
        if f.mitigated and f.date:
             remediation_age = max(0, (f.mitigated.date() - f.date).days)
        manager_name = f"{prod.product_manager.first_name} {prod.product_manager.last_name}" if getattr(prod, 'product_manager', None) else "Unassigned"
        tech_name = f"{prod.technical_contact.first_name} {prod.technical_contact.last_name}" if getattr(prod, 'technical_contact', None) else "Unassigned"
        try:
            from services.access_service import get_primary_contacts_for_product
            rbac_contacts = get_primary_contacts_for_product(prod.id)
            if rbac_contacts['owner_name'] != "Unassigned":
                manager_name = rbac_contacts['owner_name']
            if rbac_contacts['technical_name'] != "Unassigned":
                tech_name = rbac_contacts['technical_name']
        except Exception:
            pass

        # NOFIX-REV-01-F8: the awaiting-fix acceptance in force and the evidence it rests on, one statement (the
        # registry profile comes with the row, so reading its name later is not a second one).
        no_fix_row = self.session.query(NativeNoFixAutoRA).options(
            joinedload(NativeNoFixAutoRA.registry_profile)
        ).filter_by(finding_id=finding_id, status='active').first()

        return {
            'id': f.id, 'title': f.title, 'severity': f.severity, 'description': f.description,
            'mitigation': f.mitigation, 'impact': f.impact, 'steps_to_reproduce': f.steps_to_reproduce,
            'active': is_robust_active, 'date': f.date, 'age': age, 'refs': f.refs,
            'product_name': prod.name, 'product_id': prod.id,
            'product_type_name': prod.product_type.name if prod.product_type else "Default",
            'product_type_id': prod.prod_type_id,
            'project_name': f.test.environment.name, 'project_id': f.test.environment.id,
            'engagement_name': f.test.environment.name, 'engagement_id': f.test.environment.id,
            'engagement_start': f.test.environment.start_date, 'engagement_end': f.test.environment.end_date,
            'tool_name': f.test.scan_tool.name if f.test.scan_tool else "Generic", 
            'branch_tag': f.test.branch_tag,
            'commit_hash': f.test.commit_hash, 'build_id': f.test.build_id,
            'sla_expiration_date': f.sla_expiration_date, 'sla_status': sla_status,
            'verified': f.verified, 'false_p': f.false_p, 'duplicate': f.duplicate,
            # Who verified this, when, against what — and whether that evidence
            # still exists. `verified` alone could not tell a CI attestation from
            # an analyst's triage, nor a current verification from one made
            # against a commit and a scan that have both since been replaced.
            'verification': _verification_state(f),
            'source_revision': _source_revision(f),
            'out_of_scope': f.out_of_scope, 'risk_accepted': f.risk_accepted,
            'mitigated_date': f.mitigated, 'remediation_age': remediation_age,
            'component_name': f.component_name, 'component_version': f.component_version,
            'file_path': f.file_path, 'line': f.line,
            'priority': f.priority, 'risk_level': f.risk_level,
            'cve': f.cve, 'cwe': f.cwe, 'cvssv3_score': f.cvssv3_score,
            'resolved_cve': f.resolved_cve, 'advisory_id': f.advisory_id,
            'unique_id_from_tool': f.unique_id_from_tool,
            'vuln_id_from_tool': f.unique_id_from_tool,
            # SAST-06: the FPR's InstanceID, only when it is one (not the class|file|line fallback key).
            'fortify_instance_id': fortify_instance_id(
                f.test.scan_tool.name if f.test.scan_tool else None, f.unique_id_from_tool),
            # Fortify Priority Order and its inputs (fortify-severity-priority); the column is deferred, so it is
            # read only for a Fortify finding.
            'fortify_priority': (fortify_priority_detail(f.test.scan_tool.name, f.scanner_evidence, formatted=True)
                                 if f.test.scan_tool and is_fortify_tool(f.test.scan_tool.name) else None),
            # Trivy's own licence classification, when this is a licence finding.
            'license_category': f.license_category,
            'license_confidence': f.license_confidence,
            'dast_evidence': f.dast_evidence,
            'epss_score': f.epss_score, 'kev_listed': f.kev_listed,
            'contacts': {
                'manager': manager_name,
                'technical': tech_name
            },
            'no_fix_auto_ra': no_fix_row,
            'no_fix_evidence': no_fix_evidence_view.evidence_view(no_fix_row),
        }

    def get_finding_notes(self, finding_id):
        notes = self.session.query(NativeNote).filter(NativeNote.finding_id == finding_id)\
            .order_by(NativeNote.date.desc()).all()
        
        processed = []
        for n in notes:
            processed.append({
                'id': n.id, 'entry': n.entry, 'date': n.date,
                'author_id': n.author_id,
                'first_name': n.author.first_name if n.author else "System",
                'last_name': n.author.last_name if n.author else "",
                'username': n.author.username if n.author else "system"
            })
        return processed

    def get_finding_observations(self, finding_id, limit=50):
        """Return history of scan import observations for a finding."""
        from models.native import NativeFindingObservation
        obs_list = (
            self.session.query(NativeFindingObservation)
            .filter(NativeFindingObservation.finding_id == finding_id)
            .order_by(NativeFindingObservation.observed_at.desc(), NativeFindingObservation.id.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                'id': o.id,
                'test_import_id': o.test_import_id,
                'outcome': o.outcome,
                'observed_at': o.observed_at,
                'scan_date': o.scan_date,
                'commit_hash': o.commit_hash,
                'build_id': o.build_id,
                'service': o.service,
                'test_title': o.test_title,
                'evidence_fingerprint': o.evidence_fingerprint,
                # 'unknown'/'superseded' rows are history: what that run saw,
                # not what is true now.
                'run_authority': o.run_authority,
                'tool_name': o.scan_tool.name if o.scan_tool else None,
            }
            for o in obs_list
        ]

    def add_finding_note(self, finding_id, entry, author_id):
        try:
            from models.native import NativeNote
            note = NativeNote(entry=entry, date=datetime.now(timezone.utc), author_id=author_id, private=False, finding_id=finding_id)
            self.session.add(note)
            self.session.commit()
            return True
        except Exception as e:
            logger.error(f"Error adding note: {e}")
            self.session.rollback()
            return False

    def resolve_auth_user_id(self, email, username=None, first_name='', last_name='', display_name=None):
        """n_app_user.id for this person, created when missing. Matched by e-mail only (KC-02).

        `username` is the stable login key stored on a NEW row (default: the e-mail) and is never
        used to find one: a display name is not unique, so matching on it attributed one person's
        notes to another. `display_name` only fills first/last name of a new row.
        """
        if not email:
            # The AI bot and other system callers: a fixed synthetic identity, keyed by its e-mail.
            email = f"{username.lower()}@secops.local" if username else "ai-bot@secops.local"
            username = username or 'AI-Review-Bot'
        user = find_native_user_by_email(self.session, email)
        if not user:
            if display_name and not (first_name or last_name):
                first_name, last_name = split_display_name(display_name, email)
            user = NativeAppUser(
                username=(username or email)[:150],
                email=email,
                first_name=first_name,
                last_name=last_name,
            )
            try:
                self.session.add(user)
                self.session.commit()
            except Exception as e:
                logger.error(f"Failed to create user {email}: {e}")
                self.session.rollback()
                return None

        return user.id

    def evaluate_auto_risk_rules(self):
        """Evaluates automated risk acceptance policies against all active findings.
        Delegates to the single canonical auto risk acceptance engine in
        services.risk_approval_service.
        """
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        return run_auto_risk_acceptance_rules(self.session, dojo_service=self)

    def get_note_by_id(self, note_id):
        return self.session.get(NativeNote, note_id)

    def update_finding_note(self, note_id, entry):
        try:
            note = self.session.query(NativeNote).filter(NativeNote.id == note_id).first()
            if note:
                note.entry = entry
                note.date = datetime.now(timezone.utc)
                self.session.commit()
                return True
            return False
        except Exception as e:
            logger.error(f"Error updating note: {e}")
            self.session.rollback()
            return False

    def toggle_finding_status(self, finding_id, status_type, value, *, actor=None):
        from services.finding_state_service import transition_finding_status
        success, err = transition_finding_status(
            self.session, finding_id, status_type, value,
            actor=actor, dojo_service=self, commit=True
        )
        return success

    def get_finding_classification(self, finding_id):
        from models.dashboard import FindingClassification
        try:
            c = self.session.query(FindingClassification).filter_by(finding_id=finding_id).first()
            if c:
                return c.source_type
                
            f = self.session.query(NativeFinding).filter(NativeFinding.id == finding_id).first()
            if f:
                auto_type = self._determine_auto_classification(f)
                c = FindingClassification(finding_id=finding_id, source_type=auto_type)
                self.session.add(c)
                self.session.commit()
                return auto_type
                
            return None
        except Exception as e:
            logger.error(f"Error calculating classification: {e}")
            return None

    @staticmethod
    def _determine_auto_classification_values(test_type="", description="", file_path="", component_name="", tags=None):
        try:
            test_type = (test_type or "").lower()
            file_path = (file_path or "").lower()
            tag_list = [str(t).lower() for t in (tags or [])]

            # 1. DAST: tool name, tag, or URL in file_path.
            # Checked BEFORE package and SAST: a URL path must never be classified as OS or source.
            if (
                any(t in test_type for t in _DAST_TOOLS)
                or any(t in tag_list for t in _DAST_TAGS)
                or file_path.startswith(('http://', 'https://'))
            ):
                return 'dast'

            # 2. Secret: scanner name or secret tag.
            # Checked BEFORE package and SAST: secrets in source code files are secret findings, not SAST/OS.
            if (
                any(t in test_type for t in _SECRET_TOOLS)
                or any(t in tag_list for t in _SECRET_TAGS)
            ):
                return 'secret'

            # 3. License: license scanner or license tag.
            # Checked BEFORE package: license findings must never be package vulnerabilities.
            if (
                'license' in test_type
                or any(t in tag_list for t in _LICENSE_TAGS)
            ):
                return 'license'

            if any(t in test_type for t in _SNYK_CODE_TOOLS):
                return 'sast'

            # 4. The parser's own verdict on a dependency, before the guesses below (PARSE-12 follow-up).
            verdict = _parser_verdict(tag_list, file_path)
            if verdict:
                return verdict

            package_tools = [
                'dependency', 'npm', 'retire', 'bundler', 'yarn', 'pip', 'composer', 'gemnasium', 
                'snyk', 'trivy operator', 'gitlab dependency scanning', 'nuget', 'maven'
            ]
            if any(t in test_type for t in package_tools): return 'package'
                
            description = description or ""
            if _PACKAGE_INDICATOR_RE.search(description): return 'package'

            package_manifests = [
                'package.json', 'package-lock.json', 'go.mod', 'go.sum', 
                'pom.xml', 'build.gradle', 'components.xml', 
                'requirements.txt', 'pipfile', 'pipfile.lock', 'poetry.lock',
                'gemfile', 'gemfile.lock', 'composer.json', 'composer.lock', 
                'yarn.lock', 'pubspec.yaml', 'pubspec.lock', 'mix.exs', 'mix.lock',
                'site-packages', 'dist-packages', 'node_modules', 'vendor/',
                '.jar', '.war', '.ear', '.whl', '.gem'
            ]
            if any(m in file_path for m in package_manifests): return 'package'

            # Trivy's language-dependency scans report just the ecosystem name
            # as Target (-> file_path here), not a real manifest path — e.g.
            # "Python", "Java". Confirmed against production: 187 "Python" and
            # 96 "Java" findings were falling through to 'os' since a bare
            # language name doesn't match any manifest filename pattern above.
            language_targets = {
                'python', 'java', 'node.js', 'nodejs', 'ruby', 'php', 'go',
                'rust', '.net', 'dotnet', 'conda'
            }
            if file_path.strip() in language_targets: return 'package'

            # First-party source code. This is deliberately the LAST positive
            # test, after every package and OS signal above: a SAST tool can
            # legitimately report a package finding, and deciding 'sast' from
            # the tool name alone classified a container image reference
            # ("myapp:latest", component libc6) as source because the scan tool
            # happened to be named "SARIF for <product>".
            #
            # A source file extension only counts when the tool that reported
            # it actually reads source. file_path is not a file path for every
            # scanner: ZAP puts the URL it tested there, so
            # "https://host/index.html" ends in .html without a line of source
            # being involved, and Gitleaks reports secrets in source files
            # while being a secrets scanner, not SAST. Both were being
            # reclassified out of the OS/package split that the finding
            # exports and the AI-review scope filter are built on.
            if file_path and not any(t in test_type for t in _NON_SOURCE_READING_TOOLS):
                if any(file_path.endswith(ext) for ext in _SOURCE_EXTENSIONS):
                    return 'sast'
                # A SAST tool reporting a repository path with an extension
                # this list does not know (a Dockerfile, a Makefile) is source
                # too. Two things are still not source: a bare "myapp:latest"
                # is an image reference rather than a path, and a path under
                # the OS filesystem is the installed system.
                is_sast_tool = (
                    any(t in test_type for t in _SAST_TOOLS)
                    or any(t in tag_list for t in _SAST_TAGS)
                )
                looks_like_repo_path = (
                    ('/' in file_path or '.' in file_path)
                    and not file_path.startswith(_OS_PATH_PREFIXES)
                )
                if is_sast_tool and looks_like_repo_path:
                    return 'sast'

            component = (component_name or "").lower()
            if ':' in component: return 'package'
                 
            package_prefixes = ['org.', 'com.', 'io.', 'net.', 'javax.']
            if any(component.startswith(p) for p in package_prefixes): return 'package'

            return 'os'
        except Exception:
            return 'os'

    def _determine_auto_classification(self, finding):
        test_type = finding.test.scan_tool.name if finding.test and finding.test.scan_tool else ""
        return self._determine_auto_classification_values(
            test_type=test_type,
            description=finding.description,
            file_path=finding.file_path,
            component_name=finding.component_name,
            tags=finding.tags,
        )

    SOURCE_TYPES = ('os', 'package', 'sast', 'dast', 'secret', 'license')

    def set_finding_classification(self, finding_id, source_type, commit=True):
        """Store a finding's source classification.

        `commit=False` stages the change in the caller's transaction (the edit
        form writes it together with its note, lifecycle event and audit row)
        and lets a failure propagate instead of swallowing it.
        """
        from models.dashboard import FindingClassification
        if source_type not in self.SOURCE_TYPES: return False

        def _stage():
            c = self.session.query(FindingClassification).filter_by(finding_id=finding_id).first()
            if c: c.source_type = source_type
            else:
                c = FindingClassification(finding_id=finding_id, source_type=source_type)
                self.session.add(c)

        if not commit:
            _stage()
            return True
        try:
            _stage()
            self.session.commit()
            return True
        except Exception as e:
            logger.error(f"Error setting classification: {e}")
            self.session.rollback()
            return False

    def delete_finding_note(self, finding_id, note_id):
        try:
            self.session.query(NativeNote).filter(and_(NativeNote.finding_id == finding_id, NativeNote.id == note_id)).delete()
            self.session.commit()
            return True
        except Exception as e:
            logger.error(f"Error deleting note: {e}")
            self.session.rollback()
            return False

    def get_user_id_by_email(self, email):
        """n_app_user.id for this e-mail, or None when there is no such row (never created here).

        LOGIN-07-F3: there is no fallback id. "Not found" used to answer 1, so the caller recorded user 1 as the
        author (a note's owner, for one) and user 1's notes counted as the caller's own."""
        user = find_native_user_by_email(self.session, email)
        return user.id if user else None

    get_dojo_user_id_by_email = get_user_id_by_email

    def resolve_native_user_id(self, email, username=None, first_name='', last_name='', display_name=None):
        """n_app_user.id for this e-mail, created when missing (KC-02: e-mail only, see resolve_auth_user_id).

        None when there is no e-mail or the row could not be read or created (logged under a reference). LOGIN-07-F3:
        there is no fallback id. Every error used to answer 1, so a risk acceptance request was recorded as user 1's
        and its real requester, no longer "self", could approve it. A caller that records who acted refuses on None.
        """
        if not normalize_email(email):
            return None
        try:
            user = find_native_user_by_email(self.session, email)
            if not user:
                if display_name and not (first_name or last_name):
                    first_name, last_name = split_display_name(display_name, email)
                user = NativeAppUser(
                    email=email,
                    username=(username or email or '')[:150] or None,
                    first_name=first_name,
                    last_name=last_name
                )
                self.session.add(user)
                self.session.commit()
            return user.id
        except Exception as e:
            self.session.rollback()
            from utils.errors import log_internal_error
            log_internal_error('NATIVE_USER_RESOLVE', e)
            return None

    def get_backlog_aging(self, product_ids=None, severity=None, exclude_out_of_development=True, environment_id=None):
        """Age profile of the *whole* active backlog, not a date window.

        The Aging Summary card is a backlog view -- it asks "how old is what we
        are still carrying". Feeding it a start/end-limited summary caps
        every age at the window length: on a 30-day window the 30-60/60-90/90+
        buckets are zero by construction, and that is exactly what the page
        showed (11319 / 0 / 0 / 0). This walks the canonical robust-active set
        instead, so the "Active Backlog" chip on that card is true.

        Calculated via PostgreSQL SQL aggregate instead of Python row iteration
        to eliminate loading tens of thousands of rows into memory.
        """
        from models.native import NativeTest, NativeEnvironment, NativeFinding
        from sqlalchemy import func, and_

        if product_ids is not None and not product_ids:
            return {
                'active': 0,
                'active_with_date': 0,
                'avg_age': 0,
                'age_dist': {"0-30": 0, "30-60": 0, "60-90": 0, "90+": 0,
                             "0_30": 0, "30_60": 0, "60_90": 0, "90_plus": 0},
            }

        age_expr = func.greatest(0, self._utc_today() - NativeFinding.date)
        robust_active = self._robust_active_filter()
        active_with_date = and_(robust_active, NativeFinding.date.isnot(None))

        query = self.session.query(
            func.count().filter(and_(active_with_date, age_expr <= 30)).label('b0_30'),
            func.count().filter(and_(active_with_date, age_expr > 30, age_expr <= 60)).label('b30_60'),
            func.count().filter(and_(active_with_date, age_expr > 60, age_expr <= 90)).label('b60_90'),
            func.count().filter(and_(active_with_date, age_expr > 90)).label('b90_plus'),
            func.coalesce(func.avg(age_expr).filter(active_with_date), 0).label('avg_age'),
            func.count().filter(robust_active).label('count_total'),
            func.count().filter(active_with_date).label('count_active')
        ).filter(robust_active)

        if environment_id is not None:
            query = query.join(NativeTest, NativeFinding.test_id == NativeTest.id)\
                         .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
                         .filter(NativeEnvironment.id == environment_id)
        elif product_ids is not None:
            query = query.join(NativeTest, NativeFinding.test_id == NativeTest.id)\
                         .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
                         .filter(NativeEnvironment.product_id.in_(product_ids))
        elif exclude_out_of_development:
            query = self._exclude_out_of_development(query)

        if severity:
            query = query.filter(NativeFinding.severity.ilike(severity))

        row = query.first()
        if not row:
            return {
                'active': 0,
                'active_with_date': 0,
                'avg_age': 0,
                'age_dist': {"0-30": 0, "30-60": 0, "60-90": 0, "90+": 0,
                             "0_30": 0, "30_60": 0, "60_90": 0, "90_plus": 0},
            }

        b0_30 = int(row[0] or 0)
        b30_60 = int(row[1] or 0)
        b60_90 = int(row[2] or 0)
        b90_plus = int(row[3] or 0)
        avg_age_val = float(row[4] or 0)
        count_total = int(row[5] or 0)
        count_active = int(row[6] or 0)

        dist = {
            "0-30": b0_30, "30-60": b30_60, "60-90": b60_90, "90+": b90_plus,
            "0_30": b0_30, "30_60": b30_60, "60_90": b60_90, "90_plus": b90_plus
        }

        return {
            'active': count_total,
            'active_with_date': count_active,
            'avg_age': int(avg_age_val) if count_active else 0,
            'age_dist': dist,
        }

    def get_findings_summary_stats(self, start_date=None, end_date=None, product_ids=None,
                                   severity=None, exclude_out_of_development=True, environment_id=None):
        """Precomputed aggregate stats over findings window/scope.

        Replaces loading tens of thousands of ORM/dict rows for get_global_stats.
        Returns a dictionary with precomputed numbers:
        {
            'active': active_total,
            'active_with_date': active_with_date,
            'avg_age': avg_age,
            'age_dist': {"0-30": ..., "30-60": ..., "60-90": ..., "90+": ...,
                         "0_30": ..., "30_60": ..., "60_90": ..., "90_plus": ...},
            'false_positive': fp_count,
            'risk_accepted': ra_count,
        }
        """
        from models.native import NativeTest, NativeEnvironment, NativeFinding
        from sqlalchemy import func, and_

        if product_ids is not None and not product_ids:
            return {
                'active': 0,
                'active_with_date': 0,
                'avg_age': 0,
                'age_dist': {"0-30": 0, "30-60": 0, "60-90": 0, "90+": 0,
                             "0_30": 0, "30_60": 0, "60_90": 0, "90_plus": 0},
                'false_positive': 0,
                'risk_accepted': 0,
            }

        # Ages are measured against the UTC date, not the database session's current_date:
        # a session on another TimeZone would otherwise move every bucket edge by a day.
        age_expr = func.greatest(0, self._utc_today() - NativeFinding.date)
        robust_active = self._robust_active_filter()
        active_with_date = and_(robust_active, NativeFinding.date.isnot(None))

        query = self.session.query(
            func.count().filter(NativeFinding.false_p == True).label('false_positive'),
            func.count().filter(NativeFinding.risk_accepted == True).label('risk_accepted'),
            func.count().filter(robust_active).label('active_total'),
            func.count().filter(active_with_date).label('active_with_date'),
            func.coalesce(func.avg(age_expr).filter(active_with_date), 0).label('avg_age'),
            func.count().filter(and_(active_with_date, age_expr <= 30)).label('b0_30'),
            func.count().filter(and_(active_with_date, age_expr > 30, age_expr <= 60)).label('b30_60'),
            func.count().filter(and_(active_with_date, age_expr > 60, age_expr <= 90)).label('b60_90'),
            func.count().filter(and_(active_with_date, age_expr > 90)).label('b90_plus'),
        )

        need_env_join = (environment_id is not None or product_ids is not None or exclude_out_of_development)
        if need_env_join:
            query = query.outerjoin(NativeTest, NativeFinding.test_id == NativeTest.id)\
                         .outerjoin(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)

        if environment_id is not None:
            query = query.filter(NativeEnvironment.id == environment_id)
        elif product_ids is not None:
            query = query.filter(NativeEnvironment.product_id.in_(product_ids))
        elif exclude_out_of_development:
            query = self._exclude_out_of_development(query)

        if severity:
            query = query.filter(NativeFinding.severity.ilike(severity))
        if start_date:
            query = query.filter(NativeFinding.date >= start_date)
        if end_date:
            query = query.filter(NativeFinding.date <= end_date)

        row = query.first()
        if not row:
            return {
                'active': 0,
                'active_with_date': 0,
                'avg_age': 0,
                'age_dist': {"0-30": 0, "30-60": 0, "60-90": 0, "90+": 0,
                             "0_30": 0, "30_60": 0, "60_90": 0, "90_plus": 0},
                'false_positive': 0,
                'risk_accepted': 0,
            }

        fp_count = int(row[0] or 0)
        ra_count = int(row[1] or 0)
        active_total = int(row[2] or 0)
        active_count = int(row[3] or 0)
        avg_age = int(round(float(row[4] or 0))) if active_count > 0 else 0
        b0_30 = int(row[5] or 0)
        b30_60 = int(row[6] or 0)
        b60_90 = int(row[7] or 0)
        b90_plus = int(row[8] or 0)

        dist = {
            "0-30": b0_30, "30-60": b30_60, "60-90": b60_90, "90+": b90_plus,
            "0_30": b0_30, "30_60": b30_60, "60_90": b60_90, "90_plus": b90_plus
        }

        return {
            'active': active_total,
            'active_with_date': active_count,
            'avg_age': avg_age,
            'age_dist': dist,
            'false_positive': fp_count,
            'risk_accepted': ra_count,
        }

    def get_tool_distribution(self, start_date=None, end_date=None, product_ids=None,
                              severity=None, exclude_out_of_development=True, environment_id=None):
        """Active findings grouped by scan tool name via SQL aggregation."""
        from models.native import NativeTest, NativeEnvironment, NativeFinding, NativeScanTool
        from sqlalchemy import func

        if product_ids is not None and not product_ids:
            return {}

        query = self.session.query(
            func.coalesce(NativeScanTool.name, 'Generic').label('tool_name'),
            func.count(NativeFinding.id).label('finding_count')
        ).filter(self._robust_active_filter())\
         .outerjoin(NativeTest, NativeFinding.test_id == NativeTest.id)\
         .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)\
         .outerjoin(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)

        if environment_id is not None:
            query = query.filter(NativeEnvironment.id == environment_id)
        elif product_ids is not None:
            query = query.filter(NativeEnvironment.product_id.in_(product_ids))
        elif exclude_out_of_development:
            query = self._exclude_out_of_development(query)

        if severity:
            query = query.filter(NativeFinding.severity.ilike(severity))
        if start_date:
            query = query.filter(NativeFinding.date >= start_date)
        if end_date:
            query = query.filter(NativeFinding.date <= end_date)

        rows = query.group_by(func.coalesce(NativeScanTool.name, 'Generic'))\
                    .order_by(func.count(NativeFinding.id).desc()).all()

        return {r[0]: r[1] for r in rows}


    def get_findings_summary_totals(self, start_date=None, end_date=None, product_ids=None,
                                    exclude_out_of_development=True, environment_id=None):
        """What `get_global_stats` reads as its findings summary, computed in one SQL statement.

        `/api/v1/metrics/summary` used to fetch every finding row into Python dicts only for `get_global_stats` to
        count false positives, risk-accepted rows and the age of the active ones (the row path has since been
        removed). This returns exactly those numbers as a dict, with the row path's rules kept so the endpoint's
        figures do not move:

        * "active" is `_robust_active_filter()`;
        * an active finding with no date counts as age 0 (`calculate_age(None)`), so it falls in "0-30" and in the
          average's divisor (`get_findings_summary_stats` leaves such rows out; the dashboards keep that rule);
        * `avg_age` truncates (`int(total / n)`), it does not round;
        * ages are measured against the UTC date, not the database session's `current_date`.

        The scope is product_ids / environment_id / out-of-development, as in `get_findings_summary_stats()`.
        """
        from models.native import NativeTest, NativeEnvironment

        empty = {'active': 0, 'avg_age': 0, 'false_positive': 0, 'risk_accepted': 0,
                 'age_dist': {"0-30": 0, "30-60": 0, "60-90": 0, "90+": 0}}
        if environment_id is None and product_ids is not None and not product_ids:
            return empty

        robust_active = self._robust_active_filter()
        utc_today = self._utc_today()
        age = func.greatest(0, utc_today - func.coalesce(NativeFinding.date, utc_today))

        query = self.session.query(
            func.count().filter(NativeFinding.false_p == True).label('false_positive'),
            func.count().filter(NativeFinding.risk_accepted == True).label('risk_accepted'),
            func.count().filter(robust_active).label('active'),
            func.coalesce(func.sum(age).filter(robust_active), 0).label('total_age'),
            func.count().filter(and_(robust_active, age <= 30)).label('b0_30'),
            func.count().filter(and_(robust_active, age > 30, age <= 60)).label('b30_60'),
            func.count().filter(and_(robust_active, age > 60, age <= 90)).label('b60_90'),
            func.count().filter(and_(robust_active, age > 90)).label('b90_plus'),
        )

        if environment_id is not None or product_ids is not None:
            query = query.outerjoin(NativeTest, NativeFinding.test_id == NativeTest.id)\
                         .outerjoin(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
        if environment_id is not None:
            query = query.filter(NativeEnvironment.id == environment_id)
        elif product_ids is not None:
            query = query.filter(NativeEnvironment.product_id.in_(product_ids))
        elif exclude_out_of_development:
            query = self._exclude_out_of_development(query)

        if start_date:
            query = query.filter(NativeFinding.date >= start_date)
        if end_date:
            query = query.filter(NativeFinding.date <= end_date)

        row = query.one()
        active = int(row.active or 0)
        total_age = int(row.total_age or 0)
        return {
            'active': active,
            'avg_age': int(total_age / active) if active > 0 else 0,
            'false_positive': int(row.false_positive or 0),
            'risk_accepted': int(row.risk_accepted or 0),
            'age_dist': {"0-30": int(row.b0_30 or 0), "30-60": int(row.b30_60 or 0),
                         "60-90": int(row.b60_90 or 0), "90+": int(row.b90_plus or 0)},
        }

    def get_trend_data(self, weeks=26, days=None, exclude_out_of_development=True, product_ids=None, environment_id=None):
        """The new-vs-closed trend, optionally narrowed to a set of projects or environment.

        The scope is part of the cache key, not just of the query. `scoped_cache_key`
        namespaces by *database*, which is all a global series needs; the moment the
        series depends on who is asking, a key without the scope in it would serve one
        viewer's chart to the next. `None` means no restriction and `[]` means nothing
        is visible, and those two must not collide in the key either.
        """
        from flask import current_app, has_app_context
        from services.cache_scope_service import scoped_cache_key
        cache = current_app.config.get('CACHE') if has_app_context() else None
        if product_ids is None:
            scope_token = 'all'
        else:
            scope_token = ','.join(str(i) for i in sorted(product_ids)) or 'none'
        if environment_id is not None:
            scope_token += f':env:{environment_id}'

        interval_token = f'days:{days}' if days is not None else f'weeks:{weeks}'
        # v2: the cache holds bucket start dates, not labels. A label with a month name is in the viewer's
        # language, and a cached one would be served to the next viewer in the first one's (I18N-06).
        cache_key = scoped_cache_key(
            f'trend-data-v2:{interval_token}:{exclude_out_of_development}:{scope_token}',
            self.session) if cache else None
        if cache:
            try:
                cached = cache.get(cache_key)
                if cached is not None:
                    return _with_trend_labels(cached)
            except Exception:
                pass

        end_date = date.today()
        trend_data = {}

        if days is not None and days <= 30:
            # Daily bucketing for short windows so 30 days is not silently truncated to 28 days
            start_date = end_date - timedelta(days=days)
            date_fmt = 'YYYY-MM-DD'
            curr = start_date
            while curr <= end_date:
                key = curr.strftime('%Y-%m-%d')
                trend_data[key] = {'new': 0, 'closed': 0, 'start': curr.isoformat()}
                curr = curr + timedelta(days=1)
            bucket_kind = 'day'
        else:
            # Weekly bucketing for longer windows
            if days is not None:
                start_date = end_date - timedelta(days=days)
            else:
                start_date = end_date - timedelta(weeks=weeks)
            start_date = start_date - timedelta(days=start_date.weekday())
            date_fmt = 'IYYY-IW'
            curr = start_date
            while curr <= end_date:
                year, week, day = curr.isocalendar()
                key = f"{year}-{week:02d}"
                trend_data[key] = {'new': 0, 'closed': 0, 'start': curr.isoformat()}
                curr = curr + timedelta(days=7)
            bucket_kind = 'week'

        from models.native import NativeTest, NativeEnvironment, NativeFinding
        from sqlalchemy import func, select, false

        # Base filter helpers for scope
        def _apply_scope(q):
            if environment_id is not None:
                return q.filter(NativeFinding.test_id.in_(
                    select(NativeTest.id).where(NativeTest.environment_id == environment_id)
                ))
            elif product_ids is not None:
                if product_ids:
                    return q.filter(NativeFinding.test_id.in_(
                        select(NativeTest.id)
                        .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                        .where(NativeEnvironment.product_id.in_(sorted(product_ids)))
                    ))
                else:
                    return q.filter(false())
            elif exclude_out_of_development:
                return self._exclude_out_of_development(q)
            return q

        # Aggregated new findings by bucket
        new_q = self.session.query(
            func.to_char(NativeFinding.date, date_fmt).label('bucket'),
            func.count(NativeFinding.id).label('cnt')
        ).filter(NativeFinding.date >= start_date)
        new_q = _apply_scope(new_q)
        for bucket, cnt in new_q.group_by(func.to_char(NativeFinding.date, date_fmt)).all():
            if bucket in trend_data:
                trend_data[bucket]['new'] = cnt

        # Aggregated closed findings by bucket
        closed_q = self.session.query(
            func.to_char(NativeFinding.mitigated, date_fmt).label('bucket'),
            func.count(NativeFinding.id).label('cnt')
        ).filter(NativeFinding.mitigated.isnot(None), NativeFinding.mitigated >= start_date)
        closed_q = _apply_scope(closed_q)
        for bucket, cnt in closed_q.group_by(func.to_char(NativeFinding.mitigated, date_fmt)).all():
            if bucket in trend_data:
                trend_data[bucket]['closed'] = cnt

        starts, new_data, closed_data = [], [], []
        for key in sorted(trend_data.keys()):
            starts.append(trend_data[key]['start'])
            new_data.append(trend_data[key]['new'])
            closed_data.append(trend_data[key]['closed'])

        raw = {'bucket_kind': bucket_kind, 'bucket_starts': starts,
               'datasets': {'new': new_data, 'closed': closed_data}}
        if cache:
            try:
                cache.set(cache_key, raw, timeout=3600)
            except Exception:
                pass
        return _with_trend_labels(raw)

    @staticmethod
    def _escape_like_query(query):
        """Escape SQL LIKE metacharacters while preserving literal search."""
        return str(query).replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')

    def search_product_portfolios(self, query, limit=10):
        if not query: return []
        pattern = f"%{self._escape_like_query(query)}%"
        portfolios = self.session.query(NativeProduct).filter(
            NativeProduct.name.ilike(pattern, escape='\\')
        ).limit(limit).all()
        return [{'id': p.id, 'name': p.name} for p in portfolios]

    def search_products(self, query, limit=10):
        if not query: return []
        pattern = f"%{self._escape_like_query(query)}%"
        products = self.session.query(NativeProject).filter(
            NativeProject.name.ilike(pattern, escape='\\')
        ).limit(limit).all()
        return [{'id': p.id, 'name': p.name, 'type': p.product.name if p.product else "Unknown"} for p in products]

    def search_developers(self, query, limit=10):
        if not query: return []
        from models.dashboard import User
        pattern = f"%{self._escape_like_query(query)}%"
        users = self.session.query(User).filter(
            User.role != 'deactivated',
            or_(User.name.ilike(pattern, escape='\\'), User.email.ilike(pattern, escape='\\'))
        ).limit(limit).all()
        return [{'id': u.id, 'name': u.name or (u.email.split('@')[0] if u.email else u.id), 'email': u.email} for u in users]

    def search_finding_by_id(self, query, limit=5):
        if not query: return []
        # GitHub/GitLab/Jira issue-reference convention: users type "#12345"
        # expecting a direct finding lookup. "#12345".isdigit() is False (the
        # '#' isn't a digit), so this fell through to the empty branch below
        # and searched nothing -- not an exception, just silent "No results".
        q_str = str(query).strip().lstrip('#')
        # ISDIGIT-INT: "\u00b2".isdigit() is True and int() raises on it (a 500 for every topbar search on an AZERTY
        # keyboard); a run of digits too long for an id finds nothing.
        if q_str.isdigit():
            from utils.helpers import ascii_int
            finding_id = ascii_int(q_str)
            if finding_id is None:
                return []
            findings = self.session.query(NativeFinding).filter(NativeFinding.id == finding_id).limit(limit).all()
        elif q_str.upper().startswith('CVE'):
            findings = self.session.query(NativeFinding).filter(or_(
                NativeFinding.cve.ilike(f"%{q_str}%"), NativeFinding.resolved_cve.ilike(f"%{q_str}%"))).limit(limit).all()
        elif q_str.upper().startswith('GHSA'):
            findings = self.session.query(NativeFinding).filter(
                NativeFinding.advisory_id.ilike(f"%{q_str}%")).limit(limit).all()
        else:
            return []
        return [{'id': f.id, 'title': f.title, 'severity': f.severity, 'component_name': f.component_name} for f in findings]

    def search_auth_users(self, query, limit=20):
        if not query: return []
        search_filter = or_(
            NativeAppUser.username.ilike(f"%{query}%"), NativeAppUser.first_name.ilike(f"%{query}%"),
            NativeAppUser.last_name.ilike(f"%{query}%"), NativeAppUser.email.ilike(f"%{query}%")
        )
        users = self.session.query(NativeAppUser).filter(search_filter).limit(limit).all()
        return [{'id': u.id, 'username': u.username, 'name': f"{u.first_name} {u.last_name}".strip(), 'email': u.email} for u in users]

    def get_all_auth_users(self):
        users = self.session.query(NativeAppUser).order_by(NativeAppUser.first_name, NativeAppUser.last_name).all()
        return [{'id': u.id, 'username': u.username, 'name': f"{u.first_name} {u.last_name}".strip() or u.username, 'email': u.email} for u in users]

    def update_product_contacts(self, product_id, manager_id, technical_contact_id):
        try:
            product = self.session.query(NativeProject).filter(NativeProject.id == product_id).first()
            if not product: return False, "Product not found"
            product.product_manager_id = manager_id if manager_id else None
            product.technical_contact_id = technical_contact_id if technical_contact_id else None
            self.session.commit()
            return True, "Product updated successfully"
        except Exception as e:
            logger.error(f"Error updating product contacts: {e}")
            self.session.rollback()
            return False, str(e)

    def get_new_imports(self, product_id, since_date):
        query = self.session.query(NativeTestImport).join(NativeTest).join(NativeEnvironment).filter(NativeEnvironment.product_id == product_id)
        if since_date: query = query.filter(NativeTestImport.created > since_date)
        return query.order_by(NativeTestImport.created.asc()).all()

    def get_scan_details(self, import_id):
        imp = self.session.query(NativeTestImport).get(import_id)
        if not imp: return None
        return self._process_scan_details(imp)

    def get_latest_scan_details(self, product_id):
        # The latest scan: a DAST-02 move's twin row is not one.
        latest_import = self.session.query(NativeTestImport).join(NativeTest).join(NativeEnvironment).filter(NativeEnvironment.product_id == product_id, NativeTestImport.is_scan()).order_by(NativeTestImport.created.desc()).first()
        if not latest_import: return None
        return self._process_scan_details(latest_import)

    def _process_scan_details(self, latest_import):
        from utils.helpers import to_utc_aware
        findings = self.session.query(NativeFinding).filter(NativeFinding.test_id == latest_import.test_id).all()
        scoped_findings = []
        imp_created = to_utc_aware(latest_import.created)

        for f in findings:
            f_created = to_utc_aware(f.created or f.date)
            f_mitigated = to_utc_aware(f.mitigated)
            start_active = FindingsService.is_robust_active(f)
            
            if f_created and imp_created and abs((f_created - imp_created).total_seconds()) < 3600: scoped_findings.append(f)
            elif start_active: scoped_findings.append(f)
            elif f_mitigated and imp_created and abs((f_mitigated - imp_created).total_seconds()) < 3600: scoped_findings.append(f)
                
        findings = scoped_findings
        stats = {'total': 0, 'active': 0, 'mitigated': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'new': 0, 'closed': 0}
        new_findings, closed_findings = [], []
        
        for f in findings:
            start_active = FindingsService.is_robust_active(f)
            if start_active: stats['active'] += 1
            if f.mitigated: stats['mitigated'] += 1
            stats['total'] += 1
            
            if start_active:
                if f.severity == 'Critical': stats['critical'] += 1
                elif f.severity == 'High': stats['high'] += 1
                elif f.severity == 'Medium': stats['medium'] += 1
                elif f.severity == 'Low': stats['low'] += 1

            f_created = to_utc_aware(f.created or f.date)
            f_mitigated = to_utc_aware(f.mitigated)

            if f_created and imp_created and abs((f_created - imp_created).total_seconds()) < 3600:
                stats['new'] += 1
                if start_active and f.severity in ['Critical', 'High']:
                    new_findings.append({'id': f.id, 'title': f.title, 'severity': f.severity})
            
            if f_mitigated and imp_created and abs((f_mitigated - imp_created).total_seconds()) < 3600:
                stats['closed'] += 1
                if f.severity in ['Critical', 'High']:
                    closed_findings.append({'id': f.id, 'title': f.title, 'severity': f.severity})

        scan_info = {
            'date': latest_import.created,
            'tool': latest_import.test.scan_tool.name if latest_import.test.scan_tool else "Generic",
            'import_id': latest_import.id,
            'engagement': latest_import.test.environment.name,
            'branch': latest_import.test.branch_tag,
            'build_id': latest_import.test.build_id
        }
        return scan_info, stats, new_findings, closed_findings

    def get_historical_metrics(self, weeks=None, days=None, product_ids=None):
        """Historical vulnerability and SLA metrics, scoped by project or organisation-wide.

        When product_ids is passed, aggregates ProductSnapshot rows across the scoped projects
        using a two-stage aggregation (per-snapshot sum across scoped projects, then bucket
        average) so differences in sampling frequencies between projects do not bias the result.
        When product_ids is None, queries organisation-wide SyncSnapshot rows.
        Supports days= (e.g. 30, 90) or legacy weeks=.
        """
        from models.dashboard import SyncSnapshot, ProductSnapshot
        from flask import current_app, has_app_context
        from services.cache_scope_service import scoped_cache_key

        if days is None and weeks is None:
            days = 84  # default 12 weeks
        elif days is None:
            days = int(weeks) * 7
        else:
            days = int(days)

        cutoff = datetime.now(timezone.utc) - timedelta(days=days)

        # Bucket expression: daily for days <= 90 (max 90 points), weekly for days > 90 (max 52 points for 1 year)
        # All stay well within the <= 180 points budget
        if days <= 90:
            date_expr = func.to_char(SyncSnapshot.timestamp, 'YYYY-MM-DD')
        else:
            date_expr = func.to_char(SyncSnapshot.timestamp, 'IYYY-IW')

        cache = current_app.config.get('CACHE') if has_app_context() else None
        if product_ids is None:
            scope_token = 'all'
        else:
            scope_token = ','.join(str(i) for i in sorted(product_ids)) or 'none'

        cache_key = scoped_cache_key(
            f'historical-metrics:{days}:{scope_token}',
            self.session) if cache else None
        if cache:
            try:
                cached = cache.get(cache_key)
                if cached is not None:
                    return cached
            except Exception:
                pass

        if product_ids is not None:
            if not product_ids:
                return {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}

            # Two-stage snapshot aggregation across scoped products
            snapshot_sums = self.session.query(
                SyncSnapshot.id.label('sid'),
                date_expr.label('bucket'),
                func.sum(ProductSnapshot.critical).label('crit'),
                func.sum(ProductSnapshot.high).label('high'),
                func.sum(ProductSnapshot.active).label('active'),
                func.sum(ProductSnapshot.sla_breaches).label('breaches')
            ).join(SyncSnapshot, ProductSnapshot.snapshot_id == SyncSnapshot.id)\
             .filter(SyncSnapshot.timestamp >= cutoff, ProductSnapshot.product_id.in_(sorted(product_ids)))\
             .group_by(SyncSnapshot.id, date_expr).subquery()

            results = self.session.query(
                snapshot_sums.c.bucket.label('bucket'),
                func.avg(snapshot_sums.c.crit).label('critical'),
                func.avg(snapshot_sums.c.high).label('high'),
                func.avg(snapshot_sums.c.active).label('active'),
                func.avg(snapshot_sums.c.breaches).label('breaches')
            ).group_by(snapshot_sums.c.bucket).order_by(snapshot_sums.c.bucket).all()
        else:
            # Org-wide SyncSnapshot aggregation
            results = self.session.query(
                date_expr.label('bucket'),
                func.avg(SyncSnapshot.critical_findings).label('critical'),
                func.avg(SyncSnapshot.high_findings).label('high'),
                func.avg(SyncSnapshot.active_findings).label('active'),
                func.avg(SyncSnapshot.sla_breaches).label('breaches')
            ).filter(SyncSnapshot.timestamp >= cutoff).group_by(date_expr).order_by(date_expr).all()

        sla_comp = []
        for r in results:
            act = int(round(r.active or 0))
            brc = int(round(r.breaches or 0))
            sla_comp.append(max(0, min(100, int(((act - brc) / act) * 100))) if act > 0 else 100)

        out = {
            'labels': [r.bucket for r in results],
            'critical': [int(round(r.critical or 0)) for r in results],
            'high': [int(round(r.high or 0)) for r in results],
            'active': [int(round(r.active or 0)) for r in results],
            'breaches': [int(round(r.breaches or 0)) for r in results],
            'sla_compliance': sla_comp
        }

        if cache:
            try:
                cache.set(cache_key, out, timeout=300)
            except Exception:
                pass
        return out

    def get_product_historical_metrics(self, product_id, weeks=12):
        """The project page's 12-week SLA chart. Project-wide (``ProductSnapshot`` has no viewer scope), so the key
        is the project and the window; 300 s in the shared cache, the same as the other snapshot trends."""
        from flask import current_app, has_app_context
        from services.cache_scope_service import scoped_cache_key
        cache = current_app.config.get('CACHE') if has_app_context() else None
        cache_key = scoped_cache_key(f'product-historical:{int(product_id)}:{int(weeks)}', self.session) if cache else None
        if cache:
            try:
                cached = cache.get(cache_key)
                if cached is not None:
                    return cached
            except Exception:
                pass
        out = self._compute_product_historical_metrics(product_id, weeks)
        if cache:
            try:
                cache.set(cache_key, out, timeout=300)
            except Exception:
                pass
        return out

    def _compute_product_historical_metrics(self, product_id, weeks=12):
        from models.dashboard import ProductSnapshot, SyncSnapshot
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(weeks=weeks)
        from services.snapshot_rollup_service import daily_product_rows
        rolled = daily_product_rows(self.session, product_id, cutoff, now=now)
        if rolled is None:
            date_expr = func.to_char(SyncSnapshot.timestamp, 'YYYY-MM-DD')
            results = self.session.query(
                date_expr.label('day'),
                func.avg(ProductSnapshot.critical).label('critical'),
                func.avg(ProductSnapshot.high).label('high'),
                func.avg(ProductSnapshot.active).label('active'),
                func.avg(ProductSnapshot.sla_breaches).label('breaches')
            ).join(SyncSnapshot, ProductSnapshot.snapshot_id == SyncSnapshot.id)\
             .filter(SyncSnapshot.timestamp >= cutoff, ProductSnapshot.product_id == product_id)\
             .group_by(date_expr).order_by(date_expr).all()
            values = [(row.day, row.critical, row.high, row.active, row.breaches) for row in results]
        else:
            values = rolled
        
        sla_comp = []
        for _day, _critical, _high, active, breaches in values:
            act = int(active or 0)
            brc = int(breaches or 0)
            sla_comp.append(max(0, min(100, int(((act - brc) / act) * 100))) if act > 0 else 100)

        return {
            'labels': [row[0] for row in values],
            'critical': [int(row[1] or 0) for row in values],
            'high': [int(row[2] or 0) for row in values],
            'active': [int(row[3] or 0) for row in values],
            'breaches': [int(row[4] or 0) for row in values],
            'sla_compliance': sla_comp
        }

    def get_all_products_historical_sparklines(self, weeks=12):
        from models.dashboard import ProductSnapshot, SyncSnapshot
        from flask import current_app, has_app_context
        from services.cache_scope_service import scoped_cache_key
        cache = current_app.config.get('CACHE') if has_app_context() else None
        cache_key = scoped_cache_key(f'historical-sparklines:{weeks}', self.session) if cache else None
        if cache:
            try:
                cached = cache.get(cache_key)
                if cached is not None:
                    return cached
            except Exception:
                pass

        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(weeks=weeks)
        from services.snapshot_rollup_service import weekly_active_rows
        rolled = weekly_active_rows(self.session, cutoff, now=now)
        sparklines = {}
        if rolled is None:
            week_expr = func.to_char(SyncSnapshot.timestamp, 'IYYY-IW')
            results = self.session.query(
                ProductSnapshot.product_id,
                week_expr.label('week'),
                func.avg(ProductSnapshot.active).label('active')
            ).join(SyncSnapshot, ProductSnapshot.snapshot_id == SyncSnapshot.id)\
             .filter(SyncSnapshot.timestamp >= cutoff)\
             .group_by(ProductSnapshot.product_id, week_expr)\
             .order_by(ProductSnapshot.product_id, week_expr).all()
            values = [(row.product_id, row.active) for row in results]
        else:
            values = [(product_id, average) for product_id, _week, average in rolled]
        for product_id, average in values:
            if product_id not in sparklines:
                sparklines[product_id] = []
            sparklines[product_id].append(int(round(average or 0)))
            
        if cache:
            try:
                cache.set(cache_key, sparklines, timeout=900)
            except Exception:
                pass
        return sparklines

    def get_developer_products(self, product_ids_or_user_id, gitlab_url="", **kwargs):
        robust_active = self._robust_active_filter()
        # The breach count reads the SLA policy through a join, not `IN (subquery)`: see SLAService.enabled_pairs_table().
        pairs = SLAService.enabled_pairs_table()
        
        counts_sub = self.session.query(
            NativeEnvironment.product_id,
            func.count(case((robust_active, NativeFinding.id), else_=None)).label('active_count'),
            func.count(case((and_(NativeFinding.mitigated != None, NativeFinding.active == False), NativeFinding.id), else_=None)).label('mitigated_count'),
            func.count(case((and_(NativeFinding.severity == 'Critical', robust_active), NativeFinding.id), else_=None)).label('crit_count'),
            func.count(case((and_(NativeFinding.severity == 'High', robust_active), NativeFinding.id), else_=None)).label('high_count'),
            func.count(case((and_(NativeFinding.severity == 'Medium', robust_active), NativeFinding.id), else_=None)).label('med_count'),
            func.count(case((and_(NativeFinding.severity == 'Low', robust_active), NativeFinding.id), else_=None)).label('low_count'),
            func.count(case((SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity, pairs=pairs), NativeFinding.id), else_=None)).label('breach_count'),
            func.count(case((and_(NativeFinding.active == False, NativeFinding.false_p == True), NativeFinding.id), else_=None)).label('false_p_count'),
            func.count(case((and_(NativeFinding.active == False, NativeFinding.risk_accepted == True), NativeFinding.id), else_=None)).label('risk_accepted_count')
        ).select_from(NativeFinding)\
         .join(NativeTest, NativeFinding.test_id == NativeTest.id)\
         .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
         .outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id, NativeFinding.severity))\
         .group_by(NativeEnvironment.product_id).subquery()

        scan_sub = self.session.query(
            NativeEnvironment.product_id,
            func.max(NativeTestImport.created).label('latest_scan')
        ).select_from(NativeTestImport)\
         .join(NativeTest, NativeTestImport.test_id == NativeTest.id)\
         .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
         .filter(NativeTestImport.is_scan())\
         .group_by(NativeEnvironment.product_id).subquery()

        oldest_sub = self.session.query(
            NativeEnvironment.product_id,
            func.min(case((robust_active, NativeFinding.date), else_=None)).label('oldest_date')
        ).select_from(NativeFinding)\
         .join(NativeTest, NativeFinding.test_id == NativeTest.id)\
         .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)\
         .group_by(NativeEnvironment.product_id).subquery()

        query = self.session.query(
            NativeProject,
            counts_sub.c.active_count,
            counts_sub.c.mitigated_count,
            counts_sub.c.crit_count,
            counts_sub.c.high_count,
            counts_sub.c.med_count,
            counts_sub.c.low_count,
            counts_sub.c.breach_count,
            counts_sub.c.false_p_count,
            counts_sub.c.risk_accepted_count,
            scan_sub.c.latest_scan,
            oldest_sub.c.oldest_date
        ).select_from(NativeProject)\
         .outerjoin(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)\
         .outerjoin(counts_sub, NativeProject.id == counts_sub.c.product_id)\
         .outerjoin(scan_sub, NativeProject.id == scan_sub.c.product_id)\
         .outerjoin(oldest_sub, NativeProject.id == oldest_sub.c.product_id)\
         .options(
             joinedload(NativeProject.product),
             joinedload(NativeProject.product_manager),
             joinedload(NativeProject.technical_contact)
         )
        
        if isinstance(product_ids_or_user_id, (list, set, tuple)):
            pids = list(product_ids_or_user_id)
            if not pids:
                return []
            query = query.filter(NativeProject.id.in_(pids))
        elif isinstance(product_ids_or_user_id, int):
            query = query.filter(NativeProject.technical_contact_id == product_ids_or_user_id)
        else:
            return []

        try:
            from models import ProjectMapping
            all_mappings = self.session.query(ProjectMapping).all()
            mapping_cache = {m.product_name: m.gitlab_path for m in all_mappings}
            trends_map = self.get_all_product_trends(weeks=8)
            
            results = query.order_by(NativeProject.name).all()
            project_ids = [p.id for p, *data in results]

            # Bulk SCM URI resolution
            scm_map = {}
            if project_ids:
                env_scms = self.session.query(NativeEnvironment.product_id, NativeEnvironment.source_code_management_uri)\
                    .filter(NativeEnvironment.product_id.in_(project_ids),
                            NativeEnvironment.source_code_management_uri.isnot(None),
                            NativeEnvironment.source_code_management_uri != '')\
                    .order_by(NativeEnvironment.id).all()
                for pid, uri in env_scms:
                    if pid and pid not in scm_map:
                        scm_map[pid] = uri
                missing_scms = [pid for pid in project_ids if pid not in scm_map]
                if missing_scms:
                    eng_scms = self.session.query(NativeEngagement.product_id, NativeEngagement.source_code_management_uri)\
                        .filter(NativeEngagement.product_id.in_(missing_scms),
                                NativeEngagement.source_code_management_uri.isnot(None),
                                NativeEngagement.source_code_management_uri != '')\
                        .order_by(NativeEngagement.id).all()
                    for pid, uri in eng_scms:
                        if pid and pid not in scm_map:
                            scm_map[pid] = uri

            # Bulk Primary Contacts resolution
            from services.access_service import get_primary_contacts_bulk
            primary_contacts_map = get_primary_contacts_bulk(project_ids) if project_ids else {}

            # Pre-fetch grading settings once
            grading_settings = self.get_grading_settings()

            processed = []
            for p, *data in results:
                counts = [None] + list(data[:9])
                last_import = data[9]
                oldest_date = data[10]
                p_dict = self._enrich_product(
                    p, counts, last_import, oldest_date,
                    gitlab_url=gitlab_url, mapping_cache=mapping_cache,
                    scm_map=scm_map, primary_contacts_map=primary_contacts_map,
                    grading_settings=grading_settings
                )
                p_dict['stats']['trend'] = trends_map.get(p.id, [])
                processed.append(p_dict)
            return processed
        except Exception as e:
            logger.error(f"Error fetching developer products for {product_ids_or_user_id}: {e}")
            self.session.rollback()
            return []

    def get_developer_historical_metrics(self, product_ids_or_user_id, weeks=12):
        from models.dashboard import ProductSnapshot, SyncSnapshot
        cutoff = datetime.now(timezone.utc) - timedelta(weeks=weeks)
        
        if isinstance(product_ids_or_user_id, (list, set, tuple)):
            product_ids = list(product_ids_or_user_id)
        elif isinstance(product_ids_or_user_id, int):
            product_ids = [p.id for p in self.session.query(NativeProject.id).filter(NativeProject.technical_contact_id == product_ids_or_user_id).all()]
        else:
            product_ids = []

        if not product_ids:
            return {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}
        
        date_expr = func.to_char(SyncSnapshot.timestamp, 'YYYY-MM-DD')

        snapshot_sums = self.session.query(
            SyncSnapshot.id.label('sid'),
            date_expr.label('day'),
            func.sum(ProductSnapshot.critical).label('crit'),
            func.sum(ProductSnapshot.high).label('high'),
            func.sum(ProductSnapshot.active).label('active'),
            func.sum(ProductSnapshot.sla_breaches).label('breaches')
        ).join(SyncSnapshot, ProductSnapshot.snapshot_id == SyncSnapshot.id)\
         .filter(SyncSnapshot.timestamp >= cutoff, ProductSnapshot.product_id.in_(product_ids))\
         .group_by(SyncSnapshot.id, date_expr).subquery()

        results = self.session.query(
            snapshot_sums.c.day,
            func.avg(snapshot_sums.c.crit).label('critical'),
            func.avg(snapshot_sums.c.high).label('high'),
            func.avg(snapshot_sums.c.active).label('active'),
            func.avg(snapshot_sums.c.breaches).label('breaches')
        ).group_by(snapshot_sums.c.day).order_by(snapshot_sums.c.day).all()
        
        sla_comp = []
        for r in results:
            act = int(r.active or 0)
            brc = int(r.breaches or 0)
            sla_comp.append(max(0, min(100, int(((act - brc) / act) * 100))) if act > 0 else 100)

        return {
            'labels': [r.day for r in results],
            'critical': [int(r.critical or 0) for r in results],
            'high': [int(r.high or 0) for r in results],
            'active': [int(r.active or 0) for r in results],
            'breaches': [int(r.breaches or 0) for r in results],
            'sla_compliance': sla_comp
        }


def _verification_state(finding):
    """Verification provenance for the finding detail view; never raises."""
    try:
        from services.verification_service import verification_state
        return verification_state(finding)
    except Exception:  # pragma: no cover - a detail page must still render
        return {'verified': bool(getattr(finding, 'verified', False)), 'source': None,
                'freshness': 'unknown', 'is_stale': True, 'label': 'Verification state unavailable'}


def _source_revision(finding):
    """Which revision this finding's evidence came from, and how immutable it is."""
    try:
        from services.source_provenance import resolve_source_ref
        ref = resolve_source_ref(finding)
        return {'ref': ref.ref, 'kind': ref.kind, 'immutable': ref.immutable, 'detail': ref.detail}
    except Exception:  # pragma: no cover
        return None


# Backward compatibility alias
DojoService = FindingsService
