"""
CVP-01 — the in-app CVE page (`/cve/<CVE-ID>`), built from what this install
already holds.

The page is the offline counterpart of NVD's detail page. Everything on it
comes from the database: the CVE's findings (scanner text, severity, CVSS
score, references), `NativeAdvisoryIntel` (OSV title, aliases, packages),
`NativeVulnIntel` (EPSS, KEV), the KEV and advisory source records, the NVD
record (`n_nvd_cve`, or the product map when that holds no row) and the ingest
log (feed dates). Rendering never goes to the network; upstream links are drawn
for the reader to follow, never fetched.

A CVE no scanner has reported has no findings, so everything it shows comes
from those stored sources, each value labelled with its source (CVP-11). The
CPE check's NVD record (`n_nvd_cve`) stores no description, CVSS or CWE; NVD's
content comes as the `nvd` source record instead (CVP-11 C and D,
`services/nvd_content_service.py`), merged with the other sources by
`cve_record_service.merge`, so a scanner record still wins for the fields it
states. No extra SELECT: the source records are one read already.

Rules this module keeps, each one a way the page would otherwise go wrong:

* **One entry point, one view model.** `build_cve_page()` returns a `CvePage`.
  CVP-03 moves the CVE content onto per-source records; the template reads the
  same dataclass, so that change does not touch it.
* **Live intel, not finding columns** (FDI-02). EPSS and KEV come from the live
  row only; a finding's own `epss_score`/`kev_listed` is import-time history.
* **Everything read from findings is scoped to the viewer** (FDI-11
  contract): `product_ids=None` is "no restriction", an empty collection is
  "sees nothing" and answers without querying. That covers the content
  (description, severity, CVSS, CWE, references, first-seen date, scanners),
  the "In our environment" box and the package-identity warning. The content
  is not public CVE data just because it sits next to a CVE: `edit_finding`
  rewrites a finding's description and severity, and a manually created
  finding carries free-text description, refs and cve. A note typed into a
  hidden project's finding must not surface here. Advisory and intel rows come
  from feeds and are not scoped.
* **The content comes from open and closed findings alike, CVE-level columns
  only.** Two thirds of the CVEs in findings have no open finding, so reading
  open ones only would leave most pages empty. The read never selects a
  project, environment, component, file path, finding title or note. It uses
  `ix_n_finding_cve` (migration 134).
* **Counts are of open findings, through `ix_n_finding_cve_open`.** Those
  queries filter on `_robust_active_filter()` and an equality on `cve`, which
  is exactly the partial index's predicate.
* **A fixed number of SELECTs**, whatever the finding count: aggregates and
  GROUP BYs, never a row per finding.
* **A CVE this install holds nothing about is a 404 with an empty state** (`CvePage.unknown`): the page still renders,
  without the empty detail sections, because it cannot know whether the id exists, only that nothing here mentions it.
* **Only http(s) becomes a link.** References are extracted with an
  `https?://` pattern, so a `javascript:` value in a scanner report stays text.
"""
import logging
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone

from sqlalchemy import func

from services.advisory_intel_sources import INTERNAL_SOURCE

logger = logging.getLogger(__name__)

CVE_ID_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')
_URL_RE = re.compile(r'https?://[^\s<>"\'`]+')
_URL_TRAILING = '.,;:)]}\'"'

#: How many projects the environment box lists by name before "+N more".
TOP_PROJECTS = 4
#: Top closed projects listed by count before "+N more projects" (CVP-13).
TOP_CLOSED_PROJECTS = 5
#: Upper bound on references drawn; the rest are counted, not listed.
MAX_REFERENCES = 30
#: Distinct scanner texts kept for "Compare sources".
MAX_TEXTS = 6
#: The NVD card lists this many products, each with this many version ranges, and this many CNA packages.
MAX_NVD_PRODUCTS = 10
MAX_NVD_RANGES = 4
MAX_CNA_PACKAGES = 8
#: A range entry with no bound at all; the template shows it as translated "all versions".
ALL_VERSIONS = '*'



#: The advisory feeds' names, in the order the CVE page lists them (ADV-11).
PACKAGE_SOURCE_LABELS = {'github_advisory': 'GitHub Advisory', 'osv': 'OSV'}


def internal_source_label():
    """INV-03 part 3: the source name of a row an internal advisory wrote (`source='internal'`), translated now (the page
    is built per request; the label goes into parameterised text, so it is eager, not lazy)."""
    from flask_babel import gettext
    return gettext('Internal advisory')


def normalize_cve_id(raw):
    """`raw` upper-cased and validated, or None when it is not a CVE id."""
    if not raw:
        return None
    candidate = str(raw).strip().upper()
    return candidate if CVE_ID_RE.match(candidate) else None


def normalize_page_id(raw):
    """The canonical id of an in-app advisory page -- a CVE id, a GitHub advisory id (ADV-12), one of OSV's own ids
    (MAL-, PYSEC-, GO-, RUSTSEC-, DRUPAL-, OSV-, EEF-, GSD-; CVP-12) or an internal advisory's `INT-<n>` (INV-03 K6:
    `/cve/INT-<n>` sends the reader to the internal advisory's own page) -- or None.

    The one check a value passes before it becomes a /cve/ link: a finding's `cve` is free text on a manual finding.
    """
    from services.advisory_identity import normalize_advisory_id
    return normalize_cve_id(raw) or normalize_advisory_id(raw) or normalize_internal_id(raw)


_INTERNAL_ID_RE = re.compile(r'^INT-0*([1-9]\d{0,8})$')


def internal_advisory_number(raw):
    """The row id of an internal advisory id (`INT-7`, `int-7`, `INT-007` -> 7), or None when `raw` is not one."""
    if not raw:
        return None
    match = _INTERNAL_ID_RE.match(str(raw).strip().upper())
    return int(match.group(1)) if match else None


def normalize_internal_id(raw):
    """`INT-<n>` for an internal advisory id written any way `internal_advisory_number` reads, else None."""
    number = internal_advisory_number(raw)
    return f'INT-{number}' if number is not None else None


def cvss_severity(score):
    """CVSS v3 qualitative rating for `score`, or '' when there is none."""
    if score is None:
        return ''
    if score >= 9.0:
        return 'Critical'
    if score >= 7.0:
        return 'High'
    if score >= 4.0:
        return 'Medium'
    if score > 0:
        return 'Low'
    return 'None'


def upstream_links(cve, aliases=()):
    """(label, url) for the public records of `cve`. Drawn, never fetched."""
    links = [('NVD', f"https://nvd.nist.gov/vuln/detail/{cve}"),
             ('CVE.org', f"https://www.cve.org/CVERecord?id={cve}")]
    ghsa = next((a for a in aliases if a.upper().startswith('GHSA-')), None)
    if ghsa:
        links.append(('GitHub Advisory', f"https://github.com/advisories/{ghsa}"))
    return links


def extract_urls(text):
    """http(s) URLs in `text`, in order, without trailing sentence punctuation."""
    out = []
    for match in _URL_RE.finditer(text or ''):
        url = match.group(0).rstrip(_URL_TRAILING)
        if url:
            out.append(url)
    return out


def _display_url(url):
    return re.sub(r'^https?://(www\.)?', '', url).rstrip('/')


@dataclass
class ScannerText:
    text: str
    scanners: list
    findings: int
    last_seen: object = None
    markdown: bool = False      # advisory text (GHSA/OSV) is Markdown; scanner text is shown as written


@dataclass
class AffectedPackage:
    ecosystem: str
    package: str
    affected: str
    fixed: str
    advisory_id: str
    source: str


@dataclass
class Reference:
    url: str
    display: str
    source: str
    type: str = ''
    tags: list = field(default_factory=list)     # NVD reference tags as Dependency-Check reports them


@dataclass
class AdvisoryAlias:
    """Another id of an advisory's vulnerability (CVP-12-F1). `page_id` is set when the id has a page of its own
    (`normalize_page_id`: a CVE, a GHSA or one of OSV's ids) and the template links it; otherwise it is plain text."""
    alias: str
    page_id: str = ''


@dataclass
class AffectedProduct:
    """One `vendor:product` NVD ties to the CVE, with the version ranges its CPE entries state."""
    product: str
    ranges: list = field(default_factory=list)
    ranges_more: int = 0


@dataclass
class CnaPackage:
    """A package the CVE's CNA names (intel feed only)."""
    name: str
    vendor_product: str = ''
    ranges: list = field(default_factory=list)


@dataclass
class NvdSummary:
    """What the stored NVD record says about the CVE; never a description, CVSS or CWE (not stored)."""
    kind: str                       # 'api' | 'upload' | 'feed' | 'scanner' | 'product-map'
    status: str = ''
    checked_at: object = None
    products: list = field(default_factory=list)        # [AffectedProduct]
    products_more: int = 0
    cna_packages: list = field(default_factory=list)    # [CnaPackage]


@dataclass
class ProjectCount:
    project_id: int
    name: str
    findings: int
    versions: list


@dataclass
class ClosedProject:
    project_id: int
    name: str
    findings: int
    last_closed: datetime | None = None     # naive UTC


@dataclass
class Environment:
    """The viewer-scoped "In our environment" box."""
    open_findings: int = 0
    projects: int = 0
    environments: int = 0
    oldest_open_days: int | None = None
    top_projects: list = field(default_factory=list)
    more_projects: int = 0
    more_findings: int = 0
    scoped: bool = False          # True when the viewer's scope narrowed the count
    failed: bool = False

    # CVP-13: the closed side of the same identity, in the same scope.
    closed_findings: int = 0
    closed_by_state: dict = field(default_factory=dict)   # CLOSED_STATES order, non-zero only
    last_closed: datetime | None = None                    # naive UTC, max(mitigated); None when no row has one
    closed_projects: list = field(default_factory=list)
    more_closed_projects: int = 0


@dataclass
class Weakness:
    number: int
    name: str
    top25_rank: int | None


@dataclass
class CvePage:
    cve: str
    title: str = ''
    title_source: str = ''
    aliases: list = field(default_factory=list)
    # Scanner-reported content, from open findings.
    severity: str = ''
    severity_source: str = ''
    description: str = ''
    description_source: str = ''
    texts: list = field(default_factory=list)       # [ScannerText], newest first
    texts_from_record: bool = False                 # True: texts are source records, not findings
    texts_total: int = 0                            # distinct texts before the MAX_TEXTS cap
    description_markdown: bool = False
    description_is_scanner: bool = True             # "From scanner · X" vs "From X"
    description_provider: str = ''                  # 'nvd' when a scanner states whose text it carries
    scanners: list = field(default_factory=list)    # distinct tool names
    cvss_score: float | None = None
    cvss_source: str = ''
    # From the merged source record (CVP-03); empty until a source provides them.
    cvss_entries: list = field(default_factory=list)   # [cve_record_service.CvssEntry], primary first
    published_at: object = None
    modified_at: object = None
    dates_source: str = ''
    record_sources: list = field(default_factory=list)
    kev_name: str = ''
    kev_required_action: str = ''
    kev_vendor: str = ''
    kev_product: str = ''
    kev_notes: str = ''
    nvd_content_at: object = None                   # when NVD's own `nvd` source record was last written (CVP-11)
    first_seen: object = None
    last_import: object = None
    weaknesses: list = field(default_factory=list)
    references: list = field(default_factory=list)
    references_hidden: int = 0
    nvd: NvdSummary | None = None
    # Advisory intel.
    packages: list = field(default_factory=list)
    packages_source: str = ''                       # the feeds the package rows came from (ADV-11)
    identity_mismatch_packages: list = field(default_factory=list)
    # Live threat intel.
    has_intel_row: bool = False
    epss: float | None = None
    kev: bool = False
    kev_date_added: object = None
    kev_due_date: object = None
    kev_ransomware_use: str = ''
    # Feeds (latest ingest per source).
    feed_times: dict = field(default_factory=dict)
    cwe_catalog_version: str = ''
    cwe_attribution: str = ''
    environment: Environment = field(default_factory=Environment)
    upstream: list = field(default_factory=list)
    load_failed: bool = False       # a loader that feeds `seen` failed: what it read cannot be called "nothing"

    @property
    def seen(self):
        """Whether this install holds anything at all about the CVE, from what `build_cve_page` already loaded.

        Any one of: a finding in the viewer's scope, open or closed, with or without text (`scanners` names the tools
        of every finding `_load_content` read); an advisory row (`packages`); a live EPSS or KEV row
        (`has_intel_row`); a non-empty merged source record, the `nvd`, KEV, advisory or scanner one
        (`record_sources`); an NVD record or a product-map entry (`nvd`). No extra query.
        """
        return bool(self.scanners or self.packages or self.has_intel_row or self.record_sources or self.nvd)

    @property
    def unknown(self):
        """True when this install holds nothing about the CVE (the route answers 404 with the empty state).

        A failed loader is not "nothing": the page then stays an ordinary page, as it was before this check.
        """
        return not self.seen and not self.load_failed

    @property
    def cvss_rating(self):
        return cvss_severity(self.cvss_score)

    @property
    def kev_due_days(self):
        """Days until (negative: since) CISA's due date, or None."""
        due = self.kev_due_date
        if isinstance(due, datetime):
            due = due.date()
        if not isinstance(due, date):
            return None
        return (due - datetime.now(timezone.utc).date()).days


def _open_findings(cve):
    """Open findings about `cve`: ix_n_finding_cve_open, plus ix_n_finding_resolved_cve for GHSA-only ones (ADV-12)."""
    from sqlalchemy import and_
    from services.advisory_identity import effective_cve_equals
    from services.findings_service import FindingsService
    return and_(effective_cve_equals(cve), FindingsService._robust_active_filter())


def _load_content(session, page, product_ids):
    """Scanner text, severity, CVSS, CWE and references: one GROUP BY over the CVE's findings.

    Open and closed, CVE-level columns only, and viewer-scoped (see the module
    docstring). An empty scope reads nothing.
    """
    if product_ids is not None and not product_ids:
        return
    from models.native import NativeFinding, NativeTest, NativeScanTool, NativeEnvironment
    from services.advisory_identity import effective_cve_equals

    tool = func.coalesce(NativeScanTool.name, 'Scanner')
    query = (session.query(
                NativeFinding.description, NativeFinding.severity, NativeFinding.cvssv3_score,
                NativeFinding.cwe, NativeFinding.refs, tool,
                func.count(NativeFinding.id), func.min(NativeFinding.created), func.max(NativeFinding.created))
            .select_from(NativeFinding)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
            .filter(effective_cve_equals(page.cve)))
    if product_ids is not None:
        query = (query.join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                 .filter(NativeEnvironment.product_id.in_(list(product_ids))))
    rows = (query.group_by(NativeFinding.description, NativeFinding.severity, NativeFinding.cvssv3_score,
                          NativeFinding.cwe, NativeFinding.refs, tool)
            .all())
    if not rows:
        return

    def newest(row):
        return row[8] or datetime.min

    rows.sort(key=newest, reverse=True)
    latest = rows[0]

    texts, scanners, cwes, ref_seen = {}, [], {}, {}
    for description, severity, score, cwe, refs, tool_name, count, first, last in rows:
        if tool_name not in scanners:
            scanners.append(tool_name)
        text = (description or '').strip()
        if text:
            entry = texts.setdefault(text, ScannerText(text=text, scanners=[], findings=0, last_seen=last))
            entry.findings += count
            if tool_name not in entry.scanners:
                entry.scanners.append(tool_name)
        number = _cwe_number(cwe)
        if number is not None:
            cwes.setdefault(number, None)
        for url in extract_urls(refs):
            ref_seen.setdefault(url, tool_name)
        if first and (page.first_seen is None or first < page.first_seen):
            page.first_seen = first

    page.scanners = scanners
    page.texts_total = len(texts)
    page.texts = list(texts.values())[:MAX_TEXTS]
    page.last_import = newest(latest) if latest[8] else None

    # The newest text is shown; its scanner is its label (CVP-00 decision 6
    # ranks sources once CVP-03 stores them; until then scanner text is all
    # there is).
    if page.texts:
        page.description = page.texts[0].text
        page.description_source = page.texts[0].scanners[0]

    # Severity and CVSS: from the newest row that carries each.
    for description, severity, score, cwe, refs, tool_name, *_ in rows:
        if not page.severity and severity:
            page.severity, page.severity_source = severity, tool_name
        if page.cvss_score is None and score is not None:
            page.cvss_score, page.cvss_source = float(score), tool_name

    from services.threat_assessment_service import CWE_TOP25
    from services.cwe_catalog import official_name
    page.weaknesses = [Weakness(number=n, name=official_name(n), top25_rank=CWE_TOP25.get(n))
                       for n in sorted(cwes)]
    page.references = [Reference(url=u, display=_display_url(u), source=s) for u, s in ref_seen.items()]


def _cwe_number(value):
    match = re.search(r'(\d+)', str(value or ''))
    return int(match.group(1)) if match else None


def _load_advisories(session, page):
    from models.native import NativeAdvisoryIntel
    rows = (session.query(NativeAdvisoryIntel)
            .filter(NativeAdvisoryIntel.cve == page.cve)
            .order_by(NativeAdvisoryIntel.advisory_id, NativeAdvisoryIntel.ecosystem,
                      NativeAdvisoryIntel.package_name, NativeAdvisoryIntel.first_patched_version,
                      NativeAdvisoryIntel.vulnerable_version_range)   # one row per release line (ADV-10)
            .all())
    aliases = []
    internal_title = None
    for row in rows:
        # INV-03 part 3: a row an internal advisory wrote (a CVE linked to it) is labelled as one, never as OSV.
        internal = row.source == INTERNAL_SOURCE
        label = internal_source_label() if internal else 'OSV'
        if row.advisory_id and row.advisory_id not in aliases:
            aliases.append(row.advisory_id)
        page.packages.append(AffectedPackage(
            ecosystem=row.ecosystem or '', package=row.package_name or '',
            affected=row.vulnerable_version_range or '', fixed=row.first_patched_version or '',
            advisory_id=row.advisory_id or '', source=row.source or 'osv'))
        if row.advisory_url and row.advisory_url not in {r.url for r in page.references}:
            if extract_urls(row.advisory_url) == [row.advisory_url]:
                page.references.append(Reference(url=row.advisory_url, display=_display_url(row.advisory_url),
                                                 source=label))
        if row.summary and row.summary.strip():
            if internal:
                internal_title = internal_title or row.summary.strip()
            elif not page.title:
                page.title, page.title_source = row.summary.strip(), label
    if not page.title and internal_title:
        # A feed's title goes first; the internal advisory's names the CVE until a feed carries it.
        page.title, page.title_source = internal_title, internal_source_label()
    # GHSA ids first: they are the ones the reader can look up by name.
    page.aliases = sorted(aliases, key=lambda a: (not a.upper().startswith('GHSA-'), a))
    # ADV-11: the heading names the feeds these rows came from; the table reads both. INV-03: and internal advisories.
    labels = [label for key, label in PACKAGE_SOURCE_LABELS.items() if any(p.source == key for p in page.packages)]
    if any(p.source == INTERNAL_SOURCE for p in page.packages):
        labels.append(internal_source_label())
    page.packages_source = ', '.join(labels)


def _load_identity(session, page, product_ids):
    """Packages open findings report that no advisory for this CVE names (ADV verdict), viewer-scoped."""
    if product_ids is not None and not product_ids:
        return
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict, NativeTest, NativeEnvironment
    query = (session.query(NativeFinding.component_name)
             .join(NativeFindingAdvisoryVerdict, NativeFindingAdvisoryVerdict.finding_id == NativeFinding.id)
             .filter(_open_findings(page.cve), NativeFindingAdvisoryVerdict.verdict == 'mismatch'))
    if product_ids is not None:
        query = (query.join(NativeTest, NativeTest.id == NativeFinding.test_id)
                 .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                 .filter(NativeEnvironment.product_id.in_(list(product_ids))))
    rows = query.distinct().order_by(NativeFinding.component_name).limit(5).all()
    page.identity_mismatch_packages = [r[0] for r in rows if r[0]]


def _load_intel(session, page):
    from models.native import NativeVulnIntel
    row = session.get(NativeVulnIntel, page.cve)
    if row is None:
        return
    page.has_intel_row = True
    page.epss = float(row.epss_score) if row.epss_score is not None else None
    page.kev = bool(row.kev_listed)
    page.kev_date_added = row.kev_date_added
    page.kev_due_date = row.kev_due_date
    page.kev_ransomware_use = row.kev_ransomware_use or ''


def _load_feed_times(session, page):
    from models.native import NativeVulnIntelIngestLog as Log
    page.feed_times = {source: at for source, at in
                       session.query(Log.source, func.max(Log.created_at)).group_by(Log.source).all()}


def load_environment(session, cve, product_ids, *, match=None):
    """Viewer-scoped counts for `cve`'s open and closed findings.

    `product_ids`: None = no restriction; a collection = only these projects
    (empty = nothing, answered without querying). `match` is the identity predicate
    (the advisory page passes NativeFinding.advisory_id == advisory_id; when None,
    defaults to effective_cve_equals(cve)).
    """
    env = Environment(scoped=product_ids is not None)
    if product_ids is not None and not product_ids:
        return env
    from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeProject
    from services.advisory_identity import effective_cve_equals
    from services.finding_ledger_service import CLOSED_STATES, state_condition
    from sqlalchemy import and_, not_

    ident = match if match is not None else effective_cve_equals(cve)
    project = NativeEnvironment.product_id
    query = (session.query(project, NativeProject.name, func.count(NativeFinding.id),
                           func.count(func.distinct(NativeEnvironment.id)),
                           func.min(func.coalesce(NativeFinding.date, func.date(NativeFinding.created))),
                           func.array_agg(func.distinct(NativeFinding.component_version)))
             .select_from(NativeFinding)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .join(NativeProject, NativeProject.id == project)
             .filter(and_(ident, state_condition('open')))
             .group_by(project, NativeProject.name))
    if product_ids is not None:
        query = query.filter(project.in_(list(product_ids)))
    rows = query.all()

    rows.sort(key=lambda r: (-r[2], r[1] or ''))
    oldest = None
    for _pid, _name, findings, environments, first_date, _versions in rows:
        env.open_findings += findings
        env.environments += environments
        if first_date is not None and (oldest is None or first_date < oldest):
            oldest = first_date
    env.projects = len(rows)
    if oldest is not None:
        from utils.helpers import calculate_age
        env.oldest_open_days = calculate_age(oldest)
    for pid, name, findings, _envs, _first, versions in rows[:TOP_PROJECTS]:
        shown = sorted(v for v in (versions or []) if v)
        env.top_projects.append(ProjectCount(project_id=pid, name=name or f"Project {pid}",
                                             findings=findings, versions=shown[:3]))
    env.more_projects = max(0, len(rows) - TOP_PROJECTS)
    env.more_findings = sum(r[2] for r in rows[TOP_PROJECTS:])

    # Closed findings
    state_columns = [func.count().filter(state_condition(s)).label(s) for s in CLOSED_STATES]
    closed_columns = [
        project,
        NativeProject.name,
        func.count(NativeFinding.id).label('total_closed'),
        func.max(NativeFinding.mitigated).label('last_closed'),
        *state_columns,
    ]
    closed_query = (session.query(*closed_columns)
                    .select_from(NativeFinding)
                    .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                    .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                    .join(NativeProject, NativeProject.id == project)
                    .filter(and_(ident, not_(state_condition('open'))))
                    .group_by(project, NativeProject.name))
    if product_ids is not None:
        closed_query = closed_query.filter(project.in_(list(product_ids)))
    closed_rows = closed_query.all()

    closed_rows.sort(key=lambda r: (-r[2], r[1] or ''))
    env.closed_findings = sum(r[2] for r in closed_rows)

    state_totals = {}
    for i, s in enumerate(CLOSED_STATES):
        cnt = sum(r[4 + i] for r in closed_rows)
        if cnt > 0:
            state_totals[s] = cnt
    env.closed_by_state = state_totals

    # Kept as the stored naive-UTC datetime: the template shows it through `utc_to_ist`, like every other date.
    env.last_closed = max((r[3] for r in closed_rows if r[3] is not None), default=None)
    for pid, name, findings, last_closed, *_states in closed_rows[:TOP_CLOSED_PROJECTS]:
        env.closed_projects.append(ClosedProject(project_id=pid, name=name or f"Project {pid}", findings=findings,
                                                 last_closed=last_closed))
    env.more_closed_projects = max(0, len(closed_rows) - TOP_CLOSED_PROJECTS)

    return env


#: How many source names a CVSS entry shows before "+N" (CVP-08).
MAX_CVSS_SOURCES = 3


def advisory_line(sources):
    """The sources of one CVSS entry as the card names them: advisory ids, else
    the scanner's label; the first three, then "+N"."""
    from services.cve_record_service import _advisory_id, source_label
    names = []
    for source in sources or []:
        name = _advisory_id(source) or source_label(source)
        if name and name not in names:
            names.append(name)
    shown = ', '.join(names[:MAX_CVSS_SOURCES])
    return shown + (f" +{len(names) - MAX_CVSS_SOURCES}" if len(names) > MAX_CVSS_SOURCES else '')


def attach_scanner_score(entries, score, tool):
    """Keep the scanner's CVSS score in view next to the merged entries (CVP-08 decision 3).

    An entry carrying the same score names the scanner ("also reported by");
    when several do, the first (most authoritative) one does. A score no entry
    carries becomes its own entry, labelled with the scanner's name: whether
    Dependency-Check or Trivy took it from NVD is not claimed.
    """
    from services.cve_record_service import CvssEntry
    if score is None:
        return entries
    same = [e for e in entries if e.score is not None and round(e.score, 1) == round(score, 1)]
    if same:
        if tool and tool not in same[0].also_reported_by:
            same[0].also_reported_by.append(tool)
        return entries
    return list(entries) + [CvssEntry(version='3.x', score=score, severity=cvss_severity(score), vector='',
                                      provider=tool or 'scanner', source='finding')]


def _load_record(session, page):
    """Apply the merged per-source record (CVP-03) over what the findings gave.

    Source records come from scanner reports and feeds only, so they are not
    viewer-scoped. Where a record has a value it wins; where it has none, the
    viewer-scoped finding read of `_load_content` stays as the fallback (a CVE
    no report or feed has described yet).
    """
    from services.cve_record_service import NVD_SOURCE, SCANNER_SOURCES, _is_advisory, load_record, source_label
    record = load_record(session, page.cve)
    if record.empty:
        return
    page.record_sources = [source_label(s) for s in record.sources]
    page.nvd_content_at = record.source_times.get(NVD_SOURCE)
    if record.title:
        page.title, page.title_source = str(record.title.value).strip(), source_label(record.title.source)
    if record.description:
        page.description = str(record.description.value).strip()
        page.description_source = source_label(record.description.source)
        page.description_markdown = _is_advisory(record.description.source)
        page.description_is_scanner = record.description.source in SCANNER_SOURCES
        page.description_provider = record.description.provider
        page.texts = [ScannerText(text=t.value, scanners=[source_label(t.source)], findings=0, last_seen=t.as_of,
                                  markdown=_is_advisory(t.source))
                      for t in record.texts][:MAX_TEXTS]
        page.texts_total = len(record.texts)
        page.texts_from_record = True
    if record.published_at or record.modified_at:
        page.published_at = record.published_at.value if record.published_at else None
        page.modified_at = record.modified_at.value if record.modified_at else None
        page.dates_source = source_label((record.published_at or record.modified_at).source)
    page.cvss_entries = record.cvss
    for entry in page.cvss_entries:
        entry.source_line = advisory_line(entry.sources)
    if page.cvss_entries:
        page.cvss_entries = attach_scanner_score(page.cvss_entries, page.cvss_score, page.cvss_source)
    page.kev_required_action = str(record.kev.get('required_action') or '')
    page.kev_name = str(record.title.value) if record.title and record.title.source == 'kev' else ''
    page.kev_vendor = str(record.kev.get('vendor_project') or '')
    page.kev_product = str(record.kev.get('product') or '')
    page.kev_notes = str(record.kev.get('notes') or '')
    for pkg in page.packages:
        if not pkg.affected:
            pkg.affected = record.affected.get((pkg.ecosystem.lower(), pkg.package.lower()), '')
    from services.threat_assessment_service import CWE_TOP25
    from services.cwe_catalog import official_name
    known = {w.number for w in page.weaknesses}
    for cwe, _sources in record.cwe_ids:
        number = int(cwe.split('-')[1])
        if number not in known:
            known.add(number)
            page.weaknesses.append(Weakness(number=number, name=official_name(number), top25_rank=CWE_TOP25.get(number)))
    page.weaknesses.sort(key=lambda w: w.number)
    # Typed references first; the finding-derived ones follow, de-duplicated by URL.
    def ref_source(sources):
        labels = [source_label(x) for x in sources]
        return labels[0] + (f" +{len(labels) - 1}" if len(labels) > 1 else '')
    typed = [Reference(url=r.url, display=_display_url(r.url), source=ref_source(r.sources), type=r.type,
                       tags=[str(t).replace('_', ' ').title() for t in r.tags if t][:4])
             for r in record.references]
    urls = {r.url for r in typed}
    page.references = typed + [r for r in page.references if r.url not in urls]


def nvd_kind(source):
    """'api' | 'upload' | 'feed' | 'scanner' for an `n_nvd_cve.source`; '' for anything else."""
    from services import nvd_cve_service as nvd
    if source == nvd.SOURCE_API:
        return 'api'
    if source == nvd.SOURCE_UPLOAD:
        return 'upload'
    if (source or '').startswith(nvd.FEED_PREFIX):
        return 'feed'
    if (source or '').startswith(nvd.SCANNER_PREFIX):
        return 'scanner'
    return ''


_RANGE_KEYS = (('versionStartIncluding', '>='), ('versionStartExcluding', '>'),
               ('versionEndIncluding', '<='), ('versionEndExcluding', '<'),
               ('lessThanOrEqual', '<='), ('lessThan', '<'))


def _range_text(entry):
    """The version range a cpeMatch entry or a CNA version object states, as text; '' when it states none."""
    if not isinstance(entry, dict):
        return ''
    parts = []
    for key, op in _RANGE_KEYS:
        bound = entry.get(key)
        if isinstance(bound, str) and bound.strip() and bound.strip() != '*':
            parts.append(f"{op} {bound.strip()}")
    if parts:
        return ' '.join(parts)
    version = entry.get('version')
    version = version.strip() if isinstance(version, str) else ''
    if version in ('*', ''):
        return ALL_VERSIONS if entry.get('cpe') else ''
    return version


def _nvd_products(app_matches, app_products, app_product_count):
    """([AffectedProduct], how many more the record names): at most MAX_NVD_PRODUCTS, each with MAX_NVD_RANGES ranges."""
    by_product = {}
    for match in app_matches or []:
        if not isinstance(match, dict) or not match.get('vendor') or not match.get('product'):
            continue
        key = f"{match['vendor']}:{match['product']}".lower()
        item = by_product.setdefault(key, AffectedProduct(product=key))
        text = _range_text(match)
        if text and text not in item.ranges:
            item.ranges.append(text)
    for key in app_products or []:
        if isinstance(key, str) and key:
            by_product.setdefault(key.lower(), AffectedProduct(product=key.lower()))
    items = sorted(by_product.values(), key=lambda p: p.product)
    for item in items:
        item.ranges_more = max(0, len(item.ranges) - MAX_NVD_RANGES)
        item.ranges = item.ranges[:MAX_NVD_RANGES]
    total = max(int(app_product_count or 0), len(items))
    return items[:MAX_NVD_PRODUCTS], max(0, total - MAX_NVD_PRODUCTS)


def _cna_packages(value):
    """[CnaPackage] from the CNA `affected[]` entries a feed row stores, at most MAX_CNA_PACKAGES."""
    out = []
    for item in value if isinstance(value, list) else []:
        if not isinstance(item, dict):
            continue
        name = str(item.get('packageName') or item.get('repo') or '').strip()
        if not name:
            continue
        ranges = []
        for version in item.get('versions') or []:
            if isinstance(version, dict) and str(version.get('status') or 'affected').lower() == 'affected':
                text = _range_text(version)
                if text and text not in ranges:
                    ranges.append(text)
        out.append(CnaPackage(name=name, vendor_product=':'.join(str(item[k]) for k in ('vendor', 'product') if item.get(k)),
                              ranges=ranges[:MAX_NVD_RANGES]))
        if len(out) >= MAX_CNA_PACKAGES:
            break
    return out


def _load_nvd(session, page):
    """The stored NVD record of the CVE (CPE-02 part 4), or, with none, the product map's rows (CPE-02-F4).

    Not viewer-scoped: the row is NVD's own data (the API, an NVD file, the signed feed) or the NVD entries a
    Dependency-Check report states; it carries no scanner text and nothing a person typed. At most two SELECTs.
    NVD's dates outrank an advisory's but not a scanner record's (CVP-00 decision 6).
    """
    from models.native import NativeNvdCve, NativeNvdProductCve
    row = session.get(NativeNvdCve, page.cve)
    kind = nvd_kind(row.source) if row is not None else ''
    if kind:
        products, more = _nvd_products(row.app_matches, row.app_products, row.app_product_count)
        page.nvd = NvdSummary(kind=kind, status=row.vuln_status or '', checked_at=row.checked_at,
                              products=products, products_more=more, cna_packages=_cna_packages(row.cna_packages))
        # CVP-11: NVD's own content record (`nvd`) may already have given NVD's dates; the newer record keeps them.
        already_newer = (page.dates_source == 'NVD' and page.modified_at is not None
                         and (row.last_modified_at is None or row.last_modified_at <= page.modified_at))
        if (kind != 'scanner' and (row.published_at or row.last_modified_at) and not already_newer
                and page.dates_source not in {'Trivy', 'Dependency-Check'}):
            page.published_at, page.modified_at, page.dates_source = row.published_at, row.last_modified_at, 'NVD'
        known = {r.url for r in page.references}
        label = 'Dependency-Check' if kind == 'scanner' else 'NVD'
        for repos, type_ in ((row.patch_repos, 'Patch'), (row.ref_repos, 'Repository')):
            for item in repos or []:
                url = item.get('url') if isinstance(item, dict) else None
                if isinstance(url, str) and extract_urls(url) == [url] and url not in known:
                    known.add(url)
                    page.references.append(Reference(url=url, display=_display_url(url), source=label, type=type_))
        return
    rows = (session.query(NativeNvdProductCve).filter(NativeNvdProductCve.cve == page.cve)
            .order_by(NativeNvdProductCve.product).limit(MAX_NVD_PRODUCTS + 1).all())
    if not rows:
        return
    first = rows[0]
    page.nvd = NvdSummary(kind='product-map', status=first.vuln_status or '', checked_at=first.as_of,
                          products=[AffectedProduct(product=r.product) for r in rows[:MAX_NVD_PRODUCTS]],
                          products_more=max(0, int(first.app_product_count or 0) - MAX_NVD_PRODUCTS))
    if first.last_modified_at and not (page.published_at or page.modified_at):
        page.modified_at, page.dates_source = first.last_modified_at, 'NVD'


def _guarded(session, what, fn, *args):
    """Run one loader in a savepoint; a failure leaves its section empty, never the page broken."""
    try:
        with session.begin_nested():
            return fn(session, *args), True
    except Exception:
        logger.warning("cve_page: %s failed", what, exc_info=True)
        return None, False


def build_cve_page(session, cve, *, product_ids):
    """The view model for `/cve/<cve>`. `cve` must already be normalized."""
    page = CvePage(cve=cve)
    for what, fn, args in (('content', _load_content, (page, product_ids)),
                           ('advisories', _load_advisories, (page,)),
                           ('source records', _load_record, (page,)),
                           ('nvd', _load_nvd, (page,))):
        if not _guarded(session, what, fn, *args)[1]:
            page.load_failed = True
    _guarded(session, 'identity', _load_identity, page, product_ids)
    if not _guarded(session, 'intel', _load_intel, page)[1]:
        page.load_failed = True
    _guarded(session, 'feed times', _load_feed_times, page)
    env, ok = _guarded(session, 'environment', load_environment, cve, product_ids)
    page.environment = env if ok else Environment(scoped=product_ids is not None, failed=True)
    if len(page.references) > MAX_REFERENCES:
        page.references_hidden = len(page.references) - MAX_REFERENCES
        page.references = page.references[:MAX_REFERENCES]
    page.upstream = upstream_links(cve, page.aliases)
    try:
        from services import cwe_catalog
        version, date_ = cwe_catalog.version()
        page.cwe_catalog_version = f"MITRE CWE {version}" + (f" ({date_})" if date_ else '')
        page.cwe_attribution = cwe_catalog.attribution()
    except Exception:
        logger.warning("cve_page: CWE catalogue unreadable", exc_info=True)
    return page


# -- ADV-12: the in-app page of a GitHub advisory (`/cve/GHSA-…`); CVP-12: and of OSV's own ids (`/cve/MAL-…`) -----

_GITHUB_ADVISORY_URL = 'https://github.com/advisories/'
_OSV_RECORD_URL = 'https://osv.dev/vulnerability/'


@dataclass
class AdvisoryPage:
    """An advisory as this install holds it: a GHSA or one of OSV's own ids. One with exactly one CVE never gets here:
    it redirects to that CVE's page."""
    advisory_id: str
    known: bool = False                               # the advisory table holds it
    title: str = ''
    cves: list = field(default_factory=list)          # valid CVE ids the advisory names (0, or several): its aliases
    packages: list = field(default_factory=list)      # [AffectedPackage]
    packages_source: str = ''
    synced_at: object = None                          # newest row's updated_at
    upstream_url: str = ''                            # the source record, drawn as an external link, never fetched
    upstream_is_github: bool = False
    details: str = ''                                 # OSV `details` (Markdown): the source record of a CVE-named advisory,
                                                      # `n_advisory_detail` (CVP-12-F1) for one that names no CVE
    aliases: list = field(default_factory=list)       # [AdvisoryAlias] the record's other ids, minus the CVEs in `cves`
    published_at: object = None
    modified_at: object = None
    references: list = field(default_factory=list)    # [Reference], http(s) only
    environment: Environment = field(default_factory=Environment)
    load_failed: bool = False                         # a read failed: what it read cannot be called "nothing"

    @property
    def malicious(self):
        """An OSV malicious-package record (`MAL-`): the package is hostile, not merely vulnerable."""
        from services.advisory_identity import is_malicious_package_id
        return is_malicious_package_id(self.advisory_id)

    @property
    def id_label(self):
        """The id's prefix (`GHSA`, `MAL`, `PYSEC`, ...), the label of its copy button."""
        return self.advisory_id.split('-', 1)[0]

    @property
    def unknown(self):
        """True when this install holds nothing about the id: not in the advisory table and on no finding the viewer
        can see, open or closed (CVP-13). The route answers 404 with the empty state. A failed read is not "nothing"."""
        return (not self.known and not self.environment.open_findings and not self.environment.closed_findings
                and not self.load_failed and not self.environment.failed)


def _load_advisory(session, page):
    from models.native import NativeAdvisoryIntel
    rows = (session.query(NativeAdvisoryIntel)
            .filter(NativeAdvisoryIntel.advisory_id == page.advisory_id)
            .order_by(NativeAdvisoryIntel.ecosystem, NativeAdvisoryIntel.package_name,
                      NativeAdvisoryIntel.first_patched_version, NativeAdvisoryIntel.vulnerable_version_range)
            .all())
    page.known = bool(rows)
    seen = set()
    for row in rows:
        cve = normalize_cve_id(row.cve)
        if cve and cve not in page.cves:
            page.cves.append(cve)
        # One row per (CVE, package, range): the same package line repeats under each CVE of the advisory.
        key = (row.ecosystem, row.package_name, row.vulnerable_version_range, row.first_patched_version)
        if key not in seen:
            seen.add(key)
            page.packages.append(AffectedPackage(
                ecosystem=row.ecosystem or '', package=row.package_name or '',
                affected=row.vulnerable_version_range or '', fixed=row.first_patched_version or '',
                advisory_id=row.advisory_id or '', source=row.source or 'osv'))
        if not page.title and row.summary and row.summary.strip():
            page.title = row.summary.strip()
        if row.updated_at and (page.synced_at is None or row.updated_at > page.synced_at):
            page.synced_at = row.updated_at
        # The one reference the table keeps (OSV's advisory/web/report link, or GitHub's own page), http(s) only.
        url = row.advisory_url
        if (url and extract_urls(url) == [url] and url != page.upstream_url
                and url not in {r.url for r in page.references}):
            page.references.append(Reference(url=url, display=_display_url(url),
                                             source=PACKAGE_SOURCE_LABELS.get(row.source, 'OSV')))
    page.cves.sort()
    page.packages_source = ', '.join(label for key, label in PACKAGE_SOURCE_LABELS.items()
                                     if any(p.source == key for p in page.packages))


def _load_advisory_detail(session, page):
    """CVP-12-F1: the advisory's aliases, and its details text where no source record can hold it (one SELECT by primary
    key, for every id: the advisory ingest writes the row, nothing is fetched). An advisory the ingest has not
    re-read since the table was added has no row, and the page shows what it showed before."""
    from models.native import NativeAdvisoryDetail
    row = session.query(NativeAdvisoryDetail).filter(NativeAdvisoryDetail.advisory_id == page.advisory_id).first()
    if row is None:
        return
    page.details = (row.details or '').strip()
    seen = set(page.cves) | {page.advisory_id}
    for alias in row.aliases if isinstance(row.aliases, list) else []:
        if not isinstance(alias, str) or not alias.strip() or alias.strip() in seen:
            continue
        alias = alias.strip()
        seen.add(alias)
        page.aliases.append(AdvisoryAlias(alias=alias, page_id=normalize_page_id(alias) or ''))


def _load_advisory_record(session, page):
    """The advisory's own text, dates and links, where a source record stores them (one SELECT, only for an
    advisory that names a CVE: the record is keyed by CVE, source `advisory:<id>`). An advisory with no CVE has none
    and shows what the advisory table and `n_advisory_detail` hold."""
    if not page.cves:
        return
    from models.native import NativeCveSourceRecord
    row = (session.query(NativeCveSourceRecord)
           .filter(NativeCveSourceRecord.cve.in_(page.cves), NativeCveSourceRecord.source == f'advisory:{page.advisory_id}')
           .order_by(NativeCveSourceRecord.cve).first())
    if row is None:
        return
    page.details = (row.description or '').strip() or page.details
    page.title = page.title or (row.title or '').strip()
    page.published_at, page.modified_at = row.published_at, row.modified_at
    known = {r.url for r in page.references}
    for item in row.reference_links or []:
        url = item.get('url') if isinstance(item, dict) else None
        if isinstance(url, str) and extract_urls(url) == [url] and url not in known:
            known.add(url)
            page.references.append(Reference(url=url, display=_display_url(url), source='OSV',
                                             type=str(item.get('type') or '').replace('_', ' ').title()))


def build_advisory_page(session, advisory_id, *, product_ids):
    """The view model for `/cve/<advisory id>`. `advisory_id` must already be normalized. No outbound call.

    The "In our environment" box counts the open and closed (CVP-13) findings that carry this advisory id, viewer-scoped
    by the same `load_environment` as the CVE page (FDI-11); the advisory rows come from feeds and are not scoped. A
    malicious-package record (`MAL-`) is counted the same way: its findings carry the id as `advisory_id`.
    """
    from models.native import NativeFinding
    github = advisory_id.startswith('GHSA-')
    page = AdvisoryPage(advisory_id=advisory_id, upstream_is_github=github,
                        upstream_url=f"{_GITHUB_ADVISORY_URL if github else _OSV_RECORD_URL}{advisory_id}")
    if not _guarded(session, 'advisory', _load_advisory, page)[1]:
        page.load_failed = True
    _guarded(session, 'advisory detail', _load_advisory_detail, page)
    _guarded(session, 'advisory record', _load_advisory_record, page)
    match = NativeFinding.advisory_id == advisory_id
    env, ok = _guarded(session, 'environment', lambda s: load_environment(s, None, product_ids, match=match))
    page.environment = env if ok else Environment(scoped=product_ids is not None, failed=True)
    return page
