"""
services/advisory_verdict_service.py — Deterministic (non-LLM) package identity verdict adjudication.

Derives package match/mismatch/undecided status for findings with CVE and component metadata
using local advisory data in n_advisory_intel. Zero external network calls.
Preserves human action columns upon recompute and does not alter finding state.
"""

import logging
import re
import threading
from datetime import datetime, timezone, date
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from services.advisory_intel_sources import feed_rows

logger = logging.getLogger(__name__)

ADVISORY_VERDICT_JOB_NAME = 'advisory_verdict_sweep'

#: `named_package_status['state']` for a mismatch (ADV-09): where the CVE this
#: finding carries lives in the same test, on the package the advisory names.
NAMED_PACKAGE_RELOCATED = 'relocated'                  # an open finding there carries the CVE
NAMED_PACKAGE_DECIDED_ELSEWHERE = 'decided_elsewhere'  # a finding there carries it, but is closed/accepted
NAMED_PACKAGE_AFFECTED_UNTRACKED = 'affected_untracked'  # the package is there at an affected version, no finding
NAMED_PACKAGE_UNKNOWN = 'unknown'                      # the package is there; not shown to be patched
NAMED_PACKAGE_PATCHED = 'patched'                      # the package is there, every version is fixed
NAMED_PACKAGE_ABSENT = 'absent'                        # the package is not in this test

#: States in which this finding is the CVE's only record in the test: agreeing
#: with the mismatch must not close it, or the risk is on no finding at all.
FP_BLOCKING_STATES = frozenset({NAMED_PACKAGE_AFFECTED_UNTRACKED, NAMED_PACKAGE_UNKNOWN})

#: How the merged ADV-09 states of several ecosystems rank (ADV-19): the first one any ecosystem reached wins. Same
#: order as `_named_package_status` decides for one ecosystem; `absent` only when no named package is in the test.
_STATE_PRECEDENCE = (NAMED_PACKAGE_RELOCATED, NAMED_PACKAGE_DECIDED_ELSEWHERE, NAMED_PACKAGE_AFFECTED_UNTRACKED,
                     NAMED_PACKAGE_UNKNOWN, NAMED_PACKAGE_PATCHED, NAMED_PACKAGE_ABSENT)

#: ADV-19 K2 (user, 2026-10-05: "show it; a person closes"). A CVE whose local advisories name packages of other
#: ecosystems only (CVE-2023-44487: Go, Maven and Swift rows; the finding is a PyPI package) keeps the verdict
#: `no_local_advisory`, so the content check (`CHECKED_VERDICTS`), the AI FP gate (`verdict_now != 'mismatch'`), the
#: CPE check's scope and every workbench filter see exactly what they saw before. The row's `named_package_status`
#: carries the candidate instead: `reason='cross_ecosystem'`, the ecosystems named, and the ADV-09 state computed per
#: named ecosystem with the same rules. A person agrees or disagrees on the finding page; nothing closes by itself.
CROSS_ECOSYSTEM = 'cross_ecosystem'
#: A person's answer to a cross-ecosystem candidate, in `human_action`. Kept apart from the mismatch answers
#: (`dismiss_fp`, `agree_kept_open`, `disagree`) so ADV-06's mismatch precision and this class's are measured apart.
CROSS_ECOSYSTEM_AGREE_FP = 'cross_ecosystem_agree_fp'
CROSS_ECOSYSTEM_AGREE_KEEP_OPEN = 'cross_ecosystem_agree_keep_open'
CROSS_ECOSYSTEM_DISAGREE = 'cross_ecosystem_disagree'
#: The form's `action` values and the answer each records.
CROSS_ECOSYSTEM_ANSWERS = {'agree': CROSS_ECOSYSTEM_AGREE_FP, 'agree_keep_open': CROSS_ECOSYSTEM_AGREE_KEEP_OPEN,
                           'disagree': CROSS_ECOSYSTEM_DISAGREE}
#: The workbench's `advisory_verdict=` value that lists the candidates (`FindingsService._build_findings_query`).
CROSS_ECOSYSTEM_CANDIDATE_FILTER = 'cross_ecosystem_candidate'

_MAX_STATUS_PACKAGES = 20
_RANGE_PART_RE = re.compile(r'^\s*(<=|>=|==|<|>|=)\s*(\S+)\s*$')

#: Where a verdict's identity came from (ADV-17). 'cve': the scanner gave a CVE. 'advisory_id': it gave only a GitHub
#: advisory id (`NativeFinding.advisory_id`, ADV-12); the advisory table is then read by the one CVE that advisory
#: resolves to (`resolved_cve`), else by the GHSA itself. The finding's own `cve` is never written; such a verdict
#: keeps the scanner's (blank) `cve` and lists the advisories it was judged against in `advisory_ids`.
IDENTITY_CVE = 'cve'
IDENTITY_ADVISORY_ID = 'advisory_id'


def verdict_lookup_key(finding):
    """(key, kind) the verdict judges `finding` by, or (None, None).

    The key is `advisory_identity.finding_advisory_lookup_key`, the same rule the AI advisory evidence uses, so the
    two never read the table by different ids: the scanner's CVE when not blank (exactly as before ADV-17, so a finding
    with a CVE is judged as it always was), else the advisory's resolved CVE, else the GHSA id. The kind says whether
    the scanner gave the CVE; automation reads it (`advisory_content_service.AUTO_DISMISS_IDENTITY_KINDS`).
    """
    from services.advisory_identity import finding_advisory_lookup_key
    key = finding_advisory_lookup_key(finding)
    if not key:
        return None, None
    scanner_cve = (finding.cve or '').strip() if isinstance(finding.cve, str) else ''
    return key, IDENTITY_CVE if scanner_cve else IDENTITY_ADVISORY_ID


def verdict_identity_kind(verdict):
    """What a stored or computed verdict was judged by: 'cve' when it carries the scanner's CVE, else 'advisory_id'.

    Before ADV-17 a verdict without a CVE was always `insufficient_identity`, so a judged verdict with a blank `cve`
    can only have come from the advisory id. Callers that widen automation read this, never the finding's columns.
    """
    cve = verdict.get('cve') if isinstance(verdict, dict) else getattr(verdict, 'cve', None)
    return IDENTITY_CVE if (cve or '').strip() else IDENTITY_ADVISORY_ID


def finding_identity_keys(finding_or_sibling, kind):
    """Upper-case identity keys under which `finding_or_sibling` reports its vulnerability, for `kind`.

    'cve': only the scanner's CVE (unchanged ADV-09 rule). 'advisory_id': the GHSA id, plus the CVE the advisory
    resolves to (ADV-12 `resolved_cve`), so a sibling reporting the same vulnerability under its CVE counts.
    Works on a NativeFinding and on the dicts `_test_siblings` builds.
    """
    def get(name):
        if isinstance(finding_or_sibling, dict):
            return finding_or_sibling.get(name)
        return getattr(finding_or_sibling, name, None)
    cve = (get('cve') or '').strip().upper()
    if kind == IDENTITY_CVE:
        return {cve} - {''}
    keys = {(get('advisory_id') or '').strip().upper(), cve}
    if not cve:
        keys.add((get('resolved_cve') or '').strip().upper())
    return keys - {''}


def _claim_advisory_verdict_daily_slot(session, today, job_name=ADVISORY_VERDICT_JOB_NAME):
    """Atomically claims the right to run today's advisory verdict recompute."""
    from models import db, ScheduledJobClaim

    result = session.execute(
        db.update(ScheduledJobClaim)
        .where(
            ScheduledJobClaim.job_name == job_name,
            db.or_(ScheduledJobClaim.last_run_date == None, ScheduledJobClaim.last_run_date != today),
        )
        .values(last_run_date=today)
    )
    if result.rowcount > 0:
        session.commit()
        return True
    session.rollback()

    if ScheduledJobClaim.query.filter_by(job_name=job_name).first():
        return False

    try:
        session.add(ScheduledJobClaim(job_name=job_name, last_run_date=today))
        session.commit()
        return True
    except IntegrityError:
        session.rollback()
        return False


def evaluate_single_finding(finding, session, local_advisories_cache=None, sibling_cache=None):
    """Deterministically evaluate package identity verdict for a finding using local advisory data.

    Returns a dict with:
        finding_id: int
        ecosystem: str | None
        package_name: str | None
        cve: str | None
        verdict: 'match' | 'mismatch' | 'undecided' | 'no_local_advisory' | 'no_advisory_source' | 'insufficient_identity'
        advisory_ids: list of str
        advisory_packages: list of dict
        relocated_to_finding_ids: list of int (same test, advisory's package, same CVE, open)
        named_package_status: dict | None (a mismatch, see `_named_package_status`; or ADV-19's cross-ecosystem
            candidate on a `no_local_advisory` verdict, see `_cross_ecosystem_status`; else None)
        advisory_data_as_of: datetime | None

    ``sibling_cache`` (a dict) lets a batch share one read of each test's findings.

    ADV-17: a finding whose scanner gave no CVE but a GitHub advisory id is judged by the same judge, read by the key
    the AI evidence uses (`verdict_lookup_key`: the advisory's resolved CVE, else the GHSA). `cve` in the result stays
    the scanner's value (blank).

    ADV-23: an OS package (`os-package`) with a CVE or advisory id is `no_advisory_source`: no distribution's
    advisories are loaded, so there is nothing to compare it with, which is not the same as an identity we could not
    read. Never `mismatch`, never content-checked (`CHECKED_VERDICTS`), never closed automatically.
    """
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    from services.os_identity import is_os_package_finding
    from services.advisory_ecosystems import canonical_ecosystem
    from services import advisory_evidence_service as aes
    from models.native import NativeAdvisoryIntel
    from models import db

    cve = (finding.cve or '').strip().upper() if finding.cve else None
    key, kind = verdict_lookup_key(finding)
    eco, pkg, version_override = resolve_ecosystem_and_package(finding)

    if key and is_os_package_finding(finding):
        # The distribution may be unknown (eco None); the class is the same: no advisory source for OS packages.
        # Option B (downloading Debian/Alpine advisories) would replace this with a judge that never says mismatch
        # (binary vs source package names); it is not approved (ADV-23, 2026-10-04).
        return _verdict_without_advisories(finding, eco, (finding.component_name or '').strip() or None, cve,
                                           NO_ADVISORY_SOURCE)

    if not key or not eco or not pkg:
        return {
            'finding_id': finding.id,
            'ecosystem': eco,
            'package_name': pkg,
            'cve': cve,
            'verdict': 'insufficient_identity',
            'advisory_ids': [],
            'advisory_packages': [],
            'relocated_to_finding_ids': [],
            'named_package_status': None,
            'advisory_data_as_of': None,
        }

    cache_key = key.upper()
    if local_advisories_cache is not None and cache_key in local_advisories_cache:
        advisories = local_advisories_cache[cache_key]
    else:
        # INV-03: feed rows only; an internal advisory never decides a verdict (`advisory_intel_sources`).
        advisories = session.query(NativeAdvisoryIntel).filter(
            db.or_(NativeAdvisoryIntel.cve == key, NativeAdvisoryIntel.advisory_id == key), feed_rows()
        ).all()

    if not advisories:
        return {
            'finding_id': finding.id,
            'ecosystem': eco,
            'package_name': pkg,
            'cve': cve,
            'verdict': 'no_local_advisory',
            'advisory_ids': [],
            'advisory_packages': [],
            'relocated_to_finding_ids': [],
            'named_package_status': None,
            'advisory_data_as_of': None,
        }

    canonical_eco = canonical_ecosystem(eco)
    comparable = []
    advisory_packages = []
    advisory_ids_set = set()
    max_updated_at = None

    for a in advisories:
        if a.advisory_id:
            advisory_ids_set.add(a.advisory_id)
        if a.updated_at:
            if max_updated_at is None or a.updated_at > max_updated_at:
                max_updated_at = a.updated_at
        a_eco = canonical_ecosystem(a.ecosystem)
        advisory_packages.append({
            'ecosystem': a.ecosystem,
            'canonical_ecosystem': a_eco,
            'name': a.package_name,
            'vulnerable_version_range': a.vulnerable_version_range,
            'first_patched_version': a.first_patched_version,
        })
        if a_eco == canonical_eco:
            comparable.append({
                'ecosystem': a.ecosystem,
                'name': a.package_name,
                'vulnerable_version_range': a.vulnerable_version_range,
                'first_patched_version': a.first_patched_version,
            })

    if not comparable:
        # ADV-19: every advisory of this CVE names a package of another ecosystem. The verdict stays
        # `no_local_advisory`; the candidate and its ADV-09 status go into `named_package_status`.
        relocated_ids, named_status = _cross_ecosystem_status(session, finding, key, advisory_packages,
                                                              sibling_cache, kind=kind)
        return {
            'finding_id': finding.id,
            'ecosystem': eco,
            'package_name': pkg,
            'cve': cve,
            'verdict': 'no_local_advisory',
            'advisory_ids': sorted(list(advisory_ids_set)),
            'advisory_packages': advisory_packages,
            'relocated_to_finding_ids': relocated_ids,
            'named_package_status': named_status,
            'advisory_data_as_of': max_updated_at,
        }

    match_res = aes._evaluate_package_match(canonical_eco, pkg, comparable)
    verdict = _name_verdict(match_res)

    # FEED-ENRICH-01 part 5: the enrichment may name more packages the advisory means (`cpe_package`, `alias`). Read
    # only towards keeping the finding: the answer with them replaces this one only when it is more cautious
    # (`_more_cautious_verdict`: `mismatch` -> `undecided` or `match`, `undecided` -> `match`).
    enrichment_cache = sibling_cache if sibling_cache is not None else {}
    enrichment_keys = [key, cve] + sorted(advisory_ids_set)
    enrichment, enrichment_via = None, None
    if verdict in ('mismatch', 'undecided'):
        version = (version_override or finding.component_version or '').strip()
        verdict, enrichment, enrichment_via = _enrichment_verdict(session, verdict, canonical_eco, pkg, version,
                                                                  comparable, enrichment_keys, enrichment_cache)

    relocated_ids = []
    named_status = None
    if verdict == 'mismatch' and finding.test_id:
        # FEED-ENRICH-01 part 5: a derived fix version may widen a `<= last affected` range. It is read beside the
        # record's own range only, so the ADV-09 state can only become more cautious (`_named_package_status_over`).
        _attach_derived_ranges(session, canonical_eco, comparable, enrichment_keys, enrichment_cache)
        # FEED-ENRICH-01 part 5 (`depends_on` / `starter_of`): the packages that bring an advisory package in. A test
        # holding one holds that package too, at a version nobody reported (`_named_package_status_over`).
        _attach_dependants(session, canonical_eco, comparable, enrichment_keys, enrichment_cache)
        relocated_ids, named_status = _named_package_status(
            session, finding, key, canonical_eco, comparable, sibling_cache, kind=kind)

    result = {
        'finding_id': finding.id,
        'ecosystem': eco,
        'package_name': pkg,
        'cve': cve,
        'verdict': verdict,
        'advisory_ids': sorted(list(advisory_ids_set)),
        'advisory_packages': advisory_packages,
        'relocated_to_finding_ids': sorted(relocated_ids),
        'named_package_status': named_status,
        'advisory_data_as_of': max_updated_at,
    }
    if enrichment is not None:
        # The sweep counts it (`enrichment_promoted`) and stores it for display (`stored_named_package_status`).
        result['enrichment'] = enrichment
        result['enrichment_via'] = enrichment_via
    return result


def stored_named_package_status(res):
    """What the verdict row keeps in `named_package_status` for an evaluation result `res`: the ADV-09 status of a
    mismatch, the cross-ecosystem candidate of a `no_local_advisory`, and, on a verdict the advisory enrichment kept off
    `mismatch`, `{'enrichment': {'from', 'names', 'via'}}` -- which names the enrichment added and through which kind of
    row (`cpe_package`, `alias`), so the finding page and the Advisory tab can say it. Every reader of the column asks
    for a `state` or `reason` of its own and only on a mismatch or `no_local_advisory`, so this key is read by none.
    No migration: the column is JSON."""
    if res.get('named_package_status') is None and res.get('enrichment'):
        return {'enrichment': dict(res['enrichment'], via=res.get('enrichment_via') or [])}
    return res.get('named_package_status')


def enrichment_note(verdict):
    """{'from', 'names', 'via'} for a verdict (a stored row or an `evaluate_single_finding` result) the advisory
    enrichment kept off `mismatch`, else None. Display only."""
    if isinstance(verdict, dict):
        note = verdict.get('enrichment')
        if note:
            return dict(note, via=verdict.get('enrichment_via') or [])
        status = verdict.get('named_package_status')
    else:
        status = getattr(verdict, 'named_package_status', None)
    note = status.get('enrichment') if isinstance(status, dict) else None
    return dict(note, via=note.get('via') or []) if isinstance(note, dict) and note.get('names') else None


def _name_verdict(match_res):
    if match_res['package_match'] or match_res['umbrella_match']:
        return 'match'
    if match_res['machine_verified_package_mismatch']:
        return 'mismatch'
    return 'undecided'


#: FEED-ENRICH-01 part 5: how cautious a name verdict is. `match` keeps a finding out of every name-based closure
#: (ADV-13 checks only `CHECKED_VERDICTS`, the AI FP gate only `mismatch`); `undecided` keeps it out of the AI FP gate.
_VERDICT_CAUTION = {'mismatch': 0, 'undecided': 1, 'match': 2}


def _more_cautious_verdict(before, after):
    """`after` when it is more cautious than `before` (`_VERDICT_CAUTION`), else `before`: the enrichment never moves a
    verdict towards `mismatch`."""
    if before in _VERDICT_CAUTION and after in _VERDICT_CAUTION and _VERDICT_CAUTION[after] > _VERDICT_CAUTION[before]:
        return after
    return before


def _enrichment_verdict(session, verdict, ecosystem, package, version, comparable, keys, cache):
    """(verdict, note): the name verdict judged again with the enrichment's names for the advisory added to
    `comparable` (`advisory_enrichment_service.identity_names`), kept only when more cautious. `note` is None when
    the enrichment changed nothing; `via` says which kind of row named each added name (display only). `comparable` itself is not changed. A `cpe_package` bridge counts only when the
    finding's `version` is inside its range or cannot be compared with it."""
    from services import advisory_evidence_service as aes
    from services.advisory_enrichment_service import identity_names
    via = []
    names = identity_names(session, keys=keys, ecosystem=ecosystem,
                           advisory_names=[item.get('name') for item in comparable], version=version, cache=cache,
                           via=via)
    if not names:
        return verdict, None, None
    widened = list(comparable) + [{'ecosystem': ecosystem, 'name': name, 'vulnerable_version_range': None,
                                   'first_patched_version': None} for name in names]
    after = _more_cautious_verdict(verdict, _name_verdict(aes._evaluate_package_match(ecosystem, package, widened)))
    if after == verdict:
        return verdict, None, None
    return after, {'from': verdict, 'names': names}, via


def _attach_derived_ranges(session, ecosystem, comparable, keys, cache):
    """Give each `comparable` row whose `<= X` range a derived fix version widens a `derived_ranges` list
    (`advisory_enrichment_service.widened_ranges`). `_named_package_status_over` reads it only beside the row's own
    range; the stored `advisory_packages` never carry it."""
    from services.advisory_enrichment_service import widened_ranges
    packages = {}
    for item in comparable:
        if item.get('name'):
            packages.setdefault(item['name'], []).append((item.get('vulnerable_version_range'),
                                                          item.get('first_patched_version')))
    extra = widened_ranges(session, keys=keys, ecosystem=ecosystem, packages=packages, cache=cache)
    for item in comparable:
        widened = extra.get(item.get('name'), {}).get(item.get('vulnerable_version_range'))
        if widened and not item.get('first_patched_version'):
            item['derived_ranges'] = [widened]


def _attach_dependants(session, ecosystem, comparable, keys, cache):
    """Give each `comparable` row a `brought_in_by` list: the starters and bundles an enrichment row says bring its
    package in (`advisory_enrichment_service.brought_in_by`). `_named_package_status_over` reads it only to list an
    advisory package no finding of the test names, at an unknown version; the stored `advisory_packages` never carry
    it."""
    from services.advisory_enrichment_service import brought_in_by
    names = [item.get('name') for item in comparable if item.get('name')]
    found = brought_in_by(session, keys=keys, ecosystem=ecosystem, packages=names, cache=cache)
    for item in comparable:
        entries = found.get(item.get('name'))
        if entries:
            item['brought_in_by'] = entries


#: ADV-23: the verdict of an OS package. Kept apart from `insufficient_identity`, which now means only "no name or no
#: CVE/advisory id to judge by".
NO_ADVISORY_SOURCE = 'no_advisory_source'


def _verdict_without_advisories(finding, eco, pkg, cve, verdict):
    return {
        'finding_id': finding.id,
        'ecosystem': eco,
        'package_name': pkg,
        'cve': cve,
        'verdict': verdict,
        'advisory_ids': [],
        'advisory_packages': [],
        'relocated_to_finding_ids': [],
        'named_package_status': None,
        'advisory_data_as_of': None,
    }


def same_advisory_predicate(finding):
    """SQL predicate "this finding reports the same vulnerability as `finding`", for a finding judged by its advisory
    id (ADV-17): the same GHSA, or the one CVE it resolves to (`finding_identity_keys`). None for a finding judged by
    its CVE, whose callers keep their own CVE comparison."""
    from sqlalchemy import func
    from models import db
    from models.native import NativeFinding
    from services.advisory_identity import _scanner_cve_blank
    key, kind = verdict_lookup_key(finding)
    if kind != IDENTITY_ADVISORY_ID:
        return None
    keys = sorted(finding_identity_keys(finding, kind))
    return db.or_(func.upper(NativeFinding.advisory_id).in_(keys),
                  func.upper(func.trim(NativeFinding.cve)).in_(keys),
                  db.and_(_scanner_cve_blank(), func.upper(NativeFinding.resolved_cve).in_(keys)))


def sibling_carries_cve(sibling, cve):
    """Does a sibling (a `_test_siblings` row) carry `cve` for a finding judged by its CVE?

    ADV-27: the sibling's CVE is the scanner's `cve`, or, while that is blank, the CVE its advisory resolves to
    (`resolved_cve`, ADV-12): a Dependency-Check finding reported by its GHSA carries the CVE only there. Compared
    upper-case. Nothing else counts: not the advisory id, and not a `resolved_cve` beside a scanner CVE (the same
    rule as `finding_identity_keys`).
    """
    wanted = (cve or '').strip().upper()
    own = (sibling.get('cve') or '').strip().upper()
    return bool(wanted) and (own or (sibling.get('resolved_cve') or '').strip().upper()) == wanted


def _test_siblings(session, test_id, sibling_cache=None):
    """Every finding of one test with its resolved package identity and whether it is open.

    ADV-28: a Maven finding whose scanned file is another artifact than its scanner's name (`artifact_identity`) is
    listed twice: under the scanner's name and under the file's coordinate and version (`source: file_path`, same
    id). `_named_package_status` makes sure the second listing never releases a hold the first one made."""
    if sibling_cache is not None and test_id in sibling_cache:
        return sibling_cache[test_id]
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    from services.advisory_ecosystems import canonical_ecosystem
    from services.artifact_identity import SOURCE_FILE_PATH, differing_identity
    from services.findings_service import FindingsService
    from models.native import NativeFinding

    open_ids = {fid for (fid,) in session.query(NativeFinding.id).filter(
        NativeFinding.test_id == test_id, FindingsService._robust_active_filter())}
    siblings = []
    for sib in session.query(NativeFinding).filter(NativeFinding.test_id == test_id).all():
        eco, pkg, _ = resolve_ecosystem_and_package(sib)
        siblings.append({
            'id': sib.id,
            'ecosystem': canonical_ecosystem(eco) if eco else None,
            'package': pkg,
            'version': (sib.component_version or '').strip() or None,
            'cve': (sib.cve or '').strip().upper(),
            # ADV-17: what a sibling of a finding judged by its advisory id is matched on (`finding_identity_keys`).
            'advisory_id': sib.advisory_id,
            'resolved_cve': sib.resolved_cve,
            'open': sib.id in open_ids,
        })
        identity = differing_identity(sib)
        if identity is not None:
            siblings.append(dict(siblings[-1], ecosystem='maven', package=identity['package'],
                                 version=identity['version'] or None, source=SOURCE_FILE_PATH))
    if sibling_cache is not None:
        sibling_cache[test_id] = siblings
    return siblings


def _derived_siblings(session, test_id, sibling_cache=None):
    """ADV-14 phase 5: the derived findings of the test's environment (its `Derived findings` stream), as
    `_test_siblings` rows. Withdrawn ones are left out: they track nothing. Cached per environment."""
    # The relocation kind and SBOM-01's inventory kind (it tracks the CVE for the environment: a scanner finding of the
    # same CVE is "tracked"); the absent-package kind (ADV-28 class G) is deliberately excluded, it stands for a
    # package that is in no scan, so it must never make ADV-09 read a package as tracked or present.
    from services.advisory_ecosystems import canonical_ecosystem
    from services.derived_finding_service import DERIVED_KIND_ADVISORY, DERIVED_KIND_INVENTORY
    from services.findings_service import FindingsService
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    from models.native import NativeFinding, NativeTest

    env_key = ('derived_environment_of', test_id)
    if sibling_cache is not None and env_key in sibling_cache:
        environment_id = sibling_cache[env_key]
    else:
        environment_id = session.query(NativeTest.environment_id).filter(NativeTest.id == test_id).scalar()
        if sibling_cache is not None:
            sibling_cache[env_key] = environment_id
    rows_key = ('derived_siblings', environment_id)
    if sibling_cache is not None and rows_key in sibling_cache:
        return sibling_cache[rows_key]
    siblings = []
    if environment_id is not None:
        findings = (session.query(NativeFinding)
                    .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                    .filter(NativeTest.environment_id == environment_id,
                            NativeFinding.derived_kind.in_((DERIVED_KIND_ADVISORY, DERIVED_KIND_INVENTORY)))
                    .order_by(NativeFinding.id).all())
        open_ids = {fid for (fid,) in session.query(NativeFinding.id).filter(
            NativeFinding.id.in_([f.id for f in findings]), FindingsService._robust_active_filter())} \
            if findings else set()
        for sib in findings:
            eco, pkg, _ = resolve_ecosystem_and_package(sib)
            siblings.append({
                'id': sib.id,
                'ecosystem': canonical_ecosystem(eco) if eco else None,
                'package': pkg,
                'version': (sib.component_version or '').strip() or None,
                'cve': (sib.cve or '').strip().upper(),
                'advisory_id': sib.advisory_id,
                'resolved_cve': sib.resolved_cve,
                'open': sib.id in open_ids,
            })
    if sibling_cache is not None:
        sibling_cache[rows_key] = siblings
    return siblings


def _version_affected(version, first_patched, version_range):
    """Whether one installed version is inside one advisory row: True, False or None (cannot tell)."""
    from services.registry_clients import _compare_dotted
    if not version:
        return None
    try:
        if version_range:
            for part in version_range.split(','):
                match = _RANGE_PART_RE.match(part)
                if not match:
                    return None
                op, bound = match.groups()
                cmp = _compare_dotted(version, bound)
                if not {'<': cmp < 0, '<=': cmp <= 0, '>': cmp > 0, '>=': cmp >= 0,
                        '=': cmp == 0, '==': cmp == 0}[op]:
                    return False
            return True
        if first_patched:
            return _compare_dotted(version, first_patched) < 0
    except (TypeError, ValueError):
        return None
    return None


def _named_package_status(session, finding, cve, ecosystem, comparable, sibling_cache=None, kind=IDENTITY_CVE):
    """Where a mismatch's CVE lives in the same test (ADV-09).

    Returns ``(relocated_ids, status)``. Only a finding on a package the
    advisory names **and carrying the same CVE** (its `cve`, or its `resolved_cve` while `cve` is blank, ADV-27) is
    relocated risk; a finding on
    that package with another CVE says nothing about this one. When no such
    finding exists, the package's own versions in the test decide whether this
    finding is the CVE's only record (see ``FP_BLOCKING_STATES``).

    ADV-17: for a finding judged by its advisory id (`kind='advisory_id'`), `cve` is its lookup key (the resolved CVE
    or the GHSA), and "the same CVE" is the same advisory: a sibling reporting the GHSA, or the one CVE it resolves to
    (`finding_identity_keys`).
    """
    from services.artifact_identity import SOURCE_FILE_PATH
    siblings = _test_siblings(session, finding.test_id, sibling_cache)
    relocated, status = _named_package_status_over(session, finding, cve, ecosystem, comparable, siblings,
                                                   sibling_cache, kind)
    if status['state'] not in FP_BLOCKING_STATES and any(s.get('source') == SOURCE_FILE_PATH for s in siblings):
        # ADV-28: the scanned files' listings may only add a hold. Where the scanners' names alone hold the finding
        # as its CVE's only record, that answer stands.
        before = _named_package_status_over(session, finding, cve, ecosystem, comparable,
                                            [s for s in siblings if s.get('source') != SOURCE_FILE_PATH],
                                            sibling_cache, kind)
        if before[1]['state'] in FP_BLOCKING_STATES:
            return before
    return relocated, status


def _named_package_status_over(session, finding, cve, ecosystem, comparable, siblings, sibling_cache, kind):
    """`_named_package_status` over the given sibling rows."""
    from services import advisory_evidence_service as aes
    from services.advisory_enrichment_service import more_affected

    rows_by_name = {}
    for p in comparable:
        if p.get('name'):
            rows_by_name.setdefault(aes._normalise_package(ecosystem, p['name']), []).append(
                (p.get('first_patched_version'), p.get('vulnerable_version_range'), p.get('derived_ranges') or ()))

    own_keys = finding_identity_keys(finding, kind) if kind != IDENTITY_CVE else None
    same_open, same_closed, present = [], [], {}
    for sib in siblings:
        if sib['id'] == finding.id or sib['ecosystem'] != ecosystem or not sib['package']:
            continue
        name = aes._normalise_package(ecosystem, sib['package'])
        if name not in rows_by_name:
            continue
        if sibling_carries_cve(sib, cve) if own_keys is None else bool(finding_identity_keys(sib, kind) & own_keys):
            (same_open if sib['open'] else same_closed).append(sib['id'])
        present.setdefault((name, sib['package'], sib['version']), []).append(sib['id'])

    # ADV-14 phase 5: a derived finding the application opened in this environment's own stream counts like a
    # sibling that carries the CVE, but only for a package version this test holds (K3: it tracks that version, not
    # the package). Open: relocated; closed: decided elsewhere.
    held = {(name, version) for (name, _display, version) in present}
    for sib in _derived_siblings(session, finding.test_id, sibling_cache):
        if sib['ecosystem'] != ecosystem or not sib['package']:
            continue
        name = aes._normalise_package(ecosystem, sib['package'])
        if name not in rows_by_name or (name, sib['version']) not in held:
            continue
        if sibling_carries_cve(sib, cve) if own_keys is None else bool(finding_identity_keys(sib, kind) & own_keys):
            (same_open if sib['open'] else same_closed).append(sib['id'])

    packages = []
    for (name, display, version), ids in sorted(present.items(), key=lambda item: (item[0][0], item[0][2] or '')):
        rows = rows_by_name[name]
        # FEED-ENRICH-01 part 5: a derived range is read beside the row's own, never instead of it (`more_affected`).
        results = [more_affected(_version_affected(version, fixed, rng),
                                 *(_version_affected(version, None, derived) for derived in derived_ranges))
                   for fixed, rng, derived_ranges in rows]
        affected = True if True in results else (None if None in results else False)
        packages.append({
            'name': display,
            'version': version,
            'affected': affected,
            'fixed_in': sorted({fixed for fixed, _rng, _derived in rows if fixed}),
            'finding_ids': sorted(ids)[:5],
        })
    packages.extend(_brought_in_packages(ecosystem, comparable, siblings, present, rows_by_name))

    same_open, same_closed = sorted(set(same_open)), sorted(set(same_closed))
    if same_open:
        state = NAMED_PACKAGE_RELOCATED
    elif same_closed:
        state = NAMED_PACKAGE_DECIDED_ELSEWHERE
    elif not packages:
        state = NAMED_PACKAGE_ABSENT
    elif any(p['affected'] is True for p in packages):
        state = NAMED_PACKAGE_AFFECTED_UNTRACKED
    elif any(p['affected'] is None for p in packages):
        state = NAMED_PACKAGE_UNKNOWN
    else:
        state = NAMED_PACKAGE_PATCHED
    return sorted(same_open), {
        'state': state,
        'cve': cve,
        'packages': packages[:_MAX_STATUS_PACKAGES],
        'finding_ids': sorted(same_closed),
    }


def _brought_in_packages(ecosystem, comparable, siblings, present, rows_by_name):
    """FEED-ENRICH-01 part 5 (`depends_on` / `starter_of`): status package entries for the advisory packages no
    finding of the test names but that a package the test holds brings in (the `brought_in_by` lists
    `_attach_dependants` put on `comparable`). Each is listed at an unknown version (`affected` None) with
    `brought_in_by` = {'package', 'relation'} naming what brings it.

    Only adds a hold: an entry never carries a version, so it can only turn `absent` or `patched` into `unknown`
    (`FP_BLOCKING_STATES`); `relocated` and `decided_elsewhere` are decided before the packages are read, and an
    advisory package a finding names keeps its own entries. Without enrichment rows there is no list: nothing changes.
    """
    from services import advisory_evidence_service as aes
    wanted = {}
    for item in comparable:
        if item.get('name') and item.get('brought_in_by'):
            name = aes._normalise_package(ecosystem, item['name'])
            if name in rows_by_name:
                _display, entries = wanted.setdefault(name, (item['name'], []))
                for entry in item['brought_in_by']:
                    if entry not in entries:
                        entries.append(entry)
    if not wanted:
        return []
    held = {}
    for sib in siblings:
        if sib['ecosystem'] == ecosystem and sib['package']:
            held.setdefault(aes._normalise_package(ecosystem, sib['package']), set()).add(sib['id'])
    named = {name for (name, _display, _version) in present}
    extra = []
    for name, (display, entries) in sorted(wanted.items()):
        if name in named:
            continue
        ids, via = set(), None
        for entry in entries:
            for bringer in [entry['package']] + list(entry.get('via') or ()):
                found = held.get(aes._normalise_package(ecosystem, bringer))
                if found:
                    ids |= found
                    via = via or {'package': bringer, 'relation': entry['relation']}
        if ids:
            extra.append({
                'name': display,
                'version': None,
                'affected': None,
                'fixed_in': sorted({fixed for fixed, _rng, _derived in rows_by_name[name] if fixed}),
                'finding_ids': sorted(ids)[:5],
                'brought_in_by': via,
            })
    return extra


def _cross_ecosystem_status(session, finding, key, advisory_packages, sibling_cache=None, kind=IDENTITY_CVE):
    """The ADV-19 candidate of a finding none of whose CVE's advisories is of its own ecosystem.

    Returns ``(relocated_ids, status)``; the status is the ADV-09 shape plus ``reason='cross_ecosystem'`` and the
    named ``ecosystems``. The state is `_named_package_status` run once per named ecosystem (the same rule, the same
    sibling read: is the Go or Maven package the advisory names in this test, at an affected version, with or without
    a finding of this CVE?) and merged by `_STATE_PRECEDENCE`. Each package in ``packages`` names its ecosystem; the
    mismatch verdict's packages do not, so the stored rows of every other class stay byte for byte as they were.
    """
    groups = {}
    for p in advisory_packages:
        if p.get('canonical_ecosystem'):
            groups.setdefault(p['canonical_ecosystem'], []).append(p)
    relocated, decided, packages, states = [], [], [], []
    for ecosystem in sorted(groups):
        if finding.test_id:
            ids, status = _named_package_status(session, finding, key, ecosystem, groups[ecosystem], sibling_cache,
                                                kind=kind)
        else:
            ids, status = [], {'state': NAMED_PACKAGE_ABSENT, 'packages': [], 'finding_ids': []}
        relocated.extend(ids)
        decided.extend(status['finding_ids'])
        packages.extend(dict(p, ecosystem=ecosystem) for p in status['packages'])
        states.append(status['state'])
    state = next((s for s in _STATE_PRECEDENCE if s in states), NAMED_PACKAGE_ABSENT)
    return sorted(set(relocated)), {
        'reason': CROSS_ECOSYSTEM,
        'state': state,
        'cve': key,
        'packages': packages[:_MAX_STATUS_PACKAGES],
        'finding_ids': sorted(set(decided)),
        'ecosystems': sorted(groups),
    }


def cross_ecosystem_candidate(verdict):
    """The ADV-19 candidate carried by a verdict (a stored row or `evaluate_single_finding`'s dict), or None.

    Only a `no_local_advisory` verdict whose status says `reason='cross_ecosystem'`. The one rule behind the finding
    page, the list chip, the workbench filter's words and a person's answer; a mismatch's status never passes it.
    """
    if verdict is None:
        return None
    value = verdict.get('verdict') if isinstance(verdict, dict) else getattr(verdict, 'verdict', None)
    status = (verdict.get('named_package_status') if isinstance(verdict, dict)
              else getattr(verdict, 'named_package_status', None))
    if value != 'no_local_advisory' or not isinstance(status, dict) or status.get('reason') != CROSS_ECOSYSTEM:
        return None
    return status


def cross_ecosystem_candidate_for(session, finding, verdict_row):
    """``(status, relocated_ids)`` of a finding's stored verdict row, or ``(None, [])``.

    A `no_local_advisory` row that names advisory packages but has no status yet was stored before ADV-19 shipped
    (the sweep rewrites it nightly): it is judged live so the candidate shows, and can be answered, from the first
    day. Any other row is read as stored, with no query.
    """
    status = cross_ecosystem_candidate(verdict_row)
    if status is not None:
        return status, list(verdict_row.relocated_to_finding_ids or [])
    if (verdict_row is not None and finding is not None and verdict_row.verdict == 'no_local_advisory'
            and verdict_row.advisory_packages and verdict_row.named_package_status is None):
        live = evaluate_single_finding(finding, session)
        status = cross_ecosystem_candidate(live)
        if status is not None:
            return status, live['relocated_to_finding_ids']
    return None, []


def record_cross_ecosystem_answer(session, finding_id, action, *, actor_id, notes):
    """Record a person's answer to a cross-ecosystem candidate (`CROSS_ECOSYSTEM_ANSWERS`) on the finding's verdict
    row, once. Automation must never call this; the caller commits it with whatever state change it goes with.
    Returns whether an answer was written (False: no row, not a candidate, or already answered)."""
    from models.native import NativeFindingAdvisoryVerdict
    if action not in CROSS_ECOSYSTEM_ANSWERS:
        raise ValueError(action)
    row = session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding_id).first()
    if row is None or row.human_action:
        return False
    status, _ = cross_ecosystem_candidate_for(session, row.finding, row)
    if status is None:
        return False
    row.human_action = CROSS_ECOSYSTEM_ANSWERS[action]
    row.human_action_by_id = str(actor_id)
    row.human_action_at = datetime.now(timezone.utc)
    row.human_action_notes = notes
    return True


def record_cross_ecosystem_fp_agreement(session, finding_id, *, actor_id, notes):
    """A person marked a cross-ecosystem candidate false positive on another path (the status toggle, the FP form,
    an AI suggestion, a bulk action): record it as their agreement, so the class's precision counts it. The
    counterpart of `record_human_fp_agreement` (mismatch) and `cpe_check_service.record_human_label` (CPE check);
    the three classes are disjoint by verdict, so at most one of them writes."""
    return record_cross_ecosystem_answer(session, finding_id, 'agree', actor_id=actor_id, notes=notes)


def resolve_named_package_status(session, finding, verdict, stored_status):
    """The ADV-09 status of a finding's mismatch from its stored verdict row's values: the stored status, or a live
    one for a row the sweep has not reached. None when the row is not a mismatch.

    For a caller that already read the row's columns (the automatic FP gate, ADV-24); `named_package_status` is the
    same rule from the ORM row.
    """
    if verdict != 'mismatch':
        return None
    if stored_status is not None:
        return stored_status
    return evaluate_single_finding(finding, session)['named_package_status']


def named_package_status(session, finding):
    """The stored ADV-09 status of a finding's mismatch, or a live one for a row the sweep has not reached."""
    adv = getattr(finding, 'advisory_verdict', None)
    if adv is None:
        return None
    return resolve_named_package_status(session, finding, adv.verdict, adv.named_package_status)


def blocks_fp_agreement(status):
    """Is this finding its CVE's only record in the test (`FP_BLOCKING_STATES`), so that marking it false positive
    would leave the risk on no finding? The one rule behind every FP path: a person's "Agree" (`fp_agreement_blocker`)
    and the automatic AI FP gate (ADV-24)."""
    return bool(status) and status.get('state') in FP_BLOCKING_STATES


def fp_agreement_blocker(status):
    """Why agreeing with a mismatch must not mark the finding false positive, or None. Shown on the finding page, in
    the viewer's language (I18N-06); callers that only test it for truth are unaffected."""
    from flask_babel import gettext
    if not blocks_fp_agreement(status):
        return None
    cve = status.get('cve') or gettext('this CVE')
    shown = [p for p in status.get('packages') or [] if p.get('affected') is not False]
    where = ', '.join(f"{p['name']} {p['version'] or gettext('(version unknown)')}" for p in shown) \
        or gettext("The advisory's package")
    if status['state'] == NAMED_PACKAGE_AFFECTED_UNTRACKED:
        return gettext("%(where)s is in this test at a version affected by %(cve)s, but no open finding carries "
                       "%(cve)s on it. This finding is the CVE's only record here: marking it a false positive would "
                       "leave that risk on no finding. Agree and keep it open instead.", where=where, cve=cve)
    return gettext("%(where)s is in this test and the advisory does not show it as patched against %(cve)s. This "
                   "finding is the CVE's only record here: agree and keep it open, or check the version first.",
                   where=where, cve=cve)


def record_human_fp_agreement(session, finding_id, *, actor_id, notes):
    """Record that a person agreed with a mismatch by marking the finding FP.

    ADV-06 measures precision from ``human_action``, so a false positive a
    person sets from any single-finding path has to land there too, not only
    the ones set through the triage form or bulk. Only an undecided, persisted
    mismatch counts: a person marking a *match* FP says nothing about mismatch
    precision. Automation must never call this. The caller commits it together
    with the false positive.
    """
    from models.native import NativeFindingAdvisoryVerdict

    adv = session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding_id).first()
    if not adv or adv.verdict != 'mismatch' or adv.human_action:
        return False
    adv.human_action = 'dismiss_fp'
    adv.human_action_by_id = str(actor_id)
    adv.human_action_at = datetime.now(timezone.utc)
    adv.human_action_notes = notes
    return True


def recompute_advisory_verdicts(session=None, finding_ids=None, batch_size=500):
    """Batch recompute advisory verdicts for active findings.

    Upserts into n_finding_advisory_verdict preserving any human_action fields.
    Does NOT alter finding state or severity.

    ADV-17: the open findings with a blank `cve` and a GitHub advisory id are judged too, by that id.
    """
    from models import db
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict, NativeAdvisoryIntel
    from services.advisory_identity import _scanner_cve_blank
    from services.findings_service import FindingsService
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    session = session or db.session
    now = datetime.now(timezone.utc)

    if finding_ids is not None:
        target_ids = list(finding_ids)
    else:
        target_ids = [
            r[0] for r in session.query(NativeFinding.id).filter(
                FindingsService._robust_active_filter(),
                db.or_(
                    db.and_(NativeFinding.cve.isnot(None), NativeFinding.cve != ''),
                    db.and_(_scanner_cve_blank(), NativeFinding.advisory_id.isnot(None)),
                ),
                NativeFinding.component_name.isnot(None),
            ).order_by(NativeFinding.id).all()
        ]

    stats = {
        'total': len(target_ids),
        'processed': 0,
        'match': 0,
        'mismatch': 0,
        'undecided': 0,
        'no_local_advisory': 0,
        # ADV-23: OS packages; there is no advisory source for any distribution.
        'no_advisory_source': 0,
        'insufficient_identity': 0,
        # ADV-17: of the processed findings, how many were judged by their advisory id (any verdict).
        'by_advisory_id': 0,
        # ADV-19: of the `no_local_advisory` verdicts, how many are cross-ecosystem candidates.
        'cross_ecosystem_candidates': 0,
        # FEED-ENRICH-01 part 5: verdicts the enrichment's package names moved away from `mismatch` or `undecided`.
        'enrichment_promoted': 0,
    }

    if not target_ids:
        return stats

    for i in range(0, len(target_ids), batch_size):
        batch_ids = target_ids[i:i + batch_size]
        findings = session.query(NativeFinding).filter(NativeFinding.id.in_(batch_ids)).all()

        batch_cves = {
            (f.cve or '').strip().upper() for f in findings if f.cve
        }
        batch_cves.discard('')
        # ADV-17: the keys of the findings judged by their advisory id (a resolved CVE or a GHSA id, as stored).
        # Rows fetched for them only add to their own keys: a row matching an in-batch CVE is fetched either way.
        batch_extra = {key for key, kind in map(verdict_lookup_key, findings) if kind == IDENTITY_ADVISORY_ID}

        cache = {}
        sibling_cache = {}
        if batch_cves or batch_extra:
            rows = session.query(NativeAdvisoryIntel).filter(
                db.or_(
                    NativeAdvisoryIntel.cve.in_(batch_cves | batch_extra),
                    NativeAdvisoryIntel.advisory_id.in_(batch_cves | batch_extra),
                ),
                feed_rows(),   # INV-03: the cache feeds `evaluate_single_finding`; feed rows only
            ).all()
            for r in rows:
                if r.cve:
                    cache.setdefault(r.cve.strip().upper(), []).append(r)
                if r.advisory_id:
                    cache.setdefault(r.advisory_id.strip().upper(), []).append(r)

        for f in findings:
            res = evaluate_single_finding(f, session, local_advisories_cache=cache, sibling_cache=sibling_cache)
            verdict = res['verdict']
            stats[verdict] = stats.get(verdict, 0) + 1
            stats['processed'] += 1
            if verdict not in ('insufficient_identity', NO_ADVISORY_SOURCE) \
                    and verdict_identity_kind(res) == IDENTITY_ADVISORY_ID:
                stats['by_advisory_id'] += 1
            if cross_ecosystem_candidate(res) is not None:
                stats['cross_ecosystem_candidates'] += 1
            if res.get('enrichment'):
                stats['enrichment_promoted'] += 1

            stmt = pg_insert(NativeFindingAdvisoryVerdict).values(
                finding_id=res['finding_id'],
                ecosystem=res['ecosystem'],
                package_name=res['package_name'],
                cve=res['cve'],
                verdict=res['verdict'],
                advisory_ids=res['advisory_ids'],
                advisory_packages=res['advisory_packages'],
                relocated_to_finding_ids=res['relocated_to_finding_ids'],
                named_package_status=stored_named_package_status(res),
                advisory_data_as_of=res['advisory_data_as_of'],
                computed_at=now,
            )
            stmt = stmt.on_conflict_do_update(
                index_elements=['finding_id'],
                set_={
                    'ecosystem': stmt.excluded.ecosystem,
                    'package_name': stmt.excluded.package_name,
                    'cve': stmt.excluded.cve,
                    'verdict': stmt.excluded.verdict,
                    'advisory_ids': stmt.excluded.advisory_ids,
                    'advisory_packages': stmt.excluded.advisory_packages,
                    'relocated_to_finding_ids': stmt.excluded.relocated_to_finding_ids,
                    'named_package_status': stmt.excluded.named_package_status,
                    'advisory_data_as_of': stmt.excluded.advisory_data_as_of,
                    'computed_at': stmt.excluded.computed_at,
                }
            )
            session.execute(stmt)

        session.commit()

    return stats


def run_advisory_verdict_sweep(app=None):
    """Run daily full recompute of advisory verdicts inside job_run."""
    from models import db
    from services.job_health_service import job_run

    def _execute():
        today = date.today()
        if not _claim_advisory_verdict_daily_slot(db.session, today):
            logger.info("Advisory verdict sweep: another worker already claimed today's run, skipping.")
            return None

        with job_run('advisory_verdict_sweep') as outcome:
            logger.info("Starting daily advisory verdict sweep...")
            try:
                stats = recompute_advisory_verdicts(session=db.session)
                logger.info("Advisory verdict sweep completed: %s", stats)
                outcome.report(succeeded=stats.get('processed', 0))
                return stats
            except Exception as e:
                logger.error("Advisory verdict sweep failed: %s", e)
                db.session.rollback()
                outcome.report(failed=1)
                raise

    if app:
        with app.app_context():
            return _execute()
    else:
        return _execute()


def trigger_advisory_verdict_evaluation(app, finding_ids):
    """Asynchronously evaluate advisory verdicts for newly imported findings.

    ADV-14 phase 5: then, while ADV_DERIVED_FINDINGS_ENABLED is on, the derived findings these imported findings call
    for, before the content check, so ADV-13 sees them. The switch is read here, before the thread starts
    (`derived_finding_service.import_gate`); the creation reads it again under its own transaction.

    ADV-29: the last step of the thread is the cross-ecosystem advisory rule's pass for these findings.
    """
    if not finding_ids:
        return
    from services.derived_finding_service import import_gate
    derive = import_gate(app.config.get('SETTINGS_SERVICE'))

    def _worker():
        with app.app_context():
            from models import db
            try:
                recompute_advisory_verdicts(session=db.session, finding_ids=finding_ids)
            except Exception as e:
                logger.error("Post-import advisory verdict evaluation failed: %s", e)
                db.session.rollback()
                return
            if derive:
                try:
                    from services.derived_finding_service import create_derived_findings
                    create_derived_findings(db.session, settings=app.config.get('SETTINGS_SERVICE'),
                                            finding_ids=finding_ids)
                except Exception as e:
                    logger.error("Post-import derived findings failed: %s", e)
                    db.session.rollback()
            # ADV-13: the content check reads the verdict just written, so it runs after it, in this same thread.
            # Each step is behind its own switch (ADV_CONTENT_CHECK_ENABLED, ADV_CONTENT_AUTO_DISMISS_ENABLED).
            try:
                from services.advisory_content_service import content_pass_needed, run_content_check
                if content_pass_needed(db.session, finding_ids):
                    run_content_check(db.session, finding_ids)
            except Exception as e:
                logger.error("Post-import advisory content check failed: %s", e)
                db.session.rollback()
            # CPE-02 part 7: the CPE check reads the verdict too, so it comes last, behind CPE_CHECK_ENABLED, and
            # from local data only (`fetch=False`): an import never reads a registry for it; the nightly sweep does.
            try:
                from services.cpe_check_service import cpe_check_enabled, run_cpe_check
                settings = app.config.get('SETTINGS_SERVICE')
                if cpe_check_enabled(settings):
                    run_cpe_check(db.session, finding_ids, settings=settings, fetch=False)
            except Exception as e:
                logger.error("Post-import CPE check failed: %s", e)
                db.session.rollback()
            # ADV-29: the cross-ecosystem advisory rule reads the verdict row, the content result and the CPE result
            # these steps just wrote, so it comes last, in this same thread (the row must be written first). Its
            # gate (switch on, or something it closed is still closed) is read here; it never raises.
            from services.cross_ecosystem_fp_service import run_import_pass
            run_import_pass(app, finding_ids)

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
