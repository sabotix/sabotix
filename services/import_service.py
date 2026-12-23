import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, date, timedelta
from typing import List, Optional
from sqlalchemy.orm import Session
from services.settings_service import parse_bool

logger = logging.getLogger(__name__)

import hashlib
from models import (
    db, NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
    NativeScanTool, NativeTest, NativeTestImport, NativeFinding, NativeFindingObservation, NativeNote,
    NativeProjectNameHistory, NativeEngagementNameHistory, NativeEnvironmentNameHistory
)
from .parsers import get_parser, scan_meta
from .dast_route_service import finding_was_visited
from .dedup_service import DedupService
from .sla_service import SLAService
from .verification_service import SOURCE_IMPORT as VS_IMPORT, SOURCE_SCANNER as VS_SCANNER
from utils.errors import LocalizedError
from utils.safe_links import http_repository_url
from services.licence_usage_service import LicenceProjectLimit, claim_project_slot

# Canonical severity ranking, matching the convention already used elsewhere
# (e.g. FindingsService.evaluate_auto_risk_rules' sev_rank) — higher = more severe.
_SEVERITY_RANK = {'Info': 0, 'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}


# 256 MB. Large enough that no real scan artifact this system has seen comes
# close, small enough that a runaway or hostile upload cannot exhaust a worker.
# SET-02: the default, bounds and page of this key are in services/setting_registry.py.
from services.setting_registry import default_of as _registry_default
DEFAULT_SCAN_IMPORT_MAX_BYTES = _registry_default('SCAN_IMPORT_MAX_BYTES')
DEFAULT_SCAN_IMPORT_MAX_FINDINGS = _registry_default('SCAN_IMPORT_MAX_FINDINGS')


@dataclass(frozen=True)
class ImportProvenance:
    """Safe snapshot of who started an import and which system executed it."""

    channel: str
    actor: object
    executor_name: str
    audit_namespace: str | None = None
    #: DAST-01/TOK-01: the Projects the uploading API token may import into (`api_token_service.allowed_project_ids`,
    #: read once by the API route). DAST routing sends findings only there; one whose rule names another Project stays
    #: in the upload's Project, unrouted, 'token_scope'. None: no restriction (an all-projects token, the shared
    #: API_KEY, a caller without a token). The v3 response built for such a token names none of the other Projects
    #: either (TOK-01 K7, `dast_route_service.routing_for_token`).
    import_project_ids: frozenset | None = None

    @classmethod
    def system_default(cls):
        from utils.audit import system_actor
        return cls(
            channel='service',
            actor=system_actor('Import service'),
            executor_name='Import service',
            audit_namespace=None,
        )

    def apply_to(self, test_import):
        actor_type = getattr(self.actor, 'actor_type', None) or 'anonymous'
        token_id = getattr(self.actor, 'api_token_id', None)
        token_prefix = getattr(self.actor, 'api_token_prefix', None)
        if actor_type == 'api_token' and token_id is None and token_prefix == 'legacy':
            actor_type = 'legacy_api_key'
        test_import.import_channel = self.channel
        test_import.initiator_type = actor_type
        test_import.initiator_user_id = getattr(self.actor, 'user_id', None)
        test_import.initiator_name = getattr(self.actor, 'name', None)
        test_import.initiator_email = getattr(self.actor, 'email', None)
        test_import.api_token_id = token_id
        test_import.api_token_prefix = token_prefix
        test_import.executor_name = self.executor_name


@dataclass
class ImportTarget:
    """Where a v3 import writes, resolved by the caller before the import runs (IAV-02).

    v2 passes names and lets `_process_scan` find or create the portfolio,
    project, environment and scanner, re-parenting a project and overwriting the
    environment's repository URL on the way. A v3 import resolves all of that up
    front (`services/import_v3_service.py`) under stricter rules: the portfolio
    must exist, a project is never moved, a scanner comes from the catalog. Only
    a missing project or environment is still created, and only here, after the
    exclusion gate, so an excluded project never gains rows.
    """
    portfolio: NativeProduct
    project: Optional[NativeProject]
    project_name: str
    environment: Optional[NativeEnvironment]
    environment_name: str
    scan_tool: NativeScanTool
    #: The name `get_parser` and the dedup hash-field table know this scanner by:
    #: its built-in parser key, or its custom parser definition's name.
    parser_name: str
    repository_url: Optional[str] = None
    #: K14: a stream that never declared a build id is ordered by arrival.
    allow_arrival_order: bool = True
    #: Filled in by the import: {'project': bool, 'environment': bool}.
    created: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)


@dataclass(frozen=True)
class NamedTarget:
    """What a v2 import's names resolve to before anything is written (`find_named_target`)."""
    #: The portfolio named `product_type_name`; None when none was named or it does not exist yet.
    portfolio: Optional[NativeProduct]
    #: The project the import writes into; None when the import creates one.
    project: Optional[NativeProject]
    #: `product_type_name` was sent, so the import puts the project in that portfolio (creating it if missing).
    portfolio_named: bool

    @property
    def moves_project(self) -> bool:
        """The import re-parents an existing project: to another portfolio, or to one it creates."""
        return (self.project is not None and self.portfolio_named
                and (self.portfolio is None or self.portfolio.id != self.project.prod_type_id))


def find_named_target(session, product_name, product_type_name) -> NamedTarget:
    """The lookups of `ImportService._resolve_by_name`, read-only. That method and the API token check
    (`api_token_service.import_scope_refusal`) both use this, so the check judges the project and portfolio the
    import will write (TOK-01 review). Names are matched as sent: v2 never trimmed them, so ' contoso' is
    another portfolio than 'contoso'. The Product's letter case is ignored (PRODUCT-NAME-CI-01): "Contoso" resolves to
    "contoso" (an exact spelling wins while two case twins still exist), so the import never creates a case-only
    twin. v3 sends names it trimmed and resolves them with the same lookups.
    """
    from services.product_service import find_product_by_name
    portfolio = find_product_by_name(session, product_type_name) if product_type_name else None
    project = session.query(NativeProject).filter_by(name=product_name).first()
    if not project:
        # Renamed away from this name in the UI? Old CI-sent product_name
        # values must keep resolving to the same product -- live name
        # always wins, this is only a fallback (see NativeProjectNameHistory).
        hist = (
            session.query(NativeProjectNameHistory)
            .filter_by(old_name=product_name)
            .order_by(NativeProjectNameHistory.changed_at.desc())
            .first()
        )
        if hist:
            project = session.get(NativeProject, hist.product_id)
    return NamedTarget(portfolio=portfolio, project=project, portfolio_named=bool(product_type_name))


class ScanValidationError(ValueError):
    """The uploaded artifact cannot be trusted as a scan result.

    Raised before anything about the report is written, so the caller gets a
    clear 4xx instead of a half-applied import — and, critically, instead of an
    empty "clean" scan that would close every open finding in the stream.
    """


class FieldTooLongError(LocalizedError, ScanValidationError):
    """An identity or stream field is longer than its column (IMPORT-FIELD-WIDTHS). `str()` is the English sentence the
    API answers with; `user_message()` is the same in the viewer's language. It names the field and the width, never
    the value."""


#: IMPORT-AUDIT-STATUS: the audit action's last word, by the import's status (`api_<import|reimport>_<word>`, each with
#: its own SIEM event id in `siem_service.AUDIT_EVENT_IDS`). Only `format_invalid` stores nothing (the report is refused
#: whole); every other word is an import that was taken and stored. What the import does with its status (closing,
#: inventory) is decided elsewhere and is not read from here.
AUDIT_SUFFIX_BY_STATUS = {
    'ok': 'scan',               # well-formed and complete
    'legacy': 'scan',           # from before the completeness contract; succeeded (no new import has it)
    'incomplete': 'incomplete',  # stored, but the scanner's run did not finish; closes nothing
    'format_invalid': 'rejected',  # not this scanner's format: nothing written
}
#: A status no table above names (`unknown`, or a future one): stored, but the parser could not vouch for it.
AUDIT_SUFFIX_UNVERIFIED = 'unverified'
#: An `unknown` import whose parser marked it inventory only (a CycloneDX BOM with no `vulnerabilities` array): its
#: components are stored and it is no scan result. Same marker `locale_service.import_status_key` reads.
AUDIT_SUFFIX_INVENTORY = 'inventory'


def import_audit_suffix(status, scan_metadata=None):
    """The word that ends an import's audit action: `scan`, `inventory`, `unverified`, `incomplete` or `rejected`."""
    from services.locale_service import import_status_key
    from services.parsers.scan_meta import INVENTORY_ONLY
    if import_status_key(status, scan_metadata) == INVENTORY_ONLY:
        return AUDIT_SUFFIX_INVENTORY
    return AUDIT_SUFFIX_BY_STATUS.get(status, AUDIT_SUFFIX_UNVERIFIED)


class ImportService:
    def __init__(self, db_session: Session):
        self.db = db_session
        self.dedup_service = DedupService(db_session)
        #: SEC-14: the warnings for the upload's answer when the repository address it sent differs from the
        #: environment's and was recorded as a proposal (`repository_address_service.apply_ci_address`). The v2 routes
        #: add them to their answer; v3 has them in `target.warnings` as well.
        self.address_warnings = []

    def _commit_import_with_audit(self, test_import, *, provenance, is_reimport,
                                  scan_type, product_name, replay=False):
        """Commit an import and its caller-facing audit event atomically."""
        namespace = provenance.audit_namespace
        if not namespace:
            self.db.commit()
            return None

        action, detail = self._import_audit_fields(test_import, provenance=provenance, is_reimport=is_reimport,
                                                   scan_type=scan_type, product_name=product_name, replay=replay)
        from utils.audit import commit_audited_transaction
        return commit_audited_transaction(
            action, target_type='test_import', target_id=str(test_import.id), detail=detail,
            session=self.db, actor=provenance.actor,
        )

    @staticmethod
    def _import_audit_fields(test_import, *, provenance, is_reimport, scan_type, product_name, replay=False):
        """The audit action and detail of one import; the routed commit (DAST-01) writes one per stream."""
        from utils.audit import principal_label
        operation = 'reimport' if is_reimport else 'import'
        suffix = 'replay' if replay else import_audit_suffix(test_import.status, test_import.scan_metadata)
        principal = principal_label(provenance.actor)
        return (f'{provenance.audit_namespace}_{operation}_{suffix}',
                f"Import #{test_import.id} via {principal}; status={test_import.status}; "
                f"scan_type={scan_type}; project={product_name}; "
                f"new={test_import.findings_new or 0}; "
                f"closed={test_import.findings_closed or 0}; "
                f"reactivated={test_import.findings_reactivated or 0}")

    def _parse_report(self, identity_type, file_obj, filename, source_root=None):
        """Refuse an oversized report, parse it (collecting severity words no table knew, PARSE-06) and refuse a
        report with more findings than an import takes. Returns (parse_result, unrecognised).

        IAV-11: `source_root` (an upload's checked, normalised root, or None) is removed from the source paths the
        parser reads; absolute paths outside it are kept and counted in the diagnostics."""
        parser = get_parser(identity_type, self.db)

        max_bytes = self._max_report_bytes()
        size = self._report_size_bytes(file_obj)
        if max_bytes and size is not None and size > max_bytes:
            raise ScanValidationError(
                f"Report is {size} bytes, above the configured limit of {max_bytes} "
                f"(SCAN_IMPORT_MAX_BYTES). Refusing before parsing rather than reading "
                f"an unbounded artifact into memory."
            )

        # PARSE-06: the words no severity table knew are kept on the import, not only logged.
        from services.parsers.severity_words import collect_unrecognised
        from services.parsers.sast_common import applied_source_root
        with collect_unrecognised() as unrecognised, applied_source_root(source_root) as root_strip:
            parse_result = parser.parse_report(file_obj, filename)
        root_note = root_strip.diagnostic() if root_strip is not None else None
        if root_note:
            # A note, not a doubt about the run: it changes neither completeness nor what the report may close.
            parse_result.diagnostics.append(root_note)

        max_findings = self._max_findings_per_import()
        if max_findings and len(parse_result.findings) > max_findings:
            # Truncating and carrying on would make an over-large report look
            # like a smaller complete one, and everything trimmed off the end
            # would then be "not seen" and closable. Refuse instead.
            raise ScanValidationError(
                f"Report contains {len(parse_result.findings)} findings, above the configured "
                f"limit of {max_findings} (SCAN_IMPORT_MAX_FINDINGS). Refusing rather than "
                f"importing a truncated report."
            )
        # IMPORT-FINDING-FIT: make every value fit its column, so one value cannot fail the whole import. A note,
        # like the source root's: it changes neither completeness nor what the report may close.
        from services.parsers.storage_fit import fit_findings
        fit_note = fit_findings(parse_result.findings)
        if fit_note:
            parse_result.diagnostics.append(fit_note)
        return parse_result, unrecognised

    def _adopt_orphaned_siblings(self, environment_id, scan_tool_id):
        """`scan_stream_service.adopt_after_import`, gated and never raising."""
        try:
            from flask import current_app
            settings = current_app.config.get('SETTINGS_SERVICE')

            def setting(key, default):
                value = settings.get(key, default) if settings else default
                return default if value in (None, '') else value

            if not parse_bool(setting('SCAN_STREAM_AUTO_ADOPT_ENABLED', None),
                              _registry_default('SCAN_STREAM_AUTO_ADOPT_ENABLED'), key='SCAN_STREAM_AUTO_ADOPT_ENABLED'):
                return
            from services.scan_stream_service import (
                DEFAULT_AUTO_ADOPT_MIN_OVERLAP, DEFAULT_AUTO_ADOPT_MIN_ROUNDS, adopt_after_import)
            try:
                min_overlap = float(setting('SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP',
                                            DEFAULT_AUTO_ADOPT_MIN_OVERLAP))
                min_rounds = int(setting('SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS',
                                         DEFAULT_AUTO_ADOPT_MIN_ROUNDS))
            except (TypeError, ValueError):
                min_overlap, min_rounds = DEFAULT_AUTO_ADOPT_MIN_OVERLAP, DEFAULT_AUTO_ADOPT_MIN_ROUNDS
            adopted = adopt_after_import(self.db, environment_id, scan_tool_id,
                                         min_rounds=max(1, min_rounds), min_overlap=min_overlap)
            if adopted:
                logger.info("[IMPORT] Adopted orphaned scan stream(s) after import: %s", adopted)
        except Exception:
            self.db.rollback()
            logger.exception("[IMPORT] Orphaned-stream check after import failed; import unaffected.")

    @staticmethod
    def _run_ordering_key(build_id):
        """This run's position within a day, or None when it cannot be ordered.

        Delegates to the shared definition in `services/source_provenance.py`.
        Import admissibility and the provenance resolver MUST agree on which run
        is newer: when each had its own answer, the import rejected a late
        same-day run as older while the resolver picked that same rejected run
        as the finding's current observation.
        """
        from services.source_provenance import run_ordering_key
        return run_ordering_key(build_id)

    #: ON by default: a same-day peer whose run order cannot be established
    #: blocks the destructive close.
    #:
    #: This shipped as opt-in, on the argument that the safe rule disables
    #: close-old for every pipeline that does not send a build id. Review
    #: reaffirmed the safe default and that argument does not survive it:
    #: losing close-old is recoverable — the findings stay open and the next
    #: run with a build id closes them — while closing findings a later run
    #: still reports is not. Turning it OFF is an explicit acceptance of that
    #: risk for a legacy pipeline, not a neutral default.
    STRICT_RUN_ORDERING_SETTING = 'IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE'

    #: IAV-00 K14: v3 orders a build-id-less stream by arrival. Set to "false" to
    #: put v3 back under the strict rule above. Unreadable means strict.
    V3_ARRIVAL_ORDERING_SETTING = 'IMPORT_V3_ARRIVAL_ORDERING'

    @staticmethod
    def _v3_arrival_ordering_enabled():
        try:
            from flask import current_app
            from services.settings_service import SettingsService
            settings = (current_app.config.get('SETTINGS_SERVICE')
                        if current_app else None) or SettingsService()
            return parse_bool(settings.get(ImportService.V3_ARRIVAL_ORDERING_SETTING),
                              _registry_default(ImportService.V3_ARRIVAL_ORDERING_SETTING),
                              key=ImportService.V3_ARRIVAL_ORDERING_SETTING)
        except Exception:
            return False

    @staticmethod
    def _strict_run_ordering_required():
        """Default True, and True when the setting cannot be read.

        A settings lookup that fails tells us nothing about whether closing is
        safe, and an unreadable configuration is not permission to destroy
        state.
        """
        try:
            from flask import current_app
            from services.settings_service import SettingsService
            settings = (current_app.config.get('SETTINGS_SERVICE')
                        if current_app else None) or SettingsService()
            return parse_bool(settings.get(ImportService.STRICT_RUN_ORDERING_SETTING),
                              _registry_default(ImportService.STRICT_RUN_ORDERING_SETTING),
                              key=ImportService.STRICT_RUN_ORDERING_SETTING)
        except Exception:
            return True

    def _is_authoritative_run(self, environment_id, scan_tool_id, test_title,
                              service, branch_tag, test, test_import,
                              allow_arrival_order=False):
        """Is this import the newest RUN in its stream, and can we prove it?

        Returns (status, reason) where status is one of:

        * ``'superseded'`` — a strictly newer run exists. This import must not
          close findings and must not overwrite canonical evidence.
        * ``'unknown'``    — a same-day peer DECLARES a run position that
          cannot be compared with this one. Ordering evidence exists and this
          import would be overruling it: no close, and no canonical write
          either. It records what it saw as history and nothing more.
        * ``'unordered'``  — a same-day peer exists and NOTHING in the stream
          declares a run position. There is no ordering claim to overrule and
          none could exist, but equally none can be PROVEN: the arrival may be
          older than the accepted run. Not authority to CLOSE, and not
          authority to write canonical/current evidence either (Tur 8, R3/R4)
          — both would hand an unprovable run the status of reliable current
          evidence. It records what it saw as history only.
        * ``'authoritative'`` — provably the newest run in this stream.

        The previous rule answered a different question. Within one `scan_date`
        it ranked runs by `NativeTestImport.created` — when the report ARRIVED.
        For a late arrival that is always the wrong answer by construction: the
        whole definition of a late arrival is that it turns up after a run that
        happened later, so "did anything arrive after me?" is No, and an old
        pipeline run happily closed the newer run's findings. Arrival order is
        not run order.

        `scan_date` is day-precision and cannot separate two runs within a day.
        What can is the build id, when it is genuinely comparable. So:

        * a peer with a later `scan_date` — a newer run exists;
        * same day, both build ids are integers, the peer's is higher — newer;
        * same day, and SOMETHING in this stream declares a run position but
          the two cannot be compared — the evidence exists and we would be
          ignoring it. Unknown is not authority: refuse.
        * same day, and NOTHING in the stream declares a run position — there is
          no ordering claim to override, and no way for a late arrival to be
          detected even in principle. Arrival is then the only order the system
          has. This is a stated limitation, not a licence to overrule evidence,
          and `IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE` closes it off for
          deployments that would rather lose close-old than risk it.

        A stream with no same-day peer is unambiguous and stays authoritative,
        so an ordinary once-a-day pipeline is unaffected either way.
        """
        from models.native import NativeTest, NativeTestImport

        peers = (
            self.db.query(NativeTest.scan_date, NativeTest.build_id)
            .join(NativeTestImport, NativeTestImport.test_id == NativeTest.id)
            .filter(
                *self.dedup_service.scan_stream_filters(
                    environment_id, scan_tool_id, test_title, service,
                    branch_tag=branch_tag, include_branch=False
                ),
                NativeTestImport.id != test_import.id,
                NativeTestImport.status == 'ok',
            )
            .all()
        )
        if not peers:
            return 'authoritative', 'no other completed scan in this stream'

        mine_date = test.scan_date
        mine_key = self._run_ordering_key(test.build_id)
        incomparable = False
        claims_exist = mine_key is not None

        for peer_date, peer_build in peers:
            peer_key = self._run_ordering_key(peer_build)
            if peer_key is not None:
                claims_exist = True
            if mine_date is None or peer_date is None:
                incomparable = True
                continue
            if peer_date > mine_date:
                return 'superseded', 'a newer scan has already completed in this stream'
            if peer_date < mine_date:
                continue
            if mine_key is None or peer_key is None:
                incomparable = True
                continue
            if peer_key > mine_key:
                return 'superseded', (f'run {peer_build} of the same day has already '
                                      f'completed and is newer than run {test.build_id}')

        if incomparable:
            if claims_exist:
                return 'unknown', ('another scan from the same day declares a run position '
                                   'that cannot be compared with this one')
            if allow_arrival_order and self._v3_arrival_ordering_enabled():
                # IAV-00 K14: a stream that has never declared a build id is one a
                # person or a non-CI tool uploads to, and for those arrival order
                # IS run order. Mixed streams took the 'unknown' branch above.
                return 'authoritative', ('no run in this stream declares a build id; '
                                         'runs are ordered by arrival')
            if self._strict_run_ordering_required():
                return 'unordered', ('no run in this stream declares a comparable position, '
                                     'so this import cannot be shown to be the latest')
            # Explicitly configured off: the deployment has accepted the risk
            # that a late arrival will close a newer run's findings.
            return 'authoritative', (f'{self.STRICT_RUN_ORDERING_SETTING} is off; falling '
                                     'back to arrival order, which can be wrong for a late '
                                     'arrival')
        return 'authoritative', 'this is the newest run in this stream'

    def _earlier_scan_list_tests(self, environment_id, scan_tool_id, test_title, service, test, test_import,
                                 holder=None, older_only=False):
        """ADV-15 (Q1 = A): the tests of this stream whose content lists this run's upload replaces.

        Asked only for a run `_is_authoritative_run` has just called authoritative, so every test of the stream with
        a completed ('ok') import was compared with this one and is not newer. A test with no completed import was
        not compared: its lists go only when it is provably older (an earlier scan date, or the same day and a lower
        build id). A newer run that arrived earlier keeps its lists; an older run that arrives late is never
        authoritative, so it replaces nothing. The stream is the import's own: environment, scanner, title and
        service, any branch.

        MAL-01: `holder` is the list table (default `NativeScanArtifactContent`; the component inventory passes
        `NativeScanComponent`). `older_only` is for a run that was not compared with its stream (an import that does
        not close): only the provably older lists go.
        """
        from sqlalchemy import exists
        from models.native import NativeScanArtifactContent
        holder = holder or NativeScanArtifactContent
        holders = (self.db.query(NativeTest.id, NativeTest.scan_date, NativeTest.build_id)
                   .filter(*self.dedup_service.scan_stream_filters(environment_id, scan_tool_id, test_title, service),
                           NativeTest.id != test.id,
                           exists().where(holder.test_id == NativeTest.id))
                   .all())
        if not holders:
            return []
        compared = set() if older_only else {test_id for (test_id,) in self.db.query(NativeTestImport.test_id).filter(
            NativeTestImport.test_id.in_([holder.id for holder in holders]),
            NativeTestImport.status == 'ok', NativeTestImport.id != test_import.id)}
        mine_key = self._run_ordering_key(test.build_id)

        def provably_older(scan_date, build_id):
            if scan_date is None or test.scan_date is None:
                return False
            if scan_date != test.scan_date:
                return scan_date < test.scan_date
            key = self._run_ordering_key(build_id)
            return key is not None and mine_key is not None and key < mine_key

        return sorted(holder.id for holder in holders
                      if holder.id in compared or provably_older(holder.scan_date, holder.build_id))

    def _plan_sast_relocations(self, parsed_findings, dedup_cache, hash_fields, identity_type, product,
                               environment_id, scan_tool_id, test_title, service, min_rank):
        """SAST-05: {id(parsed row): stored false-positive finding it is, at a new line}.

        Runs the tool-id and hash lookups the loop will run (cache only), so it knows which stored findings this
        report already sees and which rows are left over; DedupService.plan_sast_relocations decides from there.
        A row below the write threshold is never a target (the loop does not write it) but still counts, so it
        can make an identity ambiguous.
        """
        unmatched = {}
        matched_ids = set()
        for pf in parsed_findings:
            hash_code = self.dedup_service.compute_hash(pf, identity_type, fields=hash_fields)
            existing, _ = self.dedup_service.find_duplicate(
                pf, hash_code, product, environment_id, dedup_cache=dedup_cache,
                scan_tool_id=scan_tool_id,
                legacy_hash_code=self.dedup_service.compute_legacy_hash(pf, identity_type),
                scan_type=identity_type)
            if existing is not None:
                matched_ids.add(existing.id)
            elif pf.sast_identity:
                unmatched.setdefault(pf.sast_identity, []).append(pf)
        if not unmatched:
            return {}
        stream = self.dedup_service.stream_findings_by_sast_identity(
            environment_id, scan_tool_id, test_title, service, unmatched)
        by_key = {id(pf): pf for rows in unmatched.values() for pf in rows}
        planned = self.dedup_service.plan_sast_relocations(
            {identity: [id(pf) for pf in rows] for identity, rows in unmatched.items()}, matched_ids, stream,
            eligible=lambda key: not (min_rank and _SEVERITY_RANK.get(by_key[key].severity, 0) < min_rank))
        # Keyed by id(): a parsed row has no id of its own, and the loop holds these very objects.
        return planned

    @staticmethod
    def _evidence_fingerprint(pf) -> str:
        """Compute SHA-256 fingerprint of finding evidence."""
        parts = [
            str(getattr(pf, 'severity', '') or '').strip(),
            str(getattr(pf, 'description', '') or '').strip(),
            str(getattr(pf, 'mitigation', '') or '').strip(),
            str(getattr(pf, 'file_path', '') or '').strip(),
            str(getattr(pf, 'line', '') or '').strip(),
            str(getattr(pf, 'component_name', '') or '').strip(),
            str(getattr(pf, 'component_version', '') or '').strip(),
            str(getattr(pf, 'cve', '') or '').strip(),
            str(getattr(pf, 'cwe', '') or '').strip(),
            str(getattr(pf, 'cvssv3_score', '') or '').strip(),
        ]
        return hashlib.sha256('|'.join(parts).encode('utf-8')).hexdigest()

    def _has_advisory_identity(self, finding, identity_type) -> bool:
        """A row whose identity BUG-06 changed: no CVE, but an advisory name."""
        return (identity_type in DedupService.ADVISORY_KEYED_SCAN_TYPES
                and not (finding.cve or '').strip()
                and bool(DedupService.dependency_check_advisory('', finding.unique_id_from_tool)))

    def _settle_severities(self, severity_by_finding, created_finding_ids, identity_corrected_ids,
                           product, *, sla_days_map, ai_review_eligible, priority_kwargs):
        """Apply each finding's one severity decision for this import (BUG-06).

        A finding created in this import simply takes the highest severity its
        rows carried, with the initial deadline for it and no note. An existing
        finding whose severity really changed gets one note, and its deadline is
        recomputed under the new severity's policy in either direction (user
        decision, 2026-09-29): a finding showing Low must not keep High's date.
        The deadline counts from today when the change is our own correction —
        an identity this import repaired, or a word our mapping used to misread —
        because the team could not have known; otherwise from the usual start.
        A Fortify finding that moves from its InstanceSeverity rating to Fortify's
        Priority Order gets its own sentence and keeps the usual start (K3 of
        internal plan).
        """
        from services.parsers.base import CLASS_LICENSE, scan_class_from_tags
        for entry in severity_by_finding.values():
            finding, severity = entry['finding'], entry['severity']
            if severity == finding.severity:
                continue
            is_licence = scan_class_from_tags(finding.tags) == CLASS_LICENSE

            if finding.id in created_finding_ids:
                finding.severity = severity
                if not is_licence:
                    finding.sla_expiration_date = _initial_deadline(severity, sla_days_map)
                _compute_and_store_priority(finding, product, self.db, **priority_kwargs)
                if not is_licence and _SEVERITY_RANK.get(severity, 0) >= _SEVERITY_RANK['Medium']:
                    listed = next((e for e in ai_review_eligible if e['id'] == finding.id), None)
                    if listed is None:
                        ai_review_eligible.append({'id': finding.id, 'severity': severity})
                    else:
                        listed['severity'] = severity
                continue

            old_severity, old_deadline = finding.severity, finding.sla_expiration_date
            finding.severity = severity
            _compute_and_store_priority(finding, product, self.db, **priority_kwargs)
            if finding.id in identity_corrected_ids:
                reason = 'identity'
            elif entry['misread_as']:
                reason = 'mapping'
            elif entry.get('source_change'):
                reason = 'fortify_priority'
            else:
                reason = None
            if not is_licence:
                finding.sla_expiration_date = SLAService.deadline_for_finding(
                    finding, product.id, base_date=date.today() if reason in _DEADLINE_FROM_TODAY else None,
                    session=self.db)
            self.db.add(NativeNote(
                finding_id=finding.id,
                entry=_severity_note(old_severity, severity, reason=reason, misread=entry['misread_as'],
                                     source_change=entry.get('source_change'),
                                     old_deadline=old_deadline,
                                     new_deadline=None if is_licence else finding.sla_expiration_date,
                                     deadline_applies=not is_licence)))

    @staticmethod
    def _on_reactivated_from_out_of_development(product, scan_type, actor=None):
        """`actor` is the import's (AUDIT-10): an API-token import is recorded under its token, not as anonymous."""
        logger.info(
            f"[IMPORT] Project '{product.name}' (id={product.id}) was out-of-development. "
            f"Automatically reactivated due to incoming scan '{scan_type}'."
        )
        try:
            from routes.dashboard import invalidate_products_cache
            invalidate_products_cache()
        except Exception:
            pass
        try:
            from flask import g, has_app_context
            if has_app_context() and hasattr(g, '_ood_product_ids'):
                g._ood_product_ids = None
        except Exception:
            pass
        try:
            from utils.audit import log_action
            log_action(
                'product_settings_update',
                target_type='product',
                target_id=product.id,
                detail=f"Marked back in development automatically due to incoming scan '{scan_type}'",
                actor=actor,
            )
        except Exception:
            pass

    @staticmethod
    def _max_report_bytes():
        """Upper bound on the raw artifact size in bytes (0 = no limit).

        SCAN_IMPORT_MAX_FINDINGS bounds the *result* of parsing, which is too
        late: the whole artifact is read and parsed into memory before that
        count exists. A multi-gigabyte upload therefore costs the memory before
        anything can refuse it. The default is deliberately generous — this is a
        backstop against a runaway or hostile artifact, not a policy limit — and
        it does not replace a body-size limit at the ingress, which is the only
        place a request can be refused before it is read at all.
        """
        try:
            from flask import current_app
            from services.settings_service import SettingsService
            settings = (current_app.config.get('SETTINGS_SERVICE') if current_app else None) or SettingsService()
            return max(0, int(settings.get('SCAN_IMPORT_MAX_BYTES', str(DEFAULT_SCAN_IMPORT_MAX_BYTES))))
        except Exception:
            return DEFAULT_SCAN_IMPORT_MAX_BYTES

    @staticmethod
    def _report_size_bytes(file_obj):
        """Size of `file_obj` in bytes, or None if it cannot be measured."""
        try:
            pos = file_obj.tell()
            file_obj.seek(0, 2)
            size = file_obj.tell()
            file_obj.seek(pos)
            return size
        except Exception:
            return None

    @staticmethod
    def _max_findings_per_import():
        """Upper bound on findings accepted from one report (0 = no limit)."""
        try:
            from flask import current_app
            from services.settings_service import SettingsService
            settings = (current_app.config.get('SETTINGS_SERVICE') if current_app else None) or SettingsService()
            return max(0, int(settings.get('SCAN_IMPORT_MAX_FINDINGS', str(DEFAULT_SCAN_IMPORT_MAX_FINDINGS))))
        except Exception:
            return DEFAULT_SCAN_IMPORT_MAX_FINDINGS

    def import_scan(
        self,
        product_name: str,
        project_name: str,
        environment_name: str,
        scan_type: str,
        file_obj,
        filename: str,
        tags: Optional[List[str]] = None,
        branch_tag: Optional[str] = None,
        commit_hash: Optional[str] = None,
        build_id: Optional[str] = None,
        service: Optional[str] = None,
        product_type_name: Optional[str] = None,
        source_code_management_uri: Optional[str] = None,
        minimum_severity: Optional[str] = None,
        verified: bool = False,
        test_title: Optional[str] = None,
        version: Optional[str] = None,
        close_old_findings: bool = True,
        do_not_reactivate: bool = False,
        scan_date: Optional[date] = None,
        provenance: Optional[ImportProvenance] = None,
        scan_scope: Optional[object] = None,
        visited_urls: Optional[List[str]] = None,
        content_index=None,
        source_root: Optional[str] = None,
    ) -> NativeTestImport:
        """Imports a new scan completely."""
        return self._process_scan(
            product_name, project_name, environment_name, scan_type,
            file_obj, filename, tags, branch_tag, commit_hash, build_id, service,
            is_reimport=False, product_type_name=product_type_name,
            source_code_management_uri=source_code_management_uri,
            minimum_severity=minimum_severity,
            verified=verified,
            test_title=test_title,
            version=version,
            close_old_findings=close_old_findings,
            do_not_reactivate=do_not_reactivate,
            scan_date=scan_date,
            provenance=provenance,
            scan_scope=scan_scope,
            visited_urls=visited_urls,
            content_index=content_index,
            source_root=source_root,
        )

    def reimport_scan(
        self,
        product_name: str,
        project_name: str,
        environment_name: str,
        scan_type: str,
        file_obj,
        filename: str,
        tags: Optional[List[str]] = None,
        branch_tag: Optional[str] = None,
        commit_hash: Optional[str] = None,
        build_id: Optional[str] = None,
        service: Optional[str] = None,
        product_type_name: Optional[str] = None,
        source_code_management_uri: Optional[str] = None,
        minimum_severity: Optional[str] = None,
        verified: bool = False,
        test_title: Optional[str] = None,
        version: Optional[str] = None,
        close_old_findings: bool = True,
        do_not_reactivate: bool = False,
        scan_date: Optional[date] = None,
        provenance: Optional[ImportProvenance] = None,
        scan_scope: Optional[object] = None,
        target: Optional[ImportTarget] = None,
        visited_urls: Optional[List[str]] = None,
        content_index=None,
        source_root: Optional[str] = None,
        rule_scope=None,
    ) -> NativeTestImport:
        """Re-imports a scan, closing findings that no longer appear.

        `content_index` (ADV-15 step c): a read `content_index` upload (`scan_content_index_service.ScanContentIndex`),
        kept for this import's test in its own transaction; its digest joins the idempotency signature.
        `source_root` (IAV-11): a v3 upload's checked root (`sast_common.normalize_source_root`), removed from the
        source paths the parser reads; it joins the idempotency signature when sent.
        `rule_scope` (SEMGREP-CLOSE-RULES-01): the rules a Semgrep Run scan had (`semgrep_rule_scope.SemgrepRuleScope`);
        only findings of those rules may close. None, as every upload sends: no such limit.
        """
        return self._process_scan(
            product_name, project_name, environment_name, scan_type,
            file_obj, filename, tags, branch_tag, commit_hash, build_id, service,
            is_reimport=True, product_type_name=product_type_name,
            source_code_management_uri=source_code_management_uri,
            minimum_severity=minimum_severity,
            verified=verified,
            test_title=test_title,
            version=version,
            close_old_findings=close_old_findings,
            do_not_reactivate=do_not_reactivate,
            scan_date=scan_date,
            provenance=provenance,
            scan_scope=scan_scope,
            target=target,
            visited_urls=visited_urls,
            content_index=content_index,
            source_root=source_root,
            rule_scope=rule_scope,
        )

    def _resolve_by_name(self, product_name, project_name, environment_name, scan_type,
                         file_obj, product_type_name, source_code_management_uri, actor=None):
        """v2's hierarchy and scanner resolution: find or create by name.

        Creates a missing portfolio, project, environment and scanner row and
        re-parents a project to the portfolio it was sent with. v3 does none of
        that; see `ImportTarget`. The environment's repository address is filled
        when empty and never changed (SEC-14): a different one becomes a proposal
        for the Project's owner (`repository_address_service.apply_ci_address`,
        `actor` names who sent it).
        The API routes have already asked the token about the same names
        (`find_named_target`), move included (TOK-01).
        """
        # 1. Resolve or create hierarchy
        named = find_named_target(self.db, product_name, product_type_name)
        prod_type_id = None
        if product_type_name:
            prod_type = named.portfolio
            if not prod_type:
                prod_type = NativeProduct(name=product_type_name)
                self.db.add(prod_type)
                self.db.flush()
            prod_type_id = prod_type.id

        product = named.project
        if not product:
            product = NativeProject(name=product_name, prod_type_id=prod_type_id, dedup_enabled=True)
            self.db.add(product)
            self.db.flush()
            claim_project_slot(self.db, product)      # PROD-05 (K19 a): raises LicenceProjectLimit at the limit
        elif named.moves_project:
            # Sent with another portfolio (or one just created): re-parent the project to it.
            product.prod_type_id = prod_type_id
            self.db.flush()

        # Resolve scan_tool:
        # If scan_type is generic ("SARIF"), detect the actual scanner driver (e.g. Semgrep)
        # from the file so tests and findings are accurately attributed.
        # Also normalize "Semgrep Scan" or "Semgrep SARIF" to "Semgrep".
        # Resolved before the environment: creating a missing environment reads the DAST rules, which need the scanner
        # (`_upload_environment`).
        tool_name = scan_type
        if scan_type.lower() in ("semgrep", "semgrep scan", "semgrep sarif"):
            tool_name = "Semgrep"
        elif scan_type.upper() == "SARIF":
            from .parsers.sarif import SARIFParser
            detected = SARIFParser.detect_tool_name(file_obj)
            if detected:
                tool_name = detected

        scan_tool = self.db.query(NativeScanTool).filter_by(name=tool_name).first()
        if not scan_tool:
            scan_tool = NativeScanTool(name=tool_name)
            self.db.add(scan_tool)
            self.db.flush()

        # Resolve or create NativeEnvironment directly under NativeProject
        environment = self.db.query(NativeEnvironment).filter(
            NativeEnvironment.product_id == product.id,
            NativeEnvironment.name == project_name
        ).first()

        if not environment:
            # Fallback to environment name history
            hist = (
                self.db.query(NativeEnvironmentNameHistory)
                .join(NativeEnvironment, NativeEnvironmentNameHistory.environment_id == NativeEnvironment.id)
                .filter(NativeEnvironmentNameHistory.old_name == project_name, NativeEnvironment.product_id == product.id)
                .order_by(NativeEnvironmentNameHistory.changed_at.desc())
                .first()
            )
            if hist:
                environment = self.db.get(NativeEnvironment, hist.environment_id)

        # SEC-04: the API routes already drop a non-http(s) address; this keeps any
        # other caller from storing one.
        source_code_management_uri = http_repository_url(source_code_management_uri)[0]
        created = False
        if not environment:
            environment, created = self._upload_environment(product, scan_tool, project_name,
                                                            source_code_management_uri)
        # SEC-14: a new environment already carries the sent address; an existing one (or one a concurrent upload
        # created first) takes it only when it has none. A different one is recorded as a proposal.
        from services.repository_address_service import apply_ci_address
        warning = apply_ci_address(self.db, environment, source_code_management_uri, actor=actor, created=created)
        if warning:
            self.address_warnings.append(warning)

        if environment_name and environment_name != project_name:
            logger.debug(f"[IMPORT] Received CI environment name '{environment_name}' differs from resolved environment '{project_name}'")

        return product, environment, scan_tool

    def _materialize_target(self, target: ImportTarget, actor=None):
        """Create what a v3 target still lacks; never move or overwrite what exists. A different repository address
        becomes the environment's proposal (SEC-14, `actor` names who sent it)."""
        project = target.project
        created_project = project is None
        if created_project:
            project = NativeProject(name=target.project_name, prod_type_id=target.portfolio.id,
                                    dedup_enabled=True)
            self.db.add(project)
            self.db.flush()
            claim_project_slot(self.db, project)      # PROD-05 (K19 a): raises LicenceProjectLimit at the limit
        environment = target.environment
        created_environment = False
        repository_url = http_repository_url(target.repository_url, field='repository_url')[0]   # SEC-04
        if environment is None:
            # Missing when the target was resolved; a concurrent upload may have created it since, and then it is
            # found here and treated as existing.
            environment, created_environment = self._upload_environment(
                project, target.scan_tool, target.environment_name, repository_url)
        # K12: CI does not change configuration; it fills an empty address. SEC-14: a different one is recorded as
        # the environment's proposal, which the Project's owner accepts or dismisses on the project page.
        from services.repository_address_service import apply_ci_address
        warning = apply_ci_address(self.db, environment, repository_url, actor=actor, created=created_environment,
                                   field='repository_url')
        if warning:
            target.warnings.append(warning)
            self.address_warnings.append(warning)
        target.created = {'project': created_project, 'environment': created_environment}
        return project, environment, target.scan_tool

    def _upload_environment(self, project, scan_tool, name, repository_url):
        """(environment, created): the upload's own environment `name` in `project`, created when it is missing (v2's
        `_resolve_by_name` and v3's `_materialize_target`). A new one carries `repository_url`.

        Created under its name lock (`scan_stream_service.get_or_create_environment`), in the lock order every writer
        of environments keeps: the Product's DAST rule rows, then environment names, then streams. So the rules are
        read FOR SHARE first (`_dast_routes`, which `_process_scan` reads again right after; a second FOR SHARE by the
        same transaction does not wait). Taken the other way round, an upload straight into a rule's target Project
        would hold that environment while it waited for the rule row, and a DAST-02 move holding the rule FOR UPDATE
        would wait for the environment: a deadlock. With the unique index (migration 183) the insert alone is enough
        to cause it, lock or no lock.

        The names are locked in one batch with the targets' (`_lock_new_environment_names`): the routed import may
        create this name in every rule target, and two imports that route into each other's Projects must take their
        shared name locks in the same order.
        """
        from services.scan_stream_service import get_or_create_environment
        targets = {route.target_project_id for route in self._dast_routes(project, scan_tool)}
        self._lock_new_environment_names(targets | {project.id}, name)
        return get_or_create_environment(self.db, project.id, name,
                                         source_code_management_uri=repository_url or None)

    def _lock_new_environment_names(self, project_ids, name):
        """Take the name locks of the environments called `name` that these Projects do not have yet, in one sorted
        batch (`scan_stream_service.lock_environment_names`), before any of them is created. A name that exists needs
        no lock: nothing creates it again."""
        from services.scan_stream_service import lock_environment_names
        wanted = {project_id for project_id in project_ids if project_id is not None}
        if not wanted:
            return
        present = {project_id for (project_id,) in self.db.query(NativeEnvironment.product_id).filter(
            NativeEnvironment.product_id.in_(wanted), NativeEnvironment.name == name)}
        lock_environment_names(self.db, [(project_id, name) for project_id in wanted - present])

    # -- DAST-01 routing ------------------------------------------------------------------------------------------

    def _dast_routes(self, product, scan_tool):
        """The enabled routing rules of this Project's Product, when the scanner is a DAST scanner; [] otherwise."""
        from services.dast_route_service import is_routed_scanner, routes_for_product
        if not is_routed_scanner(scan_tool):
            return []
        return routes_for_product(self.db, getattr(product, 'prod_type_id', None), lock=True)

    def _target_environment(self, project, name):
        """(environment, created): the target Project's environment of this name, created when missing (the board's
        rule; v3 creates environments the same way). No repository URL: the upload's belongs to its own Project.

        Created under its name lock (`scan_stream_service.get_or_create_environment`), before the stream locks, as a
        DAST-02 move creates one: an import and a move, or two imports, never create one each (DAST-02 review). The
        router has locked every target name it may create in one sorted batch first (`_lock_new_environment_names`), so
        the lock this call takes is one the transaction already holds, and two imports take their shared name locks in
        the same order."""
        from services.scan_stream_service import get_or_create_environment
        return get_or_create_environment(self.db, project.id, name)

    def _import_with_routing(self, routes, *, environment, scan_tool, product, product_name, scan_type, file_obj,
                             filename, provenance, parser_name, visited_urls=None, content_index=None, **options):
        """Parse the report once, send each DAST finding to the Project its URL belongs to, and write every stream in
        one transaction (DAST-01).

        - A finding no rule takes stays in the uploaded Project, marked 'unrouted' with the reason; one a rule takes
          is written to the target Project's same-named environment under this upload's stream identity (scanner,
          title, service, branch), marked 'routed'.
        - The uploaded Project's stream is always imported, as before. A target stream is imported only when this
          run has findings for it: a scan that found nothing under a prefix has not shown it visited the prefix, so
          that stream is left alone and the summary says 'no_findings_under_prefix'. So a target finding the scan
          no longer reports stays open until a later run has findings there (K8).
        - DAST-03: with visit evidence (the report's own list of visited URLs, or `visited_urls` sent beside it), a
          target stream closes only findings whose URL the scan visited; the others stay open and are counted
          ('kept_open'). A target with no findings is then imported empty when the scan visited under its rules and
          its stream exists, so a clean prefix closes; otherwise it is skipped as 'prefix_not_visited' or
          'nothing_to_close', and no environment or stream is created for it. The uploaded Project's stream closes
          as it always has (K4).
        - All the streams' import locks are held together, taken in the fixed order hold_stream_locks uses, and the
          streams, their audit rows and the routing summary commit once: there is no half-routed import. The work
          each import does after its commit (notifications, AI triage, SIEM, CVE records) runs after that commit.
        - A retry of the same upload returns the first import and its routing summary, writing nothing.
        - DAST-01/TOK-01: a scoped API token writes only into the Projects it may import into
          (`provenance.import_project_ids`). A finding whose rule names another Project stays here, unrouted,
          'token_scope'; that target is skipped, and never imported empty on visit evidence either. The summary stored
          here is whole (it lists that target, skipped); the API response narrows a copy of it to the token that is
          asking (`dast_route_service.routing_for_token`, TOK-01 K7), because a replay returns it to any token.
        """
        from dataclasses import replace
        from services import dast_route_service as routing
        from services.scan_stream_service import StreamKey, hold_stream_locks

        identity_type = parser_name or scan_type
        parse_result, unrecognised = self._parse_report(identity_type, file_obj, filename, options.get('source_root'))
        test_title, service, branch_tag = options['test_title'], options['service'], options['branch_tag']

        # A report that is not this scanner's format is rejected whole, in the uploaded Project, as today.
        valid = parse_result.format_valid is not False
        # DAST-18: Nessus and OpenVAS report a host, not a URL: host-wide rules route them, and `visited_urls` (URLs
        # a web scan visited) says nothing about them.
        host_only = routing.is_host_only_scanner(scan_tool)
        plan = routing.plan_routing(self.db, routes, parse_result.findings if valid else [], product.id,
                                    allowed_project_ids=provenance.import_project_ids, host_only=host_only)
        origin_findings = plan.origin if valid else list(parse_result.findings)

        # DAST-03: which target each visited URL speaks for; None without evidence (DAST-01 behaviour, K3).
        evidence = routing.visit_evidence(parse_result, visited_urls) if valid and not host_only else None
        visits = routing.assign_visits(routes, evidence, product.id) if evidence is not None else None

        streams = []   # (project, environment, findings, rules, created_environment)
        # Every target environment this run may create, locked in one sorted batch before the first is created (held
        # already when this upload created its own environment: `_upload_environment` locks the rule targets too).
        self._lock_new_environment_names(plan.targets, environment.name)
        for project_id in sorted(plan.targets):
            project = self.db.get(NativeProject, project_id)
            target_env, created = self._target_environment(project, environment.name)
            items = plan.targets[project_id]
            streams.append((project, target_env, [pf for pf, _route in items], routing.rules_of(items), created))
        # A target the scan visited but found nothing under: imported empty when its stream exists, so what the scan
        # saw clean closes. Never creates an environment or a stream (K5).
        evidence_skips = {}
        if visits is not None and options.get('is_reimport') and options.get('close_old_findings'):
            for project_id, _reason in plan.skipped(routes, product.id):
                reason, target_env = self.evidence_only_target(
                    project_id, visits, plan, environment.name, scan_tool.id, test_title, service, branch_tag)
                if reason is not None:
                    evidence_skips[project_id] = reason
                    continue
                visited_rules = [{'host': r.host, 'path_prefix': r.path_prefix}
                                 for r in sorted(routes, key=lambda r: (r.host, r.path_prefix))
                                 if r.target_project_id == project_id]
                streams.append((self.db.get(NativeProject, project_id), target_env, [], visited_rules, False))
            streams.sort(key=lambda stream: stream[0].id)
        visits_sig = (hashlib.sha256('\n'.join(visited_urls).encode('utf-8')).hexdigest()
                      if visited_urls is not None else None)

        keys = [StreamKey(environment.id, scan_tool.id, test_title, service, branch_tag)]
        keys += [StreamKey(env.id, scan_tool.id, test_title, service, branch_tag) for _p, env, _f, _r, _c in streams]
        deferred = []
        with hold_stream_locks(self.db, *keys):
            try:
                origin = self._execute_import(
                    environment=environment, scan_tool=scan_tool, scan_type=scan_type, file_obj=file_obj,
                    filename=filename, product=product, product_name=product_name, provenance=provenance,
                    parser_name=parser_name, preparsed=_Preparsed(replace(parse_result, findings=origin_findings),
                                                                  unrecognised),
                    defer=deferred, visits_sig=visits_sig, content_index=content_index, **options)
                if not getattr(origin, '_idempotent_replay', False):
                    targets = []
                    for project, target_env, findings, rules, created in streams:
                        stream_key = StreamKey(target_env.id, scan_tool.id, test_title, service, branch_tag)
                        new_stream = self.db.query(NativeTest.id).filter(*stream_key.filters()).first() is None
                        part = self._execute_import(
                            environment=target_env, scan_tool=scan_tool, scan_type=scan_type, file_obj=file_obj,
                            filename=filename, product=project, product_name=project.name, provenance=provenance,
                            parser_name=parser_name,
                            preparsed=_Preparsed(replace(parse_result, findings=findings), unrecognised),
                            defer=deferred, visited_keys=visits.keys_for(project.id) if visits else None,
                            visits_sig=visits_sig, index_sig=content_index.sha256 if content_index else None,
                            **{**options, 'project_name': target_env.name})
                        part.parent_import_id = origin.id
                        evidence_fields = {} if visits is None else {
                            'visit_evidence': {'urls': len(visits.keys_for(project.id))},
                            'kept_open': {'url_not_visited': getattr(part, '_kept_open_unvisited', 0)}}
                        targets.append({
                            'project': project.name, 'project_id': project.id,
                            'environment': target_env.name, 'environment_id': target_env.id,
                            'import_id': part.id, 'test_id': part.test_id,
                            'rules': rules,
                            'new': part.findings_new or 0, 'reactivated': part.findings_reactivated or 0,
                            'untouched': part.findings_untouched or 0, 'closed': part.findings_closed or 0,
                            'close_skipped_reason': part.close_skip_reason,
                            'created': {'environment': created, 'stream': new_stream},
                            **evidence_fields,
                        })
                    imported_ids = {project.id for project, *_rest in streams}
                    for project_id, reason in plan.skipped(routes, product.id):
                        if project_id in imported_ids:
                            continue
                        project = self.db.get(NativeProject, project_id)
                        targets.append({'project': project.name if project else None, 'project_id': project_id,
                                        'environment': environment.name,
                                        'skipped': evidence_skips.get(
                                            project_id, 'target_excluded' if plan.excluded.get(project_id)
                                            else reason)})
                    origin.routing = {'applied': True, 'targets': targets,
                                      'unrouted': routing.unrouted_summary(plan)}
                    if visits is not None:
                        origin.routing['visit_evidence'] = visits.summary()
                    self.db.flush()
                self._finish_deferred(deferred, provenance)
            except Exception:
                # Nothing staged survives a failure in any stream: the upload is written whole or not at all.
                self.db.rollback()
                raise
        for item in deferred:
            if item.after is not None:
                item.after()
        return origin

    def evidence_only_target(self, project_id, visits, plan, environment_name, scan_tool_id, test_title, service,
                             branch_tag):
        """(skip reason, environment) for a rule target this report has no findings for, when there is visit
        evidence and the import closes (DAST-03). Reason None: import its stream empty, so what was visited closes.

        The one decision the import and the preflight both take (review note 5). Reads only; creates nothing. A
        Project the uploading token may not import into is 'token_scope' before anything else (DAST-01/TOK-01).
        """
        from services.project_policy_service import ProjectPolicyService
        from services.scan_stream_service import StreamKey
        if not plan.allows(project_id):
            return 'token_scope', None
        if plan.excluded.get(project_id) is None:
            plan.excluded[project_id] = ProjectPolicyService.evaluate_project_id(self.db, project_id).is_excluded
        if plan.excluded[project_id]:
            return 'target_excluded', None
        if not visits.keys_for(project_id):
            return 'prefix_not_visited', None
        environment = (self.db.query(NativeEnvironment)
                       .filter(NativeEnvironment.product_id == project_id,
                               NativeEnvironment.name == environment_name).first())
        if environment is None or self.db.query(NativeTest.id).filter(*StreamKey(
                environment.id, scan_tool_id, test_title, service, branch_tag).filters()).first() is None:
            return 'nothing_to_close', None
        return None, environment

    def _finish_deferred(self, deferred, provenance):
        """Commit every staged stream of a routed import with one audit row each, as one database fact."""
        from utils.audit import forward_audit, log_action
        entries = []
        try:
            if provenance.audit_namespace:
                for item in deferred:
                    action, detail = self._import_audit_fields(
                        item.test_import, provenance=provenance, is_reimport=item.is_reimport,
                        scan_type=item.scan_type, product_name=item.product_name, replay=item.replay)
                    entries.append(log_action(action, target_type='test_import', target_id=str(item.test_import.id),
                                              detail=detail, session=self.db, commit=False, actor=provenance.actor))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        for entry in entries:
            forward_audit(entry)

    def _write_cve_source_records(self, parsed_findings):
        """Upsert the parsers' CVE records in a short transaction of their own (CVP-04).

        A separate session on the same engine, so no lock is ever held by the
        import's transaction and the caller's session is left as it was. Keys
        are written in (cve, source) order (CVP-03, J1). A failure is logged and
        swallowed: the import has already committed and succeeded.
        """
        records = [pf.cve_record for pf in parsed_findings if getattr(pf, 'cve_record', None)]
        if not records:
            return 0
        from sqlalchemy.orm import Session as _Session
        from services.cve_record_service import upsert_source_records
        try:
            with _Session(bind=self.db.get_bind()) as session:
                written = upsert_source_records(session, records)
                session.commit()
                return written
        except Exception:
            logger.warning("[IMPORT] CVE source records not written (%d records); the next scan brings them again",
                           len(records), exc_info=True)
            return 0

    def _write_nvd_scanner_fallback(self, parsed_findings):
        """`nvd_cve_service.record_scanner_fallback` in a session of its own (CPE-02 part 4). A failure is logged and
        swallowed: the import has committed, and the next Dependency-Check scan brings the rows again."""
        if not any(isinstance(getattr(pf, 'scanner_evidence', None), dict)
                   and pf.scanner_evidence.get('cve_matches') for pf in parsed_findings):
            return 0
        from sqlalchemy.orm import Session as _Session
        from services.nvd_cve_service import record_scanner_fallback
        try:
            with _Session(bind=self.db.get_bind()) as session:
                written = record_scanner_fallback(session, parsed_findings)
                session.commit()
                return written
        except Exception:
            logger.warning("[IMPORT] NVD scanner fallback rows not written; the next scan brings them again",
                           exc_info=True)
            return 0

    def _process_scan(
        self,
        product_name: str,
        project_name: str,
        environment_name: str,
        scan_type: str,
        file_obj,
        filename: str,
        tags: Optional[List[str]],
        branch_tag: Optional[str],
        commit_hash: Optional[str],
        build_id: Optional[str],
        service: Optional[str],
        is_reimport: bool,
        product_type_name: Optional[str] = None,
        source_code_management_uri: Optional[str] = None,
        minimum_severity: Optional[str] = None,
        verified: bool = False,
        test_title: Optional[str] = None,
        version: Optional[str] = None,
        close_old_findings: bool = True,
        do_not_reactivate: bool = False,
        scan_date: Optional[date] = None,
        provenance: Optional[ImportProvenance] = None,
        scan_scope: Optional[object] = None,
        target: Optional[ImportTarget] = None,
        visited_urls: Optional[List[str]] = None,
        content_index=None,
        source_root: Optional[str] = None,
        rule_scope=None,
    ) -> NativeTestImport:

        # Empty multipart values and missing values describe the same logical
        # scan stream. Normalize them before persisting or constructing the
        # reimport boundary so `None` and `""` cannot fork lifecycle history.
        test_title = test_title.strip() if isinstance(test_title, str) else test_title
        test_title = test_title or None
        service = service.strip() if isinstance(service, str) else service
        service = service or None
        branch_tag = branch_tag.strip() if isinstance(branch_tag, str) else branch_tag
        branch_tag = branch_tag or None

        # CIGEN-04 review F1 and F5: the Product, Project, Environment, test title and service names become code (CI
        # pipelines, shell, the agent file). Every import path (v2, v3, the UI, a manual scan) ends here, so a line
        # break or another control character, or a secret-shaped value, is refused before anything is written.
        from services import name_safety
        for label, value in (('The Product name', product_type_name), ('The Project name', product_name),
                             ('The Environment name', environment_name), ('The test title', test_title),
                             ('The service', service)):
            if isinstance(value, str):
                sentence = name_safety.refusal(label, value.strip())
                if sentence:
                    raise ScanValidationError(sentence)

        # IMPORT-FIELD-WIDTHS: the v2 and v3 routes already refused a value longer than its column; the UI and a manual
        # scan reach this point without that check, and the value would raise `DataError` at the flush (an opaque
        # error). Same table and wording as the API (v2 names: product_type_name is the Product, product_name the
        # Project, project_name the Environment); the message names the field and the width, never the value.
        from services.import_field_limits import V2_LIMITS, first_over_limit, TOO_LONG_MSGID
        over = first_over_limit(V2_LIMITS, {
            'product_type_name': product_type_name, 'product_name': product_name, 'project_name': project_name,
            'test_title': test_title, 'service': service, 'branch_tag': branch_tag, 'commit_hash': commit_hash,
            'build_id': build_id, 'version': version,
            # Measured on the address that would be stored (an ignored one is not stored and has no width).
            'source_code_management_uri': http_repository_url(source_code_management_uri)[0],
        })
        if over is not None:
            raise FieldTooLongError(TOO_LONG_MSGID, field=over[0], limit=over[1])
        provenance = provenance or ImportProvenance.system_default()

        # ADV-14: the derived findings' stream (its scan tool and test title) is the application's own; no upload
        # writes into it. Before anything is resolved or created.
        from services.derived_finding_service import reserved_stream_refusal
        refusal = reserved_stream_refusal(target.scan_tool.name if target is not None else scan_type, test_title)
        if refusal:
            raise ScanValidationError(refusal)

        # 0. Early exclusion gate (EXC-01, EXC-02)
        # Evaluates effective exclusion side-effect-free BEFORE any database rows
        # (NativeProduct, NativeProject, NativeEnvironment) are inserted or modified.
        from services.project_policy_service import ProjectPolicyService, ProjectExcludedError
        verdict = ProjectPolicyService.resolve_and_evaluate(
            session=self.db,
            product_name=product_name,
            product_type_name=product_type_name,
        )
        if verdict.is_excluded:
            from utils.audit import log_action
            log_action(
                action='scan_import_rejected',
                target_type='project',
                target_id=str(verdict.project_id) if verdict.project_id else None,
                detail=(
                    f"Scan intake rejected by project exclusion policy: "
                    f"project='{verdict.project_name}', portfolio='{verdict.portfolio_name or 'None'}', "
                    f"reason={verdict.reason_code}"
                ),
                actor=provenance.actor,
            )
            raise ProjectExcludedError(verdict)

        # 1. Resolve the hierarchy and the scanner. A v3 caller hands them in
        # already resolved (IAV-02); v2 finds or creates them by name.
        if target is not None:
            product, environment, scan_tool = self._materialize_target(target, actor=provenance.actor)
            scan_type = target.scan_tool.name
        else:
            product, environment, scan_tool = self._resolve_by_name(
                product_name, project_name, environment_name, scan_type, file_obj,
                product_type_name, source_code_management_uri, actor=provenance.actor)

        # DAST-01: a DAST report of a Product with routing rules goes to the router. Anything else takes the path
        # below, unchanged.
        routes = self._dast_routes(product, scan_tool)
        if routes:
            return self._import_with_routing(
                routes, environment=environment, scan_tool=scan_tool, scan_type=scan_type, file_obj=file_obj,
                filename=filename, product=product, product_name=product_name, project_name=project_name,
                test_title=test_title, service=service, branch_tag=branch_tag, version=version,
                commit_hash=commit_hash, build_id=build_id, scan_date=scan_date, minimum_severity=minimum_severity,
                verified=verified, close_old_findings=close_old_findings, do_not_reactivate=do_not_reactivate,
                is_reimport=is_reimport, tags=tags, source_code_management_uri=source_code_management_uri,
                provenance=provenance, scan_scope=scan_scope,
                parser_name=target.parser_name if target is not None else None,
                allow_arrival_order=bool(target is not None and target.allow_arrival_order),
                visited_urls=visited_urls, content_index=content_index, source_root=source_root)

        # R4 Stream Serialization: acquire a PostgreSQL transaction advisory
        # lock so concurrent imports for the same logical stream are serialized.
        # This MUST wrap the retry / idempotency check so that concurrent imports do not race.
        from services.scan_stream_service import StreamKey, stream_lock_name
        stream_key = stream_lock_name(StreamKey(
            environment.id, scan_tool.id, test_title, service, branch_tag,
        ))
        try:
            import zlib
            # 32-bit positive integer hash for pg advisory xact lock
            lock_id = zlib.crc32(stream_key.encode('utf-8'))
            from sqlalchemy import text
            self.db.execute(text(f"SELECT pg_advisory_xact_lock({lock_id})"))

        except Exception as e:
            logger.error(f"[IMPORT] Stream serialization lock error for '{stream_key}': {e}. Refusing import (fail-closed).")
            raise

        return self._execute_import(
            environment=environment,
            scan_tool=scan_tool,
            scan_type=scan_type,
            file_obj=file_obj,
            filename=filename,
            product=product,
            product_name=product_name,
            project_name=project_name,
            test_title=test_title,
            service=service,
            branch_tag=branch_tag,
            version=version,
            commit_hash=commit_hash,
            build_id=build_id,
            scan_date=scan_date,
            minimum_severity=minimum_severity,
            verified=verified,
            close_old_findings=close_old_findings,
            do_not_reactivate=do_not_reactivate,
            is_reimport=is_reimport,
            tags=tags,
            source_code_management_uri=source_code_management_uri,
            provenance=provenance,
            scan_scope=scan_scope,
            parser_name=target.parser_name if target is not None else None,
            allow_arrival_order=bool(target is not None and target.allow_arrival_order),
            content_index=content_index,
            source_root=source_root,
            rule_scope=rule_scope,
        )

    def _execute_import(
        self,
        environment,
        scan_tool,
        scan_type,
        file_obj,
        filename,
        product,
        product_name,
        project_name,
        test_title,
        service,
        branch_tag,
        version,
        commit_hash,
        build_id,
        scan_date,
        minimum_severity,
        verified,
        close_old_findings,
        do_not_reactivate,
        is_reimport,
        tags,
        source_code_management_uri,
        provenance,
        scan_scope=None,
        parser_name=None,
        allow_arrival_order=False,
        preparsed=None,
        defer=None,
        visited_keys=None,
        visits_sig=None,
        content_index=None,
        index_sig=None,
        source_root=None,
        rule_scope=None,
    ) -> NativeTestImport:
        # DAST-01: `preparsed` (a _Preparsed) hands in this stream's share of a report the router already parsed, and
        # `defer` (a list) asks for no commit: the import is staged and its commit and post-commit steps are appended
        # for the router to run once for every stream. Both None is the import exactly as before.
        # IAV-02: a v3 scanner's parser and dedup hash fields are selected by its
        # catalog parser name; v2 keeps selecting them by the scan_type it was sent.
        identity_type = parser_name or scan_type

        # FDI-R8: this method is where the import actually executes, and it is
        # the only place that needs the declared scope — so it must RECEIVE it.
        # Adding the parameter to import_scan/reimport_scan/_process_scan but not
        # here left `scan_scope` undefined at every reference below, which raised
        # NameError for every new import, not just Trivy ones.
        from services.parsers.base import scan_scope_from_declaration
        declared_scope = scan_scope_from_declaration(scan_scope)

        # If the project was flagged out-of-development, an incoming scan
        # indicates active work / CI pipeline activity. Reactivate it automatically.
        was_out_of_development = bool(getattr(product, 'out_of_development', False))
        if was_out_of_development:
            product.out_of_development = False
            self.db.flush()

        # Retry / Idempotency check: If an identical test with this commit_hash/build_id/scan_tool/title,
        # exact same artifact content and identical semantic import options was already imported (including across midnight boundaries),
        # return the existing test_import. Works for both import_scan and reimport_scan.
        # If the artifact content or options are different, it is a new scan / separate run.
        incoming_artifact_hash = None
        min_sev_norm = (minimum_severity or "").strip().capitalize()
        # FDI-R8: the declared scope is part of the operation's identity. The
        # same artifact + commit + build re-sent with a DIFFERENT scope asks for
        # a different closure, and the idempotent early-return below must not fold
        # the two together. Sorted, so the same classes declared in a different
        # order are the same operation.
        # `None` means "infer authority from the report" while an explicit
        # empty declaration means "close nothing". They have different
        # lifecycle effects and therefore must never share an idempotency key.
        scope_sig = ('inferred' if declared_scope is None
                     else 'declared:' + (','.join(sorted(declared_scope)) or 'empty'))
        opt_sig = (f"opts:{min_sev_norm}:{int(bool(close_old_findings))}:"
                   f"{int(bool(do_not_reactivate))}:{int(bool(verified))}:scope:{scope_sig}")
        # DAST-03: a routed upload's visited_urls decides what closes, so a different list is a different operation
        # (review note 6). Only when the list was sent: every other import keeps its signature as it was.
        if visits_sig:
            opt_sig += f":visits:{visits_sig}"
        # ADV-15 (c), K4: the content index a scan uploads decides what the content check reads, so a different file is
        # a different operation, and the same one again a replay. Only when one was sent: without it the signature
        # stays as it was. A routed upload's parts carry the digest of the file their origin keeps (`index_sig`).
        index_sig = index_sig or (content_index.sha256 if content_index is not None else None)
        if index_sig:
            opt_sig += f":index:{index_sig}"
        # IAV-11: `source_root` changes the paths, and so the identities, the report's findings are stored under: the
        # same file with another root (or none) is a different operation. Only when sent, so every other import keeps
        # its signature. A 16-hex digest of the normalised root: the column holds 200 characters.
        if source_root:
            opt_sig += f":root:{hashlib.sha256(source_root.encode('utf-8')).hexdigest()[:16]}"
        if commit_hash and build_id:
            file_obj.seek(0)
            payload_bytes = file_obj.read()
            file_obj.seek(0)
            incoming_artifact_hash = hashlib.sha256(payload_bytes).hexdigest()

            # Search across all dates (or rolling recent tests) for identical pipeline run
            existing_same_test = (
                self.db.query(NativeTest)
                .join(NativeTestImport, NativeTestImport.test_id == NativeTest.id)
                .filter(
                    NativeTest.environment_id == environment.id,
                    NativeTest.scan_tool_id == scan_tool.id,
                    NativeTest.title == test_title if test_title is not None else NativeTest.title.is_(None),
                    NativeTest.service == service if service is not None else NativeTest.service.is_(None),
                    NativeTest.branch_tag == branch_tag if branch_tag is not None else NativeTest.branch_tag.is_(None),
                    NativeTest.commit_hash == commit_hash,
                    NativeTest.build_id == build_id,
                )
                .order_by(NativeTest.id.desc())
                .first()
            )
            if existing_same_test and existing_same_test.imports:
                for imp in reversed(existing_same_test.imports):
                    if imp.status != 'ok':
                        continue
                    # The columns are the source of truth. The diagnostics text
                    # is only read as a FALLBACK, for imports written before
                    # those columns existed and never backfilled — dropping that
                    # fallback would make every historical retry look like a new
                    # import and re-run it.
                    stored_hash = getattr(imp, 'artifact_hash', None)
                    stored_opts = getattr(imp, 'import_options', None)
                    if (stored_hash is None or stored_opts is None) and imp.diagnostics:
                        for token in imp.diagnostics.split():
                            if stored_hash is None and token.startswith("artifact_hash:"):
                                stored_hash = token.split(":", 1)[1]
                            elif stored_opts is None and token.startswith("opts:"):
                                stored_opts = token
                    if stored_hash is not None and stored_hash == incoming_artifact_hash:
                        if stored_opts is not None and stored_opts != opt_sig:
                            # Changed semantic options (e.g. minimum_severity, close_old_findings)
                            continue
                        logger.info(
                            f"[IMPORT] Idempotent retry detected for {scan_type} ({product_name}/{project_name}) "
                            f"commit={commit_hash} build={build_id}. Returning existing test_import."
                        )
                        if defer is not None:
                            imp._idempotent_replay = True
                            defer.append(_DeferredImport(
                                imp, is_reimport=is_reimport, scan_type=scan_type, product_name=product_name,
                                replay=True,
                                after=(lambda: self._on_reactivated_from_out_of_development(
                                    product, scan_type, actor=provenance.actor)) if was_out_of_development else None))
                            return imp
                        # A replay is still an auditable API action. When it also
                        # reactivates an out-of-development project, both facts
                        # share this commit.
                        self._commit_import_with_audit(
                            imp, provenance=provenance, is_reimport=is_reimport,
                            scan_type=scan_type, product_name=product_name,
                            replay=True,
                        )
                        if was_out_of_development:
                            self._on_reactivated_from_out_of_development(product, scan_type, actor=provenance.actor)
                        imp._idempotent_replay = True
                        return imp

        # 2. Create NativeTest
        effective_scan_date = scan_date or date.today()
        test = NativeTest(
            environment_id=environment.id,
            scan_tool_id=scan_tool.id,
            title=test_title,
            version=version,
            branch_tag=branch_tag,
            commit_hash=commit_hash,
            build_id=build_id,
            service=service,
            scan_date=effective_scan_date,
            tags=tags or []
        )
        self.db.add(test)
        self.db.flush()

        # 3. Parse findings — validated first, then parsed. parse_report() tells
        # us whether the payload was even this scanner's format and whether the
        # run it describes finished, which is what decides close-old authority
        # below. Zero findings alone does not.
        if preparsed is None:
            parse_result, unrecognised = self._parse_report(identity_type, file_obj, filename, source_root)
        else:
            parse_result, unrecognised = preparsed.result, preparsed.unrecognised
        parsed_findings = parse_result.findings

        # The minimum-severity filter decides what gets WRITTEN, never what
        # counts as SEEN. A High-only reimport still observed the Medium
        # findings in the same report; dropping them here would leave them
        # unmatched below and close them as if the scanner had stopped
        # reporting them. `below_threshold` is applied inside the loop instead.
        min_rank = _SEVERITY_RANK.get(minimum_severity, 0) if minimum_severity else 0

        test_import = NativeTestImport(test_id=test.id)
        provenance.apply_to(test_import)
        test_import._idempotent_replay = False
        test_import.status = parse_result.status
        # Idempotency inputs go in their own columns. They used to be encoded
        # into `diagnostics`, which gave every clean import a diagnostic it did
        # not have and put machine state in the field a person reads.
        test_import.artifact_hash = incoming_artifact_hash
        test_import.import_options = opt_sig
        test_import.diagnostics = (
            "; ".join(parse_result.diagnostics)[:1000].strip() or None
            if parse_result.diagnostics else None)
        if unrecognised.counted:
            test_import.severity_unrecognised = unrecognised.total
            test_import.severity_unrecognised_words = unrecognised.top() or None
        test_import.findings_parsed = len(parsed_findings)
        # RPT-01 part 1: what the report says about the run itself (scanner version, rule packs, files, times),
        # evidence for the scan report. NULL when the parser reads none; capped at `scan_meta.MAX_BYTES`.
        test_import.scan_metadata = scan_meta.cap(
            scan_meta.with_declared((parse_result.coverage or {}).get('scan_meta')))
        self.db.add(test_import)
        self.db.flush()

        if parse_result.format_valid is False:
            # Not this scanner's format at all. Nothing is written, nothing is
            # closed, and the import is recorded as a failure so it cannot be
            # mistaken for a clean scan in history or by the API.
            test_import.close_skip_reason = 'report_format_invalid'
            logger.warning(
                f"[IMPORT] Rejected {scan_type} report '{filename}' for {product_name}/"
                f"{project_name}: {test_import.diagnostics}")
            if defer is not None:
                defer.append(_DeferredImport(test_import, is_reimport=is_reimport, scan_type=scan_type,
                                             product_name=product_name))
                return test_import
            self._commit_import_with_audit(
                test_import, provenance=provenance, is_reimport=is_reimport,
                scan_type=scan_type, product_name=product_name,
            )
            return test_import

        # Check out-of-order late arrival: is this the newest RUN in this exact
        # stream, and can that be established at all?
        has_newer_completed_scan = False
        # The verdict is recorded on every observation this import writes, so
        # `source_provenance` reads the decision instead of re-deriving it. A
        # first import in a stream has no peer to be out of order with. Regular
        # imports with optional dedup can also update a canonical finding, so
        # they must not bypass ordering merely by using the import endpoint.
        run_status = 'authoritative'
        if is_reimport or product.dedup_enabled:
            run_status, _authority_reason = self._is_authoritative_run(
                environment.id, scan_tool.id, test_title, service, branch_tag,
                test, test_import, allow_arrival_order=allow_arrival_order)
            # A run whose position is contradicted by evidence we hold, or
            # which cannot be proven current, does not write canonical
            # evidence: 'superseded' is proven older, 'unknown' means a
            # same-day peer declares a position this run cannot be reconciled
            # with, and 'unordered' means NO run in the stream can prove its
            # position — the arrival may be older than the accepted run, and
            # writing it as current would be the same overrule with weaker
            # evidence. All three stay in the history as a record of what that
            # run saw (Tur 8, R3/R4: close-old was already blocked for
            # 'unordered'; the canonical write is blocked now too).
            has_newer_completed_scan = (run_status != 'authoritative')

        new_count = 0
        closed_count = 0
        reactivated_count = 0
        untouched_count = 0

        seen_finding_ids = set()
        counted_finding_ids = set()
        observations_by_finding_id = {}
        # Finding SIEM events must not leave the process before the import is
        # durable.  In particular, the final exclusion gate can still roll the
        # whole transaction back after parsing; queueing an ORM object before
        # that gate used to publish findings that never committed.
        siem_events = []

        # One import is a set of finding identities. Some scanners can emit
        # the same identity more than once (for example through two dependency
        # paths); dedup correctly resolves both parser rows to one canonical
        # finding, and the observation ledger's unique constraint correctly
        # permits only one row for it. Keep that single pending ORM row updated
        # instead of inserting a duplicate and discovering it at commit time.
        observation_rank = {
            'seen_unchanged': 1,
            'seen_updated': 2,
            'reactivated': 3,
            'relocated': 3,     # SAST-05: the same finding, its line moved; the decision on it kept
            'closed': 3,
            'new': 4,
        }

        def record_observation(finding_id, outcome, evidence_fingerprint):
            existing_observation = observations_by_finding_id.get(finding_id)
            if existing_observation is not None:
                if observation_rank[outcome] > observation_rank[existing_observation.outcome]:
                    existing_observation.outcome = outcome
                # Canonical finding fields are updated in parser order, so the
                # final duplicate occurrence supplies the final fingerprint.
                existing_observation.evidence_fingerprint = evidence_fingerprint
                return existing_observation

            observation = NativeFindingObservation(
                test_import_id=test_import.id,
                finding_id=finding_id,
                test_id=test.id,
                environment_id=environment.id,
                scan_tool_id=scan_tool.id,
                test_title=test_title,
                service=service,
                outcome=outcome,
                evidence_fingerprint=evidence_fingerprint,
                scan_date=test.scan_date,
                commit_hash=commit_hash,
                build_id=build_id,
                run_authority=run_status,
            )
            observations_by_finding_id[finding_id] = observation
            self.db.add(observation)
            return observation

        # Newly-created findings eligible for proactive AI triage (Critical/
        # High/Medium only — Low/Info are excluded to bound LLM call volume).
        # Collected during the creation loop below, dispatched after commit.
        ai_review_eligible = []
        no_fix_candidate_ids = []
        # FDI-08: which classes a report may close is decided by the class tags
        # its findings carry, so the same vocabulary is read here and in the
        # parser that declared what it scanned.
        from services.parsers.base import (
            CLASS_LICENSE, CLASS_VULNERABILITY, scan_class_from_tags)
        no_fix_purl_hints = {}

        # 1. Dedup pre-fetch cache & parser hash fields
        hash_fields = self.dedup_service.get_hash_fields(identity_type)
        dedup_cache = None
        if product.dedup_enabled or is_reimport:
            dedup_cache = self.dedup_service.build_dedup_cache(
                product,
                environment.id,
                scan_tool_id=scan_tool.id,
                test_title=test_title,
                service=service,
                branch_tag=branch_tag,
                restrict_to_scan_stream=is_reimport,
            )

        # 1b. SAST-05: a false-positive SAST finding whose line moved comes back under a new tool id and hash. Found
        # by its line-independent identity, over the whole report at once, because whether a match is unambiguous
        # depends on every row: see DedupService.plan_sast_relocations. Not for a run we could not place.
        sast_relocations = {}
        if dedup_cache is not None and not has_newer_completed_scan:
            sast_relocations = self._plan_sast_relocations(
                parsed_findings, dedup_cache, hash_fields, identity_type, product, environment.id,
                scan_tool.id, test_title, service, min_rank)
        relocated = []      # (finding, old line, old tool id)

        # 2. Priority Engine, Vuln Intel & Env Score
        from services.priority_service import PriorityService, bulk_lookup_vuln_intel, _env_score
        from services.threat_intel_service import first_found_epss
        engine = PriorityService(session=self.db).get_engine_for_product(product.id)
        # ADV-12: a finding the scanner reported only under a GHSA id gets the CVE our advisory table names for it,
        # in its own column; `cve` stays the scanner's. Same resolver as the backfill and the advisory sync.
        from services.advisory_identity import normalize_ghsa_id, resolve_ghsa_cves
        ghsa_resolved = resolve_ghsa_cves(self.db, {
            normalize_ghsa_id(getattr(pf, 'advisory_id', '')) for pf in parsed_findings
            if not (pf.cve or '').strip()} - {None})

        def pf_identity(pf):
            """(advisory_id, resolved_cve, effective CVE) of a parsed finding."""
            advisory_id = normalize_ghsa_id(getattr(pf, 'advisory_id', ''))
            resolved = ghsa_resolved.get(advisory_id) if not (pf.cve or '').strip() else None
            return advisory_id, resolved, (pf.cve if (pf.cve or '').strip() else resolved)

        vuln_intel_map = bulk_lookup_vuln_intel(pf_identity(pf)[2] for pf in parsed_findings)
        env_score = _env_score(product)

        # 3. SLA days map precomputation (per severity -- at most 5 distinct values)
        sla_days_map = {
            sev: SLAService.get_sla_days(sev, product.id, session=self.db)
            for sev in ('Critical', 'High', 'Medium', 'Low', 'Info')
        }

        # 4. Separate cache for get_priority_adjusted_sla_days
        priority_sla_cache = {}

        # 5. FP pattern counts cache
        fp_counts_cache = {}

        # BUG-06: every row that lands on a finding in this import contributes
        # to ONE severity decision, applied after the loop: the highest severity
        # among them, whatever the report's order, and at most one change and
        # one note per finding. Applying each row as it came made one finding
        # flip High → Info → High → Low within a second and keep the tightest
        # deadline it passed through.
        severity_by_finding = {}
        # CPE-02 part 3: finding id -> (finding, its scanner evidence joined over this import's rows), written once
        # after the loop (`_store_scanner_evidence`). Not for a run we could not place, nor a row below the threshold.
        evidence_by_finding = {}
        created_finding_ids = set()
        # Findings whose stored identity this import replaced with the advisory
        # identity (a collapsed survivor, or an old coarse hash). A severity
        # change there is our correction, not the scanner's (user decision,
        # 2026-09-29), so its deadline starts today.
        identity_corrected_ids = set()
        # PARSE-08: finding id -> (finding, the scanner's suppression combined over its rows), for the findings
        # `scanner_suppression_service` must look at after the loop. Not for a run we could not place.
        from services import scanner_suppression_service as suppressions
        suppression_by_finding = {}
        # PARSE-08: finding id -> the observation outcome its report row would have had if the loop had not reactivated
        # it, for the findings the loop counted as reactivated. A finding closed as mitigated that arrives suppressed is
        # reactivated here and made a false positive below; it is then counted as the seen finding it is.
        reactivated_as = {}

        def note_suppression(finding, pf):
            suppression = getattr(pf, 'suppression', None)
            if has_newer_completed_scan or not suppressions.needs_review(finding, suppression):
                return
            if finding.id in suppression_by_finding:
                suppression = suppressions.combine(suppression_by_finding[finding.id][1], suppression)
            suppression_by_finding[finding.id] = (finding, suppression)

        # 6. Process findings
        for pf in parsed_findings:
            if pf.cwe and _cwe_may_imply_owasp(pf, scan_type):
                from services.standards_data import get_owasp_tags_for_cwe
                curated_owasp = get_owasp_tags_for_cwe(pf.cwe)
                if curated_owasp:
                    cur_tags = list(pf.tags or [])
                    pf.tags = cur_tags + [t for t in curated_owasp if t not in cur_tags]

            hash_code = self.dedup_service.compute_hash(pf, identity_type, fields=hash_fields)
            legacy_hash_code = self.dedup_service.compute_legacy_hash(pf, identity_type)
            below_threshold = min_rank and _SEVERITY_RANK.get(pf.severity, 0) < min_rank
            # SECRETS-01 D6: the display text is redacted once, here, after the hash has read `pf`. The columns are
            # written from `pf_display` and the evidence fingerprint is computed from it too, so the stored side and
            # the report side compare redacted with redacted (an unchanged report is not `evidence_changed`).
            pf_display = _DisplayView(pf, _scanner_masks_its_own_text(scan_tool, pf))

            existing_finding = None
            match_type = None

            if product.dedup_enabled or is_reimport:
                existing_finding, match_type = self.dedup_service.find_duplicate(
                    pf, hash_code, product, environment.id, dedup_cache=dedup_cache,
                    scan_tool_id=scan_tool.id, legacy_hash_code=legacy_hash_code,
                    scan_type=identity_type,
                )
                if existing_finding is None and id(pf) in sast_relocations:
                    existing_finding, match_type = sast_relocations[id(pf)], 'sast_identity'

            if below_threshold:
                # Reported by the scanner, just below the caller's write
                # threshold. It is still SEEN — record observation so gate/history ledger
                # is complete, and mark it so close-old leaves it alone, but do not update fields.
                if existing_finding is not None:
                    seen_finding_ids.add(existing_finding.id)
                    new_fingerprint = self._evidence_fingerprint(pf_display)
                    old_fingerprint = self._evidence_fingerprint(existing_finding)
                    bt_outcome = 'seen_updated' if new_fingerprint != old_fingerprint else 'seen_unchanged'
                    record_observation(existing_finding.id, bt_outcome, new_fingerprint)
                continue

            if existing_finding:
                seen_finding_ids.add(existing_finding.id)
                _apply_dast_route(existing_finding, pf)
                first_counted_occurrence = existing_finding.id not in counted_finding_ids
                new_fingerprint = self._evidence_fingerprint(pf_display)
                old_fingerprint = self._evidence_fingerprint(existing_finding)
                evidence_changed = (new_fingerprint != old_fingerprint)

                # Outcome tracking for observation
                obs_outcome = 'seen_unchanged'

                if has_newer_completed_scan:
                    # Out-of-order late arrival: do NOT overwrite canonical evidence or change active/mitigated state
                    if first_counted_occurrence:
                        untouched_count += 1
                    obs_outcome = 'seen_unchanged' if not evidence_changed else 'seen_updated'
                else:
                    if match_type == 'legacy_hash':
                        logger.info(
                            "[IMPORT] Finding #%s matched by legacy hash; upgrading identity "
                            "(%s -> %s, algorithm %s -> %s)",
                            existing_finding.id, legacy_hash_code, hash_code,
                            existing_finding.hash_algorithm, self.dedup_service.HASH_ALGORITHM_VERSION,
                        )
                        existing_finding.hash_code = hash_code
                        existing_finding.hash_algorithm = self.dedup_service.HASH_ALGORITHM_VERSION
                        if dedup_cache is not None:
                            by_uid, by_hash = dedup_cache
                            legacy_key = (scan_tool.id, legacy_hash_code)
                            by_hash.pop(legacy_key, None)
                            if hash_code:
                                by_hash[(scan_tool.id, hash_code)] = existing_finding
                        if self._has_advisory_identity(existing_finding, identity_type):
                            identity_corrected_ids.add(existing_finding.id)
                    elif (match_type == 'unique_id' and hash_code
                          and existing_finding.hash_code != hash_code
                          and self._has_advisory_identity(existing_finding, identity_type)):
                        # BUG-06 (ii): the stored hash predates the advisory
                        # identity. Refreshing it here heals the row on its next
                        # reimport, so a later lockfile move is matched by the
                        # hash instead of becoming a new finding. Only rows whose
                        # identity BUG-06 changed: refreshing every stale CVE
                        # hash would also mark their verifications stale.
                        stale_key = (scan_tool.id, existing_finding.hash_code)
                        existing_finding.hash_code = hash_code
                        existing_finding.hash_algorithm = self.dedup_service.HASH_ALGORITHM_VERSION
                        if dedup_cache is not None:
                            by_uid, by_hash = dedup_cache
                            if by_hash.get(stale_key) is existing_finding:
                                by_hash.pop(stale_key)
                            by_hash.setdefault((scan_tool.id, hash_code), existing_finding)
                        identity_corrected_ids.add(existing_finding.id)
                    elif (match_type == 'unique_id' and identity_type == 'Dependency Check Scan' and hash_code
                          and existing_finding.hash_code != hash_code
                          and ((pf.component_name and pf.component_name != existing_finding.component_name)
                               or (pf.component_version
                                   and pf.component_version != existing_finding.component_version))):
                        # ADV-28-F1: the parser now names a collapsed jar after itself, and the update below writes
                        # that name into the row. Its hash, built from the old name, would stay behind: a later path
                        # change would then miss the row and record a duplicate (migration 093's lesson). Only the
                        # identity follows; the row is not "corrected" for its SLA (user decision K3, 2026-10-16:
                        # the severity did not change, so the deadline stays).
                        stale_key = (scan_tool.id, existing_finding.hash_code)
                        existing_finding.hash_code = hash_code
                        existing_finding.hash_algorithm = self.dedup_service.HASH_ALGORITHM_VERSION
                        if dedup_cache is not None:
                            by_uid, by_hash = dedup_cache
                            if by_hash.get(stale_key) is existing_finding:
                                by_hash.pop(stale_key)
                            by_hash.setdefault((scan_tool.id, hash_code), existing_finding)

                    if match_type == 'sast_identity':
                        # SAST-05: the finding itself moves to the new line; its false-positive decision stays on
                        # it. The tool's id, the hash and the title (which names the line) follow the report.
                        relocated.append((existing_finding, existing_finding.line,
                                          existing_finding.unique_id_from_tool))
                        old_uid_key = self.dedup_service.uid_key(scan_tool.id, existing_finding.unique_id_from_tool)
                        stale_key = (scan_tool.id, existing_finding.hash_code)
                        existing_finding.unique_id_from_tool = pf.unique_id_from_tool
                        existing_finding.hash_code = hash_code
                        existing_finding.hash_algorithm = self.dedup_service.HASH_ALGORITHM_VERSION
                        existing_finding.title = pf.title
                        by_uid, by_hash = dedup_cache
                        if old_uid_key is not None and by_uid.get(old_uid_key) is existing_finding:
                            by_uid.pop(old_uid_key)
                        new_uid_key = self.dedup_service.uid_key(scan_tool.id, pf.unique_id_from_tool)
                        if new_uid_key is not None:
                            by_uid.setdefault(new_uid_key, existing_finding)
                        if by_hash.get(stale_key) is existing_finding:
                            by_hash.pop(stale_key)
                        if hash_code:
                            by_hash.setdefault((scan_tool.id, hash_code), existing_finding)
                    if pf.sast_identity and existing_finding.sast_identity != pf.sast_identity:
                        # SAST-05: an older finding gets its identity on its next import (no backfill).
                        existing_finding.sast_identity = pf.sast_identity

                    if (match_type == 'unique_id' and identity_type == 'Dependency Check Scan'
                            and (existing_finding.component_version or '').startswith(' ')
                            and not (pf.component_version or '').startswith(' ')):
                        # PARSE-07 (D1): a row stored with its embedded-archive
                        # name split at the last colon. Migration 166 repairs
                        # them all, but in a rolling deploy an old pod can still
                        # write one after it ran. Same repair: the parser's
                        # reading, an empty version included (the update below
                        # skips empty values), and the hash it gives.
                        existing_finding.component_name = pf.component_name
                        existing_finding.component_version = pf.component_version
                        if hash_code and existing_finding.hash_code != hash_code:
                            stale_key = (scan_tool.id, existing_finding.hash_code)
                            existing_finding.hash_code = hash_code
                            existing_finding.hash_algorithm = self.dedup_service.HASH_ALGORITHM_VERSION
                            if dedup_cache is not None:
                                by_uid, by_hash = dedup_cache
                                if by_hash.get(stale_key) is existing_finding:
                                    by_hash.pop(stale_key)
                                by_hash.setdefault((scan_tool.id, hash_code), existing_finding)

                    if not existing_finding.active:
                        is_suppressed = existing_finding.false_p or existing_finding.risk_accepted
                        if is_suppressed or do_not_reactivate:
                            if first_counted_occurrence:
                                untouched_count += 1
                            obs_outcome = 'seen_unchanged' if not evidence_changed else 'seen_updated'
                        else:
                            existing_finding.active = True
                            existing_finding.mitigated = None
                            if first_counted_occurrence:
                                reactivated_count += 1
                                reactivated_as[existing_finding.id] = (
                                    'seen_updated' if evidence_changed else 'seen_unchanged')
                            obs_outcome = 'reactivated'
                    else:
                        if first_counted_occurrence:
                            untouched_count += 1
                        if evidence_changed:
                            obs_outcome = 'seen_updated'
                            if existing_finding.id in reactivated_as:
                                reactivated_as[existing_finding.id] = 'seen_updated'

                    # ADV-12: an older finding gets its advisory identity on the next import.
                    pf_advisory_id, pf_resolved_cve, _ = pf_identity(pf)
                    if pf_advisory_id and not existing_finding.advisory_id:
                        existing_finding.advisory_id = pf_advisory_id
                    if (pf_advisory_id and not (pf.cve or '').strip() and not (existing_finding.cve or '').strip()
                            and existing_finding.resolved_cve != pf_resolved_cve):
                        existing_finding.resolved_cve = pf_resolved_cve
                        _compute_and_store_priority(
                            existing_finding, product, self.db,
                            vuln_intel_map=vuln_intel_map, env_score=env_score, engine=engine,
                            sla_cache=priority_sla_cache)

                    # Update fields if needed
                    old_file_path = existing_finding.file_path
                    old_line = existing_finding.line
                    # SECRETS-01 D6: the stored display text is redacted; `pf` is not (its fields fed the hash above).
                    existing_finding.description = pf_display.description
                    existing_finding.mitigation = pf_display.mitigation
                    existing_finding.refs = pf.refs
                    if pf.cwe:
                        existing_finding.cwe = pf.cwe
                    if pf.file_path:
                        existing_finding.file_path = pf.file_path
                    if pf.line is not None:
                        existing_finding.line = pf.line
                    if pf.title and pf.title != (existing_finding.title or ''):
                        stored_title = existing_finding.title or ''
                        if not stored_title or (
                            old_file_path and (
                                (old_line is not None and stored_title.endswith(f' ({old_file_path}:{old_line})'))
                                or stored_title.endswith(f' ({old_file_path})')
                            )
                        ):
                            existing_finding.title = pf.title
                    if pf.component_name:
                        existing_finding.component_name = pf.component_name
                    if pf.component_version:
                        existing_finding.component_version = pf.component_version
                    # A reimport fills the licence metadata in as well, so the
                    # first scan after FDI-08 populates rows a scan created
                    # before the columns existed.
                    new_license_category = (getattr(pf, 'license_category', '') or '')
                    if new_license_category:
                        existing_finding.license_category = new_license_category
                    new_license_name = (getattr(pf, 'license_name', '') or '')
                    if new_license_name:
                        existing_finding.license_name = new_license_name
                    if getattr(pf, 'license_confidence', None) is not None:
                        existing_finding.license_confidence = pf.license_confidence
                    if getattr(pf, 'dast_evidence', None):
                        existing_finding.dast_evidence = pf.dast_evidence
                    _apply_os_state(existing_finding, pf)
                    _merge_row_evidence(evidence_by_finding, existing_finding, pf)
                    if pf.tags:
                        existing_tags = list(existing_finding.tags or [])
                        existing_finding.tags = existing_tags + [tag for tag in pf.tags if tag not in existing_tags]
                    effective_cwe = pf.cwe or existing_finding.cwe
                    if effective_cwe and _cwe_may_imply_owasp(pf, scan_type):
                        from services.standards_data import get_owasp_tags_for_cwe
                        eff_owasp = get_owasp_tags_for_cwe(effective_cwe)
                        if eff_owasp:
                            existing_tags = list(existing_finding.tags or [])
                            existing_finding.tags = existing_tags + [t for t in eff_owasp if t not in existing_tags]

                    # Severity: collected here, decided once after the loop.
                    _merge_row_severity(severity_by_finding, existing_finding, pf)

                # An AUTHORITATIVE run that changed this finding's evidence has
                # changed the inputs any automatic no-fix decision was made
                # against — the component, the version, the mitigation text.
                # Nothing here goes through `record_lifecycle_event`, so the
                # revalidation hook on that path never fired for a reimport,
                # and an acceptance kept resting on a version this very import
                # had just replaced. A run we could not place must NOT trigger
                # it: it is historical evidence and cannot invalidate the
                # current decision.
                if evidence_changed and not has_newer_completed_scan:
                    try:
                        from services.no_fix_auto_ra_service import (
                            revalidate_tracking_for_finding)
                        revalidate_tracking_for_finding(
                            self.db, existing_finding.id,
                            reason=f'reimport {test_import.id} changed the finding evidence')
                    except Exception:
                        logger.warning(
                            "[IMPORT] No-Fix revalidation failed for finding #%s",
                            existing_finding.id, exc_info=True)

                if match_type == 'sast_identity':
                    obs_outcome = 'relocated'
                counted_finding_ids.add(existing_finding.id)
                record_observation(existing_finding.id, obs_outcome, new_fingerprint)
                note_suppression(existing_finding, pf)

            if not existing_finding:
                # IAV-00 K8: a scanner's own per-finding confirmation is kept,
                # recorded as the scanner's, apart from the blanket upload flag.
                scanner_verified = getattr(pf, 'verified', None) is True
                pf_advisory_id, pf_resolved_cve, pf_effective_cve = pf_identity(pf)
                # Create new finding
                new_finding = NativeFinding(
                    test_id=test.id,
                    title=pf.title,
                    severity=pf.severity,
                    # SECRETS-01 D6: display text only; identity (uid, hash, title) comes from `pf` unchanged.
                    description=pf_display.description,
                    mitigation=pf_display.mitigation,
                    steps_to_reproduce=pf_display.steps_to_reproduce,
                    refs=pf.refs,
                    component_name=pf.component_name,
                    component_version=pf.component_version,
                    file_path=pf.file_path,
                    line=pf.line,
                    cve=pf.cve,
                    advisory_id=pf_advisory_id,
                    resolved_cve=pf_resolved_cve,
                    cwe=pf.cwe,
                    cvssv3_score=pf.cvssv3_score,
                    unique_id_from_tool=pf.unique_id_from_tool,
                    hash_code=hash_code,
                    hash_algorithm=self.dedup_service.HASH_ALGORITHM_VERSION,
                    sast_identity=pf.sast_identity or None,
                    tags=pf.tags,
                    date=date.today(),
                    verified=bool(verified or scanner_verified),
                    # Trivy states the licence's own category/confidence; stored
                    # rather than re-derived from the name (FDI-08).
                    license_category=(getattr(pf, 'license_category', '') or '') or None,
                    license_confidence=getattr(pf, 'license_confidence', None),
                    license_name=(getattr(pf, 'license_name', '') or '') or None,
                    dast_evidence=getattr(pf, 'dast_evidence', None),
                    # ADV-23: the OS package's system and the distribution's fix status, as the report states them.
                    os_family=(getattr(pf, 'os_family', '') or '') or None,
                    os_release=(getattr(pf, 'os_release', '') or '') or None,
                    vendor_fix_status=(getattr(pf, 'vendor_fix_status', None) or '') or None,
                    # EPSS when first found (FDI-10): written here, on creation
                    # only, from the bulk lookup above. A reimport never
                    # touches it; the live value always comes from NativeVulnIntel.
                    epss_score=first_found_epss(pf_effective_cve, vuln_intel_map),
                    # Provenance for that flag. Imports set `verified` blanket-true
                    # for every finding in a scan when the caller asks for it, which
                    # is an assertion by the importing tool — not a per-finding human
                    # or CI attestation. Recording the source keeps the two apart.
                    verified_source=(VS_IMPORT if verified
                                     else VS_SCANNER if scanner_verified else None),
                    verified_at=(datetime.now(timezone.utc).replace(tzinfo=None)
                                 if verified or scanner_verified else None),
                )
                
                # Calculate SLA. A licence is not a vulnerability (FDI-00 Decision 7) and
                # gets no remediation deadline; everything else — package, OS,
                # SECRET, misconfiguration — keeps its deadline.
                #
                # The first version of this gate tested `== CLASS_VULNERABILITY`,
                # which also stripped the SLA from secret findings: a High secret
                # lost its remediation deadline. FDI-R7. The test is therefore
                # "not a licence", never "is a vulnerability".
                finding_is_not_licence = (
                    scan_class_from_tags(pf.tags) != CLASS_LICENSE)
                if finding_is_not_licence:
                    new_finding.sla_expiration_date = _initial_deadline(pf.severity, sla_days_map)

                _apply_dast_route(new_finding, pf)
                self.db.add(new_finding)
                self.db.flush()
                created_finding_ids.add(new_finding.id)
                # The creating row is one of this finding's rows too; without it a
                # lower row later in the report would "win" against nothing.
                _merge_row_severity(severity_by_finding, new_finding, pf)
                _merge_row_evidence(evidence_by_finding, new_finding, pf)
                if new_finding.verified:
                    # The evidence fingerprint needs the finding's id and hash,
                    # so it can only be taken after the flush. Recording it here
                    # means this verification goes stale by itself the moment the
                    # scanned revision or the finding's identity changes, instead
                    # of staying silently true against evidence that is gone.
                    from .verification_service import evidence_fingerprint
                    new_finding.verified_evidence = evidence_fingerprint(new_finding)
                _compute_and_store_priority(
                    new_finding, product, self.db,
                    vuln_intel_map=vuln_intel_map, env_score=env_score, engine=engine, sla_cache=priority_sla_cache
                )
                seen_finding_ids.add(new_finding.id)
                counted_finding_ids.add(new_finding.id)
                new_count += 1
                if dedup_cache is not None:
                    by_uid, by_hash = dedup_cache
                    uid_key = self.dedup_service.uid_key(scan_tool.id, new_finding.unique_id_from_tool)
                    if uid_key is not None and uid_key not in by_uid:
                        by_uid[uid_key] = new_finding
                    if new_finding.hash_code:
                        hash_key = (scan_tool.id, new_finding.hash_code)
                        if hash_key not in by_hash:
                            by_hash[hash_key] = new_finding
                _check_fp_pattern(new_finding, self.db, fp_counts_cache=fp_counts_cache)
                # Licences are outside AI review and No-Fix auto-RA as well: both
                # reason about exploitability and remediation, neither of which a
                # licence obligation has (FDI-00 Decision 7). Secret and
                # misconfiguration findings are security work and stay in —
                # gating on `== CLASS_VULNERABILITY` here silently dropped them
                # too (FDI-R7).
                if finding_is_not_licence:
                    if _SEVERITY_RANK.get(new_finding.severity, 0) >= _SEVERITY_RANK['Medium']:
                        ai_review_eligible.append({'id': new_finding.id, 'severity': new_finding.severity})
                    no_fix_candidate_ids.append(new_finding.id)
                if getattr(pf, 'ecosystem', None) or getattr(pf, 'purl_namespace', None):
                    no_fix_purl_hints[new_finding.id] = (getattr(pf, 'ecosystem', None), getattr(pf, 'purl_namespace', None))
                siem_events.append((new_finding, 'finding_new'))

                record_observation(
                    new_finding.id, 'new', self._evidence_fingerprint(pf_display))
                note_suppression(new_finding, pf)

        _store_scanner_evidence(self.db, evidence_by_finding, created_finding_ids)

        self._settle_severities(
            severity_by_finding, created_finding_ids, identity_corrected_ids, product,
            sla_days_map=sla_days_map, ai_review_eligible=ai_review_eligible,
            priority_kwargs=dict(vuln_intel_map=vuln_intel_map, env_score=env_score,
                                 engine=engine, sla_cache=priority_sla_cache))

        # PARSE-08 (K1 = a): a result the scanner reported suppressed becomes a false positive; one this path closed
        # that the report no longer suppresses reopens. Same transaction as the import, after the severities.
        if suppression_by_finding:
            tool = (parse_result.coverage or {}).get('tool_name') or scan_type
            suppression_stats = suppressions.apply_import_suppressions(
                self.db, suppression_by_finding, tool=tool, test_import_id=test_import.id,
                allow_reopen=not do_not_reactivate)
            applied = set(suppression_stats['applied'])
            if applied:
                # The developer closed these in source: no LLM review for them.
                ai_review_eligible[:] = [item for item in ai_review_eligible if item['id'] not in applied]
            for finding_id in suppression_stats['applied']:
                # Closed as mitigated before, arrives suppressed: the loop reactivated it so that the suppression path
                # could close it as what the scanner says it is. It is not open again, so it is not a reactivation: it
                # counts as a finding seen in a state that did not open it, like a false positive seen again (and like
                # an open finding that arrives suppressed), and its observation says so. A relocated finding is still
                # relocated.
                if finding_id in reactivated_as:
                    reactivated_count -= 1
                    untouched_count += 1
                    observation = observations_by_finding_id[finding_id]
                    if observation.outcome == 'reactivated':
                        observation.outcome = reactivated_as[finding_id]
            for finding_id in suppression_stats['reopened']:
                # Counted as untouched in the loop (a false positive is left alone there); reopened now.
                untouched_count -= 1
                reactivated_count += 1
                finding = suppression_by_finding[finding_id][0]
                record_observation(finding_id, 'reactivated', self._evidence_fingerprint(finding))

        # 5. Close old findings if re-import.
        #
        # Only a report we positively know is well-formed AND describes a
        # finished scan may close findings it did not mention. A `{}` payload, a
        # different scanner's JSON, or a run that reported executionSuccessful=
        # false all parse to zero findings and would otherwise mitigate every
        # open finding in the stream. Unknown is not permission.
        # SAST-05: every carried decision is audited, in the import's own transaction.
        if relocated:
            from utils.audit import log_action, system_actor
            for finding, old_line, old_uid in relocated:
                log_action(
                    'sast_finding_relocated', target_type='finding', target_id=str(finding.id),
                    detail=(f"Finding #{finding.id} ({finding.file_path}) moved from line {old_line} to line "
                            f"{finding.line} in import #{test_import.id}: same rule, file and code line. It stays "
                            f"a false positive. Tool id {old_uid} -> {finding.unique_id_from_tool}."),
                    session=self.db, commit=False, actor=system_actor('Import service'))

        if is_reimport and close_old_findings and not parse_result.may_close_old:
            test_import.close_skip_reason = f"report_incomplete: status={parse_result.status}"
            logger.warning(
                f"[IMPORT] Skipping close-old for {scan_type} report '{filename}' "
                f"({product_name}/{project_name}): status={parse_result.status}"
                + (f" — {test_import.diagnostics}" if test_import.diagnostics else ""))

        # FDI-08: the classes this report authoritatively describes, when the
        # parser declares them (`None` = no claim, e.g. Dependency-Check).
        #
        # FDI-R6: an EMPTY set is not "every class". Trivy omits empty finding
        # arrays, so a report naming no class is a report that cannot say which
        # scanners ran — and reading that as authority over all of them is how a
        # `Results: []` upload closed the licences a licence scan had just
        # created. Absence of a class claim is not permission.
        #
        # `scan_scope` is the trusted half: the caller (a CI job) knows which
        # scanners it ran and may declare them. When declared, that wins over
        # anything inferred from the file.
        # `declared_scope` is the trusted half — resolved once at the top of this
        # method so the idempotency signature and the close decision cannot
        # disagree about what the caller declared.
        if declared_scope is not None:
            close_scope = declared_scope
        elif parse_result.scanned_classes is None:
            # The parser makes no class claim at all (a single-class tool that
            # cannot mix classes) — un-scoped closing, exactly as before.
            close_scope = None
        else:
            close_scope = parse_result.scanned_classes
        names_no_class = close_scope is not None and not close_scope
        # SEMGREP-CLOSE-RULES-01: the same for the rules of a Semgrep Run scan. A report that lists none closes nothing.
        names_no_rule = rule_scope is not None and rule_scope.names_no_rule
        skipped_by_class = 0
        kept_open_unvisited = 0
        kept_open_rule = 0
        # ADV-15 (Q1 = A): whether this run's content index replaces the lists of the stream's earlier runs. Set below
        # only where the run closes: the authority to close their package findings is the authority over their lists.
        replaces_scan_lists = False

        if is_reimport and close_old_findings and parse_result.may_close_old:
            # Reimport lifecycle is isolated to one logical scan stream. A
            # Trivy Code report must never close findings from a Trivy
            # Container (or arm64) report merely because both use the same
            # parser/scan-tool name.
            #
            # Late-arrival protection: If a newer scan in this same stream has
            # already completed, an out-of-order older pipeline run must NOT
            # close findings that the newer scan left active.
            run_status, authority_reason = self._is_authoritative_run(
                environment.id, scan_tool.id, test_title, service, branch_tag,
                test, test_import, allow_arrival_order=allow_arrival_order)
            # Closing is destructive and unrecoverable, so it needs PROOF that
            # this is the latest run — not merely the absence of proof that it
            # is not. 'unknown' fails closed here even though it does not above.
            #
            # FDI-R6: a run that cannot say which classes it scanned has the same
            # problem — it cannot prove a licence finding is gone, because it
            # never claimed to have looked for licences.
            if names_no_class:
                authority_reason = (
                    "the report names no scan class and the run declared no "
                    "scanner scope, so it has no authority over any finding"
                )
            elif names_no_rule:
                authority_reason = 'the report lists no Semgrep rule, so it has no authority over any finding'
            has_newer_completed_scan = (run_status != 'authoritative') or names_no_class or names_no_rule

            if has_newer_completed_scan:
                test_import.close_skip_reason = (
                    ('no_scan_class: ' if names_no_class else 'no_rule_list: ' if names_no_rule
                     else f'run_{run_status}: ')
                    + str(authority_reason))[:500]
                logger.warning(
                    f"[IMPORT] Skipping close-old for {scan_type} report '{filename}' "
                    f"({product_name}/{project_name}): {authority_reason}."
                )
            else:
                # A complete report of the stream's newest run, closing. It speaks for the earlier runs' package
                # findings too, unless its scope leaves vulnerabilities out (a licence-only Trivy run), and the
                # content lists serve only those.
                replaces_scan_lists = close_scope is None or CLASS_VULNERABILITY in close_scope
                active_findings = self.db.query(NativeFinding).join(NativeTest).filter(
                    *self.dedup_service.scan_stream_filters(
                        environment.id, scan_tool.id, test_title, service,
                        branch_tag=branch_tag, include_branch=False
                    ),
                    NativeFinding.active == True
                ).all()

                for f in active_findings:
                    if f.id not in seen_finding_ids:
                        # FDI-08: a report may only close findings of the
                        # classes it actually scanned. Trivy scans
                        # vulnerabilities, licences, secrets and
                        # misconfigurations in one tool, and `--scanners
                        # license` produces a complete, authoritative report
                        # about licences ALONE — reading "not mentioned" as
                        # "gone" there mitigated every open vulnerability in the
                        # stream. Empty/absent means the report named no class
                        # (`"Results": null`), which stays authoritative about
                        # the whole run.
                        if close_scope and scan_class_from_tags(f.tags) not in close_scope:
                            skipped_by_class += 1
                            continue
                        # DAST-03: a routed target stream with visit evidence closes only what the scan visited. A
                        # finding without a usable URL was never shown visited, so it stays open too. A site-wide
                        # ZAP finding (DAST-19) counts as visited when one of its listed URLs was.
                        if visited_keys is not None and not finding_was_visited(f, visited_keys):
                            kept_open_unvisited += 1
                            continue
                        # SEMGREP-CLOSE-RULES-01: a Semgrep Run scan closes only findings of rules it had. Another
                        # rule set that does not mention a finding did not look for it.
                        if rule_scope is not None and not rule_scope.covers(f):
                            kept_open_rule += 1
                            continue
                        f.active = False
                        f.mitigated = datetime.now(timezone.utc)
                        closed_count += 1

                        record_observation(
                            f.id, 'closed', self._evidence_fingerprint(f))

                        siem_events.append((f, 'finding_mitigated'))

                test_import._kept_open_unvisited = kept_open_unvisited
                if kept_open_rule:
                    # A new dict: a JSON column does not see a change made inside its value.
                    test_import.scan_metadata = {**(test_import.scan_metadata or {}),
                                                 scan_meta.KEPT_OPEN_RULE_NOT_RUN: kept_open_rule}
                    logger.info(
                        f"[IMPORT] {scan_type} report '{filename}' ran without the rules of {kept_open_rule} open "
                        f"finding(s) of its stream; left them open."
                    )
                if skipped_by_class:
                    logger.info(
                        f"[IMPORT] {scan_type} report '{filename}' vouches for "
                        f"{sorted(close_scope)}; left {skipped_by_class} open "
                        f"finding(s) of other classes untouched."
                    )

        if not is_reimport:
            test_import.close_skip_reason = 'not_reimport: the import endpoint never closes findings'
        elif not close_old_findings:
            test_import.close_skip_reason = 'not_requested: close_old_findings=false'

        # Update import tallies
        test_import.findings_new = new_count
        test_import.findings_closed = closed_count
        test_import.findings_reactivated = reactivated_count
        test_import.findings_untouched = untouched_count

        # ISSUE-EVENTS-01 A: the linked issues of what this import closed or reactivated are owed a sync, staged in
        # this transaction (no dependence on the Project's scan notification switch). Part D: what it reactivated
        # also loses the issue rules' `not_active` / `pending_risk_acceptance` decisions. Both read the ledger once.
        closed_ids = [fid for fid, obs in observations_by_finding_id.items() if obs.outcome == 'closed']
        reactivated_ids = [fid for fid, obs in observations_by_finding_id.items() if obs.outcome == 'reactivated']
        _stage_issue_syncs_for_import(self.db, closed_ids + reactivated_ids, test_import.id)
        _reset_issue_rule_decisions_for_import(self.db, reactivated_ids, test_import.id)

        # ADV-15 (c): the upload's content index, kept for this test in this transaction, so the content check that
        # runs after the commit (`trigger_advisory_verdict_evaluation`) finds it. A rolled-back import keeps none.
        # Q1 = A: a run that closes and keeps lists replaces the stream's earlier lists in the same transaction, so a
        # failed import leaves them as they were. A file set aside, or one that keeps nothing, replaces nothing.
        if content_index is not None:
            from services.scan_content_index_service import delete_scan_content, store_scan_content
            kept = store_scan_content(self.db, test.id, test_import.id, content_index)
            if kept and replaces_scan_lists:
                earlier = self._earlier_scan_list_tests(environment.id, scan_tool.id, test_title, service,
                                                        test, test_import)
                if earlier:
                    removed = delete_scan_content(self.db, earlier)
                    logger.info("[IMPORT] Content index of import #%s replaced %d list(s) of %d earlier run(s) "
                                "in its stream", test_import.id, removed, len(earlier))

        # MAL-01: the report's component inventory (every package it listed, vulnerable or not), kept for this test in
        # this transaction, inside its own savepoint: a failure loses the list, never the import. A run that closes
        # replaces the stream's earlier lists as the content index does; any other run removes only the provably older
        # ones, so a stream that never closes does not keep a list per upload forever.
        if getattr(parse_result, 'components', None):
            from models.native import NativeScanComponent
            from services.scan_component_service import delete_scan_components, store_scan_components
            kept_components = store_scan_components(self.db, test.id, test_import.id, parse_result.components)
            if kept_components:
                try:
                    with self.db.begin_nested():
                        earlier = self._earlier_scan_list_tests(
                            environment.id, scan_tool.id, test_title, service, test, test_import,
                            holder=NativeScanComponent, older_only=not replaces_scan_lists)
                        if earlier:
                            removed = delete_scan_components(self.db, earlier)
                            logger.info("[IMPORT] Component inventory of import #%s (%d packages) replaced %d row(s) "
                                        "of %d earlier run(s) in its stream", test_import.id, kept_components,
                                        removed, len(earlier))
                except Exception:
                    logger.warning("[IMPORT] Earlier component inventories of import #%s's stream were not "
                                   "replaced", test_import.id, exc_info=True)

        # Re-check exclusion policy before final commit to catch concurrent setting
        # or portfolio mutations that occurred during parse / processing.
        from services.project_policy_service import ProjectPolicyService, ProjectExcludedError
        post_parse_verdict = ProjectPolicyService.lock_and_evaluate_project(
            self.db, product.id)
        if post_parse_verdict.is_excluded:
            self.db.rollback()
            from utils.audit import log_action
            log_action(
                action='scan_import_rejected',
                target_type='project',
                target_id=str(product.id),
                detail=(
                    f"Scan intake aborted before commit due to concurrent project exclusion: "
                    f"project='{product.name}', portfolio='{post_parse_verdict.portfolio_name or 'None'}', "
                    f"reason={post_parse_verdict.reason_code}"
                ),
                actor=provenance.actor,
            )
            raise ProjectExcludedError(post_parse_verdict)

        # ISSUE-EVENTS-01 part C: a Project that gained findings (new or reactivated) is hinted to the issue rules, in
        # this transaction, so a rolled-back import leaves no hint and a routed import's one commit carries them all.
        # One row per Project and UTC minute, claimable a minute on; `issue_rule_hints_job` then runs the rules for
        # this Project only. Never raises (its statements run in a savepoint).
        if new_count or reactivated_count > 0:
            from services import issue_rule_service
            issue_rule_service.queue_hints(
                self.db, project_ids=[product.id], reason='import', new=new_count, reactivated=reactivated_count,
                test_import_id=test_import.id)

        # Everything after the commit, in order. A routed import (DAST-01) stages every stream first and runs these
        # after its one commit; otherwise they run right here, exactly as before.
        def _after_commit():
            # CVP-04: the report's CVE-level data, after the commit and outside the
            # import's transaction (CVP-03 review, J2). An upsert holds its row lock
            # to the end of its transaction; inside the import, two imports of the
            # same popular CVE would queue on one (cve, 'trivy') row for as long as
            # the slower import runs. Best effort: the next scan brings it again.
            self._write_cve_source_records(parsed_findings)
            # CPE-02 part 4: the NVD entries a Dependency-Check report states for each CVE, as the scanner fallback
            # of `n_nvd_cve`. Same reasons, same shape: after the commit, its own short transaction, best effort.
            self._write_nvd_scanner_fallback(parsed_findings)

            for finding, event_type in siem_events:
                try:
                    from services.siem_service import forward_finding_event
                    forward_finding_event(finding, event_type)
                except Exception:
                    # SIEM is best-effort for finding events and cannot turn an
                    # already committed import into a reported failure.
                    pass

            if was_out_of_development:
                self._on_reactivated_from_out_of_development(product, scan_type, actor=provenance.actor)

            # Orphaned sibling streams: an import is the moment a renamed stream
            # shows it has moved on, so check here rather than waiting for the
            # daily sweep's 30-day window (northwind-frontend waited 45). After the
            # commit on purpose: the stream lock above is transaction-scoped and is
            # released by now, and adoption takes its own. Best effort -- the import
            # has already succeeded and must be reported as such.
            self._adopt_orphaned_siblings(environment.id, scan_tool.id)

            # Phase 7a: Trigger Event-Driven Scan Notification
            try:
                from services.notification_service import NotificationService
                NotificationService.schedule_scan_notification(self.db, product.id, test_import.id)
            except Exception as e:
                # Suppress notification failure to avoid breaking the import flow
                pass

            # Proactive AI triage for every eligible (Critical/High/Medium) new
            # finding in this import — not gated on a minimum batch size, and no
            # longer dependent on the separate, delayed notification pipeline
            # (see services/notification_service.py / services/analytics.py,
            # which used to trigger this same review narrower and later).
            if ai_review_eligible:
                try:
                    from flask import current_app
                    from services.ai_review_service import trigger_batch_ai_review
                    trigger_batch_ai_review(current_app._get_current_object(), ai_review_eligible, product.name)
                except Exception:
                    # Suppress AI-triage dispatch failure to avoid breaking the import flow
                    pass

            # Awaiting-fix acceptance: the new findings are queued as tracking rows, due for the nightly sweep, which
            # checks them under its bounds (NOFIX-IMPORT-01: no registry request, thread or acceptance here).
            if no_fix_candidate_ids:
                try:
                    from flask import current_app
                    from services.settings_service import SettingsService
                    settings = SettingsService(current_app)
                    if settings.get_bool('NO_FIX_AUTO_RA_ENABLED', _registry_default('NO_FIX_AUTO_RA_ENABLED')):
                        from services.no_fix_auto_ra_service import trigger_no_fix_check
                        trigger_no_fix_check(
                            current_app._get_current_object(),
                            no_fix_candidate_ids,
                            purl_hints=no_fix_purl_hints
                        )
                except Exception as e:
                    logger.error(f"No-Fix Auto-RA: dispatch failed: {e}")

            # Deterministic advisory verdict evaluation for findings in this import
            if seen_finding_ids:
                try:
                    from flask import current_app
                    from services.advisory_verdict_service import trigger_advisory_verdict_evaluation
                    trigger_advisory_verdict_evaluation(
                        current_app._get_current_object(),
                        list(seen_finding_ids),
                    )
                except Exception as e:
                    logger.error(f"Advisory Verdict: dispatch failed: {e}")
                # ADV-25: the kernel header rule for the findings this import saw. The gate (switch on, or
                # something the rule closed still closed) is read before any thread starts.
                try:
                    from flask import current_app
                    from services.kernel_header_fp_service import trigger_kernel_header_check
                    trigger_kernel_header_check(current_app._get_current_object(), list(seen_finding_ids))
                except Exception as e:
                    logger.error(f"Kernel header rule: dispatch failed: {e}")

            # MAL-01: a report that kept a component inventory is checked against the malicious-package records the
            # same day, for this environment only. The gate (switch on, or a finding the check opened is open) is read
            # before any thread starts.
            if getattr(parse_result, 'components', None):
                try:
                    from flask import current_app
                    from services.malicious_package_service import trigger_import_check
                    trigger_import_check(current_app._get_current_object(), environment.id)
                except Exception as e:
                    logger.error("Malicious package check: dispatch failed: %s", type(e).__name__)
                # SBOM-01 (Inventory Watch): the same list against every advisory with a CVE, for this environment
                # only; its gate (switch on, or an Inventory Watch finding not withdrawn) is read before any thread.
                try:
                    from flask import current_app
                    from services.inventory_match_service import trigger_import_check as inventory_check
                    inventory_check(current_app._get_current_object(), environment.id)
                except Exception as e:
                    logger.error("Inventory Watch: dispatch failed: %s", type(e).__name__)


        if defer is not None:
            defer.append(_DeferredImport(test_import, is_reimport=is_reimport, scan_type=scan_type,
                                         product_name=product_name, after=_after_commit))
            return test_import
        self._commit_import_with_audit(
            test_import, provenance=provenance, is_reimport=is_reimport,
            scan_type=scan_type, product_name=product_name,
        )

        _after_commit()
        return test_import


@dataclass
class _Preparsed:
    """DAST-01: one stream's share of a report the router parsed once."""
    result: object
    unrecognised: object


def _stage_issue_syncs_for_import(session, finding_ids, test_import_id):
    """ISSUE-EVENTS-01 part A: stage `issue_sync` / `issue_group_sync` obligations (`stage_issue_syncs`, bulk) for the
    linked findings among `finding_ids`, the ones this import closed or reactivated as its own observation ledger
    says (the outcomes as they stand after the PARSE-08 corrections). Runs in the import's transaction and never
    commits: a rolled-back import leaves none, and a committed one carries them to the delivery job (about a
    minute) whether or not the Project sends scan notifications. Best effort inside a savepoint: a failure is
    logged and the 20-minute drift sweep still finds the link; it never fails the import."""
    if not finding_ids:
        return
    try:
        from services.issue_delivery_service import stage_issue_syncs
        with session.begin_nested():
            stage_issue_syncs(session, finding_ids, reason=f'import #{test_import_id}')
    except Exception:
        logger.warning("[IMPORT] Issue syncs of import #%s could not be staged; the sweep will find them",
                       test_import_id, exc_info=True)


def _reset_issue_rule_decisions_for_import(session, reactivated_ids, test_import_id):
    """ISSUE-EVENTS-01 part D (owner answer Q3 a): a finding this import reactivated loses the issue rules'
    `skipped` decisions whose reason is gone (`not_active`, `pending_risk_acceptance`), for every rule, so the rule
    looks at it again; the hint the import queues (part C) is what makes that happen within the minute. Every other
    decision (`created`, `staged`, `would_create`, `person_excluded`, the rest of the skips) stays. In the import's
    transaction, inside a savepoint: one DELETE per chunk of ids (`utils.bulk_sql.chunked`), nothing when no rule
    has ever decided anything for them; a failure is logged and never fails the import. The number deleted."""
    ids = sorted({int(i) for i in (reactivated_ids or ()) if i})
    if not ids:
        return 0
    try:
        from models.native import NativeIssueRuleDecision as Decision
        from services import issue_rule_service as rules
        from utils.bulk_sql import chunked
        deleted = 0
        with session.begin_nested():
            for part in chunked(ids):
                deleted += (session.query(Decision)
                            .filter(Decision.finding_id.in_(part), Decision.outcome == rules.OUTCOME_SKIPPED,
                                    Decision.reason.in_(rules.REACTIVATION_RESET_REASONS))
                            .delete(synchronize_session=False))
        return deleted
    except Exception:
        logger.warning("[IMPORT] Issue rule decisions of import #%s could not be reset; the person can use "
                       "'Evaluate again'", test_import_id, exc_info=True)
        return 0


@dataclass
class _DeferredImport:
    """DAST-01: an import staged without its commit; the router commits them all at once, then runs `after`."""
    test_import: object
    is_reimport: bool
    scan_type: str
    product_name: str
    replay: bool = False
    after: object = None


def redact_finding_display_text(value, *, scanner_masked=False):
    """SECRETS-01 D6: the scanner's display text as it is stored (description, mitigation, steps to reproduce), with
    the credentials the AI review boundary masks masked here too (`ai_review_service._redact_secrets`): a SAST snippet,
    a matched line or a scanner's own example can carry a private key, a token or a `user:password@` address, and the
    finding page, the scan report, the issue body and the API all print the stored field.

    Applied where the finding's columns are written, never to the parsed finding: the hash, the legacy hash and the
    SAST relocation are computed from `pf` before this, and a custom parser definition may name any field in its
    `dedup_fields`. Idempotent, so a reimport stores what the first import stored.

    `scanner_masked`: one of our own parsers that mask the value themselves wrote this text
    (`_scanner_masks_its_own_text`); it is stored as that parser wrote it, so a person can still tell two secrets of
    one file apart by the kept first and last characters."""
    if scanner_masked:
        return value
    from services.ai_review_service import redact_finding_display_text as _redact
    return _redact(value)


#: SECRETS-01 D6: the built-in parsers that mask the value they report before it reaches the text
#: (`services/parsers/secrets.py` and `gitlab.py`, `redact_secret`). Only these keep their own text. Any other scanner,
#: also one in the `secret` category (KICS, a custom tool) or Trivy's secret results, goes through the redaction:
#: it is idempotent, so a value the scanner already masked comes through as it was.
SELF_MASKING_PARSERS = frozenset({'gitleaks scan', 'trufflehog scan', 'gitlab secret detection report'})


def _scanner_masks_its_own_text(scan_tool, pf):
    """Whether `pf` was written by one of `SELF_MASKING_PARSERS`: the tool's built-in parser key, or, for a tool with
    neither a parser key nor a parser definition, its name (the import then resolves the parser by name)."""
    key = getattr(scan_tool, 'parser_key', None)
    if not key and not getattr(scan_tool, 'parser_definition_id', None):
        key = getattr(scan_tool, 'name', None)
    return (key or '').strip().lower() in SELF_MASKING_PARSERS


class _DisplayView:
    """A parsed finding as it is stored (SECRETS-01 D6): `description`, `mitigation` and `steps_to_reproduce` redacted
    once (`redact_finding_display_text`), every other attribute the parsed finding's own. The columns are written from
    it and the evidence fingerprint is computed from it, so both sides of a reimport's comparison hold the same text.
    The parsed finding itself is never changed (its fields are identity inputs)."""

    _FIELDS = ('description', 'mitigation', 'steps_to_reproduce')

    def __init__(self, pf, scanner_masked):
        self._pf = pf
        for name in self._FIELDS:
            setattr(self, name, redact_finding_display_text(getattr(pf, name, None), scanner_masked=scanner_masked))

    def __getattr__(self, name):
        return getattr(self._pf, name)


def _apply_dast_route(finding, pf):
    """Write the router's decision (DAST-01) onto the finding; a finding the router did not see is left alone."""
    mark = getattr(pf, '_dast_route', None)
    if mark is not None:
        finding.dast_route_state, finding.dast_route_id, finding.dast_unrouted_reason = mark


def _apply_os_state(finding, pf):
    """ADV-23: a reimport brings an existing finding's OS facts up to date; that is how findings imported before
    ADV-23 get their fix status, which no migration can recover.

    - `os_family`/`os_release`: rewritten when the report names the system; a report that does not (a pod of the
      previous release, a parser that cannot tell) leaves the stored value, which migration 197 derived from the same
      target text.
    - `vendor_fix_status`: rewritten whenever the parser reads statuses (Trivy, Grype: `pf.vendor_fix_status` is not
      None), cleared when this report states none for the finding (Trivy leaves `Status` out when it is unknown), so
      a stale "will not fix" does not outlive the report that said it. A parser that never states one (None) leaves
      it alone.
    Not part of the evidence fingerprint: a status change is not a change of the package, version or fix, so it does
    not reopen a No-Fix decision or mark the observation `seen_updated`.
    """
    family = getattr(pf, 'os_family', '') or ''
    if family:
        finding.os_family = family
        finding.os_release = (getattr(pf, 'os_release', '') or '') or None
    status = getattr(pf, 'vendor_fix_status', None)
    if status is not None:
        finding.vendor_fix_status = status or None


def _merge_row_severity(pending, finding, pf):
    """Record one row's severity for `finding`; the highest wins (BUG-06).

    `misread_as` is set when a row at the winning severity is one the parser's
    old mapping read differently AND the finding still carries that old
    reading: the change is then our correction, not a rescore by the scanner.
    Once corrected the finding no longer carries it, so this fires once.
    """
    rank = _SEVERITY_RANK.get(pf.severity, -1)
    entry = pending.get(finding.id)
    if entry is None or rank > _SEVERITY_RANK.get(entry['severity'], -1):
        entry = pending[finding.id] = {'finding': finding, 'severity': pf.severity, 'misread_as': None,
                                       'source_change': None}
    elif rank < _SEVERITY_RANK.get(entry['severity'], -1):
        return
    previous = getattr(pf, 'previous_mapping_severity', '') or ''
    if previous and previous == finding.severity and entry['misread_as'] is None:
        entry['misread_as'] = (previous, getattr(pf, 'scanner_severity', '') or '')
    if entry['source_change'] is None:
        entry['source_change'] = _fortify_source_change(finding, pf)


def _fortify_source_change(finding, pf):
    """`(old rating, InstanceSeverity)` when this row moves a Fortify finding off its InstanceSeverity rating.

    Since the Fortify severity change (internal plan) a Fortify row's severity is
    Fortify's Priority Order. A finding that still carries what the InstanceSeverity thresholds give this row, and
    gets another severity from the priority, changes because our definition changed, not because Fortify rescored it.
    Not a misreading either: the deadline keeps the usual start (K3). Once moved the finding no longer carries the old
    rating, so this fires once, like `misread_as`.
    """
    evidence = getattr(pf, 'scanner_evidence', None)
    fortify = evidence.get('fortify') if isinstance(evidence, dict) else None
    if not isinstance(fortify, dict) or fortify.get('source') != 'priority_order':
        return None
    rating = fortify.get('instance_severity_rating')
    if not rating or rating != finding.severity or pf.severity == finding.severity:
        return None
    return rating, fortify.get('instance_severity')


def _merge_row_evidence(pending, finding, pf):
    """Record one row's scanner evidence for `finding`, joined with its earlier rows in this import (CPE-02 part 3).

    The CVE-level part (`cve_matches`) is left out: it describes the CVE, not this finding. A row without evidence
    adds nothing, so a report that carries none leaves the stored value as it is.
    """
    from services.parsers.base import is_namespaced_evidence
    from services.parsers.owasp_dep_check import evidence_for_storage, merge_evidence
    evidence = evidence_for_storage(getattr(pf, 'scanner_evidence', None))
    if evidence is None:
        return
    rank = _SEVERITY_RANK.get(pf.severity, -1)
    entry = pending.get(finding.id)
    if entry is None:
        pending[finding.id] = {'finding': finding, 'evidence': evidence, 'rank': rank}
    elif is_namespaced_evidence(evidence) or is_namespaced_evidence(entry['evidence']):
        # One scanner's own rating (Fortify): the evidence of the row whose severity the finding takes, by the rule
        # `_merge_row_severity` decides it with (highest wins, the first of equals). Dependency-Check's merge would
        # add its own lists to it.
        if rank > entry['rank']:
            entry.update(evidence=evidence, rank=rank)
    else:
        entry['evidence'] = merge_evidence(entry['evidence'], evidence)


#: Findings whose stored evidence is read per statement when a reimport compares it (`_store_scanner_evidence`).
EVIDENCE_READ_CHUNK = 1000


def _store_scanner_evidence(session, pending, created_ids):
    """Write each finding's joined evidence, once, and only where it differs from what is stored.

    The column is deferred, so a finding this import matched has not loaded it; assigning blindly would rewrite every
    such row on every reimport. Their stored values are read in one statement per chunk and compared first. A new
    finding is written as it is.
    """
    from models.native import NativeFinding
    if not pending:
        return
    existing = [fid for fid in pending if fid not in created_ids]
    stored = {}
    for start in range(0, len(existing), EVIDENCE_READ_CHUNK):
        part = existing[start:start + EVIDENCE_READ_CHUNK]
        stored.update(session.query(NativeFinding.id, NativeFinding.scanner_evidence)
                      .filter(NativeFinding.id.in_(part)).all())
    for fid, entry in pending.items():
        if fid in created_ids or stored.get(fid) != entry['evidence']:
            entry['finding'].scanner_evidence = entry['evidence']


def _initial_deadline(severity, sla_days_map):
    """A new finding's deadline: its severity's SLA days from today, or none."""
    days = sla_days_map.get(severity)
    return date.today() + timedelta(days=days) if days is not None else None


#: The reasons whose new deadline counts from today: our own correction, which the team could not have known about.
#: A Fortify finding that moves to the Priority Order keeps the usual start (K3, fortify-severity-priority).
_DEADLINE_FROM_TODAY = frozenset({'identity', 'mapping'})


def _severity_note(old, new, *, reason, misread, old_deadline, new_deadline, deadline_applies,
                   source_change=None) -> str:
    """The one timeline note for a finding's severity change in an import.

    Stored text written without a reader's locale, so it stays English like the
    other system notes. The first sentence is the one this note always had.
    """
    parts = [f"Severity updated from {old} to {new} during reimport."]
    if reason == 'identity':
        parts.append("Earlier imports merged other advisories on the same package version into this "
                     "finding and showed the last one's severity; it now shows its own.")
    elif reason == 'mapping':
        misread_as, word = misread
        parts.append(f'The scanner rates this advisory "{word}", which earlier imports misread as {misread_as}.')
    elif reason == 'fortify_priority':
        rating, value = source_change
        from services.parsers.fortify import format_fortify_number
        by = f"InstanceSeverity {format_fortify_number(value)}" if value is not None else "InstanceSeverity"
        parts.append(f"A Fortify finding's severity is now Fortify Priority Order (impact × likelihood), as Fortify "
                     f"itself shows it; earlier imports rated this finding {rating} by {by}.")
    if deadline_applies and new_deadline != old_deadline:
        was = old_deadline.isoformat() if old_deadline else 'none'
        if new_deadline is None:
            parts.append(f"SLA deadline removed: {new} has no SLA policy (was {was}).")
        elif reason in _DEADLINE_FROM_TODAY:
            parts.append(f"The SLA deadline counts from today: {new_deadline.isoformat()} (was {was}).")
        elif reason == 'fortify_priority':
            parts.append(f"SLA deadline recomputed for {new} from the finding's SLA start date: "
                         f"{new_deadline.isoformat()} (was {was}).")
        else:
            parts.append(f"SLA deadline recomputed for {new}: {new_deadline.isoformat()} (was {was}).")
    return ' '.join(parts)


#: Classes whose CWE describes a third-party component, not our code (OWASP-06).
_NO_OWASP_FROM_CWE_CLASSES = frozenset({'package', 'os', 'license'})


def _cwe_may_imply_owasp(pf, scan_type):
    """Whether this finding's CWE may add an OWASP tag (OWASP-06).

    A dependency's CWE-79 is a weakness in a library, not an XSS in our code;
    OWASP files vulnerable components under A03:2025 Software Supply Chain
    Failures, not under the CVE's CWE category. The tag is written once and
    never removed, so the guard sits here, where every parser's findings pass:
    a new SCA parser that starts writing `cwe` cannot break the rule. SAST and
    DAST (ZAP, SARIF) keep deriving the tag.
    """
    from services.findings_service import FindingsService
    source_type = FindingsService._determine_auto_classification_values(
        test_type=scan_type, description=pf.description, file_path=pf.file_path,
        component_name=pf.component_name, tags=pf.tags)
    return source_type not in _NO_OWASP_FROM_CWE_CLASSES


def _check_fp_pattern(finding, session, fp_counts_cache=None):
    """
    After inserting a new finding, check whether 3+ similar findings have
    previously been marked as false positives. If so, add a NativeNote warning.
    Never raises — pattern detection must never block an import.
    """
    try:
        from models.native import NativeFalsePositiveFinding, NativeFinding as _NF, NativeNote

        if not finding.title:
            return

        key = (finding.title, finding.component_name)
        if fp_counts_cache is not None and key in fp_counts_cache:
            fp_count = fp_counts_cache[key]
        else:
            fp_count = (
                session.query(NativeFalsePositiveFinding)
                .join(_NF, NativeFalsePositiveFinding.finding_id == _NF.id)
                .filter(
                    _NF.title == finding.title,
                    _NF.component_name == finding.component_name,
                )
                .count()
            )
            if fp_counts_cache is not None:
                fp_counts_cache[key] = fp_count

        if fp_count >= 3:
            note = NativeNote(
                finding_id=finding.id,
                entry=(
                    f"Pattern detected: {fp_count} similar findings "
                    f"(same rule/component) have previously been marked as False Positive. "
                    f"Review carefully before triaging."
                ),
            )
            session.add(note)
    except Exception:
        pass


def _compute_and_store_priority(finding, product, session, vuln_intel_map=None, env_score=None, engine=None, sla_cache=None):
    """Compute and persist priority + risk_level for a finding. Never raises.
    Thin wrapper kept for backward compatibility — the real implementation
    now lives in services/priority_service.py so it can also be reused by
    manual finding create/edit and the recompute-on-change triggers.

    vuln_intel_map / env_score / engine / sla_cache: pass through
    pre-computed, per-product values when scoring many findings for the
    same product in a loop (see recompute_finding_priority) — left as None
    (looked up/uncached here, as before) for single-finding callers like
    manual create/edit."""
    from services.priority_service import recompute_finding_priority
    recompute_finding_priority(finding, product, session, vuln_intel_map=vuln_intel_map, env_score=env_score, engine=engine, sla_cache=sla_cache)
