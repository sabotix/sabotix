"""DERIVED-CARD-01: read-only provenance for the finding page, independent of stored English descriptions.

An ordinary finding costs no statements. Source links stay within the finding's Project and are capped at five;
creation and latest state decisions come from recorded lifecycle events, never a newly evaluated lifecycle pass.
"""
from flask_babel import gettext

from services import derived_finding_service as derived

SOURCE_LIMIT = 5
_CREATION_EVENTS = ('derived_created', 'inventory_match_created')
_DECISION_EVENTS = ('mitigated', 'duplicate', 'out_of_scope', 'reopened', 'false_positive', 'risk_accepted',
                    'inventory_match_close_held', 'status_update')


def _payload(event):
    import json
    try:
        value = json.loads(event.payload_json or '{}') if event else {}
    except (ValueError, TypeError):
        return {}
    return value if isinstance(value, dict) else {}


def _actor(event):
    from services import inventory_match_service as inv
    if event is None:
        return gettext('Creator was not recorded.')
    if event.actor_email == derived.SYSTEM_ACTOR_EMAIL:
        return gettext('Advisory derived findings automation')
    if event.actor_email == inv.SYSTEM_ACTOR_EMAIL:
        return gettext('Inventory Watch automation')
    return event.actor_name or event.actor_email or gettext('Actor was not recorded.')


def _latest_decision(event):
    if event is None:
        return None
    labels = {
        'mitigated': gettext('Closed as mitigated'),
        'duplicate': gettext('Closed as a duplicate'),
        'out_of_scope': gettext('Closed as out of scope'),
        'reopened': gettext('Reopened'),
        'false_positive': gettext('Marked false positive'),
        'risk_accepted': gettext('Risk accepted'),
        'inventory_match_close_held': gettext('Automatic closure held for review'),
        'status_update': gettext('Finding status updated'),
    }
    return {'label': labels[event.event_type], 'at': event.created_at, 'actor': _actor(event)}


def _sources(session, finding):
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    ids = sorted({fid for fid in (finding.derived_from_finding_ids or []) if type(fid) is int and fid > 0})
    if not ids:
        return [], 0
    query = (session.query(NativeFinding.id, NativeFinding.title)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .filter(NativeFinding.id.in_(ids),
                     NativeEnvironment.product_id == finding.test.environment.product_id))
    total = query.count()
    shown = [{'id': fid, 'title': title} for fid, title in query.order_by(NativeFinding.id).limit(SOURCE_LIMIT)]
    return shown, max(0, total - len(shown))


def _advisories(session, finding, parsed, created):
    """Prefer the creation snapshot; relocation predates that snapshot, so show its current package advisories."""
    from models.native import NativeAdvisoryIntel
    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_intel_sources import feed_rows
    ids = {a for a in (created.get('advisory_ids') or []) if isinstance(a, str) and a}
    if not ids and parsed[0] and parsed[1] and parsed[2]:
        rows = session.query(NativeAdvisoryIntel).filter(
            (NativeAdvisoryIntel.cve == parsed[0]) | (NativeAdvisoryIntel.advisory_id == parsed[0]), feed_rows())
        ids.update(row.advisory_id for row in rows
                   if canonical_ecosystem(row.ecosystem) == parsed[1]
                   and derived.package_key(parsed[1], row.package_name) == parsed[2])
    ids.update(a for a in (finding.advisory_id, finding.cve, parsed[0]) if a)
    return sorted(ids)


def finding_card(session, finding):
    """Data for the Why this finding exists card, or None for any kind outside DERIVED_KINDS."""
    if finding is None or finding.derived_kind not in derived.DERIVED_KINDS:
        return None
    from models.native import NativeFindingLifecycleEvent as Event
    from services.cna_package_service import SIGNAL_TAG
    inventory = finding.derived_kind in (derived.DERIVED_KIND_INVENTORY, derived.DERIVED_KIND_INVENTORY_WITHDRAWN)
    absent = finding.derived_kind in (derived.DERIVED_KIND_ABSENT, derived.DERIVED_KIND_ABSENT_WITHDRAWN)
    cna = inventory and SIGNAL_TAG in (finding.tags or [])
    creation = (session.query(Event).filter(Event.finding_id == finding.id, Event.event_type.in_(_CREATION_EVENTS))
                .order_by(Event.created_at, Event.id).first())
    latest = (session.query(Event).filter(Event.finding_id == finding.id, Event.event_type.in_(_DECISION_EVENTS))
              .order_by(Event.created_at.desc(), Event.id.desc()).first())
    payload = _payload(creation)
    parsed = derived.parse_uid(finding.unique_id_from_tool) or ('', '', '', '')
    version = parsed[3] or finding.component_version or gettext('(version unknown)')
    sources, more = _sources(session, finding)
    if cna:
        badge = gettext('CNA signal')
        rule = 'CNA-PKG-01'
        why = gettext('Inventory Watch opened this finding because an approved package mapping links an installed '
                      'version to CNA affected data. No fixed version is inferred from this signal.')
        closes = gettext('Closes when the current component lists no longer hold an affected version. Missing or '
                         'withdrawn CNA data, an unavailable mapping, an unreadable version and scanner silence '
                         'do not close it.')
    elif inventory:
        badge = gettext('Inventory Watch')
        rule = 'SBOM-01'
        why = gettext('Inventory Watch opened this finding because an advisory affects a version in a kept '
                      "component list and the environment's own scan does not report the CVE.")
        closes = gettext('Closes when the current component lists no longer hold this package version. It can also '
                         'close when a scanner reports the CVE, the advisory is withdrawn or narrowed, or the '
                         'optional policy for unconfirmed scanner runs applies. Human decisions and protection '
                         'rules can hold an automatic closure.')
    elif absent:
        badge = gettext('Derived · package not in any scan')
        rule = 'ADV-28'
        why = gettext('The advisory content check closed the source findings, but the package named by the '
                      'advisory was in no scan of the Project. This finding keeps that risk visible.')
        closes = gettext('Closes as a duplicate when the Project has an open scanner finding of this CVE on the '
                         "advisory's package. Closes as mitigated when no source is still closed by the content "
                         'check, or the Project scans the package only at versions shown to be outside the '
                         'affected ranges by fresh advisory data.')
    else:
        badge = gettext('Derived · package relocation')
        rule = 'ADV-14'
        why = gettext('A scanner reported the CVE on the wrong package. This finding tracks it on the package '
                      'named by the advisory, at a version found in the same scan.')
        closes = gettext('Closes when a fresh component inventory proves removal or a different version is '
                         'observed, or fresh advisory data puts it outside the affected ranges. Scanner silence '
                         'alone does not close it. Closes as a duplicate when a scanner reports the CVE on this '
                         'package version. A finding reopened by a person is not closed again automatically.')
    presence_unknown = False
    inferred = absent and derived.VERSION_INFERRED_TAG in (finding.tags or [])
    if not inventory and not absent and parsed[0]:
        presence_unknown = derived.finding_package_presence(session, finding, parsed)['state'] == 'unknown'
    if inventory:
        version_source = gettext('Installed version %(version)s came from a kept component list.', version=version)
    elif inferred:
        evidence = derived.absent_source_evidence(session, finding)
        observed = ', '.join(dict.fromkeys(f"{row['package']} {row['version']}" for row in evidence))
        version_source = gettext('The version was inferred from %(sources)s in the same Maven group. The package '
                                 'was not observed in any component inventory. Unverified.',
                                 sources=observed or gettext('a source finding whose package was not recorded'))
    elif absent:
        version_source = gettext('Version %(version)s was taken from the source finding in the same Maven group; '
                                 "the advisory's package was not in any scan of the Project.", version=version)
    else:
        version_source = gettext('Version %(version)s came from the package in the same scan as the source '
                                 'findings.', version=version)
    return {
        'kind': 'cna_signal' if cna else ('inventory_match' if inventory else ('absent_package' if absent else 'relocation')),
        'badge': badge, 'rule': rule, 'why': why, 'closes': closes, 'version_source': version_source,
        'presence_unknown': presence_unknown, 'version_inferred': inferred,
        'opened_by': _actor(creation), 'opened_at': creation.created_at if creation else None,
        'sources': sources, 'more_sources': more, 'advisories': _advisories(session, finding, parsed, payload),
        'inventory_test_id': payload.get('inventory_test_id') if inventory else None,
        'latest': _latest_decision(latest), 'withdrawn': finding.derived_kind in derived.WITHDRAWN_KINDS,
        'doc': 'governance/relocated-risk#derived-findings-lifecycle',
    }
