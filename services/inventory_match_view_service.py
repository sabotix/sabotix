"""SBOM-01 phase 3: what the finding page says about Inventory Watch (read only, no writes).

Two shapes, both built from the lifecycle events phase 2 writes (`inventory_match_service`):

- `derived`: the finding is an Inventory Watch finding (`derived_kind` `inventory_match`, or withdrawn). The card names
  the package, version and ecosystem, the component list it came from (its date and scanner), the advisory ids, the
  affected range and the fixed version (all from the `inventory_match_created` event's payload), the runs of a scanner
  that did not confirm it (`inventory_match_unconfirmed`, one line each), whether a review case is open for it, and,
  when a scanner reported the same CVE and the finding closed as its duplicate (K11), a link to that scanner finding.
- `verified`: the finding is a scanner finding Inventory Watch found first (K11). The card says "First found by
  Inventory Watch on D; verified by <scanner>" and links to the closed derived finding.

Statement budget: an ordinary finding costs no statement. The `derived` shape reads one statement (the events), a second
for the review case when a run was unconfirmed, and a third and fourth when the finding closed as a scanner finding's
duplicate. The `verified` shape is only looked up when the finding's own notes, already loaded for the page, carry the
sentence phase 2 writes (`NOTE_PREFIX`), and then costs one statement for the events and one for the derived findings'
ids. A person typing that sentence into a note gets a lookup that finds no event and so no card.
"""
import json

from services import derived_finding_service as derived
from services import inventory_match_service as inv

#: The first words of the note `inventory_match_service._verify` adds to the scanner's finding.
NOTE_PREFIX = 'First found by Inventory Watch on '
#: Events shown per finding (a long-lived finding is not a long list).
MAX_EVENTS = 20


def _payload(row):
    try:
        data = json.loads(row.payload_json or '{}')
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _notes_say_verified(notes):
    for note in notes or ():
        entry = note.get('entry') if isinstance(note, dict) else getattr(note, 'entry', None)
        if (entry or '').startswith(NOTE_PREFIX):
            return True
    return False


def _derived_card(session, finding):
    from models.native import NativeFinding, NativeFindingLifecycleEvent as Event, NativeReviewCase
    from services.review_case_service import TYPE_INVENTORY_UNCONFIRMED
    parsed = derived.parse_uid(finding.unique_id_from_tool) or ('', '', '', '')
    rows = (session.query(Event).filter(Event.finding_id == finding.id,
                                        Event.event_type.in_((inv.EVENT_CREATED, inv.EVENT_UNCONFIRMED)))
            .order_by(Event.created_at, Event.id).all())
    created = next((_payload(r) for r in rows if r.event_type == inv.EVENT_CREATED), {})
    unconfirmed = [_payload(r) for r in rows if r.event_type == inv.EVENT_UNCONFIRMED][-MAX_EVENTS:]
    in_review = False
    if unconfirmed:
        in_review = session.query(NativeReviewCase.id).filter(
            NativeReviewCase.finding_id == finding.id, NativeReviewCase.case_type == TYPE_INVENTORY_UNCONFIRMED,
            NativeReviewCase.status == 'open').first() is not None
    verified_by = None
    if finding.duplicate_of_id and finding.derived_kind == inv.KIND:
        scanner_finding = session.get(NativeFinding, finding.duplicate_of_id)
        if scanner_finding is not None:
            verified_by = {'id': scanner_finding.id, 'scanner': inv._scanner_name(session, scanner_finding)}
    advisory_ids = [str(a) for a in (created.get('advisory_ids') or []) if a]
    if not advisory_ids and finding.advisory_id:
        advisory_ids = [finding.advisory_id]
    return {
        # INV-03 part 2: the internal advisories that opened it ("from internal advisory INT-n", linked to its page).
        'internal': _internal_advisories(session, advisory_ids),
        'shape': 'derived',
        'withdrawn': finding.derived_kind == inv.KIND_WITHDRAWN,
        'package': finding.component_name, 'version': finding.component_version or parsed[3],
        'ecosystem': parsed[1], 'cve': finding.cve or parsed[0],
        'advisory_ids': advisory_ids,
        'scanner': created.get('scanner'), 'scan_date': created.get('scan_date'),
        'inventory_test_id': created.get('inventory_test_id'),
        'ranges': [str(r) for r in (created.get('ranges') or [])],
        'fixed_versions': [str(v) for v in (created.get('fixed_versions') or [])],
        'unconfirmed': [{'scanner': p.get('scanner') or '', 'date': p.get('scan_date') or ''} for p in unconfirmed],
        'in_review': in_review, 'verified_by': verified_by,
    }


def _internal_advisories(session, advisory_ids):
    """[{'advisory_id', 'id', 'title'}] of the internal advisories among `advisory_ids` that still exist. One SELECT,
    none when there is no `INT-` id."""
    ids = sorted({a.strip().upper() for a in advisory_ids if inv.is_internal_key(a)})
    if not ids:
        return []
    from models.native import NativeInternalAdvisory
    rows = (session.query(NativeInternalAdvisory.advisory_id, NativeInternalAdvisory.id, NativeInternalAdvisory.title)
            .filter(NativeInternalAdvisory.advisory_id.in_(ids)).order_by(NativeInternalAdvisory.id).all())
    return [{'advisory_id': advisory_id, 'id': row_id, 'title': title} for advisory_id, row_id, title in rows]


def _verified_card(session, finding):
    from models.native import NativeFinding, NativeFindingLifecycleEvent as Event
    rows = (session.query(Event).filter(Event.finding_id == finding.id, Event.event_type == inv.EVENT_VERIFIED)
            .order_by(Event.created_at, Event.id).limit(MAX_EVENTS).all())
    entries = []
    for row in rows:
        payload = _payload(row)
        entries.append({'derived_id': payload.get('inventory_match_finding_id'),
                        'date': payload.get('first_found') or '', 'scanner': payload.get('scanner') or ''})
    ids = [e['derived_id'] for e in entries if isinstance(e['derived_id'], int)]
    known = set()
    if ids:
        known = {fid for (fid,) in session.query(NativeFinding.id).filter(
            NativeFinding.id.in_(ids), NativeFinding.derived_kind.in_((inv.KIND, inv.KIND_WITHDRAWN)))}
    entries = [e for e in entries if e['derived_id'] in known]
    if not entries:
        return None
    return {'shape': 'verified', 'entries': entries}


def finding_card(session, finding, notes=None):
    """The card for `finding` (a `NativeFinding`), or None. `notes` are the finding's notes as the page loaded them."""
    if finding is None:
        return None
    if finding.derived_kind in (inv.KIND, inv.KIND_WITHDRAWN):
        return _derived_card(session, finding)
    if _notes_say_verified(notes):
        return _verified_card(session, finding)
    return None
