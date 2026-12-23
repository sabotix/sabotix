"""Shared evidence for returning an automatically duplicated derived finding to active risk."""


def scanner_closed_it(session, finding, duplicate_event):
    """True only when the replacement scanner finding was import-mitigated, without a later manual mitigation.

    Imports do not emit a mitigated lifecycle event; state-service closures do. Unknown or a person's flags
    never authorize the reversal. Shared by relocation and Inventory Watch (K11).
    """
    from models.native import NativeFinding, NativeFindingLifecycleEvent as Event
    if not finding.duplicate_of_id:
        return False
    scanner = session.get(NativeFinding, finding.duplicate_of_id)
    if (scanner is None or scanner.derived_kind is not None or scanner.duplicate or scanner.false_p
            or scanner.risk_accepted or scanner.out_of_scope or scanner.mitigated is None):
        return False
    return session.query(Event.id).filter(
        Event.finding_id == scanner.id, Event.event_type == 'mitigated',
        Event.id > duplicate_event.id).first() is None
