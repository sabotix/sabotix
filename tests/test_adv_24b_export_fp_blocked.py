"""ADV-24b: the findings export says when a false positive must not be applied (internal plan ADV-24...).

`machine_verified` stays true in ADV-09's blocking states (the mismatch is real), while the automatic FP gate and the
human "Agree" path refuse (`risk_would_be_untracked`). An agent that read only `machine_verified: true` beside an FP
suggestion could conclude nothing needs fixing, so each exported review carries `fp_blocked` and
`named_package_state`, from the gate's own rule (`blocks_fp_agreement`) and from the verdict rows read in one query.
"""
import json
from datetime import date


from models import db
from models.native import NativeFinding, NativeFindingAdvisoryVerdict, NativeTest
from tests.test_export_findings import _add_ai_review, _seed, client, patch_login  # noqa: F401 (fixture)
from tests import sql_counter

CVE = 'CVE-2026-24024'


def _status(state):
    """A stored ADV-09 status in the shape `_named_package_status` writes."""
    return {'state': state, 'cve': CVE, 'finding_ids': [],
            'packages': [{'name': 'litellm', 'version': '1.83.14', 'affected': True if state == 'affected_untracked'
                          else None, 'fixed_in': ['1.84.0'], 'finding_ids': []}]}


def _finding_id(app, title):
    with app.app_context():
        return db.session.query(NativeFinding).filter_by(title=title).one().id


def _verdict(app, finding_id, verdict='mismatch', status=None):
    with app.app_context():
        db.session.add(NativeFindingAdvisoryVerdict(finding_id=finding_id, verdict=verdict, content_result='absent',
                                                    named_package_status=status))
        db.session.commit()


def _export(client, product_id):
    with patch_login('admin'):
        resp = client.get(f"/products/{product_id}/findings/export.json")
    assert resp.status_code == 200
    return json.loads(resp.data)


def _review_of(payload, finding_id):
    return next(f for f in payload['findings'] if f['id'] == finding_id)['ai_review']


def _seed_reviewed(client, state_by_title):
    """Seed the export fixture; give each named finding a stamped review and a mismatch verdict with that stored
    status (a state string, or the sentinel 'NULL' for a status the sweep has not stored)."""
    product_id = _seed(client.application)
    ids = {}
    for title, state in state_by_title.items():
        fid = _finding_id(client.application, title)
        ids[title] = fid
        _verdict(client.application, fid, status=None if state == 'NULL' else _status(state))
        _add_ai_review(client.application, fid, machine_verified=True, evidence_quality='authoritative')
    return product_id, ids


def test_both_blocking_states_are_exported_as_blocked_and_stay_machine_verified(client):
    product_id, ids = _seed_reviewed(client, {"Prototype Pollution in lodash": 'affected_untracked',
                                              "OpenSSL buffer overflow": 'unknown'})
    payload = _export(client, product_id)
    for title, state in (("Prototype Pollution in lodash", 'affected_untracked'),
                         ("OpenSSL buffer overflow", 'unknown')):
        review = _review_of(payload, ids[title])
        assert review['machine_verified'] is True
        assert review['fp_blocked'] == 'risk_would_be_untracked'
        assert review['named_package_state'] == state


def test_a_non_blocking_state_is_not_blocked_but_the_state_is_shown(client):
    states = {"Prototype Pollution in lodash": 'relocated', "OpenSSL buffer overflow": 'absent'}
    product_id, ids = _seed_reviewed(client, states)
    payload = _export(client, product_id)
    for title, state in states.items():
        review = _review_of(payload, ids[title])
        assert review['machine_verified'] is True
        assert review['fp_blocked'] is None
        assert review['named_package_state'] == state


def test_a_null_stored_status_is_reported_as_not_evaluated_yet_without_a_live_computation(client, monkeypatch):
    product_id, ids = _seed_reviewed(client, {"Prototype Pollution in lodash": 'NULL'})

    def _no_live(*args, **kwargs):
        raise AssertionError('the export must not evaluate a mismatch live')
    monkeypatch.setattr('services.advisory_verdict_service.evaluate_single_finding', _no_live)

    review = _review_of(_export(client, product_id), ids["Prototype Pollution in lodash"])
    assert review['machine_verified'] is True
    assert review['fp_blocked'] == 'not_evaluated_yet'
    assert review['named_package_state'] is None


def test_a_verdict_that_is_not_a_mismatch_or_no_verdict_blocks_nothing(client):
    product_id = _seed(client.application)
    matched = _finding_id(client.application, "Prototype Pollution in lodash")
    no_row = _finding_id(client.application, "OpenSSL buffer overflow")
    # A stored status on a non-mismatch row is stale by construction; the gate ignores it, so does the export.
    _verdict(client.application, matched, verdict='match', status=_status('affected_untracked'))
    for fid in (matched, no_row):
        _add_ai_review(client.application, fid, machine_verified=True)

    payload = _export(client, product_id)
    for fid in (matched, no_row):
        review = _review_of(payload, fid)
        assert review['fp_blocked'] is None
        assert review['named_package_state'] is None


def test_a_finding_without_a_review_has_no_ai_review_block(client):
    product_id = _seed(client.application)
    finding_id = _finding_id(client.application, "Prototype Pollution in lodash")
    _verdict(client.application, finding_id, status=_status('unknown'))
    assert _review_of(_export(client, product_id), finding_id) is None


def test_an_unstamped_review_still_reports_the_block(client):
    """`fp_blocked` describes the finding, not the review's stamp: an FP suggestion the model made without the
    machine stamp must not read as safe either."""
    product_id = _seed(client.application)
    finding_id = _finding_id(client.application, "Prototype Pollution in lodash")
    _verdict(client.application, finding_id, status=_status('unknown'))
    _add_ai_review(client.application, finding_id, machine_verified=False)
    review = _review_of(_export(client, product_id), finding_id)
    assert review['machine_verified'] is False
    assert review['fp_blocked'] == 'risk_would_be_untracked'


def test_the_instructions_say_what_fp_blocked_means_and_that_it_is_never_safe_to_dismiss(client):
    product_id = _seed(client.application)
    instructions = _export(client, product_id)['export_meta']['instructions']
    for needle in ("'ai_review.fp_blocked'", 'risk_would_be_untracked', 'not_evaluated_yet', 'do NOT treat',
                   'safe to dismiss', 'named_package_state'):
        assert needle in instructions


def _recorded_export(client, product_id):
    """(payload, every statement, the statements reading the verdict table) of one export request."""
    # the `client` fixture keeps an app context open for the whole test
    with sql_counter.statements(db.engine) as statements:
        payload = _export(client, product_id)
    return payload, statements, [s for s in statements if 'n_finding_advisory_verdict' in s]


def test_the_verdict_table_is_read_once_however_many_findings_are_exported(client):
    """Two reviewed findings or twelve: one read of the verdict rows, and no extra statement per finding."""
    product_id, _ids = _seed_reviewed(client, {"Prototype Pollution in lodash": 'affected_untracked',
                                               "OpenSSL buffer overflow": 'unknown'})
    _export(client, product_id)  # warm-up: the first request also loads the product and its settings
    small, small_all, small_verdict = _recorded_export(client, product_id)
    assert len(small_verdict) == 1

    with client.application.app_context():
        template = db.session.query(NativeFinding).filter_by(title="OpenSSL buffer overflow").one()
        test_id = template.test_id
        new_ids = []
        for i in range(10):
            f = NativeFinding(test_id=test_id, title=f"Extra {i}", severity="High", active=True, false_p=False,
                              duplicate=False, out_of_scope=False, risk_accepted=False, cve=f"CVE-2026-{5000 + i}",
                              component_name="pkg", component_version="1.0", date=date.today())
            db.session.add(f)
            db.session.flush()
            new_ids.append(f.id)
        db.session.commit()
    for i, fid in enumerate(new_ids):
        # Alternate blocked / not evaluated / not blocked, so every branch of the batch runs.
        _verdict(client.application, fid, status=[None, _status('affected_untracked'), _status('absent')][i % 3])
        _add_ai_review(client.application, fid, machine_verified=True)

    big, big_all, big_verdict = _recorded_export(client, product_id)
    assert len(big['findings']) == len(small['findings']) + 10
    assert len(big_verdict) == 1
    # Per-request infrastructure reads (settings, the product row) come and go with caches; the claim is about the
    # statements that scale with the findings.
    def _per_finding(statements):
        return [x for x in statements if 'FROM system_setting' not in x and 'FROM n_product' not in x]
    assert len(_per_finding(big_all)) == len(_per_finding(small_all))
    flags = {_review_of(big, fid)['fp_blocked'] for fid in new_ids}
    assert flags == {None, 'not_evaluated_yet', 'risk_would_be_untracked'}
