"""DOCS-INFRA-02: userdocs/inventory.json describes the application as it is.

The user guide's lint (userdocs/tools/docs_lint.py) checks pages against the committed inventory, so the inventory
must not fall behind the code. This test builds a fresh one from `create_app()` (userdocs/tools/build_inventory.py)
and compares it with the committed file, `generated_from` left out. A change to an endpoint, a setting, a role, the
sidebar, What's new, the hints or the enum labels therefore fails here until the inventory is regenerated:

    vm_pytest.sh <worktree> <label> tests/test_userdocs_inventory.py --userdocs-write -s -q
    python userdocs/tools/build_inventory.py --from-log <ddvm>/runs/<label>.log

`--userdocs-write` (tests/conftest.py) writes the file in the tree the test runs on and prints it between two marker
lines; `-s` and no `-n` keep the print in the log. Also pinned: a secret setting has no value in the inventory, the
settings page's secrets and the registry's write-only keys are all marked secret, the sidebar is read, and the log
round trip gives back the same inventory.
"""
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "userdocs" / "tools"))
import build_inventory  # noqa: E402

REGENERATE = ("Regenerate it: `vm_pytest.sh <worktree> <label> tests/test_userdocs_inventory.py --userdocs-write -s -q`, "
              "then `python userdocs/tools/build_inventory.py --from-log <ddvm>/runs/<label>.log`, and commit "
              "userdocs/inventory.json with the change that moved it.")


@pytest.fixture(scope="module")
def fresh_inventory():
    pg_support.reset_schema()
    from app import create_app
    app = create_app()
    ctx = app.app_context()
    ctx.push()
    try:
        yield build_inventory.build(app)
    finally:
        from models import db
        db.session.remove()
        ctx.pop()


def test_the_committed_inventory_is_current(fresh_inventory, request):
    if request.config.getoption("--userdocs-write"):
        if os.environ.get("PYTEST_XDIST_WORKER"):
            pytest.fail("--userdocs-write prints the inventory into the log; run it without -n (xdist workers drop "
                        "the output)")
        if request.config.getoption("capture") != "no":
            pytest.fail("--userdocs-write prints the inventory into the log; add -s")
        build_inventory.INVENTORY_PATH.write_text(build_inventory.dumps(fresh_inventory), encoding="utf-8")
        sys.stdout.write("\n" + build_inventory.framed(fresh_inventory))
        sys.stdout.flush()
        return
    path = build_inventory.INVENTORY_PATH
    assert path.is_file(), f"userdocs/inventory.json is missing. {REGENERATE}"
    committed = json.loads(path.read_text(encoding="utf-8"))
    changes = build_inventory.differences(committed, fresh_inventory)
    assert not changes, ("userdocs/inventory.json is stale:\n  " + "\n  ".join(changes) + "\n" + REGENERATE)


def test_no_secret_has_a_value(fresh_inventory):
    from routes.config import SECRET_SETTING_KEYS
    from services.setting_registry import SECRET_KEYS

    from services.integrations.connections import LEGACY_SECRET_KEYS

    settings = fresh_inventory["settings"]
    # The four legacy integration credentials have no page since the SCM Integration tab left (INTG-SCM-TAB-RETIRE-01
    # part D): the Legacy settings card on Connections lists them and never shows a value, so the inventory (what a
    # page shows) does not carry them. The settings page still masks them in an audit row (SECRET_SETTING_KEYS).
    for key in (SECRET_SETTING_KEYS | SECRET_KEYS) - LEGACY_SECRET_KEYS:
        assert key in settings, key
        assert settings[key]["secret"] is True, key
    for key in LEGACY_SECRET_KEYS:
        assert key not in settings, key
    for key, entry in settings.items():
        if entry["secret"]:
            assert entry["default"] is None, key


def test_every_setting_says_where_it_lives_and_who_edits_it(fresh_inventory):
    for key, entry in fresh_inventory["settings"].items():
        assert entry["source"] in ("registry", "meta", "env"), key
        if entry["source"] == "env":
            assert entry["editable_by"] == [] and entry["page_endpoint"] is None, key
            continue
        assert entry["page"] and entry["section"] and entry["label_en"], key
        assert entry["editable_by"] and set(entry["editable_by"]) <= {"admin", "sec_admin"}, key
        assert entry["page_endpoint"] in fresh_inventory["endpoints"], key
    assert fresh_inventory["settings"]["MANUAL_SCAN_ENABLED"]["type"] == "bool"


def test_the_sidebar_and_the_roles_are_read(fresh_inventory):
    endpoints = fresh_inventory["endpoints"]
    nav = fresh_inventory["nav"]
    assert {"dashboard.all_findings", "config.settings"} <= {link["endpoint"] for link in nav}
    for link in nav:
        assert link["endpoint"] in endpoints, link
    assert "Findings" in fresh_inventory["nav_labels_en"]
    assert fresh_inventory["roles"]["app"] == ["admin", "sec_admin", "manager", "po", "user"]
    assert fresh_inventory["roles"]["project"] == ["viewer", "developer", "maintainer", "owner"]
    assert endpoints["projects.finding_details"]["rules"] == ["/finding/<int:finding_id>"]
    assert all(entry["api"] for name, entry in endpoints.items() if name.startswith("api_v3."))
    assert fresh_inventory["enum_labels"]["severity"]["Critical"] == "Critical"


def test_the_log_round_trip_gives_the_same_inventory(fresh_inventory):
    log = "noise before\n" + build_inventory.framed(fresh_inventory) + "1 passed\n"
    assert build_inventory.from_log(log) == json.loads(build_inventory.dumps(fresh_inventory))
    assert build_inventory.differences(fresh_inventory, fresh_inventory) == []
