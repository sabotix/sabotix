"""Integration review of the 0.8.8 train (review-train088-integration): four things the merged parts do not agree on.

Each test below fails on origin/train088-base (c94988e) and passes once the finding in
cloud/review-train088-integration/REPORT.md is fixed. They read the tree as it is; none of them changes it.

F1  `userdocs/tools/build_inventory.build()` crashes on the INT-09-OPENING placeholder in `whats_new.ENTRIES`.
F2  The committed `userdocs/inventory.json` is stale against the train, apart from the placeholder crash of F1.
F3  `tests/test_userdocs_generated.py` builds the guide from a copy that lacks CHANGELOG.md, which the new
    `agents/secops-agent.md` page (CIGEN-04) includes.
F4  SET-04's place guard does not know `scan-build-sandbox/` (MS-07 part 1), a top-level directory with Python.
"""
import json
import os
import re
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


@pytest.fixture(scope="module")
def app_context():
    pg_support.reset_schema()
    from app import create_app
    app = create_app()
    ctx = app.app_context()
    ctx.push()
    try:
        yield app
    finally:
        from models import db
        db.session.remove()
        ctx.pop()


def test_f1_the_inventory_builds_with_the_real_whats_new_entries(app_context):
    """`ENTRIES` holds `Entry('INT-09-OPENING', ...)`, an entry with no version (`whats_new._version()` ignores it);
    the builder splits every entry's version into integers and raises ValueError on it."""
    inventory = build_inventory.build(app_context)
    assert inventory['whats_new_versions']
    assert all(re.fullmatch(r"\d+(\.\d+)+", version) for version in inventory['whats_new_versions'])


def test_f2_the_committed_inventory_matches_the_train(app_context, monkeypatch):
    """Judged without F1's crash: the placeholder is left out of the entries first. What is left is the drift the
    train's parts (MS-07 build sandbox, INTG-12, 224's removal of the advisory lookup key, INT-09 part 8) caused."""
    from services import whats_new

    monkeypatch.setattr(whats_new, 'ENTRIES',
                        [e for e in whats_new.ENTRIES if re.fullmatch(r"\d+(\.\d+)+", str(e.version))])
    committed = json.loads(build_inventory.INVENTORY_PATH.read_text(encoding="utf-8"))
    changes = build_inventory.differences(committed, build_inventory.build(app_context), limit=1000)
    assert not changes, "userdocs/inventory.json is stale:\n  " + "\n  ".join(changes)


def test_f3_every_test_that_builds_the_guide_from_a_copy_provides_the_changelog():
    """userdocs/tools/hooks.py reads <repository>/CHANGELOG.md (`CHANGELOG_PATH`) for any page that includes the
    release notes; a copy of userdocs/ in a temporary directory must carry one, or mkdocs aborts."""
    hook = (ROOT / "userdocs" / "tools" / "hooks.py").read_text(encoding="utf-8")
    assert re.search(r"CHANGELOG_PATH\s*=\s*REPO_ROOT\s*/\s*'CHANGELOG.md'|CHANGELOG_PATH\s*=\s*REPO_ROOT\s*/\s*\"CHANGELOG.md\"", hook)
    offenders = []
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        text = path.read_text(encoding="utf-8")
        if path.name == Path(__file__).name:
            continue
        if re.search(r"copytree\(\s*USERDOCS", text) and not re.search(r"copy(file|2)?\(\s*ROOT / [\"']CHANGELOG\.md", text):
            offenders.append(path.name)
    assert not offenders, f"these tests copy userdocs/ without CHANGELOG.md: {offenders}"


def test_f4_set_04_knows_every_top_level_directory_with_python():
    from tests import settings_key_scan as scan

    unknown = sorted(scan.python_roots() - set(scan.APP_ROOTS) - set(scan.NOT_APPLICATION))
    assert not unknown, f"directories with Python that SET-04 neither scans nor excludes: {unknown}"


def test_f5_risk_acceptances_page_for_a_user_without_grants_is_not_a_500(app_context):
    """Pre-existing since 0.8.7 (routes/projects.py `func.false()`, two places), found while walking the routes as
    each role: `func.false()` renders as the function call `false()`, which PostgreSQL rejects. A signed-in person
    with no Project grants has an empty scope, so the page's count query ends in `WHERE false()`: a 500. The
    sibling code uses `sqlalchemy.false()` (renders `false`)."""
    from flask_babel import refresh
    from models import User, db

    app_context.config['TESTING'] = True
    app_context.config['CACHE'] = None
    user = User(id='review-train088-nogrants', name='No Grants', email='nogrants@review088.test')
    user.role = 'developer'
    db.session.add(user)
    db.session.commit()
    client = app_context.test_client()
    refresh()
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user.id)
        sess['_fresh'] = True
    response = client.get('/risk-acceptances/')
    db.session.rollback()
    assert response.status_code == 200, response.status_code


def test_f6_the_guide_generator_names_every_setting_type_of_the_registry():
    """`MANUAL_SCAN_TRIVY_TIMEOUT` (MS-07) is the registry's first `duration` setting; `gen_reference.TYPE_NAMES` has
    no name for the type. Today the committed inventory (F2) hides it: regenerating the inventory, the fix for F2,
    turns `test_every_setting_type_has_a_name_in_both_languages` red with `{'duration'}`."""
    import gen_reference
    from services import setting_registry

    types = {spec.type for spec in setting_registry.SETTINGS.values()}
    for lang in ('en', 'tr'):
        assert not types - set(gen_reference.TYPE_NAMES[lang]), (lang, sorted(types - set(gen_reference.TYPE_NAMES[lang])))
