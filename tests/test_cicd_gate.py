import pytest
import os

TOKEN = os.environ.get("API_KEY", "test-secret-token")

from app import create_app
from models import db
from models.native import NativeProject, NativeEngagement, NativeEnvironment, NativeTest, NativeFinding

@pytest.fixture
def client():
    app = create_app()
    app.config['TESTING'] = True
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
            # Pin the key in settings rather than leaning on the env fallback:
            # a stored API_KEY (written by another test file, since the
            # in-memory DB outlives a single module) takes precedence over it.
            app.config['SETTINGS_SERVICE'].set('API_KEY', TOKEN, is_secret=True)
            yield client

def test_gate_auth_missing(client):
    res = client.get('/api/v2/gate/?product_id=1')
    assert res.status_code == 401

def test_gate_product_id_required(client):
    headers = {"Authorization": f"Token {TOKEN}"}
    res = client.get('/api/v2/gate/', headers=headers)
    assert res.status_code == 400

def test_gate_pass_no_violations(client):
    headers = {"Authorization": f"Token {TOKEN}"}
    with client.application.app_context():
        p = NativeProject(name="Gate Prod 1")
        db.session.add(p)
        db.session.commit()
        pid = p.id

    res = client.get(f'/api/v2/gate/?product_id={pid}&max_critical=0', headers=headers)
    assert res.status_code == 200
    data = res.get_json()
    assert data['passed'] is True
    assert len(data['violations']) == 0

def test_gate_noop_default(client):
    """Test that passing only product_id defaults to 200 OK (no-op default)."""
    headers = {"Authorization": f"Token {TOKEN}"}
    with client.application.app_context():
        p = NativeProject(name="Gate Prod Noop")
        db.session.add(p)
        db.session.commit()
        pid = p.id

    res = client.get(f'/api/v2/gate/?product_id={pid}', headers=headers)
    assert res.status_code == 200
    data = res.get_json()
    assert data['passed'] is True
    assert len(data['violations']) == 0

def test_gate_violation_max_critical(client):
    headers = {"Authorization": f"Token {TOKEN}"}
    with client.application.app_context():
        prod = NativeProject(name="Gate Prod 2")
        db.session.add(prod)
        db.session.commit()
        
        proj = NativeEngagement(name="Gate Proj", product_id=prod.id)
        db.session.add(proj)
        db.session.commit()

        env = NativeEnvironment(name="Gate Env", project_id=proj.id, product_id=prod.id)
        db.session.add(env)
        db.session.commit()

        test = NativeTest(environment_id=env.id, title="Gate Test")
        db.session.add(test)
        db.session.commit()

        f = NativeFinding(test_id=test.id, title="Crit Finding", severity="Critical", active=True)
        db.session.add(f)
        db.session.commit()

        pid = prod.id

    res = client.get(f'/api/v2/gate/?product_id={pid}&max_critical=0', headers=headers)
    assert res.status_code == 422
    data = res.get_json()
    assert data['passed'] is False
    assert len(data['violations']) == 1
    assert data['violations'][0]['rule'] == 'max_critical'

def test_gate_test_id_scoping(client):
    headers = {"Authorization": f"Token {TOKEN}"}
    with client.application.app_context():
        prod = NativeProject(name="Gate Scoped Prod")
        db.session.add(prod)
        db.session.commit()
        
        proj = NativeEngagement(name="Gate Scoped Proj", product_id=prod.id)
        db.session.add(proj)
        db.session.commit()

        env = NativeEnvironment(name="Gate Scoped Env", project_id=proj.id, product_id=prod.id)
        db.session.add(env)
        db.session.commit()

        test1 = NativeTest(environment_id=env.id, title="Test 1")
        test2 = NativeTest(environment_id=env.id, title="Test 2")
        db.session.add_all([test1, test2])
        db.session.commit()

        # Add critical finding to test1 only
        f1 = NativeFinding(test_id=test1.id, title="Crit Finding Test 1", severity="Critical", active=True)
        db.session.add(f1)
        db.session.commit()

        pid = prod.id
        t1_id = test1.id
        t2_id = test2.id

    # Lifecycle-09: a test id is evaluated against what its scan OBSERVED, and
    # neither of these tests has a recorded import. Returning "nothing found"
    # for a test id that cannot be evaluated is what let a pipeline gate on its
    # own latest test id and go green while its finding was still open, so both
    # now fail closed with a reason rather than silently passing.
    res2 = client.get(f'/api/v2/gate/?product_id={pid}&test_id={t2_id}&max_critical=0', headers=headers)
    assert res2.status_code == 422
    assert res2.get_json()['passed'] is False
    assert res2.get_json()['reason'] == 'no_observed_scan'

    res1 = client.get(f'/api/v2/gate/?product_id={pid}&test_id={t1_id}&max_critical=0', headers=headers)
    assert res1.status_code == 422
    assert res1.get_json()['passed'] is False


def test_gate_sees_findings_in_an_environment_with_no_engagement(client):
    """The post-061 shape, and the worst way this could fail.

    Environments created since migration 061 hang off the project directly and
    have no engagement row. The gate used to resolve the project through
    NativeEngagement, so for those projects it matched no findings at all and
    came back green -- 402 real findings across two live projects were invisible
    to it. A gate that matches nothing passes everything.
    """
    headers = {"Authorization": f"Token {TOKEN}"}
    with client.application.app_context():
        prod = NativeProject(name="Gate Prod No Engagement")
        db.session.add(prod)
        db.session.commit()

        env = NativeEnvironment(name="Development", product_id=prod.id)
        db.session.add(env)
        db.session.commit()
        assert env.project_id is None

        test = NativeTest(environment_id=env.id, title="Trivy Scan")
        db.session.add(test)
        db.session.commit()

        db.session.add(NativeFinding(test_id=test.id, title="Crit Finding",
                                     severity="Critical", active=True))
        db.session.commit()
        pid = prod.id

    res = client.get(f'/api/v2/gate/?product_id={pid}&max_critical=0', headers=headers)
    assert res.status_code == 422
    data = res.get_json()
    assert data['passed'] is False
    assert data['violations'][0]['rule'] == 'max_critical'
