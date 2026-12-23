"""One small installation for the SELECTOR-STD-01 tests (`tests/test_scope_options_service.py`,
`tests/test_scope_pickers_option_sets.py`): three Products, four Projects, their Environments and one person per role.

    alpha  (P1)  alpha-api (a1), alpha-web (a2)
    beta   (P2)  beta-core (b1), beta-edge (b2)
    gamma  (P3)  no Project

    Environments, all active with a repository address: prod/stage under alpha-api and alpha-web, prod under
    beta-core and beta-edge; plus two under alpha-api that a scan never offers (archived, no repository address).

    admin, sec_admin   staff
    manager            reads everything, writes nothing, holds no grant
    po                 owner of alpha-api (a Project grant) and of beta (a Product grant, so beta-core and beta-edge)
    maint              maintainer of alpha-api
    dev                developer of alpha-web
    viewer             viewer of alpha-api
    nobody             role user, no grant
    gone               a deactivated account holding an owner grant on alpha-api

This module is not a test: it only builds the rows. The caller owns the app, the context and the session.
"""
from types import SimpleNamespace


def build(db):
    from models import User
    from models.native import (NativeEnvironment, NativeProduct, NativeProductMember, NativeProject,
                               NativeProjectMember)

    world = SimpleNamespace(products={}, projects={}, environments={}, users={})
    for key, name in (('alpha', 'alpha'), ('beta', 'beta'), ('gamma', 'gamma')):
        row = NativeProduct(name=name)
        db.session.add(row)
        world.products[key] = row
    db.session.flush()
    for key, name, product in (('a1', 'alpha-api', 'alpha'), ('a2', 'alpha-web', 'alpha'),
                               ('b1', 'beta-core', 'beta'), ('b2', 'beta-edge', 'beta')):
        row = NativeProject(name=name, prod_type_id=world.products[product].id)
        db.session.add(row)
        world.projects[key] = row
    db.session.flush()
    for key, name, project, extra in (
            ('ea1', 'prod', 'a1', {}), ('ea2', 'stage', 'a2', {}), ('eb1', 'prod', 'b1', {}),
            ('eb2', 'prod', 'b2', {}),
            ('eold', 'old', 'a1', {'status': 'archived'}), ('enouri', 'no-repo', 'a1', {'uri': None})):
        uri = extra.get('uri', f'https://git.example.test/{key}.git')
        row = NativeEnvironment(name=name, product_id=world.projects[project].id, type='ci_cd',
                                status=extra.get('status', 'active'), source_code_management_uri=uri)
        db.session.add(row)
        world.environments[key] = row
    for uid, role in (('admin', 'admin'), ('sec_admin', 'sec_admin'), ('manager', 'manager'), ('po', 'po'),
                      ('maint', 'user'), ('dev', 'user'), ('viewer', 'user'), ('nobody', 'user'),
                      ('gone', 'deactivated')):
        user = User(id=uid, name=uid, email=f'{uid}@example.test')
        user.role = role
        db.session.add(user)
        world.users[uid] = user
    db.session.flush()
    db.session.add_all([
        NativeProjectMember(product_id=world.projects['a1'].id, user_id='po', access_level='owner'),
        NativeProductMember(product_type_id=world.products['beta'].id, user_id='po', access_level='owner'),
        NativeProjectMember(product_id=world.projects['a1'].id, user_id='maint', access_level='maintainer'),
        NativeProjectMember(product_id=world.projects['a2'].id, user_id='dev', access_level='developer'),
        NativeProjectMember(product_id=world.projects['a1'].id, user_id='viewer', access_level='viewer'),
        NativeProjectMember(product_id=world.projects['a1'].id, user_id='gone', access_level='owner'),
    ])
    db.session.commit()
    # ids, so a test can compare without touching an expired row
    world.ids = SimpleNamespace(
        products={key: row.id for key, row in world.products.items()},
        projects={key: row.id for key, row in world.projects.items()},
        environments={key: row.id for key, row in world.environments.items()},
    )
    return world
