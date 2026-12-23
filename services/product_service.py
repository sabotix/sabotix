"""Product (portfolio) helpers shared by `/config/products` and the onboarding wizard (ONB-01 part 1).

A pure move out of `routes/config.py` (behaviour and audit unchanged): the name rules a new Product's name passes, the
"already taken" lookup (letter case ignored, PRODUCT-NAME-CI-01), and the one function that adds a Product with its
creator's owner grant to the open transaction. Every caller commits (and audits) itself; nothing here commits.
"""
from flask_babel import gettext

from models.native import NativeProduct, NativeProductMember


def parse_product_name(raw):
    """(name, error) for a new Product's name; `error` is a translated sentence for the person, or None.

    The rules the v3 upload, repository discovery and the Product settings form share: trimmed, not empty, at most 255
    characters (the column), and `services/name_safety` (a Product name is written into generated pipelines, so no
    control or invisible character and nothing shaped like a secret).
    """
    from services import name_safety
    name = (raw or '').strip()
    if not name:
        return None, gettext('Product Name is required.')
    if len(name) > 255:
        return None, gettext('Product name is too long (at most %(max)s characters).', max=255)
    kind = name_safety.problem(name)
    if kind == 'control':
        return None, gettext('The product name may not contain a line break or another control character.')
    if kind == 'invisible':
        return None, gettext('The product name may not contain an invisible or direction-changing character.')
    if kind == 'secret':
        return None, gettext('The product name looks like a secret (a token, a password or an address with '
                             'credentials). Names are written into scripts and files, so a secret never goes into one.')
    return name, None


def find_product_by_name(session, name):
    """The Product named `name`, ignoring letter case (PRODUCT-NAME-CI-01), or None.

    An exact match wins: while a database still holds two Products that differ only by case (the unique index of
    migration 263 is not built until they are merged), a name sent exactly as one of them keeps resolving to it. With
    no exact match the case-insensitive one is taken (the lowest id, so the answer is stable), so a pipeline that sends
    "Contoso" lands in "contoso" and never creates a second Product.
    """
    from sqlalchemy import func
    if not name:
        return None
    exact = session.query(NativeProduct).filter(NativeProduct.name == name).first()
    if exact is not None:
        return exact
    return (session.query(NativeProduct).filter(func.lower(NativeProduct.name) == name.lower())
            .order_by(NativeProduct.id).first())


def existing_product_name(session, name, exclude_id=None):
    """The spelling of another Product whose name equals `name` ignoring letter case, or None (PRODUCT-NAME-CI-01).

    `exclude_id` is the Product being renamed: it may change the case of its own name.
    """
    from sqlalchemy import func
    # The id is read first, with a plain `.filter(...).first()` (the rename race test hooks exactly that query), and
    # the spelling only when a row holds the name. At most one row does once migration 263 has built its index.
    conditions = [func.lower(NativeProduct.name) == name.lower()]
    if exclude_id is not None:
        conditions.append(NativeProduct.id != exclude_id)
    row = session.query(NativeProduct.id).filter(*conditions).first()
    if row is None:
        return None
    return session.query(NativeProduct.name).filter(NativeProduct.id == row[0]).scalar()


def product_name_taken(session, name, exclude_id=None):
    """True when another Product already has this name, ignoring letter case (PRODUCT-NAME-CI-01)."""
    return existing_product_name(session, name, exclude_id) is not None


def product_name_taken_message(name):
    """The refusal sentence; pass the existing Product's own spelling (`existing_product_name`)."""
    return gettext("A product named '%(name)s' already exists.", name=name)


def name_refusal(session, name, exclude_id=None):
    """The translated refusal for `name` (it names the existing Product as spelled), or None when the name is free."""
    existing = existing_product_name(session, name, exclude_id)
    return product_name_taken_message(existing) if existing is not None else None


def spelled_name_after_race(session, name):
    """After a unique violation on a Product name, on a session already rolled back: the spelling of the row that holds
    the name (letter case ignored) when one can be read, else `name` as typed."""
    from sqlalchemy import func
    row = (session.query(NativeProduct.name).filter(func.lower(NativeProduct.name) == name.lower())
           .order_by(NativeProduct.id).first())
    return row[0] if row else name


def race_refusal(session, name):
    """The refusal after a unique violation on a Product name; it names the row that holds the name when it is
    readable (`spelled_name_after_race`)."""
    return product_name_taken_message(spelled_name_after_race(session, name))


def stage_new_product(session, name, description='', creator_id=None):
    """Add a Product and its creator's owner grant to the open transaction (flushed, not committed).

    The creator is the owner, as when a Project is created: a Product made by an administrator is not left ownerless.
    A lost race on the unique name surfaces as `IntegrityError` at the flush; the caller checks for SQLSTATE 23505.
    """
    product = NativeProduct(name=name, description=description or None)
    session.add(product)
    session.flush()
    if creator_id:
        session.add(NativeProductMember(
            product_type_id=product.id, user_id=creator_id, access_level='owner',
            granted_by='product_creation'))
    return product
