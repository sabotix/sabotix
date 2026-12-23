"""PROD-05: the two tables the licence limits count in (docs/intel-licence-format.md, section 2; migration 230).

- `LicenceProjectSlot` (`n_licence_project_slot`): the Project ledger. One row for every Project an installation has
  created while a licence was in force, and **no code ever deletes one**: `used` is the number of rows for the
  licence's customer, so deleting a Project and adding another does not give a slot back (K19 a). `project_id` is a
  plain integer with no foreign key on purpose: the row must outlive its Project, and a foreign key would either
  forbid the Project's deletion or cascade the slot away.
- `LicenceUsage` (`n_licence_usage`): the counters. One row for each (meter, period): today the AI review counter
  (`meter = 'ai_reviews'`, `period_key = 'month:YYYY-MM'` or `'licence:<licence id>'`). A review takes its count
  before the provider is called and gives it back when no verdict came; the capacity test is in the WHERE of the
  UPDATE that takes it, so any number of workers, pods and restarts share one answer
  (`services/licence_usage_service.py`). `limit_reached_at` is when the period's limit was first reached: the audit
  row is written once, by whoever sets it.
"""
from datetime import datetime, timezone

from . import db


def _now():
    return datetime.now(timezone.utc)


#: The same default migration 230 gives the columns, so a table made from the models (create_all) and one made by the
#: migration accept the same raw INSERT (`licence_usage_service.reserve_ai_review` writes without these columns).
_NOW_SQL = db.text("(now() AT TIME ZONE 'utc')")


class LicenceProjectSlot(db.Model):
    __tablename__ = 'n_licence_project_slot'
    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.String(64), nullable=False, index=True)
    licence_id = db.Column(db.String(64))
    project_id = db.Column(db.Integer)                    # no foreign key: the ledger outlives the Project
    project_name = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=_now, server_default=_NOW_SQL)


class LicenceUsage(db.Model):
    __tablename__ = 'n_licence_usage'
    id = db.Column(db.Integer, primary_key=True)
    meter = db.Column(db.String(40), nullable=False)
    period_key = db.Column(db.String(100), nullable=False)
    used = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    limit_reached_at = db.Column(db.DateTime)
    updated_at = db.Column(db.DateTime, nullable=False, default=_now, onupdate=_now, server_default=_NOW_SQL)

    __table_args__ = (db.UniqueConstraint('meter', 'period_key', name='uq_n_licence_usage_meter_period'),)
