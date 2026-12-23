"""RETRO-01: a retroactive run -- an automatic decision applied to findings that existed before it was turned on.

A run is previewed (the decision evaluated, nothing changed), then applied by an administrator within a short window
and only while the settings are those the preview saw, then possibly undone. One run of a kind may be applying or
undoing at a time: a partial unique index on `kind` over those two statuses, taken by an atomic status UPDATE
(services/retro_service.py). Migration 176.
"""
from datetime import datetime, timezone

from models import db

PREVIEWED, APPLYING, APPLIED, FAILED, EXPIRED, UNDOING, UNDONE = (
    'previewed', 'applying', 'applied', 'failed', 'expired', 'undoing', 'undone')
ACTIVE_STATUSES = (APPLYING, UNDOING)

# Item states.
ITEM_PREVIEWED, ITEM_APPLIED, ITEM_SKIPPED, ITEM_FAILED, ITEM_UNDONE, ITEM_UNDO_SKIPPED = (
    'previewed', 'applied', 'skipped', 'failed', 'undone', 'undo_skipped')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class RetroRun(db.Model):
    __tablename__ = 'retro_run'
    __table_args__ = (
        db.Index('uq_retro_run_active_kind', 'kind', unique=True,
                 postgresql_where=db.text("status IN ('applying', 'undoing')")),
        db.Index('ix_retro_run_kind_previewed', 'kind', 'previewed_at'),
    )

    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(40), nullable=False)
    status = db.Column(db.String(20), nullable=False, default=PREVIEWED)
    #: sha256 of the settings the decision reads, as the preview saw them; apply refuses when it differs.
    settings_fingerprint = db.Column(db.String(64), nullable=False)
    settings_snapshot_json = db.Column(db.Text, nullable=True)
    previewed_at = db.Column(db.DateTime, nullable=False, default=_now)
    previewed_by_id = db.Column(db.String(100), nullable=True)
    previewed_by_email = db.Column(db.String(255), nullable=True)
    candidate_count = db.Column(db.Integer, nullable=False, default=0)
    eligible_count = db.Column(db.Integer, nullable=False, default=0)
    #: {reason_code: count} for the candidates the decision refused; codes, never translated text.
    reasons_json = db.Column(db.Text, nullable=True)
    #: up to PREVIEW_SAMPLE_SIZE rows of raw values for the page.
    sample_json = db.Column(db.Text, nullable=True)
    #: a kind's own preview figures (`preview_metrics`), raw values; migration 178.
    metrics_json = db.Column(db.Text, nullable=True)
    applied_at = db.Column(db.DateTime, nullable=True)
    applied_by_id = db.Column(db.String(100), nullable=True)
    applied_by_email = db.Column(db.String(255), nullable=True)
    applied_count = db.Column(db.Integer, nullable=False, default=0)
    skipped_count = db.Column(db.Integer, nullable=False, default=0)
    failed_count = db.Column(db.Integer, nullable=False, default=0)
    finished_at = db.Column(db.DateTime, nullable=True)
    lease_expires_at = db.Column(db.DateTime, nullable=True)
    undone_at = db.Column(db.DateTime, nullable=True)
    undone_by_id = db.Column(db.String(100), nullable=True)
    undone_by_email = db.Column(db.String(255), nullable=True)
    undone_count = db.Column(db.Integer, nullable=False, default=0)
    undo_skipped_count = db.Column(db.Integer, nullable=False, default=0)
    #: a generic message only (SEC-10); the exception is in the log.
    error = db.Column(db.Text, nullable=True)

    items = db.relationship('RetroRunItem', backref='run', cascade='all, delete-orphan', passive_deletes=True,
                            lazy='dynamic')


class RetroRunItem(db.Model):
    __tablename__ = 'retro_run_item'
    __table_args__ = (
        db.UniqueConstraint('run_id', 'finding_id', name='uq_retro_run_item_finding'),
        db.Index('ix_retro_run_item_run_state', 'run_id', 'state'),
    )

    id = db.Column(db.Integer, primary_key=True)
    run_id = db.Column(db.Integer, db.ForeignKey('retro_run.id', ondelete='CASCADE'), nullable=False)
    #: no FK: a deleted finding must not take the run's history with it.
    finding_id = db.Column(db.Integer, nullable=False, index=True)
    state = db.Column(db.String(20), nullable=False, default=ITEM_PREVIEWED)
    #: what the apply created, e.g. "fp:12" or "ra:7", for the undo.
    created_ref = db.Column(db.String(60), nullable=True)
    reason_code = db.Column(db.String(60), nullable=True)
    applied_at = db.Column(db.DateTime, nullable=True)
    undone_at = db.Column(db.DateTime, nullable=True)
