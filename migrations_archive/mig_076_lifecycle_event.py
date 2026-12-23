"""
Migration 076:
- Create `n_finding_lifecycle_event` table to record immutable lifecycle events
  for every state transition (opened, closed, mitigated, false_positive,
  risk_accepted, expired, verified, edited, duplicate, out_of_scope).
- This serves as the event provenance record and outbox source for Task 11.
"""
import logging
from sqlalchemy import text
from models import db

logger = logging.getLogger(__name__)


def migrate(app):
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        dialect = engine.dialect.name
        with engine.connect() as conn:
            if dialect == 'postgresql':
                conn.execute(text("""
                    CREATE TABLE IF NOT EXISTS n_finding_lifecycle_event (
                        id SERIAL PRIMARY KEY,
                        finding_id INTEGER NOT NULL REFERENCES n_finding(id) ON DELETE CASCADE,
                        event_type VARCHAR(50) NOT NULL,
                        old_state VARCHAR(50),
                        new_state VARCHAR(50),
                        actor_id INTEGER REFERENCES n_app_user(id),
                        actor_email VARCHAR(255),
                        actor_name VARCHAR(255),
                        decision_ref VARCHAR(100),
                        reason TEXT,
                        payload_json TEXT,
                        created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT (NOW() AT TIME ZONE 'utc') NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_f_lifecycle_event_finding ON n_finding_lifecycle_event(finding_id);
                    CREATE INDEX IF NOT EXISTS idx_f_lifecycle_event_type ON n_finding_lifecycle_event(event_type);
                    CREATE INDEX IF NOT EXISTS idx_f_lifecycle_event_created ON n_finding_lifecycle_event(created_at);
                """))
            else:
                conn.execute(text("""
                    CREATE TABLE IF NOT EXISTS n_finding_lifecycle_event (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        finding_id INTEGER NOT NULL REFERENCES n_finding(id) ON DELETE CASCADE,
                        event_type VARCHAR(50) NOT NULL,
                        old_state VARCHAR(50),
                        new_state VARCHAR(50),
                        actor_id INTEGER REFERENCES n_app_user(id),
                        actor_email VARCHAR(255),
                        actor_name VARCHAR(255),
                        decision_ref VARCHAR(100),
                        reason TEXT,
                        payload_json TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                    );
                """))
                conn.execute(text("CREATE INDEX IF NOT EXISTS idx_f_lifecycle_event_finding ON n_finding_lifecycle_event(finding_id)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS idx_f_lifecycle_event_type ON n_finding_lifecycle_event(event_type)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS idx_f_lifecycle_event_created ON n_finding_lifecycle_event(created_at)"))
            conn.commit()

        logger.info("[MIGRATE] 076: Created n_finding_lifecycle_event table.")
