"""PROD-05-C2: the daily e-mail to the administrators while the installation has no valid licence.

Plan: internal plan PROD-05 (section 8.3 of internal plan PROD-02:
"tek mesaj, `claim_date` ile günde bir, `Retry` yok").

**All of it is behind `SECOPS_LICENCE_REQUIRED`.** With the flag unset `run_daily` returns on its first line: no query, no
claim, no mail. An installation that is open (a valid licence, or no key trusted: `licence_gate.locked()` is None) does
nothing either, and takes no claim, so the day's slot is not used up.

The job (`licence_lock_mail_job`, services/schedule.py, 08:30 Turkey time) is one of `licence_gate.LICENCE_EXEMPT_JOBS`:
the gate skips every other job while locked, and this one only has work while locked. While locked it claims the day
(`claim_date('licence_lock_mail', <UTC date>)`), then sends one message per recipient language to the administrators
(`admin` and `sec_admin` users that have an address, the recipients of the other admin digests) through
`email_service.send_licence_locked_notice`: the state, the way to the licence page. The text is the licence page's own
fixed sentences; nothing of an exception and nothing of the licence file but its dates and kind reaches the mail.

A failed send is not tried again the same day: the claim is taken first, so two workers cannot both send, and the next
day's run tries again. The run is recorded in Job Health as `licence_lock_mail` (a conditional job: it records a run
only while locked).
"""
import logging

logger = logging.getLogger(__name__)

JOB_NAME = 'licence_lock_mail'

#: What `run_daily` returns, for the log and the tests.
NOT_REQUIRED, OPEN, UNREADABLE, CLAIMED_ELSEWHERE, NO_RECIPIENTS, SENT, FAILED = (
    'not_required', 'open', 'unreadable', 'claimed_elsewhere', 'no_recipients', 'sent', 'failed')

ADMIN_ROLES = ('admin', 'sec_admin')


def recipients(session):
    """The addresses of the administrators and security administrators, each once."""
    from models import User
    rows = session.query(User.email).filter(User.role.in_(ADMIN_ROLES), User.email.isnot(None),
                                            User.email != '').all()
    return sorted({email.strip() for (email,) in rows if email and email.strip()})


def run_daily(session, *, today=None, send=None):
    """One run of the job: nothing unless the installation is locked, else the day's claim and the mail.

    `send(recipients, state)` is injectable for tests and must return True/False; the default is
    `email_service.send_licence_locked_notice`. Returns one of the constants above.
    """
    from services import licence_gate, licence_service
    if not licence_service.licence_required():
        return NOT_REQUIRED
    try:
        state = licence_gate.locked(session)
    except Exception:
        session.rollback()
        logger.error('[LICENCE] the licence could not be read; no lock notice is sent', exc_info=True)
        return UNREADABLE
    if state is None:
        return OPEN
    from services.job_claim_service import claim_date, utc_today
    if not claim_date(session, JOB_NAME, today or utc_today()):
        logger.info("[LICENCE] today's lock notice is already claimed.")
        return CLAIMED_ELSEWHERE
    from services.job_health_service import job_run
    with job_run(JOB_NAME) as outcome:
        emails = recipients(session)
        if not emails:
            logger.warning('[LICENCE] the installation has no valid licence and no administrator has an address; no '
                           'lock notice is sent.')
            outcome.report(skipped=1)
            outcome.note('No administrator has an e-mail address.')
            return NO_RECIPIENTS
        if send is None:
            from services.email_service import send_licence_locked_notice as send
        if send(emails, state):
            outcome.report(succeeded=1)
            return SENT
        outcome.report(failed=1)
        outcome.note('The notice was not sent (mail is not configured, or sending failed; see the log).')
        return FAILED
