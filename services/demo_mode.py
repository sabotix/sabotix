"""The shared account of a public demo (deploy/demo/README.md).

One account is used by every visitor at once, so what the dashboard keeps "for the person" would be kept for all of
them. `DEMO_SHARED_ACCOUNT` (the account's e-mail; unset everywhere else) names it, and for it:

- the interface language is kept in the visitor's own session, not on the account's row (preferences.set_locale,
  locale_service.select_locale);
- the what's-new window is not shown.

It grants and restricts nothing: what the account may change is decided by its role (give it the read-only `manager`).
"""
import os

#: The Flask session key of the shared account's language.
LOCALE_SESSION_KEY = 'demo_locale'


def is_shared_account(user) -> bool:
    address = (os.environ.get('DEMO_SHARED_ACCOUNT') or '').strip().lower()
    if not address:
        return False
    return (getattr(user, 'email', None) or '').strip().lower() == address
