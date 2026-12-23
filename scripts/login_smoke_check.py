#!/usr/bin/env python3
"""LOGIN-05: after a deploy, can people sign in? An unauthenticated smoke check of the sign-in page and Keycloak.

    scripts/login_smoke_check.py <app base url> [--alias A] [--press-continue] [--issuer URL] [--client-id ID]

Runs from an operator's laptop or CI with `requests` alone: no kubectl, no database, no credentials. Every request is
a GET with redirects off, except with --press-continue: one POST of the Continue form and one with `other=1`, with
the cookie and CSRF token of the page and no credentials (Continue writes no audit row; only a callback would).

Steps (the Keycloak ones are services/login_probe.py's, shared with the `login_probe` job on Job Health):
  (f) GET <app>/auth/login: 200, Cache-Control: no-store, a csrf_token field, no email/username/password field;
  (g) --press-continue only: Continue redirects to the issuer with client_id, the callback redirect_uri,
      kc_idp_hint=<alias> when --alias is given and no login_hint; other=1 sends no alias (absent or empty);
  (a)-(e) discovery, the alias's broker redirect and hand-over, the provider button, the empty-hint page.

--issuer (e.g. https://sso.example/auth/realms/acme) and --client-id are needed without --press-continue; with it
they are read from Continue's redirect (and checked against it when given). --alias is the identity provider alias
Continue is expected to send (KEYCLOAK_IDP_HINT); without it the broker steps are skipped.

Exit codes: 0 every assertion held (warnings are printed), 1 one or more failed (one FAIL line each), 2 usage.
Plan: internal plan LOGIN-05. Docs: docs/keycloak-theme.md, "Sign-in smoke check".
"""
import argparse
import os
import sys
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import login_probe as probe  # noqa: E402


class _Usage(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise _Usage(message)


def _parser():
    parser = _Parser(prog='login_smoke_check.py', description='Unauthenticated sign-in smoke check (LOGIN-05).')
    parser.add_argument('app_url', help='the dashboard base URL, e.g. https://dash.example')
    parser.add_argument('--alias', help='the identity provider alias Continue should send (kc_idp_hint)')
    parser.add_argument('--press-continue', action='store_true',
                        help='POST the Continue form (and other=1) without credentials and check the redirects')
    parser.add_argument('--issuer', help='the OIDC issuer, e.g. https://sso.example/auth/realms/acme')
    parser.add_argument('--client-id', help="the dashboard's OIDC client id")
    return parser


def _url(value):
    parts = urlsplit(value or '')
    return parts.scheme in ('http', 'https') and bool(parts.netloc)


def _arguments(argv):
    args = _parser().parse_args(argv)
    if not _url(args.app_url):
        raise _Usage(f'not an http(s) URL: {args.app_url!r}')
    if args.issuer and not _url(args.issuer):
        raise _Usage(f'not an http(s) URL: {args.issuer!r}')
    if args.alias is not None and not probe.valid_alias(args.alias):
        raise _Usage("--alias takes letters, digits, '.', '_' and '-'")
    if not args.press_continue and not (args.issuer and args.client_id):
        raise _Usage('--issuer and --client-id are needed without --press-continue')
    return args


def main(argv=None, http=None):
    try:
        args = _arguments(sys.argv[1:] if argv is None else argv)
    except _Usage as exc:
        _parser().print_usage(sys.stderr)
        print(f'login_smoke_check.py: error: {exc}', file=sys.stderr)
        return 2

    http = http or probe._new_http()
    app_url = args.app_url.rstrip('/')
    failures, warnings, skipped = [], [], []
    issuer, client_id = args.issuer, args.client_id
    try:
        token = probe.check_login_page(http, app_url, failures)
        if args.press_continue:
            if token:
                issuer, client_id = probe.check_continue(http, app_url, token, args.alias, failures,
                                                         issuer=issuer, client_id=client_id)
            else:
                skipped.append('Continue was not pressed: the page has no CSRF token.')
    except probe.ProbeError as exc:
        failures.append(f'The dashboard did not answer ({exc}).')

    if issuer and client_id:
        target = probe.ProbeTarget(issuer=issuer, client_id=client_id,
                                   redirect_uri=app_url + probe.CALLBACK_PATH, alias=args.alias)
        probe._forget_cookies(http)
        result = probe.run_probe(target, http=http)
        failures += result.failures
        warnings += result.warnings
        skipped += result.skipped
    else:
        skipped.append('The Keycloak steps were not run: the issuer and client id are not known.')

    for line in skipped:
        print(f'SKIP {line}')
    for line in warnings:
        print(f'WARN {line}')
    for line in failures:
        print(f'FAIL {line}')
    if failures:
        return 1
    print('OK sign-in works' + (f" (Continue goes to '{args.alias}')" if args.alias else ''))
    return 0


if __name__ == '__main__':
    sys.exit(main())
