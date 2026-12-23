"""One place for the response headers that keep a once-shown secret out of a cache (SEC-16 hardening).

A page that carries a value the person can see only once (a webhook secret, a new API token, a temporary password,
a pipeline token, a revealed setting) must not come back from the browser's back/forward cache, a history entry or a
proxy. `Cache-Control: no-store` forbids all three; `Pragma: no-cache` is the same for an HTTP/1.0 intermediary.

Two shapes need it, and both go through `no_store()`:

- the response that renders the secret itself (a POST answered with the page, or a JSON answer);
- a GET that renders a secret taken from a one-shot flash or session value after a redirect. The flash is consumed
  while that page renders, so the route cannot know beforehand whether it holds one: that GET is `no_store` whenever
  the POST before it can have flashed a secret.
"""

NO_STORE = 'no-store'


def no_store(response):
    """Mark `response` as never cacheable and return it (so it can wrap a `make_response(...)` call)."""
    response.headers['Cache-Control'] = NO_STORE
    response.headers['Pragma'] = 'no-cache'
    return response
