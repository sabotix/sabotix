#!/usr/bin/env python3
"""Take the user guide's screenshots from a local app seeded with the fictional portfolio (DOCS-INFRA-04).

Reads `userdocs/shots.yml` and, for every shot, language and theme, writes `<out>/<lang>/img/<name>[-dark].png`
(`<out>` is `userdocs/content`). It needs a running app, so it is normally started by the capture test
(`tests/userdocs/test_shots.py`, run with `-m docs_shots`), which seeds the database, starts the app on a free local
port and calls `main()`. Run by hand it needs the same thing: an app started by that harness.

    python userdocs/tools/shoot.py --base http://127.0.0.1:5199                 # every shot
    python userdocs/tools/shoot.py --base http://127.0.0.1:5199 --only findings/workbench-filters
    python userdocs/tools/shoot.py --base http://127.0.0.1:5199 --check         # which images have aged?
    python userdocs/tools/shoot.py --validate                                   # shots.yml only, no browser

Safety, in this order:

- `--base` accepts only `http://127.0.0.1:<port>`. Any other host, `localhost`, an IPv6 address, a scheme other than
  http, a path or credentials are refused before a browser starts, so a capture can never be pointed at production.
- The browser aborts every request to another host (a screenshot never loads, or leaks, anything off the machine).
- Signing in goes through `/auth/dev_login?as=<role>`, which only the capture harness serves (it wraps the view on its
  own app object, see `tests/userdocs/seed.py`). The answer must carry the harness's `X-Docs-Shots-Role` header with
  the role asked for; an application that signs in its fixed "Dev User" instead is refused, so a screenshot is never
  taken as the wrong person.
- A shot with `role: anon` is taken signed out (nothing signs in; the sign-in page needs it). A signed-out page has no
  user to hold a language, so the browser sends `X-Docs-Shots-Locale` and the harness's app draws the page in it and
  echoes it back; an answer without the echo is refused.

The browser is WebKit (Playwright), the guide's reference rendering. `--browser chromium` exists for a machine where
WebKit cannot be installed; its pixels differ, and the PNG says which browser drew it (text chunk `shoot-browser`).
Playwright is not a project dependency: use a Python that has it (see userdocs/README.md).
"""
import argparse
import re
import shutil
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]                       # userdocs/
DEFAULT_SHOTS = ROOT / 'shots.yml'
DEFAULT_OUT = ROOT / 'content'

#: The five people a shot can be taken as; tests/userdocs/seed.py seeds exactly these (a test pins the equality).
ROLES = ('admin', 'sec_admin', 'po', 'user_maintainer', 'user_viewer')
#: The sixth value of a shot's `role`: nobody. The browser is not signed in (it never calls dev_login), which is how
#: the sign-in page (/auth/login) is drawn. Its language comes from LOCALE_HEADER, which the harness honours.
ANON = 'anon'
SHOT_ROLES = ROLES + (ANON,)
LOCALE_HEADER = 'X-Docs-Shots-Locale'
THEMES = ('light', 'dark')
LANGS = ('en', 'tr')
BROWSERS = ('webkit', 'chromium')
HIGHLIGHT_MAX = 9
SIGN_IN_HEADER = 'X-Docs-Shots-Role'
CLIP_PADDING = 12
DIFF_LIMIT = 0.02            # --check: more than 2 % of the pixels differ
DIFF_CHANNEL = 16            # a channel must move by more than this to count as a different pixel
STEP_KEYS = ('click', 'hover', 'fill', 'select', 'wait')
SHOT_KEYS = {'name', 'url', 'role', 'width', 'themes', 'langs', 'clip', 'highlight', 'wait_for', 'before'}
DEFAULT_KEYS = {'width', 'themes', 'langs', 'role'}
NAME = re.compile(r'^[a-z0-9][a-z0-9_-]*(?:/[a-z0-9][a-z0-9_-]*)*$')
VIEWPORT_HEIGHT = {True: 844, False: 900}                        # phone width / desktop


class BaseRefused(ValueError):
    """`--base` is not `http://127.0.0.1:<port>`."""


class ShotsError(ValueError):
    """`shots.yml` is not valid; the message names the shot and the field."""


# --- the guard ---------------------------------------------------------------------------------------------------

def check_base(value):
    """The one address a capture may talk to: `http://127.0.0.1:<port>`. Returns it normalised, or raises."""
    try:
        parsed = urlsplit(str(value))
        port = parsed.port
    except ValueError:
        raise BaseRefused(f'{value!r} is not an address.') from None
    if (parsed.scheme != 'http' or parsed.hostname != '127.0.0.1' or port is None or not 0 < port < 65536
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in ('', '/') or parsed.query or parsed.fragment):
        raise BaseRefused(f'--base must be http://127.0.0.1:<port> (a local app seeded with the fictional portfolio); '
                          f'{value!r} is refused. A capture never talks to any other host.')
    return f'http://127.0.0.1:{port}'


# --- shots.yml ---------------------------------------------------------------------------------------------------

def _fail(where, message):
    raise ShotsError(f'{where}: {message}')


def _choice_list(where, key, value, allowed):
    if not isinstance(value, list) or not value or any(item not in allowed for item in value) \
            or len(set(value)) != len(value):
        _fail(where, f'{key} must be a non-empty list of {list(allowed)}, without repeats; got {value!r}.')
    return list(value)


def _step(where, step):
    if not isinstance(step, dict) or len(step) != 1 or next(iter(step)) not in STEP_KEYS:
        _fail(where, f'a before step is one of {list(STEP_KEYS)} as a one-key mapping; got {step!r}.')
    key, value = next(iter(step.items()))
    if key in ('click', 'hover', 'wait'):
        if not isinstance(value, str) or not value.strip():
            _fail(where, f'{key} takes a CSS selector.')
    else:
        if not isinstance(value, dict) or set(value) != {'selector', 'value'} \
                or not all(isinstance(value[item], str) and value[item] for item in ('selector', 'value')):
            _fail(where, f'{key} takes {{selector: ..., value: ...}}.')
    return {key: value}


def parse_shots(data):
    """Validate the parsed YAML and return the shots with the defaults applied. Raises ShotsError."""
    if not isinstance(data, dict) or set(data) - {'defaults', 'shots'}:
        raise ShotsError('shots.yml is a mapping with the keys defaults and shots only.')
    defaults = {'width': 1440, 'themes': list(THEMES), 'langs': list(LANGS), 'role': 'user_maintainer'}
    given = data.get('defaults') or {}
    if not isinstance(given, dict) or set(given) - DEFAULT_KEYS:
        _fail('defaults', f'only {sorted(DEFAULT_KEYS)} are allowed.')
    defaults.update(given)
    shots = data.get('shots')
    if not isinstance(shots, list):
        raise ShotsError('shots must be a list.')
    seen, result = set(), []
    for position, raw in enumerate(shots, 1):
        label = f'shot #{position}'
        if not isinstance(raw, dict):
            _fail(label, 'a shot is a mapping.')
        name = raw.get('name')
        if not isinstance(name, str) or not name.strip():
            _fail(label, 'name is missing.')
        label = f'shot {name!r}'
        if not NAME.match(name) or name.endswith('-dark'):
            _fail(label, 'name is lower-case letters, digits, "-" and "_" in "/" separated parts, and does not '
                         'end with -dark (the tool adds that).')
        if name in seen:
            _fail(label, 'the name is used twice.')
        seen.add(name)
        unknown = set(raw) - SHOT_KEYS
        if unknown:
            _fail(label, f'unknown field(s) {sorted(unknown)}; allowed: {sorted(SHOT_KEYS)}.')
        shot = {**defaults, **raw}
        url = shot.get('url')
        if not isinstance(url, str) or not url.startswith('/') or url.startswith('//') or '\\' in url \
                or '://' in url or any(ch.isspace() for ch in url):
            _fail(label, f'url must be a path of the app starting with a single "/", got {url!r}.')
        if shot['role'] not in SHOT_ROLES:
            _fail(label, f'unknown role {shot["role"]!r}; the seed has {list(ROLES)}, and {ANON!r} is a signed-out '
                         f'visitor.')
        if not isinstance(shot['width'], int) or isinstance(shot['width'], bool) or not 320 <= shot['width'] <= 2560:
            _fail(label, f'width must be an integer from 320 to 2560, got {shot["width"]!r}.')
        shot['themes'] = _choice_list(label, 'themes', shot['themes'], THEMES)
        shot['langs'] = _choice_list(label, 'langs', shot['langs'], LANGS)
        wait_for = shot.get('wait_for')
        if wait_for is not None and (not isinstance(wait_for, str) or not wait_for.strip()):
            _fail(label, 'wait_for is a CSS selector.')
        shot.setdefault('wait_for', None)
        clip = shot.get('clip')
        if clip is not None:
            if isinstance(clip, list):
                if not 1 <= len(clip) <= 4 \
                        or not all(isinstance(value, str) and value.strip() for value in clip):
                    _fail(label, 'clip is a CSS selector or a list of one to four CSS selectors.')
            elif not isinstance(clip, str) or not clip.strip():
                _fail(label, 'clip is a CSS selector or a list of one to four CSS selectors.')
        shot.setdefault('clip', None)
        highlight = shot.get('highlight') or []
        if not isinstance(highlight, list) or len(highlight) > HIGHLIGHT_MAX \
                or not all(isinstance(item, str) and item.strip() for item in highlight):
            _fail(label, f'highlight is a list of at most {HIGHLIGHT_MAX} CSS selectors.')
        shot['highlight'] = highlight
        before = shot.get('before') or []
        if not isinstance(before, list):
            _fail(label, 'before is a list of steps.')
        shot['before'] = [_step(label, step) for step in before]
        result.append(shot)
    return result


def load_shots(path=DEFAULT_SHOTS):
    path = Path(path)
    if not path.is_file():
        raise ShotsError(f'{path} does not exist.')
    try:
        data = yaml.safe_load(path.read_text(encoding='utf-8')) or {}
    except yaml.YAMLError as exc:
        raise ShotsError(f'{path} is not valid YAML ({type(exc).__name__}).') from None
    return parse_shots(data)


def image_path(out, lang, name, theme):
    return Path(out) / lang / 'img' / f'{name}{"-dark" if theme == "dark" else ""}.png'


def planned(shots, only=None, langs=None, themes=None):
    """The (shot, lang, theme) triples to take, in a stable order."""
    chosen = [shot for shot in shots if not only or shot['name'] in only]
    if only:
        missing = sorted(set(only) - {shot['name'] for shot in shots})
        if missing:
            raise ShotsError(f'--only names no shot: {missing}.')
    return [(shot, lang, theme) for shot in chosen for lang in shot['langs'] if not langs or lang in langs
            for theme in shot['themes'] if not themes or theme in themes]


# --- the browser -------------------------------------------------------------------------------------------------

FREEZE_CSS = ('*, *::before, *::after {animation: none !important; transition: none !important; '
              'caret-color: transparent !important; scroll-behavior: auto !important;}')

OVERLAY_JS = r"""(selectors) => {
  const layer = document.createElement('div');
  layer.setAttribute('data-doc-overlay', '');
  layer.style.cssText = 'position:absolute;left:0;top:0;width:0;height:0;z-index:2147483000;pointer-events:none;';
  const missing = [];
  selectors.forEach((selector, index) => {
    const el = [...document.querySelectorAll(selector)].find(node => {
      const r = node.getBoundingClientRect(); return r.width > 0 && r.height > 0; });
    if (!el) { missing.push(selector); return; }
    const r = el.getBoundingClientRect();
    const left = r.left + window.scrollX, top = r.top + window.scrollY;
    const ring = document.createElement('div');
    ring.style.cssText = `position:absolute;left:${left - 4}px;top:${top - 4}px;width:${r.width + 8}px;` +
      `height:${r.height + 8}px;border:3px solid var(--accent);border-radius:8px;box-sizing:border-box;`;
    const badge = document.createElement('div');
    badge.textContent = String(index + 1);
    // centred on the box's top-left corner: half of it outside, so it hides little of the text inside the box
    const badgeLeft = Math.max(2, left - 12), badgeTop = Math.max(2, top - 12);
    badge.style.cssText = `position:absolute;left:${badgeLeft}px;top:${badgeTop}px;width:24px;height:24px;` +
      'border-radius:50%;background:var(--accent);color:var(--on-accent);font:700 13px/24px sans-serif;' +
      'text-align:center;box-shadow:0 0 0 2px var(--surface, #fff);';
    layer.append(ring, badge);
  });
  document.body.append(layer);
  return missing;
}"""

BOX_JS = r"""(given) => {
  const selectors = Array.isArray(given) ? given : [given];
  const rects = [];
  for (const selector of selectors) {
    const el = [...document.querySelectorAll(selector)].find(node => {
      const r = node.getBoundingClientRect(); return r.width > 0 && r.height > 0; });
    if (!el) return null;
    rects.push(el.getBoundingClientRect());
  }
  const left = Math.min(...rects.map(r => r.left)), top = Math.min(...rects.map(r => r.top));
  const right = Math.max(...rects.map(r => r.right)), bottom = Math.max(...rects.map(r => r.bottom));
  return {x: left + window.scrollX, y: top + window.scrollY, width: right - left, height: bottom - top,
          pageWidth: document.documentElement.scrollWidth, pageHeight: document.documentElement.scrollHeight};
}"""


class CaptureError(RuntimeError):
    pass


def _block_other_hosts(context, blocked):
    def handler(route):
        url = route.request.url
        parts = urlsplit(url)
        if parts.scheme in ('data', 'blob', 'about') or parts.hostname == '127.0.0.1':
            route.continue_()
        else:
            blocked.append(url)
            route.abort()
    context.route('**/*', handler)


def _sign_in(context, base, role, lang):
    """Sign in as `role` through the harness's dev_login wrapper and set the interface language."""
    answer = context.request.get(f'{base}/auth/dev_login?as={role}', max_redirects=0)
    if answer.status != 302 or answer.headers.get(SIGN_IN_HEADER.lower()) != role:
        raise CaptureError(f'{base} did not sign in as {role!r} (status {answer.status}). It is not an app started '
                           f'by the capture harness (tests/userdocs/test_shots.py), whose /auth/dev_login accepts '
                           f'?as=<role>; refusing to take screenshots as someone else.')
    page = context.new_page()
    try:
        page.goto(f'{base}/')
        token = page.locator('meta[name="csrf-token"]').get_attribute('content')
        reply = context.request.post(f'{base}/preferences/locale',
                                     form={'csrf_token': token or '', 'locale': lang, 'next': '/'})
        if not reply.ok:
            raise CaptureError(f'setting the language {lang!r} answered {reply.status}.')
    finally:
        page.close()


def _take(page, base, shot, destination, browser_name, lang=None):
    response = page.goto(f'{base}{shot["url"]}', wait_until='load')
    if response is None or response.status >= 400:
        raise CaptureError(f'{shot["url"]} answered {response.status if response else "nothing"}: '
                           f'an error page is never a screenshot (shot ids are fixed by the seed, see seed.py).')
    if shot['role'] == ANON and response.headers.get(LOCALE_HEADER.lower()) != lang:
        raise CaptureError(f'{shot["url"]} was not drawn in {lang!r} (the harness answered '
                           f'{response.headers.get(LOCALE_HEADER.lower())!r}): not an app started by the capture '
                           f'harness, so a signed-out page would come out in the wrong language.')
    arrived = urlsplit(page.url).path
    if arrived != urlsplit(shot['url']).path:
        raise CaptureError(f'{shot["url"]} led to {arrived}: write the address the page really lives at.')
    page.add_style_tag(content=FREEZE_CSS)
    if shot['wait_for']:
        page.wait_for_selector(shot['wait_for'], state='visible', timeout=20000)
    try:
        page.wait_for_load_state('networkidle', timeout=8000)
    except Exception:                                   # a long poll keeps the network busy: not a failure
        pass
    page.evaluate('document.fonts && document.fonts.ready')
    for step in shot['before']:
        (kind, value), = step.items()
        if kind == 'click':
            page.locator(value).first.click(timeout=10000)
        elif kind == 'hover':
            page.locator(value).first.hover(timeout=10000)
        elif kind == 'fill':
            page.locator(value['selector']).first.fill(value['value'], timeout=10000)
        elif kind == 'select':
            page.locator(value['selector']).first.select_option(value['value'], timeout=10000)
        else:
            page.wait_for_selector(value, state='visible', timeout=10000)
        page.wait_for_timeout(150)
    page.evaluate('window.scrollTo(0, 0)')
    if shot['highlight']:
        missing = page.evaluate(OVERLAY_JS, shot['highlight'])
        if missing:
            raise CaptureError(f'highlight selector(s) match nothing visible: {missing}.')
    options = {'type': 'png', 'animations': 'disabled'}
    if shot['clip']:
        box = page.evaluate(BOX_JS, shot['clip'])
        if box is None:
            raise CaptureError(f'clip selector(s) {shot["clip"]!r} match nothing visible.')
        left, top = max(0, box['x'] - CLIP_PADDING), max(0, box['y'] - CLIP_PADDING)
        right = min(box['pageWidth'], box['x'] + box['width'] + CLIP_PADDING)
        bottom = min(box['pageHeight'], box['y'] + box['height'] + CLIP_PADDING)
        options.update(full_page=True, clip={'x': left, 'y': top, 'width': right - left, 'height': bottom - top})
    data = page.screenshot(**options)
    page.evaluate("document.querySelectorAll('[data-doc-overlay]').forEach(node => node.remove())")
    _write_png(destination, data, browser_name)


def _write_png(destination, data, browser_name):
    """Save a 256-colour PNG with its browser recorded, then use an installed PNG optimiser when available."""
    from io import BytesIO

    from PIL import Image, PngImagePlugin
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    info = PngImagePlugin.PngInfo()
    info.add_text('shoot-browser', browser_name)
    image = Image.open(BytesIO(data)).convert('RGB').quantize(colors=256, method=Image.Quantize.MEDIANCUT)
    image.save(destination, format='PNG', optimize=True, pnginfo=info)
    for tool, arguments in (('oxipng', ['-o', '2', '--strip', 'safe', '-q']), ('optipng', ['-o2', '-quiet'])):
        if shutil.which(tool):
            import subprocess
            subprocess.run([tool, *arguments, str(destination)], check=False, capture_output=True)
            break


def capture(base, work, out, browser_name, quiet=False):
    """Take every (shot, lang, theme) of `work` into `out`; returns (taken paths, failures)."""
    from playwright.sync_api import sync_playwright
    taken, failures = [], []
    blocked = []
    groups = {}
    for shot, lang, theme in work:
        groups.setdefault((shot['role'], lang, theme, shot['width']), []).append(shot)
    with sync_playwright() as playwright:
        browser = getattr(playwright, browser_name).launch()
        try:
            for (role, lang, theme, width), shots in groups.items():
                context = browser.new_context(
                    viewport={'width': width, 'height': VIEWPORT_HEIGHT[width < 768]}, color_scheme=theme,
                    device_scale_factor=1, locale='en-US', timezone_id='UTC')
                _block_other_hosts(context, blocked)
                context.add_init_script(f"try {{ localStorage.setItem('theme', '{theme}'); }} catch (e) {{}}")
                try:
                    if role == ANON:
                        # nobody signs in; the page's language is asked for with a header the harness answers
                        context.set_extra_http_headers({LOCALE_HEADER: lang})
                    else:
                        _sign_in(context, base, role, lang)
                    for shot in shots:
                        destination = image_path(out, lang, shot['name'], theme)
                        page = context.new_page()
                        try:
                            _take(page, base, shot, destination, browser_name, lang)
                            taken.append(destination)
                            if not quiet:
                                print(f'{shot["name"]} {lang} {theme}: {destination} '
                                      f'({destination.stat().st_size // 1024} KB)')
                        except Exception as exc:
                            failures.append(f'{shot["name"]} {lang} {theme}: {type(exc).__name__}: {exc}')
                        finally:
                            page.close()
                except CaptureError as exc:
                    failures.append(f'{role} {lang} {theme}: {exc}')
                finally:
                    context.close()
        finally:
            browser.close()
    if blocked:
        failures.append(f'{len(blocked)} request(s) to another host were blocked, first: {blocked[0]}')
    return taken, failures


# --- --check -----------------------------------------------------------------------------------------------------

def differing_fraction(first, second):
    """The share of pixels whose colour moved by more than DIFF_CHANNEL in any channel; None if the sizes differ."""
    from PIL import Image, ImageChops
    with Image.open(first) as a, Image.open(second) as b:
        a, b = a.convert('RGB'), b.convert('RGB')
        if a.size != b.size:
            return None
        difference = ImageChops.difference(a, b)
        mask = None
        for channel in difference.split():
            moved = channel.point(lambda value: 255 if value > DIFF_CHANNEL else 0)
            mask = moved if mask is None else ImageChops.lighter(mask, moved)
        return mask.histogram()[255] / float(a.size[0] * a.size[1])


def compare(work, fresh, current):
    """The images of `work` that are missing or differ from the fresh capture by more than DIFF_LIMIT."""
    aged = []
    for shot, lang, theme in work:
        new = image_path(fresh, lang, shot['name'], theme)
        old = image_path(current, lang, shot['name'], theme)
        label = f'{shot["name"]} {lang} {theme}'
        if not old.is_file():
            aged.append(f'{label}: missing ({old})')
            continue
        if not new.is_file():
            continue
        fraction = differing_fraction(old, new)
        if fraction is None:
            aged.append(f'{label}: size changed')
        elif fraction > DIFF_LIMIT:
            aged.append(f'{label}: {fraction:.1%} of the pixels differ')
    return aged


# --- command line ------------------------------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--base', help='the seeded local app: http://127.0.0.1:<port> (nothing else is accepted)')
    parser.add_argument('--shots', default=str(DEFAULT_SHOTS), help='shot definitions (default userdocs/shots.yml)')
    parser.add_argument('--out', default=str(DEFAULT_OUT), help='where <lang>/img/... is written '
                                                                '(default userdocs/content)')
    parser.add_argument('--only', action='append', metavar='NAME', help='take only this shot (repeatable)')
    parser.add_argument('--langs', nargs='+', choices=LANGS, help='only these languages')
    parser.add_argument('--themes', nargs='+', choices=THEMES, help='only these themes')
    parser.add_argument('--browser', choices=BROWSERS, default='webkit', help='default webkit, the reference')
    parser.add_argument('--check', action='store_true',
                        help='retake the shots into a temporary folder and list those that differ by more than 2 %%')
    parser.add_argument('--validate', action='store_true', help='check shots.yml and stop (no browser, no --base)')
    parser.add_argument('--list', action='store_true', help='print the files that would be written and stop')
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.base is not None:
            args.base = check_base(args.base)
        shots = load_shots(args.shots)
        work = planned(shots, only=args.only, langs=args.langs, themes=args.themes)
    except (BaseRefused, ShotsError) as exc:
        print(f'shoot: {exc}', file=sys.stderr)
        return 2
    if args.validate:
        print(f'shoot: {len(shots)} shot(s) valid, {len(work)} image(s) planned.')
        return 0
    if args.list:
        for shot, lang, theme in work:
            print(image_path(args.out, lang, shot['name'], theme))
        return 0
    if args.base is None:
        print('shoot: --base is required (http://127.0.0.1:<port>).', file=sys.stderr)
        return 2
    if not work:
        print('shoot: nothing to take.', file=sys.stderr)
        return 2
    try:
        if args.check:
            with tempfile.TemporaryDirectory(prefix='shoot-check-') as fresh:
                _, failures = capture(args.base, work, fresh, args.browser, quiet=True)
                aged = compare(work, fresh, args.out)
            for line in aged:
                print(f'aged: {line}')
            for line in failures:
                print(f'failed: {line}', file=sys.stderr)
            print(f'shoot: {len(aged)} of {len(work)} image(s) aged, {len(failures)} failure(s).')
            return 1 if aged or failures else 0
        taken, failures = capture(args.base, work, args.out, args.browser)
    except ImportError:
        print('shoot: Playwright is not installed in this Python (pip install playwright; '
              'playwright install webkit).', file=sys.stderr)
        return 2
    for line in failures:
        print(f'failed: {line}', file=sys.stderr)
    print(f'shoot: {len(taken)} image(s) written, {len(failures)} failure(s).')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
