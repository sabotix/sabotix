#!/usr/bin/env python3
"""Check pages for phone-width layout problems in WebKit (UI-390).

For every page, width and language it reports:

- the page scrolling sideways (`scrollWidth` wider than the viewport);
- a control whose text is clipped (a button, chip, badge, tab, menu item, table header or label that hides part of
  its text with `overflow: hidden`, an ellipsis or `nowrap`);
- text spilling out of its box and past its parent's edge (a KPI label running into the next cell).

It writes a full-page screenshot per page, width and language and `report.json` into `--out`, and exits 1 when it
found something, 0 when not. It is a developer tool, not part of pytest: it needs a running app and a browser.

Playwright is not a project dependency. Run the script with a Python that has it: the repository's `venv/`, or the
poetry environment with Playwright linked into it. WebKit comes from `playwright install webkit`.

    venv/bin/python scripts/ui_layout_check.py --base http://127.0.0.1:5063 --out /tmp/ui-check
    venv/bin/python scripts/ui_layout_check.py --pages / /project/2 anon:/auth/login --widths 390 --langs tr

Signing in uses `/auth/dev_login`, which only a `--debug` app serves: point it at a local app with throwaway data,
never at production. A page prefixed `anon:` is opened signed out, in the instance's default language only. The
language is switched through the language menu's own form (`POST /preferences/locale`).

WebKit is not Safari: a layout bug that only Safari shows still needs a look in Safari.
"""
import argparse
import json
import os
import sys

DEFAULT_PAGES = ['/', '/findings', '/triage', '/project/2', '/scans', '/config/settings/application',
                 '/preferences/', 'anon:/auth/login']

CHECK = r"""() => {
  const W = document.documentElement.clientWidth;
  const visible = el => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
                          return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const inScroller = el => {
    for (let a = el.parentElement; a && a !== document.body; a = a.parentElement) {
      const o = getComputedStyle(a).overflowX;
      if (o === 'auto' || o === 'scroll') return true;
    }
    return false;
  };
  const name = el => el.tagName.toLowerCase() + (el.className && typeof el.className === 'string'
                     ? '.' + el.className.trim().split(/\s+/).slice(0, 3).join('.') : '');
  const out = {overflow_x: Math.max(0, document.documentElement.scrollWidth - W), clipped: [], spilling: []};
  const controls = '.btn, .chip, .badge, .nav-link, .segmented-item, .dropdown-item, th, label, .input-group-text';
  for (const el of document.querySelectorAll(controls)) {
    if (!visible(el)) continue;
    const s = getComputedStyle(el);
    const hides = s.overflow === 'hidden' || s.overflowX === 'hidden' || s.textOverflow === 'ellipsis'
                  || s.whiteSpace === 'nowrap';
    const cut = el.scrollWidth > el.clientWidth + 1
                || (s.overflow === 'hidden' && el.scrollHeight > el.clientHeight + 1);
    if (hides && cut && el.innerText.trim())
      out.clipped.push({element: name(el), text: el.innerText.trim().slice(0, 60)});
  }
  // Text that runs out of its box and past its parent's edge (a KPI label running into the next cell). Running into
  // the parent's own padding is not reported: it still reads as part of its cell. Anything inside a box that
  // scrolls sideways (table-responsive, a phone-width segmented control) is allowed to be wider than it.
  // An element counts when it holds text itself: a leaf, or a box with an icon and a text node (an alert, a button).
  const ownText = el => [...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim());
  for (const el of document.querySelectorAll('body *')) {
    if (!ownText(el) || !visible(el)) continue;
    const s = getComputedStyle(el);
    if (s.display === 'inline' || el.clientWidth === 0) continue;
    if (s.overflow === 'hidden' || s.textOverflow === 'ellipsis') continue;
    if (el.closest('pre, code') || inScroller(el)) continue;     // a scrolling box may hold wider content
    // Either the text is wider than its box, or the box itself (a flex item that will not shrink) is wider than
    // its parent: both put text past the parent's edge.
    const parent = el.parentElement.getBoundingClientRect();
    const box = el.getBoundingClientRect();
    const textRight = Math.max(box.left + el.scrollWidth, box.right);
    if (textRight > parent.right + 1)
      out.spilling.push({element: name(el), text: el.textContent.trim().slice(0, 60),
                         past_parent_px: Math.round(textRight - parent.right)});
  }
  return out;
}"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--base', default='http://127.0.0.1:5063', help='a local app started with --debug')
    parser.add_argument('--pages', nargs='+', default=DEFAULT_PAGES)
    parser.add_argument('--widths', nargs='+', type=int, default=[390, 1440])
    parser.add_argument('--langs', nargs='+', default=['tr', 'en'])
    parser.add_argument('--out', required=True, help='directory for the screenshots and report.json')
    args = parser.parse_args(argv)

    from playwright.sync_api import sync_playwright

    os.makedirs(args.out, exist_ok=True)
    results = []
    with sync_playwright() as p:
        browser = p.webkit.launch()
        for width in args.widths:
            size = {'width': width, 'height': 844 if width < 768 else 900}
            for lang in args.langs:
                ctx = browser.new_context(viewport=size)
                page = ctx.new_page()
                page.goto(args.base + '/auth/dev_login')
                token = page.locator('meta[name="csrf-token"]').get_attribute('content')
                page.request.post(args.base + '/preferences/locale',
                                  form={'csrf_token': token, 'locale': lang, 'next': '/'})
                for path in args.pages:
                    anonymous = path.startswith('anon:')
                    if anonymous:
                        continue
                    results.append(_visit(page, args, path, width, lang))
                ctx.close()
            for path in args.pages:
                if path.startswith('anon:'):
                    ctx = browser.new_context(viewport=size)
                    results.append(_visit(ctx.new_page(), args, path[len('anon:'):], width, 'default'))
                    ctx.close()
        browser.close()

    with open(os.path.join(args.out, 'report.json'), 'w', encoding='utf-8') as fh:
        json.dump(results, fh, ensure_ascii=False, indent=1)
    found = [r for r in results if r['overflow_x'] or r['clipped'] or r['spilling']]
    for r in results:
        state = 'OK' if r not in found else (f"overflow {r['overflow_x']}px; " if r['overflow_x'] else '') + \
            (f"clipped {len(r['clipped'])}; " if r['clipped'] else '') + \
            (f"spilling {len(r['spilling'])}" if r['spilling'] else '')
        print(f"{r['path']:34} {r['width']:5} {r['lang']:8} {state}")
    return 1 if found else 0


def _visit(page, args, path, width, lang):
    page.goto(args.base + path)
    page.wait_for_load_state('networkidle')
    page.keyboard.press('Escape')              # the "What's new" window, if it opened
    page.wait_for_timeout(200)
    slug = (path.strip('/').replace('/', '-') or 'dashboard')
    shot = f'{slug}-{lang}-{width}.jpg'
    page.screenshot(path=os.path.join(args.out, shot), full_page=True, type='jpeg', quality=60)
    found = page.evaluate(CHECK)
    return dict(path=path, width=width, lang=lang, shot=shot,
                html_lang=page.evaluate('document.documentElement.lang'), **found)


if __name__ == '__main__':
    sys.exit(main())
