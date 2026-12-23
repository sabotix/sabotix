// Demo requests from the landing page (site/landing): POST /api/demo-request; and GET /api/stars.
// Everything else is a static asset.
// No dependencies. Only the fields of the form are stored (no IP address, no user agent) and no log line or error
// message holds anything a person typed.

export const PATH = '/api/demo-request';
export const STARS_PATH = '/api/stars';
const REPOSITORY_API = 'https://github.com/sabotix/sabotix'.replace('https://github.com/', 'https://api.github.com/repos/');
export const MAX_BODY_BYTES = 8 * 1024;
export const RETENTION_MONTHS = 12;
// The version of the consent sentence beside the checkbox (data-consent-version in both pages): change it there and here.
export const CONSENT_TEXT_VERSION = '2026-12-23';
const SITEVERIFY = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const TURNSTILE_ACTION = 'demo-request';
const LIMITS = { email: 254, full_name: 120, company: 160, position: 120 };
// Control characters, line and paragraph separators and the characters that reorder text on screen.
const UNWANTED = /[\p{Cc}\u2028\u2029\u202A-\u202E\u2066-\u2069]/gu;
const EMAIL = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9-]{2,63}$/;

// Shown only to a browser that posted the form itself (no JavaScript); the script of the page has its own texts.
const PAGE_TEXT = {
  en: {
    ok: 'Thank you. Your request has arrived.',
    failed: 'Your request was not sent. Sending needs JavaScript for the spam check. You can also write to contact@sabotix.app.',
    back: 'Back', home: '/#demo',
  },
  tr: {
    ok: 'Teşekkürler. İsteğiniz ulaştı.',
    failed: 'İsteğiniz gönderilmedi. Spam kontrolü için JavaScript gerekir. contact@sabotix.app adresine de yazabilirsiniz.',
    back: 'Geri dönün', home: '/tr/#demo',
  },
};

function answer(request, status, error, language = 'en') {
  const headers = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
  if (status === 405) headers.Allow = 'POST';
  if (!(request.headers.get('Accept') || '').includes('text/html')) {
    headers['Content-Type'] = 'application/json';
    return new Response(JSON.stringify(error ? { ok: false, error } : { ok: true }), { status, headers });
  }
  const text = PAGE_TEXT[language];
  headers['Content-Type'] = 'text/html; charset=utf-8';
  headers['Content-Security-Policy'] = "default-src 'self'; form-action 'none'; frame-ancestors 'none'";
  return new Response(
    `<!doctype html><html lang="${language}"><head><meta charset="utf-8">` +
    '<meta name="viewport" content="width=device-width, initial-scale=1"><title>Sabotix</title>' +
    '<link rel="stylesheet" href="/assets/landing.css"></head><body><main class="band">' +
    `<p>${error ? text.failed : text.ok}</p><p><a href="${text.home}">${text.back}</a></p></main></body></html>`,
    { status, headers });
}

/** The body as text, or null when it is larger than the cap (whatever Content-Length says). */
async function readCapped(request, cap) {
  if (Number(request.headers.get('Content-Length') || 0) > cap) return null;
  if (!request.body) return '';
  const chunks = [];
  let size = 0;
  for await (const chunk of request.body) {
    size += chunk.byteLength;
    if (size > cap) return null;
    chunks.push(chunk);
  }
  return new Blob(chunks).text();
}

function parseFields(type, text) {
  if (type === 'application/x-www-form-urlencoded') return Object.fromEntries(new URLSearchParams(text));
  try {
    const data = JSON.parse(text);
    return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}

function clean(value) {
  return typeof value === 'string' ? value.replace(UNWANTED, ' ').replace(/\s+/g, ' ').trim() : '';
}

/** The fields that are stored; `error` names the first problem. Unknown fields are never read. */
export function validate(fields) {
  const value = {};
  for (const [name, limit] of Object.entries(LIMITS)) {
    value[name] = clean(fields[name]);
    if (value[name].length > limit) return { error: name === 'email' ? 'invalid_email' : 'too_long' };
  }
  if (!EMAIL.test(value.email)) return { error: 'invalid_email' };
  value.language = fields.language === 'tr' ? 'tr' : 'en';
  value.consent = fields.product_updates === 'yes' || fields.product_updates === true ? 1 : 0;
  return { value };
}

/** 'passed', 'failed' (the visitor may try again) or 'unavailable' (nothing can be checked). */
async function checkTurnstile(secret, token, hostname) {
  if (typeof token !== 'string' || !token || token.length > 2048) return 'failed';
  try {
    const response = await fetch(SITEVERIFY, {
      method: 'POST',
      body: new URLSearchParams({ secret, response: token }),
      signal: AbortSignal.timeout(10000),
    });
    if (!response.ok) return 'unavailable';
    const result = await response.json();
    if (result.success === true) {
      return result.hostname === hostname && result.action === TURNSTILE_ACTION ? 'passed' : 'failed';
    }
    const codes = Array.isArray(result['error-codes']) ? result['error-codes'] : [];
    return codes.some((code) => code.endsWith('input-secret') || code === 'internal-error') ? 'unavailable' : 'failed';
  } catch {
    return 'unavailable';
  }
}

/** Optional: without the binding and both addresses the request is only stored. The message holds no personal data. */
function notify(env, ctx, id) {
  if (!env.NOTIFY || !env.NOTIFY_FROM || !env.NOTIFY_TO) return;
  const send = async () => env.NOTIFY.send({
    from: env.NOTIFY_FROM,
    to: env.NOTIFY_TO,
    subject: 'Sabotix: a new demo request arrived',
    text: `A new demo request arrived. Row id: ${id}.`,
  });
  ctx.waitUntil(send().catch((error) => {
    console.error(`demo-request: the notification was not sent (${/^E_[A-Z_]+$/.test(error?.code) ? error.code : 'error'})`);
  }));
}

async function demoRequest(request, env, ctx) {
  if (request.method !== 'POST') return answer(request, 405, 'method_not_allowed');
  // Fail closed: a form that cannot be checked or stored never says that it was sent.
  if (!env.DB || !env.TURNSTILE_SECRET) {
    console.error('demo-request: the database or the Turnstile secret is not configured');
    return answer(request, 503, 'unavailable');
  }
  const url = new URL(request.url);
  if (request.headers.get('Origin') !== url.origin) return answer(request, 403, 'origin');
  const type = (request.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
  if (type !== 'application/json' && type !== 'application/x-www-form-urlencoded') {
    return answer(request, 415, 'content_type');
  }
  const text = await readCapped(request, MAX_BODY_BYTES);
  if (text === null) return answer(request, 413, 'too_large');
  const fields = parseFields(type, text);
  if (!fields) return answer(request, 400, 'bad_request');
  const language = fields.language === 'tr' ? 'tr' : 'en';
  // The honeypot: a person never sees this field. A program that fills it gets the usual answer and nothing is stored.
  if (fields.hp_check) return answer(request, 200, null, language);
  const { value, error } = validate(fields);
  if (error) return answer(request, 400, error, language);
  const checked = await checkTurnstile(env.TURNSTILE_SECRET, fields['cf-turnstile-response'], url.hostname);
  if (checked === 'failed') return answer(request, 403, 'check_failed', language);
  if (checked !== 'passed') {
    console.error('demo-request: Turnstile could not check the request');
    return answer(request, 503, 'unavailable', language);
  }
  let id;
  try {
    const result = await env.DB.prepare(
      'INSERT INTO demo_requests (created_at, language, email, full_name, company, position, ' +
      'product_updates_consent, consent_text_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)',
    ).bind(new Date().toISOString(), value.language, value.email, value.full_name, value.company, value.position,
      value.consent, CONSENT_TEXT_VERSION).run();
    id = result.meta.last_row_id;
  } catch {
    console.error('demo-request: the database write failed');
    return answer(request, 503, 'unavailable', language);
  }
  notify(env, ctx, id);
  return answer(request, 200, null, language);
}

/** Rows created before this moment are deleted; `created_at` and the result have the same ISO form. */
export function retentionCutoff(now) {
  const cutoff = new Date(now);
  cutoff.setUTCMonth(cutoff.getUTCMonth() - RETENTION_MONTHS);
  return cutoff.toISOString();
}

/** GET /api/stars: the repository's star count for the link on the page. Asks GitHub at most once an hour per data
 *  centre and sends nothing of the visitor. `null` when GitHub does not answer: the page then shows no number. */
async function starCount(request) {
  if (request.method !== 'GET') return new Response(null, { status: 405, headers: { Allow: 'GET' } });
  let stars = null;
  try {
    const response = await fetch(REPOSITORY_API, {
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'landing-page' },
      cf: { cacheEverything: true, cacheTtlByStatus: { '200-299': 3600, '400-599': 300 } },
      signal: AbortSignal.timeout(5000),
    });
    const count = response.ok ? (await response.json()).stargazers_count : null;
    if (Number.isInteger(count) && count >= 0) stars = count;
  } catch {
    // no number
  }
  return new Response(JSON.stringify({ stars }), { headers: {
    'Content-Type': 'application/json',
    'Cache-Control': `public, max-age=${stars === null ? 300 : 3600}`,
    'X-Content-Type-Options': 'nosniff',
  } });
}

export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);
    if (pathname === STARS_PATH) return starCount(request);
    if (pathname === PATH) return demoRequest(request, env, ctx);
    return env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not found', { status: 404 });
  },

  // Daily (the cron trigger of the generated config).
  async scheduled(controller, env) {
    if (!env.DB) {
      console.error('demo-request: no database, nothing was deleted');
      return;
    }
    await env.DB.prepare('DELETE FROM demo_requests WHERE created_at < ?1')
      .bind(retentionCutoff(controller.scheduledTime ?? Date.now())).run();
  },
};
