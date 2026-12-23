// Run: node --test site/landing-worker/test/worker.test.mjs   (Node 22.13 or later; no packages)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, describe, test } from 'node:test';

import worker, { CONSENT_TEXT_VERSION, MAX_BODY_BYTES, PATH, retentionCutoff, STARS_PATH, validate } from '../src/worker.js';

const SITE = 'https://sabotix.app';
const MIGRATION = readFileSync(new URL('../migrations/0001_demo_requests.sql', import.meta.url), 'utf8');
const PERSON = { email: 'ada@example.org', full_name: 'Ada Lovelace', company: 'Analytical Engines', position: 'Lead' };

/** The part of the D1 binding the Worker uses, over a real SQLite with the migration applied. */
function database() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(MIGRATION);
  return {
    sqlite,
    rows: () => sqlite.prepare('SELECT * FROM demo_requests ORDER BY id').all(),
    prepare(sql) {
      return {
        bind(...values) {
          return {
            async run() {
              const result = sqlite.prepare(sql).run(...values);
              return { meta: { last_row_id: Number(result.lastInsertRowid), changes: Number(result.changes) } };
            },
          };
        },
      };
    },
  };
}

let logged;
let verdict;
let verified;
const originals = { fetch: globalThis.fetch, error: console.error, log: console.log, warn: console.warn };

beforeEach(() => {
  logged = [];
  verified = [];
  verdict = { success: true, hostname: 'sabotix.app', action: 'demo-request' };
  for (const name of ['error', 'log', 'warn']) console[name] = (...args) => logged.push(args.join(' '));
  globalThis.fetch = async (url, options) => {
    verified.push({ url: String(url), body: Object.fromEntries(options.body) });
    if (verdict instanceof Error) throw verdict;
    return new Response(JSON.stringify(verdict), { status: 200 });
  };
});

afterEach(() => {
  globalThis.fetch = originals.fetch;
  Object.assign(console, { error: originals.error, log: originals.log, warn: originals.warn });
});

const context = () => {
  const waiting = [];
  return { waiting, waitUntil: (promise) => waiting.push(promise) };
};

const environment = (extra = {}) => ({ DB: database(), TURNSTILE_SECRET: 'test-secret', ...extra });

function post(fields, { headers = {}, type = 'application/json', raw, method = 'POST' } = {}) {
  const body = raw ?? (type === 'application/json' ? JSON.stringify(fields) : new URLSearchParams(fields).toString());
  return new Request(SITE + PATH, {
    method,
    headers: { Origin: SITE, 'Content-Type': type, ...headers },
    body: method === 'POST' ? body : undefined,
  });
}

const form = (extra = {}) => ({ ...PERSON, language: 'en', 'cf-turnstile-response': 'token', ...extra });

async function send(env, fields, options, ctx = context()) {
  const response = await worker.fetch(post(fields, options), env, ctx);
  await Promise.all(ctx.waiting);
  const text = await response.text();
  return { status: response.status, headers: response.headers, text };
}

const noPersonalData = () => {
  for (const line of logged) {
    for (const value of [...Object.values(PERSON), 'ada@', 'token', 'test-secret']) {
      assert.ok(!line.includes(value), `a log line holds ${value}: ${line}`);
    }
  }
};

describe('the star count', () => {
  const ask = async (fetching, method = 'GET') => {
    const calls = [];
    globalThis.fetch = async (url, options) => { calls.push({ url: String(url), headers: options.headers }); return fetching(); };
    const request = new Request(SITE + STARS_PATH, { method, headers: { 'CF-Connecting-IP': '203.0.113.7', 'User-Agent': 'Probe/1.0' } });
    const response = await worker.fetch(request, {}, context());
    return { calls, response, text: await response.text() };
  };

  test('is passed on, kept for an hour, and tells GitHub nothing about the visitor', async () => {
    const { calls, response, text } = await ask(() => new Response(JSON.stringify({ stargazers_count: 128 })));
    assert.deepEqual(JSON.parse(text), { stars: 128 });
    assert.equal(response.headers.get('Cache-Control'), 'public, max-age=3600');
    assert.equal(calls.length, 1);
    assert.ok(!JSON.stringify(calls).includes('203.0.113.7') && !JSON.stringify(calls).includes('Probe'));
  });

  test('is null when GitHub refuses, fails or sends something else', async () => {
    for (const fetching of [() => new Response('{}', { status: 404 }), () => { throw new Error('down'); },
      () => new Response('<html>'), () => new Response('{"stargazers_count":"<b>"}')]) {
      const { response, text } = await ask(fetching);
      assert.equal(response.status, 200);
      assert.deepEqual(JSON.parse(text), { stars: null });
    }
  });

  test('answers GET only', async () => {
    assert.equal((await ask(() => new Response('{}'), 'POST')).response.status, 405);
  });
});

describe('a valid request', () => {
  test('is stored with the consent off unless ticked, and nothing about the connection', async () => {
    const env = environment();
    const result = await send(env, form({ unknown: 'ignored', status: 'approved', id: 99 }),
      { headers: { 'CF-Connecting-IP': '203.0.113.7', 'User-Agent': 'Probe/1.0' } });
    assert.equal(result.status, 200);
    assert.deepEqual(JSON.parse(result.text), { ok: true });
    assert.equal(result.headers.get('Cache-Control'), 'no-store');
    const [row] = env.DB.rows();
    assert.deepEqual(Object.keys(row).sort(), ['company', 'consent_text_version', 'created_at', 'email', 'full_name',
      'id', 'language', 'position', 'product_updates_consent', 'status']);
    assert.equal(row.id, 1);
    assert.equal(row.status, 'new');
    assert.equal(row.email, PERSON.email);
    assert.equal(row.product_updates_consent, 0);
    assert.equal(row.consent_text_version, CONSENT_TEXT_VERSION);
    assert.ok(!JSON.stringify(row).includes('203.0.113.7') && !JSON.stringify(row).includes('Probe'));
    assert.deepEqual(verified, [{ url: 'https://challenges.cloudflare.com/turnstile/v0/siteverify',
      body: { secret: 'test-secret', response: 'token' } }], 'no remoteip is sent');
  });

  test('records a ticked consent and the Turkish page', async () => {
    const env = environment();
    await send(env, form({ product_updates: 'yes', language: 'tr' }), { type: 'application/x-www-form-urlencoded' });
    assert.equal(env.DB.rows()[0].product_updates_consent, 1);
    assert.equal(env.DB.rows()[0].language, 'tr');
  });

  test('gets the same answer when the address is already stored', async () => {
    const env = environment();
    const first = await send(env, form());
    const second = await send(env, form());
    assert.deepEqual([second.status, second.text], [first.status, first.text]);
  });

  test('keeps SQL and markup as plain text', async () => {
    const env = environment();
    const company = "x'); DROP TABLE demo_requests; --<script>";
    await send(env, form({ company }));
    assert.equal(env.DB.rows()[0].company, company);
  });
});

describe('validation', () => {
  test('the address: shape and length', () => {
    for (const email of ['', 'ada', 'ada@', '@example.org', 'ada@localhost', 'a b@example.org', 'ada@example.org,x@y.io',
      'ada@example.org\r\nBcc: x@example.org', `${'a'.repeat(65)}@example.org`, `a@${'b'.repeat(250)}.org`, 42]) {
      assert.equal(validate({ email }).error, 'invalid_email', String(email));
    }
    assert.equal(validate({ email: '  ada+demo@mail.example.co.uk ' }).value.email, 'ada+demo@mail.example.co.uk');
  });

  test('every field has a cap', () => {
    for (const [name, limit] of [['full_name', 120], ['company', 160], ['position', 120]]) {
      assert.equal(validate({ email: PERSON.email, [name]: 'x'.repeat(limit) }).value[name].length, limit);
      assert.equal(validate({ email: PERSON.email, [name]: 'x'.repeat(limit + 1) }).error, 'too_long');
    }
  });

  test('control and reordering characters are removed, Turkish letters stay, other types are empty', () => {
    const { value } = validate({ email: PERSON.email, full_name: ' Işıl\u0000\r\nÇağrı\u202e ', company: ['a'], position: 7 });
    assert.equal(value.full_name, 'Işıl Çağrı');
    assert.equal(value.company, '');
    assert.equal(value.position, '');
  });

  test('a bad field is answered 400 and nothing is stored or checked', async () => {
    const env = environment();
    assert.equal((await send(env, form({ email: 'nope' }))).status, 400);
    assert.equal((await send(env, form({ company: 'x'.repeat(161) }))).status, 400);
    assert.equal(env.DB.rows().length, 0);
    assert.equal(verified.length, 0);
  });

  test('method, content type, size and broken JSON', async () => {
    const env = environment();
    assert.equal((await send(env, {}, { method: 'GET' })).status, 405);
    assert.equal((await send(env, form(), { type: 'text/plain', raw: 'x' })).status, 415);
    assert.equal((await send(env, {}, { raw: '{' })).status, 400);
    assert.equal((await send(env, {}, { raw: '[1]' })).status, 400);
    const large = JSON.stringify(form({ padding: 'x'.repeat(MAX_BODY_BYTES) }));
    assert.equal((await send(env, {}, { raw: large })).status, 413);
    assert.equal((await send(env, form(), { headers: { 'Content-Length': String(MAX_BODY_BYTES + 1) } })).status, 413);
    assert.equal(env.DB.rows().length, 0);
  });
});

describe('who may send', () => {
  test('only the site itself', async () => {
    const env = environment();
    for (const Origin of ['https://evil.example', 'null', 'http://sabotix.app', 'https://docs.sabotix.app']) {
      assert.equal((await send(env, form(), { headers: { Origin } })).status, 403, Origin);
    }
    const request = post(form());
    request.headers.delete('Origin');
    assert.equal((await worker.fetch(request, env, context())).status, 403);
    assert.equal(env.DB.rows().length, 0);
    assert.equal(verified.length, 0);
  });

  test('a filled honeypot gets the usual answer and stores nothing', async () => {
    const env = environment();
    const result = await send(env, form({ hp_check: 'http://spam.example' }));
    assert.deepEqual([result.status, JSON.parse(result.text)], [200, { ok: true }]);
    assert.equal(env.DB.rows().length, 0);
    assert.equal(verified.length, 0);
  });
});

describe('Turnstile', () => {
  test('a refused, foreign or missing token stores nothing', async () => {
    const env = environment();
    for (const answer of [{ success: false, 'error-codes': ['invalid-input-response'] },
      { success: true, hostname: 'other.example', action: 'demo-request' },
      { success: true, hostname: 'sabotix.app', action: 'login' }]) {
      verdict = answer;
      assert.equal((await send(env, form())).status, 403, JSON.stringify(answer));
    }
    assert.equal((await send(env, form({ 'cf-turnstile-response': '' }))).status, 403);
    assert.equal((await send(env, form({ 'cf-turnstile-response': 'x'.repeat(2049) }))).status, 403);
    assert.equal(env.DB.rows().length, 0);
  });

  test('unreachable, or refusing our secret: 503', async () => {
    const env = environment();
    for (const answer of [new Error('timeout'), { success: false, 'error-codes': ['invalid-input-secret'] }]) {
      verdict = answer;
      assert.equal((await send(env, form())).status, 503);
    }
    assert.equal(env.DB.rows().length, 0);
    noPersonalData();
  });
});

describe('fail closed', () => {
  test('without the secret or the database: 503, never a success', async () => {
    for (const env of [{ DB: database() }, { TURNSTILE_SECRET: 'test-secret' }, {}]) {
      const result = await send(env, form());
      assert.equal(result.status, 503);
      assert.deepEqual(JSON.parse(result.text), { ok: false, error: 'unavailable' });
    }
    assert.equal(verified.length, 0);
  });

  test('a failing database: 503 and no personal data in the log', async () => {
    const env = environment({ DB: { prepare: () => { throw new Error(`no such table for ${PERSON.email}`); } } });
    assert.equal((await send(env, form())).status, 503);
    assert.equal(logged.length, 1);
    noPersonalData();
  });
});

describe('notification', () => {
  const notifying = (sendMail) => environment({ NOTIFY: { send: sendMail }, NOTIFY_FROM: 'contact@sabotix.app',
    NOTIFY_TO: 'owner@example.com' });

  test('says only that a request arrived, with the row id', async () => {
    const sent = [];
    const env = notifying(async (message) => sent.push(message));
    await send(env, form({ product_updates: 'yes' }));
    assert.equal(sent.length, 1);
    assert.equal(sent[0].text, 'A new demo request arrived. Row id: 1.');
    for (const value of Object.values(PERSON)) assert.ok(!JSON.stringify(sent[0]).includes(value), value);
  });

  test('a failing or missing mail binding does not lose the request', async () => {
    const env = notifying(async () => { throw Object.assign(new Error(`rejected ${PERSON.email}`), { code: 'E_X' }); });
    assert.equal((await send(env, form())).status, 200);
    assert.equal(env.DB.rows().length, 1);
    assert.match(logged.join('\n'), /notification was not sent \(E_X\)/);
    noPersonalData();
    const without = environment();
    assert.equal((await send(without, form())).status, 200);
    assert.equal(without.DB.rows().length, 1);
  });
});

describe('a browser posting the form itself (no script)', () => {
  test('reads a sentence in its language instead of JSON', async () => {
    const options = { type: 'application/x-www-form-urlencoded', headers: { Accept: 'text/html,*/*' } };
    const result = await send(environment(), { ...PERSON, language: 'tr' }, options);
    assert.equal(result.status, 403);
    assert.match(result.headers.get('Content-Type'), /text\/html/);
    assert.match(result.text, /JavaScript gerekir/);
    for (const value of Object.values(PERSON)) assert.ok(!result.text.includes(value), 'nothing is echoed');
  });
});

describe('other paths', () => {
  test('are the static assets', async () => {
    const env = { ASSETS: { fetch: async () => new Response('asset') } };
    const response = await worker.fetch(new Request(`${SITE}/anything`), env, context());
    assert.equal(await response.text(), 'asset');
  });
});

describe('retention', () => {
  test('the cutoff is twelve months back', () => {
    assert.equal(retentionCutoff(Date.parse('2027-12-23T03:23:00Z')), '2026-12-23T03:23:00.000Z');
  });

  test('the daily run deletes older rows only', async () => {
    const env = environment();
    const insert = env.DB.sqlite.prepare('INSERT INTO demo_requests (created_at, language, email, ' +
      "consent_text_version) VALUES (?, 'en', ?, 'v')");
    insert.run('2025-12-31T00:00:00.000Z', 'old@example.org');
    insert.run('2026-12-23T03:22:59.999Z', 'just-too-old@example.org');
    insert.run('2026-12-23T03:23:00.000Z', 'kept@example.org');
    insert.run('2027-12-01T00:00:00.000Z', 'new@example.org');
    await worker.scheduled({ scheduledTime: Date.parse('2027-12-23T03:23:00Z') }, env);
    assert.deepEqual(env.DB.rows().map((row) => row.email), ['kept@example.org', 'new@example.org']);
  });

  test('without a database it says so and does nothing', async () => {
    await worker.scheduled({ scheduledTime: Date.now() }, {});
    assert.equal(logged.length, 1);
  });
});

describe('the pages that post to the Worker', () => {
  const pages = { en: '../../landing/index.html', tr: '../../landing/tr/index.html' };
  for (const [language, path] of Object.entries(pages)) {
    test(`${language}: the same field names, caps, consent version and language`, () => {
      const html = readFileSync(new URL(path, import.meta.url), 'utf8');
      assert.match(html, new RegExp(`data-consent-version="${CONSENT_TEXT_VERSION}"`));
      assert.match(html, new RegExp(`action="${PATH}"`));
      assert.match(html, new RegExp(`name="language" value="${language}"`));
      for (const [name, limit] of [['email', 254], ['full_name', 120], ['company', 160], ['position', 120]]) {
        assert.match(html, new RegExp(`name="${name}"[^>]*maxlength="${limit}"`));
      }
      assert.match(html, /name="hp_check"/);
      assert.match(html, /name="product_updates" value="yes"(?![^>]*checked)/);
      const required = html.match(/<input[^>]*\srequired[\s>][^>]*/g);
      assert.equal(required.length, 1, 'only the address is required');
    });
  }
});
