const ALLOWED_KEYS = new Set([
  'roadmapCalendarData',
  'roadmapCalendarData_targetDate',
  'roadmapCalendarData_percent',
  'roadmapCalendarData_rounding',
  'finTransactions',
  'finCategories',
  'goalData',
  'incomeCalculatorData'
]);

const COOKIE_NAME = '__Host-noir_session';
const SESSION_SECONDS = 60 * 60 * 12;
const MAX_LOGIN_ATTEMPTS = 8;
const LOGIN_WINDOW_SECONDS = 15 * 60;
const MAX_REQUEST_BYTES = 1_000_000;
const MAX_STATE_VALUE_BYTES = 850_000;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...headers
    }
  });
}

function base64url(bytes) {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary)
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

async function hmac(value, secret) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(value)
  );

  return base64url(signature);
}

async function sha256(value) {
  const result = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(value)
  );
  return base64url(result);
}

function constantTimeEqual(a, b) {
  if (
    typeof a !== 'string' ||
    typeof b !== 'string' ||
    a.length !== b.length
  ) return false;

  let difference = 0;
  for (let i = 0; i < a.length; i++) {
    difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return difference === 0;
}

function readCookie(request, name) {
  const header = request.headers.get('Cookie') || '';

  for (const part of header.split(';')) {
    const [key, ...value] = part.trim().split('=');
    if (key === name) return value.join('=');
  }

  return null;
}

function isSameOrigin(request) {
  const origin = request.headers.get('Origin');
  return !origin || origin === new URL(request.url).origin;
}

function secretIsConfigured(value) {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    !value.startsWith('CHANGE_ME_')
  );
}

async function inspectSetup(env) {
  const checks = {
    ADMIN_PASSWORD: secretIsConfigured(env.ADMIN_PASSWORD),
    SESSION_SECRET: secretIsConfigured(env.SESSION_SECRET),
    DB: Boolean(env.DB && typeof env.DB.prepare === 'function'),
    app_state_table: false,
    login_attempts_table: false
  };

  if (checks.DB) {
    try {
      const result = await env.DB.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('app_state', 'login_attempts')"
      ).all();

      const names = new Set(
        (result.results || []).map(row => row.name)
      );

      checks.app_state_table = names.has('app_state');
      checks.login_attempts_table = names.has('login_attempts');
    } catch {
      // Не раскрываем внутренние ошибки базы.
    }
  }

  const missing = Object.entries(checks)
    .filter(([, passed]) => !passed)
    .map(([name]) => name);

  return {
    checks,
    missing,
    ready: missing.length === 0
  };
}

async function hasValidSession(request, env) {
  const token = readCookie(request, COOKIE_NAME);

  if (!token || !secretIsConfigured(env.SESSION_SECRET)) {
    return false;
  }

  const [expiresAt, signature, extra] = token.split('.');

  if (!expiresAt || !signature || extra !== undefined) {
    return false;
  }

  if (!/^\d+$/.test(expiresAt)) return false;

  if (Number(expiresAt) < Math.floor(Date.now() / 1000)) {
    return false;
  }

  try {
    const expected = await hmac(expiresAt, env.SESSION_SECRET);
    return constantTimeEqual(signature, expected);
  } catch {
    return false;
  }
}

async function login(request, env) {
  if (!isSameOrigin(request)) {
    return json({ error: 'Forbidden' }, 403);
  }

  const setup = await inspectSetup(env);

  if (!setup.ready) {
    return json({
      error: 'Server setup incomplete.',
      missing: setup.missing,
      checks: setup.checks
    }, 503);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({ error: 'Invalid JSON request.' }, 400);
  }

  const suppliedPassword = String(body.password || '');
  const now = Math.floor(Date.now() / 1000);

  try {
    const attempts = await env.DB.prepare(
      'SELECT COUNT(*) AS count FROM login_attempts WHERE attempted_at > ?'
    ).bind(now - LOGIN_WINDOW_SECONDS).first();

    if ((attempts?.count || 0) >= MAX_LOGIN_ATTEMPTS) {
      return json({
        error: 'Too many login attempts. Try again in 15 minutes.'
      }, 429);
    }

    const passwordMatches = constantTimeEqual(
      await sha256(suppliedPassword),
      await sha256(env.ADMIN_PASSWORD)
    );

    await env.DB.prepare(
      'INSERT INTO login_attempts (attempted_at, success) VALUES (?, ?)'
    ).bind(now, passwordMatches ? 1 : 0).run();

    if (!passwordMatches) {
      return json({ error: 'Incorrect password.' }, 401);
    }

    const expiresAt = String(now + SESSION_SECONDS);
    const signature = await hmac(
      expiresAt,
      env.SESSION_SECRET
    );

    const sessionToken = `${expiresAt}.${signature}`;

    return json({ ok: true }, 200, {
      'set-cookie':
        `${COOKIE_NAME}=${sessionToken}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_SECONDS}`
    });

  } catch {
    return json({
      error: 'Database operation failed. Check that D1 migrations have been applied.'
    }, 503);
  }
}

async function handleApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  // Диагностика: показывает только статусы, не секреты.
  if (path === '/api/diagnostics' && request.method === 'GET') {
    const setup = await inspectSetup(env);
    return json(setup, setup.ready ? 200 : 503);
  }

  if (path === '/api/login' && request.method === 'POST') {
    return login(request, env);
  }

  if (path === '/api/logout' && request.method === 'POST') {
    return json({ ok: true }, 200, {
      'set-cookie':
        `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`
    });
  }

  if (path === '/api/me' && request.method === 'GET') {
    return (await hasValidSession(request, env))
      ? json({ ok: true })
      : json({ error: 'Unauthorized' }, 401);
  }

  if (!(await hasValidSession(request, env))) {
    return json({ error: 'Unauthorized' }, 401);
  }

  if (path === '/api/state' && request.method === 'GET') {
    try {
      const { results = [] } = await env.DB
        .prepare('SELECT state_key, value_json FROM app_state')
        .all();

      const state = {};

      for (const row of results) {
        try {
          state[row.state_key] = JSON.parse(row.value_json);
        } catch {
          // Пропускаем повреждённую отдельную запись.
        }
      }

      return json({ state });

    } catch {
      return json({
        error: 'Could not read saved data from D1.'
      }, 503);
    }
  }

  if (path === '/api/state' && request.method === 'PUT') {
    if (!isSameOrigin(request)) {
      return json({ error: 'Forbidden' }, 403);
    }

    const contentLength = Number(
      request.headers.get('content-length') || 0
    );

    if (contentLength > MAX_REQUEST_BYTES) {
      return json({ error: 'Payload too large.' }, 413);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: 'Invalid JSON request.' }, 400);
    }

    if (!body || !ALLOWED_KEYS.has(body.key)) {
      return json({ error: 'Unknown state key.' }, 400);
    }

    let value;

    try {
      value = JSON.stringify(body.value);
    } catch {
      return json({
        error: 'State value cannot be serialized.'
      }, 400);
    }

    if (
      typeof value !== 'string' ||
      value.length > MAX_STATE_VALUE_BYTES
    ) {
      return json({ error: 'State value too large.' }, 413);
    }

    const savedAt = new Date().toISOString();

    try {
      await env.DB.prepare(`
        INSERT INTO app_state (state_key, value_json, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(state_key) DO UPDATE SET
          value_json = excluded.value_json,
          updated_at = excluded.updated_at
      `).bind(body.key, value, savedAt).run();

      return json({ ok: true, savedAt });

    } catch {
      return json({
        error: 'Could not save data to D1.'
      }, 503);
    }
  }

  return json({ error: 'Not found.' }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith('/api/')) {
      try {
        return await handleApi(request, env);
      } catch {
        return json({
          error: 'Unexpected server error.'
        }, 500);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
