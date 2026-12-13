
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

const COOKIE = '__Host-noir_session';
const SESSION_SECONDS = 60 * 60 * 12;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...headers
    }
  });
}

function base64url(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

async function hmac(value, secret) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return base64url(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(value))
  );
}

async function digest(value) {
  return base64url(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))
  );
}

function equal(a, b) {
  if (a.length !== b.length) return false;
  let n = 0;
  for (let i = 0; i < a.length; i++) n |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return n === 0;
}

function cookieValue(request, name) {
  const raw = request.headers.get('Cookie') || '';
  for (const part of raw.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

async function validSession(request, env) {
  const token = cookieValue(request, COOKIE);
  if (!token || !env.SESSION_SECRET) return false;

  const [exp, sig] = token.split('.');
  if (!exp || !sig || Number(exp) < Math.floor(Date.now() / 1000)) return false;

  return equal(sig, await hmac(exp, env.SESSION_SECRET));
}

function checkOrigin(request) {
  const origin = request.headers.get('Origin');
  return !origin || origin === new URL(request.url).origin;
}

async function login(request, env) {
  if (!checkOrigin(request)) return json({ error: 'Forbidden' }, 403);

  if (
    !env.ADMIN_PASSWORD ||
    !env.SESSION_SECRET ||
    !env.DB ||
    env.ADMIN_PASSWORD.startsWith('CHANGE_ME_') ||
    env.SESSION_SECRET.startsWith('CHANGE_ME_')
  ) {
    return json({ error: 'Server setup incomplete. Check Cloudflare secrets and D1 binding.' }, 503);
  }

  const now = Math.floor(Date.now() / 1000);

  const count = await env.DB
    .prepare('SELECT COUNT(*) AS n FROM login_attempts WHERE attempted_at > ?')
    .bind(now - 900)
    .first();

  if ((count?.n || 0) >= 8) {
    return json({ error: 'Too many attempts. Try again in 15 minutes.' }, 429);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: 'Invalid JSON' }, 400);
  }

  const supplied = String(body.password || '');
  const good = equal(await digest(supplied), await digest(env.ADMIN_PASSWORD));

  await env.DB
    .prepare('INSERT INTO login_attempts(attempted_at,success) VALUES(?,?)')
    .bind(now, good ? 1 : 0)
    .run();

  if (!good) return json({ error: 'Unauthorized' }, 401);

  const exp = String(now + SESSION_SECONDS);
  const token = exp + '.' + await hmac(exp, env.SESSION_SECRET);

  return json({ ok: true }, 200, {
    'set-cookie': `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_SECONDS}`
  });
}

async function handleApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === '/api/login' && request.method === 'POST') {
    return login(request, env);
  }

  if (path === '/api/me' && request.method === 'GET') {
    return await validSession(request, env)
      ? json({ ok: true })
      : json({ error: 'Unauthorized' }, 401);
  }

  if (path === '/api/logout' && request.method === 'POST') {
    return json({ ok: true }, 200, {
      'set-cookie': `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`
    });
  }

  if (!await validSession(request, env)) {
    return json({ error: 'Unauthorized' }, 401);
  }

  if (path === '/api/state' && request.method === 'GET') {
    const { results = [] } = await env.DB
      .prepare('SELECT state_key,value_json FROM app_state')
      .all();

    const state = {};
    for (const row of results) {
      try {
        state[row.state_key] = JSON.parse(row.value_json);
      } catch {}
    }

    return json({ state });
  }

  if (path === '/api/state' && request.method === 'PUT') {
    if (!checkOrigin(request)) return json({ error: 'Forbidden' }, 403);

    const len = Number(request.headers.get('content-length') || 0);
    if (len > 1000000) return json({ error: 'Payload too large' }, 413);

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: 'Invalid JSON' }, 400);
    }

    if (!ALLOWED_KEYS.has(body.key)) {
      return json({ error: 'Unknown state key' }, 400);
    }

    const value = JSON.stringify(body.value);
    if (value.length > 850000) {
      return json({ error: 'State value too large' }, 413);
    }

    const savedAt = new Date().toISOString();

    await env.DB.prepare(`
      INSERT INTO app_state(state_key,value_json,updated_at)
      VALUES(?,?,?)
      ON CONFLICT(state_key) DO UPDATE SET
        value_json=excluded.value_json,
        updated_at=excluded.updated_at
    `).bind(body.key, value, savedAt).run();

    return json({ ok: true, savedAt });
  }

  return json({ error: 'Not found' }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith('/api/')) {
      return handleApi(request, env);
    }

    return env.ASSETS.fetch(request);
  }
};
