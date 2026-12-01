// =====================================================================
//  APEX WAVE HORIZON — API (Cloudflare Pages Functions)
//  Bindings required (Pages ← Settings ← Bindings / Variables):
//    D1 database  → DB
//    R2 bucket    → MEDIA
//    Secret       → ADMIN_EMAIL, ADMIN_PASSWORD, SESSION_SECRET
// =====================================================================

const COOKIE = 'awh_session';
const SESSION_HOURS = 12;
const MAX_UPLOAD = 10 * 1024 * 1024;

const TABLES = {
  projects: {
    cols: ['title', 'category', 'location', 'scope', 'highlight', 'description', 'title_en', 'location_en', 'scope_en', 'highlight_en', 'description_en', 'images', 'sort_order', 'published'],
    json: ['images'], bool: ['published'], int: ['sort_order'],
    enums: { category: ['res', 'com'] }, required: ['title'],
    order: 'sort_order ASC, created_at ASC'
  },
  partners: {
    cols: ['name', 'logo_url', 'sort_order'], int: ['sort_order'], required: ['logo_url'],
    order: 'sort_order ASC, created_at ASC'
  },
  gallery: {
    cols: ['image_url', 'caption', 'caption_en', 'category', 'sort_order'], int: ['sort_order'], required: ['image_url'],
    enums: { category: ['interiors', 'villas', 'commercial', 'finish', 'site'] },
    order: 'sort_order ASC, created_at ASC'
  },
  quote_requests: {
    cols: ['status', 'notes'], enums: { status: ['new', 'in_progress', 'done'] }, readonlyInsert: true,
    order: 'created_at DESC'
  }
};
const SETTING_KEYS = ['phone1', 'phone2', 'whatsapp', 'email', 'address', 'address_en', 'instagram', 'x', 'tiktok', 'stat_projects', 'stat_years', 'stat_area', 'site_enabled', 'maintenance_msg', 'maintenance_msg_en'];

// ---------------- helpers ----------------
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
const err = (msg, status = 400) => json({ error: msg }, status);
const enc = new TextEncoder();
const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function hmac(secret, data) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(await crypto.subtle.sign('HMAC', key, enc.encode(data)));
}
async function safeEqual(a, b, secret) {
  const [x, y] = await Promise.all([hmac(secret, String(a)), hmac(secret, String(b))]);
  return x === y;
}
function getCookie(req, name) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? decodeURIComponent(m[1]) : null;
}
async function isAuthed(req, env) {
  const c = getCookie(req, COOKIE); if (!c || !env.SESSION_SECRET) return false;
  const [exp, sig] = c.split('.');
  if (!exp || !sig || Date.now() > Number(exp)) return false;
  return sig === await hmac(env.SESSION_SECRET, 'admin.' + exp);
}
const clientIp = req => req.headers.get('cf-connecting-ip') || 'unknown';
async function rateLimited(env, kind, ip, max, minutes) {
  const since = new Date(Date.now() - minutes * 60000).toISOString();
  await env.DB.prepare('DELETE FROM rate_hits WHERE ts < ?').bind(new Date(Date.now() - 86400000).toISOString()).run();
  const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM rate_hits WHERE kind = ? AND ip = ? AND ts > ?').bind(kind, ip, since).first();
  if ((row?.n || 0) >= max) return true;
  await env.DB.prepare('INSERT INTO rate_hits (kind, ip, ts) VALUES (?, ?, ?)').bind(kind, ip, new Date().toISOString()).run();
  return false;
}
function decode(table, row) {
  if (!row) return row;
  const t = TABLES[table] || {};
  (t.json || []).forEach(k => { try { row[k] = JSON.parse(row[k] || '[]'); } catch (e) { row[k] = []; } });
  (t.bool || []).forEach(k => { row[k] = !!row[k]; });
  return row;
}
function clean(table, body, partial) {
  const t = TABLES[table], out = {};
  for (const k of t.cols) {
    if (!(k in body)) continue;
    let v = body[k];
    if ((t.json || []).includes(k)) { if (!Array.isArray(v)) return { error: k + ' must be a list' }; v = JSON.stringify(v.slice(0, 10).map(String)); }
    else if ((t.bool || []).includes(k)) v = v ? 1 : 0;
    else if ((t.int || []).includes(k)) v = parseInt(v, 10) || 0;
    else { v = String(v == null ? '' : v).trim().slice(0, 2000); }
    if (t.enums && t.enums[k] && !t.enums[k].includes(v)) return { error: 'invalid ' + k };
    out[k] = v;
  }
  if (!partial) for (const k of (t.required || [])) if (!out[k]) return { error: k + ' is required' };
  return { data: out };
}
async function listAll(env, table, where = '') {
  const { results } = await env.DB.prepare(`SELECT * FROM ${table} ${where} ORDER BY ${TABLES[table].order}`).all();
  return results.map(r => decode(table, r));
}
async function settingsObj(env) {
  const { results } = await env.DB.prepare('SELECT key, value FROM settings').all();
  const o = {}; results.forEach(r => { o[r.key] = r.value; }); return o;
}

// ---------------- router ----------------
export async function onRequest(ctx) {
  const { request: req, env, params } = ctx;
  if (!env.DB) return err('Database binding "DB" is missing — see the launch guide.', 500);
  const parts = Array.isArray(params.path) ? params.path : (params.path ? [params.path] : []);
  const method = req.method.toUpperCase();
  const route = parts.join('/');

  // CSRF protection for state-changing calls: same-origin only
  if (method !== 'GET' && method !== 'HEAD') {
    const origin = req.headers.get('origin');
    if (origin && new URL(origin).host !== new URL(req.url).host) return err('Forbidden', 403);
  }

  try {
    // ---------- public ----------
    if (route === 'public' && method === 'GET') {
      const [settings, projects, partners, gallery] = await Promise.all([
        settingsObj(env), listAll(env, 'projects', 'WHERE published = 1'), listAll(env, 'partners'), listAll(env, 'gallery')
      ]);
      return json({ settings, projects, partners, gallery }, 200, { 'cache-control': 'public, max-age=30' });
    }

    if (route === 'quote' && method === 'POST') {
      const b = await req.json().catch(() => ({}));
      if (b.website) return json({ ok: true }); // honeypot
      const d = {
        name: String(b.name || '').trim().slice(0, 100), phone: String(b.phone || '').trim().slice(0, 20),
        project_type: String(b.project_type || '').trim().slice(0, 60), city: String(b.city || '').trim().slice(0, 60),
        details: String(b.details || '').trim().slice(0, 2000)
      };
      if (d.name.length < 2 || d.phone.replace(/\D/g, '').length < 9) return err('Please provide a name and a valid phone number.');
      if (await rateLimited(env, 'quote', clientIp(req), 6, 60)) return err('Too many requests, please try again later.', 429);
      await env.DB.prepare('INSERT INTO quote_requests (id, name, phone, project_type, city, details, status, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .bind(crypto.randomUUID(), d.name, d.phone, d.project_type, d.city, d.details, 'new', '', new Date().toISOString()).run();
      return json({ ok: true });
    }

    // ---------- auth ----------
    if (route === 'login' && method === 'POST') {
      if (!env.ADMIN_EMAIL || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) return err('Admin credentials are not configured yet.', 500);
      if (await rateLimited(env, 'login', clientIp(req), 8, 15)) return err('Too many attempts. Wait 15 minutes and try again.', 429);
      const b = await req.json().catch(() => ({}));
      const okEmail = await safeEqual(String(b.email || '').trim().toLowerCase(), String(env.ADMIN_EMAIL).trim().toLowerCase(), env.SESSION_SECRET);
      const okPass = await safeEqual(String(b.password || ''), String(env.ADMIN_PASSWORD), env.SESSION_SECRET);
      if (!okEmail || !okPass) return err('Invalid email or password.', 401);
      const exp = Date.now() + SESSION_HOURS * 3600000;
      const token = exp + '.' + await hmac(env.SESSION_SECRET, 'admin.' + exp);
      return json({ ok: true, email: env.ADMIN_EMAIL }, 200, { 'set-cookie': `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_HOURS * 3600}` });
    }
    if (route === 'logout' && method === 'POST') {
      return json({ ok: true }, 200, { 'set-cookie': `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0` });
    }
    if (route === 'me' && method === 'GET') {
      return (await isAuthed(req, env)) ? json({ ok: true, email: env.ADMIN_EMAIL }) : err('Unauthorized', 401);
    }

    // ---------- admin (protected) ----------
    if (parts[0] !== 'admin') return err('Not found', 404);
    if (!(await isAuthed(req, env))) return err('Unauthorized', 401);
    const [, res, id] = parts;

    if (res === 'settings') {
      if (method === 'GET') return json(await settingsObj(env));
      if (method === 'PUT') {
        const b = await req.json().catch(() => ({}));
        const now = new Date().toISOString();
        const stmts = SETTING_KEYS.filter(k => k in b).map(k =>
          env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at')
            .bind(k, String(b[k] == null ? '' : b[k]).trim().slice(0, 300), now));
        if (stmts.length) await env.DB.batch(stmts);
        return json({ ok: true });
      }
    }

    if (res === 'upload' && method === 'POST') {
      if (!env.MEDIA) return err('Storage binding "MEDIA" is missing — see the launch guide.', 500);
      const form = await req.formData();
      const file = form.get('file');
      const folder = ['projects', 'partners', 'gallery'].includes(form.get('folder')) ? form.get('folder') : 'misc';
      if (!file || typeof file === 'string') return err('No file received.');
      if (!/^image\/(jpeg|png|webp|gif|svg\+xml)$/.test(file.type)) return err('Only image files are allowed.');
      if (file.size > MAX_UPLOAD) return err('Image is larger than 10 MB.');
      const ext = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif', 'image/svg+xml': 'svg' }[file.type];
      const key = `${folder}/${Date.now()}-${crypto.randomUUID().slice(0, 8)}.${ext}`;
      await env.MEDIA.put(key, file.stream(), { httpMetadata: { contentType: file.type, cacheControl: 'public, max-age=31536000, immutable' } });
      return json({ url: '/media/' + key });
    }

    if (res === 'media-delete' && method === 'POST') {
      const b = await req.json().catch(() => ({}));
      const keys = (b.urls || []).filter(u => typeof u === 'string' && u.startsWith('/media/')).map(u => decodeURIComponent(u.slice(7))).filter(k => !k.includes('..'));
      if (env.MEDIA && keys.length) await env.MEDIA.delete(keys);
      return json({ ok: true });
    }

    const t = TABLES[res];
    if (!t) return err('Not found', 404);

    if (!id && method === 'GET') return json(await listAll(env, res));

    if (!id && method === 'POST') {
      if (t.readonlyInsert) return err('Not allowed', 405);
      const c = clean(res, await req.json().catch(() => ({})), false);
      if (c.error) return err(c.error);
      const row = { id: crypto.randomUUID(), created_at: new Date().toISOString(), ...c.data };
      const keys = Object.keys(row);
      await env.DB.prepare(`INSERT INTO ${res} (${keys.join(', ')}) VALUES (${keys.map(() => '?').join(', ')})`).bind(...keys.map(k => row[k])).run();
      return json(decode(res, await env.DB.prepare(`SELECT * FROM ${res} WHERE id = ?`).bind(row.id).first()), 201);
    }

    if (id && method === 'PATCH') {
      const c = clean(res, await req.json().catch(() => ({})), true);
      if (c.error) return err(c.error);
      const keys = Object.keys(c.data);
      if (!keys.length) return err('Nothing to update.');
      const r = await env.DB.prepare(`UPDATE ${res} SET ${keys.map(k => k + ' = ?').join(', ')} WHERE id = ?`).bind(...keys.map(k => c.data[k]), id).run();
      if (!r.meta.changes) return err('Not found', 404);
      return json(decode(res, await env.DB.prepare(`SELECT * FROM ${res} WHERE id = ?`).bind(id).first()));
    }

    if (id && method === 'DELETE') {
      await env.DB.prepare(`DELETE FROM ${res} WHERE id = ?`).bind(id).run();
      return json({ ok: true });
    }

    return err('Method not allowed', 405);
  } catch (e) {
    console.error(e);
    const msg = String(e && e.message || e);
    if (/no such table/i.test(msg)) return err('Database tables are missing — run schema.sql in the D1 console (see the launch guide).', 500);
    return err('Server error: ' + msg, 500);
  }
}
