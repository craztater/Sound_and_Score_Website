/**
 * TAB Sound & Score lesson studio API (runs inside your Cloudflare Worker).
 *
 * Needs two things set once in the Cloudflare dashboard (see the walkthrough):
 *   - a D1 database bound as  DB   (created automatically on deploy from wrangler.jsonc)
 *   - a secret named          STUDIO_PASSWORD
 *
 * Routes
 *   POST   /api/signup          public: the lessons sign-up form
 *   POST   /api/login           check password, set a login cookie
 *   POST   /api/logout          clear the cookie
 *   GET    /api/records         all students, sign-ups and settings   (login)
 *   PUT    /api/records/:id     save one record                       (login)
 *   DELETE /api/records/:id     delete one record                     (login)
 *   POST   /api/files           upload a file (max 1.5 MB)            (login)
 *   GET    /api/files/:id       download a file                       (login)
 *   DELETE /api/files/:id       delete a file                         (login)
 */

const COOKIE = 'tab_studio';
const MAX_FILE = 1.5 * 1024 * 1024;
const MAX_RECORD = 900 * 1024;
let ready = false;

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });

async function init(db) {
  if (ready) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, kind TEXT NOT NULL, data TEXT NOT NULL, updated INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, name TEXT, type TEXT, size INTEGER, data TEXT NOT NULL, created INTEGER NOT NULL)')
  ]);
  ready = true;
}

async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(msg));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function same(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0;
}
async function token(env) { return hmac(env.STUDIO_PASSWORD, 'tab-studio-login-v1'); }
async function authed(request, env) {
  const t = await token(env);
  const h = (request.headers.get('authorization') || '').match(/^Bearer ([a-f0-9]{64})$/);
  if (h && same(h[1], t)) return true;                                  // phones that drop the cookie send this instead
  const c = request.headers.get('cookie') || '';
  const m = c.match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([a-f0-9]{64})'));
  return !!m && same(m[1], t);
}
const clean = (v, n = 500) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n);
const uid = p => p + '_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);

export async function onRequest(context) {
  const { request, env, params } = context;
  const parts = Array.isArray(params.path) ? params.path : [params.path].filter(Boolean);
  const [route, id] = parts;
  const method = request.method;

  if (!env.DB) return json({ error: 'Database not connected yet. Add the D1 binding named DB in Cloudflare.' }, 500);
  if (!env.STUDIO_PASSWORD) return json({ error: 'Password not set yet. Add the STUDIO_PASSWORD secret in Cloudflare.' }, 500);
  await init(env.DB);

  // ---- public: sign-up form ----
  if (route === 'signup' && method === 'POST') {
    let b; try { b = await request.json(); } catch { return json({ error: 'Bad request' }, 400); }
    if (b.company) return json({ ok: true });                       // spam trap
    if (!clean(b.contactName) || (!clean(b.phone) && !clean(b.email))) return json({ error: 'Name and a phone or email are required.' }, 400);
    const fields = ['who', 'contactName', 'studentName', 'studentAge', 'instruments', 'experience', 'goals', 'lessonLength', 'format', 'gear', 'availability', 'phone', 'email', 'contactPref', 'area', 'message', 'source'];
    const lead = { id: uid('lead'), kind: 'lead', status: 'new', receivedAt: new Date().toLocaleString('sv-SE', { timeZone: 'America/Los_Angeles' }).slice(0, 16).replace(' ', 'T') };
    for (const f of fields) lead[f] = clean(b[f], f === 'goals' || f === 'message' ? 2000 : 300);
    lead.extId = clean(b.id, 40);
    await env.DB.prepare('INSERT INTO records (id, kind, data, updated) VALUES (?1, ?2, ?3, ?4)')
      .bind(lead.id, 'lead', JSON.stringify(lead), Date.now()).run();
    return json({ ok: true });
  }

  if (route === 'login' && method === 'POST') {
    let b; try { b = await request.json(); } catch { b = {}; }
    if (!same(String(b.password || ''), env.STUDIO_PASSWORD)) {
      await new Promise(r => setTimeout(r, 800));
      return json({ error: 'Wrong password' }, 401);
    }
    const t = await token(env);
    return json({ ok: true, token: t }, 200, { 'set-cookie': `${COOKIE}=${t}; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax` });
  }
  if (route === 'logout') return json({ ok: true }, 200, { 'set-cookie': `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax` });

  // ---- everything below needs the login cookie ----
  if (!(await authed(request, env))) return json({ error: 'Not logged in' }, 401);

  if (route === 'records') {
    if (method === 'GET' && !id) {
      const { results } = await env.DB.prepare('SELECT data FROM records').all();
      return json({ records: results.map(r => JSON.parse(r.data)) });
    }
    if (method === 'PUT' && id) {
      const text = await request.text();
      if (text.length > MAX_RECORD) return json({ error: 'Record too large' }, 413);
      let rec; try { rec = JSON.parse(text); } catch { return json({ error: 'Bad JSON' }, 400); }
      if (!rec || rec.id !== id || !['student', 'lead', 'settings'].includes(rec.kind)) return json({ error: 'Bad record' }, 400);
      await env.DB.prepare('INSERT INTO records (id, kind, data, updated) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(id) DO UPDATE SET kind = ?2, data = ?3, updated = ?4')
        .bind(id, rec.kind, text, Date.now()).run();
      return json({ ok: true });
    }
    if (method === 'DELETE' && id) {
      await env.DB.prepare('DELETE FROM records WHERE id = ?1').bind(id).run();
      return json({ ok: true });
    }
  }

  if (route === 'files') {
    if (method === 'POST' && !id) {
      const form = await request.formData();
      const f = form.get('file');
      if (!f || typeof f === 'string') return json({ error: 'No file' }, 400);
      if (f.size > MAX_FILE) return json({ error: 'File is over 1.5 MB' }, 413);
      const buf = new Uint8Array(await f.arrayBuffer());
      let bin = ''; for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
      const fid = uid('f');
      await env.DB.prepare('INSERT INTO files (id, name, type, size, data, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)')
        .bind(fid, clean(f.name, 200), clean(f.type, 100) || 'application/octet-stream', f.size, btoa(bin), Date.now()).run();
      return json({ id: fid, url: '/api/files/' + fid });
    }
    if (method === 'GET' && id) {
      const row = await env.DB.prepare('SELECT name, type, data FROM files WHERE id = ?1').bind(id).first();
      if (!row) return new Response('Not found', { status: 404 });
      const risky = /html|svg|xml|javascript/i.test(row.type || '');
      const bin = atob(row.data); const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new Response(bytes, { headers: { 'content-type': risky ? 'application/octet-stream' : row.type, 'content-disposition': `${risky ? 'attachment' : 'inline'}; filename="${String(row.name).replace(/["\\]/g, '')}"`, 'cache-control': 'private, max-age=86400', 'x-content-type-options': 'nosniff' } });
    }
    if (method === 'DELETE' && id) {
      await env.DB.prepare('DELETE FROM files WHERE id = ?1').bind(id).run();
      return json({ ok: true });
    }
  }

  return json({ error: 'Not found' }, 404);
}
