// Blatnye shashki: server for the VK Play version (Cloudflare Worker + D1).
// - /save    GET/PUT  cloud save of a player (uid + VK Play sign from the game URL)
// - /billing GET      VK Play payment callback ("URL обратного вызова"): records a paid purchase
// - /claim   POST     the game takes the paid purchases of its player that it has not received yet
// D1 binding: DB. Secret: VK_SECRET ("Секрет для API игр" from VK Play → Системные свойства).
// Tables:
//   CREATE TABLE IF NOT EXISTS saves (uid TEXT PRIMARY KEY, t INTEGER NOT NULL, data TEXT NOT NULL);
//   CREATE TABLE IF NOT EXISTS purchases (tid TEXT PRIMARY KEY, uid TEXT NOT NULL, item TEXT NOT NULL,
//     sum REAL, t INTEGER NOT NULL, claimed INTEGER NOT NULL DEFAULT 0);
// Until VK_SECRET is set, /save and /claim accept only test uids (starting with "test"); /billing refuses.

const MAX = 400000;
const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, PUT, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400',
};
const json = (o, s = 200) =>
  new Response(JSON.stringify(o), { status: s, headers: { 'Content-Type': 'application/json', ...cors } });

async function md5(str) {
  const buf = await crypto.subtle.digest('MD5', new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

// VK Play sign: params (without sign) sorted by key, "key=value" joined with nothing, then the secret, md5.
async function signOk(params, keys, secret) {
  const sign = (params.get('sign') || '').toLowerCase();
  if (!sign) return false;
  const base = [...keys].sort().map(k => k + '=' + params.get(k)).join('');
  return (await md5(base + secret)) === sign;
}

// The game URL may carry our own params (version=...), so we try with and without them.
async function gameSignOk(params, secret) {
  const all = [...new Set([...params.keys()])].filter(k => k !== 'sign');
  if (await signOk(params, all, secret)) return true;
  const vk = all.filter(k => k !== 'version' && k !== 'v');
  return vk.length !== all.length && (await signOk(params, vk, secret));
}

async function who(url, env) {
  const p = url.searchParams;
  const uid = p.get('uid') || '';
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(uid)) return null;
  if (env.VK_SECRET) return (await gameSignOk(p, env.VK_SECRET)) ? uid : null;
  return uid.startsWith('test') ? uid : null;
}

async function billing(url, env) {
  const p = url.searchParams;
  if (!env.VK_SECRET) return json({ status: 'error', errcode: 0, errmsg: 'not configured' });
  const keys = [...new Set([...p.keys()])].filter(k => k !== 'sign');
  if (!(await signOk(p, keys, env.VK_SECRET))) return json({ status: 'error', errcode: 1, errmsg: 'bad sign' });
  const uid = p.get('uid') || '', tid = p.get('tid') || '';
  if (!uid || !tid) return json({ status: 'error', errcode: 2, errmsg: 'no uid or tid' });
  let mp = {};
  try { mp = JSON.parse(p.get('merchant_param') || '{}') || {}; } catch (e) {}
  const item = String(mp.item_id || mp.custom_param || '');
  if (!item) return json({ status: 'error', errcode: 3, errmsg: 'no item' });
  // the same tid can come again: answer ok and do not add it twice
  await env.DB.prepare('INSERT OR IGNORE INTO purchases (tid, uid, item, sum, t, claimed) VALUES (?1, ?2, ?3, ?4, ?5, 0)')
    .bind(tid, uid, item, Number(p.get('sum')) || 0, Date.now()).run();
  return json({ status: 'ok' });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (url.pathname === '/' || url.pathname === '/ping')
      return json({ ok: true, db: !!env.DB, signed: !!env.VK_SECRET });
    if (!env.DB) return json({ error: 'no db' }, 500);
    if (url.pathname === '/billing') return billing(url, env);
    if (url.pathname !== '/save' && url.pathname !== '/claim') return json({ error: 'not found' }, 404);
    const uid = await who(url, env);
    if (!uid) return json({ error: 'bad sign' }, 403);

    if (url.pathname === '/claim') {
      const r = await env.DB.prepare(
        'UPDATE purchases SET claimed = 1 WHERE uid = ? AND claimed = 0 RETURNING tid, item'
      ).bind(uid).all();
      return json({ items: r.results || [] });
    }
    if (req.method === 'GET') {
      const row = await env.DB.prepare('SELECT t, data FROM saves WHERE uid = ?').bind(uid).first();
      return json(row ? { t: row.t, data: JSON.parse(row.data) } : { t: 0, data: null });
    }
    if (req.method === 'PUT' || req.method === 'POST') {
      const text = await req.text();
      if (text.length > MAX) return json({ error: 'too big' }, 413);
      let body;
      try { body = JSON.parse(text); } catch (e) { return json({ error: 'bad json' }, 400); }
      const t = Math.floor(Number(body && body.t) || 0);
      if (!t || !body.data || typeof body.data !== 'object') return json({ error: 'bad data' }, 400);
      // write only if newer than what is stored
      await env.DB.prepare(
        'INSERT INTO saves (uid, t, data) VALUES (?1, ?2, ?3) ' +
        'ON CONFLICT(uid) DO UPDATE SET t = excluded.t, data = excluded.data WHERE excluded.t > saves.t'
      ).bind(uid, t, JSON.stringify(body.data)).run();
      return json({ ok: true, t });
    }
    return json({ error: 'method' }, 405);
  },
};
