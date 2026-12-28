// Блатные шашки — облачные сохранения для VK Play.
// Хранит сохранение игрока по его uid из VK Play. Подлинность игрока проверяется по подписи sign,
// которую VK Play добавляет к адресу игры (md5 от отсортированных параметров + секрет проекта).
// Секрет кладётся в переменную VK_SECRET (Settings → Variables and Secrets, тип Secret).
// Пока секрета нет, работают только тестовые uid, которые начинаются с "test".
// База D1 подключается как переменная DB, таблица:
//   CREATE TABLE IF NOT EXISTS saves (uid TEXT PRIMARY KEY, t INTEGER NOT NULL, data TEXT NOT NULL);

const MAX = 400000; // максимальный размер сохранения, байт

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

// Проверка подписи VK Play: все параметры, кроме sign, по алфавиту, «ключ=значение» подряд, затем секрет.
async function checkSign(params, secret) {
  const sign = params.get('sign');
  if (!sign) return false;
  const keys = [...new Set([...params.keys()])].filter(k => k !== 'sign').sort();
  const base = keys.map(k => k + '=' + params.get(k)).join('');
  return (await md5(base + secret)) === sign.toLowerCase();
}

async function who(url, env) {
  const p = url.searchParams;
  const uid = p.get('uid') || '';
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(uid)) return null;
  if (env.VK_SECRET) return (await checkSign(p, env.VK_SECRET)) ? uid : null;
  return uid.startsWith('test') ? uid : null;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (url.pathname === '/' || url.pathname === '/ping')
      return json({ ok: true, db: !!env.DB, signed: !!env.VK_SECRET });
    if (url.pathname !== '/save') return json({ error: 'not found' }, 404);
    if (!env.DB) return json({ error: 'no db' }, 500);
    const uid = await who(url, env);
    if (!uid) return json({ error: 'bad sign' }, 403);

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
      // записываем, только если сохранение новее того, что уже лежит в базе
      await env.DB.prepare(
        'INSERT INTO saves (uid, t, data) VALUES (?1, ?2, ?3) ' +
        'ON CONFLICT(uid) DO UPDATE SET t = excluded.t, data = excluded.data WHERE excluded.t > saves.t'
      ).bind(uid, t, JSON.stringify(body.data)).run();
      return json({ ok: true, t });
    }
    return json({ error: 'method' }, 405);
  },
};
