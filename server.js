'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = __dirname;
const DATA_DIR = process.env.LEGACY_DATA_DIR || path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'keys.json');
const SECRETS_FILE = path.join(DATA_DIR, 'secrets.json');
const ADMIN_HTML = path.join(ROOT, 'public', 'admin.html');
const PORT = parseInt(process.env.PORT || '8787', 10);
const HOST = process.env.HOST || '0.0.0.0';
const TRUST_PROXY = process.env.TRUST_PROXY === '1' || process.env.TRUST_PROXY === 'true';
const PRODUCT = 'legacy-robrun';
const KEY_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const KEY_TYPES = [
  { type: '1d', label: '1 Day', days: 1 },
  { type: '5d', label: '5 Days', days: 5 },
  { type: '1m', label: '1 Month', days: 30 },
  { type: '3m', label: '3 Months', days: 90 },
  { type: '6m', label: '6 Months', days: 180 },
  { type: 'lifetime', label: 'Lifetime', days: 0 }
];
const TOKEN_TTL_MS = 10 * 365 * 86400 * 1000;
const RATE_WINDOW_MS = 60 * 1000;
const RATE_MAX = 20;

fs.mkdirSync(DATA_DIR, { recursive: true });

function loadSecrets() {
  let stored = {};
  if (fs.existsSync(SECRETS_FILE)) {
    try { stored = JSON.parse(fs.readFileSync(SECRETS_FILE, 'utf8')); } catch (e) { stored = {}; }
  }
  let changed = false;
  if (!stored.adminSecret) { stored.adminSecret = crypto.randomBytes(18).toString('hex'); changed = true; }
  if (!stored.tokenSecret) { stored.tokenSecret = crypto.randomBytes(32).toString('hex'); changed = true; }
  if (changed) fs.writeFileSync(SECRETS_FILE, JSON.stringify(stored, null, 2));
  return {
    adminSecret: process.env.ADMIN_SECRET || stored.adminSecret,
    tokenSecret: process.env.TOKEN_SECRET || stored.tokenSecret
  };
}
const secrets = loadSecrets();

// ---------- storage ----------
function loadDb() {
  if (!fs.existsSync(DB_FILE)) return { keys: [] };
  try {
    const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    if (!db || !Array.isArray(db.keys)) return { keys: [] };
    return db;
  } catch (e) {
    const bak = DB_FILE + '.corrupt-' + Date.now();
    try { fs.copyFileSync(DB_FILE, bak); } catch (_) {}
    console.error('[db] keys.json unreadable, backed up to ' + bak);
    return { keys: [] };
  }
}
let db = loadDb();
function saveDb() {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

// ---------- helpers ----------
function now() { return Date.now(); }
function json(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'content-type, x-admin-secret',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS'
  });
  res.end(data);
}
function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch (e) { reject(new Error('invalid json')); }
    });
    req.on('error', reject);
  });
}
function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
function genKey() {
  let out = 'KZ-';
  for (let g = 0; g < 4; g++) {
    if (g) out += '-';
    for (let i = 0; i < 4; i++) out += KEY_ALPHABET[crypto.randomInt(KEY_ALPHABET.length)];
  }
  return out;
}
function normalizeKey(s) {
  return String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}
function formatKey(norm) {
  if (!/^KZ[0-9A-Z]{16}$/.test(norm)) return null;
  return 'KZ-' + norm.slice(2).match(/.{4}/g).join('-');
}
function maskKey(k) { return k.slice(0, 6) + '-****-****-' + k.slice(-4); }
function findByKey(input) {
  const norm = normalizeKey(input);
  return db.keys.find((k) => normalizeKey(k.key) === norm) || null;
}
function keyState(k, t) {
  if (k.revoked) return 'revoked';
  if (k.validUntil && !k.activatedAt && t > k.validUntil) return 'expired';
  if (k.expiresAt && t > k.expiresAt) return 'expired';
  if (!k.activatedAt) return 'unused';
  return 'active';
}
function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secrets.tokenSecret).update(body).digest('base64url');
  return body + '.' + sig;
}
function verifyToken(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const expected = crypto.createHmac('sha256', secrets.tokenSecret).update(parts[0]).digest('base64url');
  if (!safeEqual(expected, parts[1])) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    if (!payload || payload.v !== 1 || !payload.kid || !payload.hwid || !payload.exp) return null;
    return payload;
  } catch (e) { return null; }
}

// ---------- rate limit ----------
const rate = new Map();
function rateLimited(ip) {
  const t = now();
  let rec = rate.get(ip);
  if (!rec || t - rec.start > RATE_WINDOW_MS) { rec = { start: t, count: 0 }; rate.set(ip, rec); }
  rec.count++;
  return rec.count > RATE_MAX;
}
const adminFails = new Map();
function adminLockedOut(ip) {
  const t = now();
  const rec = adminFails.get(ip);
  return !!(rec && t - rec.start <= RATE_WINDOW_MS && rec.count >= 10);
}
function noteAdminFail(ip) {
  const t = now();
  let rec = adminFails.get(ip);
  if (!rec || t - rec.start > RATE_WINDOW_MS) { rec = { start: t, count: 0 }; adminFails.set(ip, rec); }
  rec.count++;
}
setInterval(() => {
  const t = now();
  for (const [ip, rec] of rate) if (t - rec.start > RATE_WINDOW_MS) rate.delete(ip);
  for (const [ip, rec] of adminFails) if (t - rec.start > RATE_WINDOW_MS) adminFails.delete(ip);
}, 60 * 1000).unref();

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (TRUST_PROXY && typeof fwd === 'string' && fwd.length) return fwd.split(',').pop().trim();
  return (req.socket.remoteAddress || 'unknown').replace(/^::ffff:/, '');
}
function publicKeyView(k) {
  return {
    id: k.id, key: k.key, note: k.note || '', durationDays: k.durationDays,
    type: keyType(k).type, typeLabel: keyType(k).label,
    createdAt: k.createdAt, activatedAt: k.activatedAt, expiresAt: k.expiresAt,
    hwid: k.hwid, revoked: !!k.revoked, lastSeenAt: k.lastSeenAt, activations: k.activations || 0,
    state: keyState(k, now())
  };
}

// ---------- business ----------
function fail(code, message, status = 400) {
  return { status, body: { ok: false, code, message } };
}
function activateKey(body) {
  const keyStr = formatKey(normalizeKey(body.key));
  if (!keyStr) return fail('INVALID_KEY', 'That key is not valid.', 401);
  const hwid = String(body.hwid || '').trim();
  if (!hwid || hwid.length > 128) return fail('BAD_REQUEST', 'Missing device id.', 400);
  if (body.product && body.product !== PRODUCT) return fail('BAD_PRODUCT', 'Key is for another product.', 400);
  const k = findByKey(keyStr);
  if (!k) return fail('INVALID_KEY', 'That key is not valid.', 401);
  const t = now();
  if (k.revoked) return fail('REVOKED', 'This key has been revoked.', 403);
  if (k.validUntil && !k.activatedAt && t > k.validUntil) return fail('EXPIRED', 'This key has expired.', 403);
  if (k.expiresAt && t > k.expiresAt) return fail('EXPIRED', 'This key has expired.', 403);
  if (k.hwid && k.hwid !== hwid) return fail('HWID_MISMATCH', 'This key is locked to another PC.', 403);
  if (!k.hwid) {
    k.hwid = hwid;
    k.activatedAt = t;
    k.expiresAt = k.durationDays > 0 ? t + k.durationDays * 86400 * 1000 : null;
    k.activations = (k.activations || 0) + 1;
  }
  k.lastSeenAt = t;
  saveDb();
  const payload = {
    v: 1, kid: k.id, hwid: hwid,
    exp: k.expiresAt ? Math.floor(k.expiresAt / 1000) : Math.floor((t + TOKEN_TTL_MS) / 1000),
    iat: Math.floor(t / 1000)
  };
  return {
    status: 200,
    body: {
      ok: true, token: signToken(payload), key: maskKey(k.key), durationDays: k.durationDays,
      activatedAt: k.activatedAt, expiresAt: k.expiresAt, serverTime: t
    }
  };
}
function validateKey(body) {
  const payload = verifyToken(body.token);
  if (!payload) return fail('BAD_TOKEN', 'Session is not valid. Enter your key again.', 401);
  const hwid = String(body.hwid || '').trim();
  const k = db.keys.find((x) => x.id === payload.kid);
  if (!k) return fail('INVALID_KEY', 'This key no longer exists.', 401);
  const t = now();
  if (k.revoked) return fail('REVOKED', 'This key has been revoked.', 403);
  if (!k.hwid) return fail('BAD_TOKEN', 'Session was reset. Enter your key again.', 401);
  if (k.hwid !== payload.hwid || k.hwid !== hwid) return fail('HWID_MISMATCH', 'This key is locked to another PC.', 403);
  if (k.expiresAt && t > k.expiresAt) return fail('EXPIRED', 'This key has expired.', 403);
  if (k.expiresAt && Math.floor(k.expiresAt / 1000) !== payload.exp) return fail('BAD_TOKEN', 'Session expired. Enter your key again.', 401);
  k.lastSeenAt = t;
  saveDb();
  return {
    status: 200,
    body: {
      ok: true, key: maskKey(k.key), durationDays: k.durationDays,
      activatedAt: k.activatedAt, expiresAt: k.expiresAt, serverTime: t
    }
  };
}

// ---------- admin ----------
function requireAdmin(req) {
  return safeEqual(req.headers['x-admin-secret'] || '', secrets.adminSecret);
}
function typeDef(type) { return KEY_TYPES.find((t) => t.type === type) || null; }
function typeFromDays(days) { return KEY_TYPES.find((t) => t.days === days) || null; }
function parseType(input) {
  if (typeof input === 'number') return typeFromDays(input);
  if (typeof input === 'string') {
    const s = input.trim().toLowerCase();
    if (s === 'lifetime' || s === 'life') return typeDef('lifetime');
    const direct = typeDef(s);
    if (direct) return direct;
    if (/^\d+$/.test(s)) return typeFromDays(parseInt(s, 10));
  }
  return null;
}
function keyType(k) {
  return typeFromDays(k.durationDays) || { type: 'custom', label: k.durationDays + ' Days', days: k.durationDays };
}
function adminRoutes(req, res, url, body) {
  const parts = url.pathname.split('/').filter(Boolean); // ['api','admin',...]
  const action = parts[2];
  const id = parts[3];
  const t = now();
  if (req.method === 'GET' && action === 'stats') {
    const counts = { total: db.keys.length, unused: 0, active: 0, expired: 0, revoked: 0 };
    for (const k of db.keys) counts[keyState(k, t)]++;
    return json(res, 200, { ok: true, stats: counts, serverTime: t });
  }
  if (req.method === 'GET' && action === 'keys') {
    const q = (url.searchParams.get('q') || '').toLowerCase();
    const status = url.searchParams.get('status') || '';
    let list = db.keys.map(publicKeyView);
    if (status) list = list.filter((k) => k.state === status);
    if (q) list = list.filter((k) => (k.key + ' ' + k.note + ' ' + (k.hwid || '')).toLowerCase().includes(q));
    list.sort((a, b) => b.createdAt - a.createdAt);
    return json(res, 200, { ok: true, keys: list });
  }
  if (req.method === 'POST' && action === 'keys' && !id) {
    const rawType = body.type !== undefined ? body.type : (body.durationDays !== undefined ? body.durationDays : '1m');
    const def = parseType(rawType);
    if (!def) return json(res, 400, { ok: false, code: 'BAD_TYPE', message: 'Unknown key type. Use 1d, 5d, 1m, 3m, 6m or lifetime.' });
    const days = def.days;
    const count = Math.min(Math.max(parseInt(body.count, 10) || 1, 1), 50);
    const note = String(body.note || '').slice(0, 120);
    const created = [];
    for (let i = 0; i < count; i++) {
      let key;
      do { key = genKey(); } while (db.keys.some((x) => x.key === key));
      const rec = {
        id: 'k_' + crypto.randomBytes(5).toString('hex'), key, note, durationDays: days, type: def.type,
        createdAt: t, validUntil: null, activatedAt: null, expiresAt: null, hwid: null,
        revoked: false, revokedAt: null, lastSeenAt: null, activations: 0
      };
      db.keys.push(rec);
      created.push(publicKeyView(rec));
    }
    saveDb();
    return json(res, 200, { ok: true, created });
  }
  if (req.method === 'POST' && id) {
    const k = db.keys.find((x) => x.id === id) || findByKey(id);
    if (!k) return json(res, 404, { ok: false, code: 'NOT_FOUND', message: 'Key not found.' });
    if (action === 'keys' && parts[4] === 'revoke') {
      k.revoked = true; k.revokedAt = t; saveDb();
      return json(res, 200, { ok: true, key: publicKeyView(k) });
    }
    if (action === 'keys' && parts[4] === 'unrevoke') {
      k.revoked = false; k.revokedAt = null; saveDb();
      return json(res, 200, { ok: true, key: publicKeyView(k) });
    }
    if (action === 'keys' && parts[4] === 'reset') {
      k.hwid = null; k.activatedAt = null; k.expiresAt = null; k.activations = 0; saveDb();
      return json(res, 200, { ok: true, key: publicKeyView(k) });
    }
  }
  if (req.method === 'DELETE' && action === 'keys' && id) {
    let i = db.keys.findIndex((x) => x.id === id);
    if (i < 0) i = db.keys.findIndex((x) => normalizeKey(x.key) === normalizeKey(id));
    if (i < 0) return json(res, 404, { ok: false, code: 'NOT_FOUND', message: 'Key not found.' });
    db.keys.splice(i, 1);
    saveDb();
    return json(res, 200, { ok: true });
  }
  return json(res, 404, { ok: false, code: 'NOT_FOUND', message: 'Unknown admin endpoint.' });
}

// ---------- server ----------
const server = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch (e) { return json(res, 400, { ok: false, code: 'BAD_URL' }); }
  if (req.method === 'OPTIONS') { res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'content-type, x-admin-secret', 'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS' }); return res.end(); }

  try {
    if (req.method === 'GET' && url.pathname === '/health') {
      return json(res, 200, { ok: true, service: 'legacy-key', keys: db.keys.length, time: now() });
    }
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/admin' || url.pathname === '/admin/')) {
      const html = fs.readFileSync(ADMIN_HTML);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(html);
    }

    let body = {};
    if (req.method === 'POST' || req.method === 'DELETE' || req.method === 'PUT') {
      try { body = await readBody(req); }
      catch (e) { return json(res, 400, { ok: false, code: 'BAD_BODY', message: 'Request body is not valid JSON.' }); }
    }

    if (url.pathname.startsWith('/api/admin/')) {
      const ip = clientIp(req);
      if (adminLockedOut(ip)) return json(res, 429, { ok: false, code: 'RATE_LIMITED', message: 'Too many bad admin attempts. Wait a minute.' });
      if (!requireAdmin(req)) {
        noteAdminFail(ip);
        return json(res, 401, { ok: false, code: 'UNAUTHORIZED', message: 'Bad admin secret.' });
      }
      return adminRoutes(req, res, url, body);
    }

    if (req.method === 'POST' && url.pathname === '/api/activate') {
      const ip = clientIp(req);
      if (rateLimited(ip)) return json(res, 429, { ok: false, code: 'RATE_LIMITED', message: 'Too many attempts. Wait a minute and try again.' });
      const out = activateKey(body);
      if (out.body && out.body.ok) { out.body.serverTime = now(); console.log('[activate] ' + maskKey(formatKey(normalizeKey(body.key)) || '') + ' ok ip=' + ip); }
      else console.log('[activate] ' + (out.body && out.body.code) + ' ip=' + ip);
      return json(res, out.status, out.body);
    }
    if (req.method === 'POST' && url.pathname === '/api/validate') {
      const out = validateKey(body);
      return json(res, out.status, out.body);
    }
    return json(res, 404, { ok: false, code: 'NOT_FOUND', message: 'Unknown endpoint.' });
  } catch (err) {
    console.error('[error] ' + (err && err.stack || err));
    if (!res.headersSent) json(res, 500, { ok: false, code: 'SERVER_ERROR', message: 'Internal server error.' });
    else res.end();
  }
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log('Legacy key server listening on http://' + HOST + ':' + PORT);
    console.log('Admin panel:  http://127.0.0.1:' + PORT + '/admin');
    console.log('Admin secret: ' + secrets.adminSecret);
    console.log('Data file:    ' + DB_FILE);
  });
}

module.exports = { server, loadDb, saveDb, secrets, DATA_DIR, DB_FILE };
