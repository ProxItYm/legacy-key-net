#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
function flag(name) { return process.argv.includes('--' + name); }

function localSecret() {
  if (process.env.ADMIN_SECRET) return process.env.ADMIN_SECRET;
  const f = path.join(__dirname, 'data', 'secrets.json');
  try { return JSON.parse(fs.readFileSync(f, 'utf8')).adminSecret || ''; } catch (e) { return ''; }
}
const SERVER = (arg('server', process.env.LEGACY_SERVER || 'http://127.0.0.1:8787')).replace(/\/$/, '');
const SECRET = arg('secret', localSecret());

async function call(method, p, body) {
  const res = await fetch(SERVER + p, {
    method,
    headers: { 'x-admin-secret': SECRET, ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined
  });
  let data;
  try { data = await res.json(); } catch (e) { data = { ok: false, message: 'Bad response from server.' }; }
  if (!res.ok || !data.ok) throw new Error(data.message || data.code || 'HTTP ' + res.status);
  return data;
}
function pad(s, n) { s = String(s); return s.length >= n ? s : s + ' '.repeat(n - s.length); }
const TYPE_SHORT = { 0: 'lifetime', 1: '1d', 5: '5d', 30: '1m', 90: '3m', 180: '6m' };
function fmtDur(d) { return TYPE_SHORT[d] || d + 'd'; }
function fmtTime(ms) {
  if (!ms) return '-';
  const d = new Date(ms), p = (x) => String(x).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
}
function usage() {
  console.log([
    'Legacy key admin',
    '',
    'Usage: node admin.js <command> [options]',
    '',
    'Commands:',
    '  create <type> [--count N] [--note text]   mint key(s)   type: 1d | 5d | 1m | 3m | 6m | lifetime',
    '  list [--all] [--status active|unused|expired|revoked] [--q text]',
    '  revoke <key|id>          block a key',
    '  unrevoke <key|id>        unblock a key',
    '  reset <key|id>           clear device lock (moves key to a new PC)',
    '  delete <key|id>          remove a key permanently',
    '  stats                    counts by state',
    '',
    'Options:',
    '  --server URL             key server (default http://127.0.0.1:8787)',
    '  --secret SECRET          admin secret (default from env or data/secrets.json)'
  ].join('\n'));
}

async function main() {
  const cmd = process.argv[2];
  const target = process.argv[3];
  if (!cmd || cmd === 'help' || cmd === '--help') return usage();
  if (cmd !== 'create' && cmd !== 'list' && cmd !== 'stats' && !target) {
    console.error('Missing key or id.\n'); return usage(), process.exitCode = 1;
  }

  if (cmd === 'create') {
    if (!target) { console.error('Key type required: 1d | 5d | 1m | 3m | 6m | lifetime'); process.exitCode = 1; return; }
    const count = parseInt(arg('count', '1'), 10);
    const note = arg('note', '');
    const out = await call('POST', '/api/admin/keys', { type: target, count, note });
    for (const k of out.created) console.log(k.key + '   (' + k.typeLabel + ')');
    return;
  }
  if (cmd === 'list') {
    const status = flag('all') ? '' : arg('status', '');
    const q = arg('q', '');
    const out = await call('GET', '/api/admin/keys?status=' + encodeURIComponent(status) + '&q=' + encodeURIComponent(q));
    if (!out.keys.length) return console.log('No keys.');
    console.log(pad('KEY', 25) + pad('STATE', 10) + pad('DAYS', 10) + pad('EXPIRES', 12) + pad('DEVICE', 18) + pad('ID', 16) + 'NOTE');
    for (const k of out.keys) {
      console.log(pad(k.key, 25) + pad(k.state, 10) + pad(fmtDur(k.durationDays), 10) + pad(fmtTime(k.expiresAt), 12) +
        pad(k.hwid ? k.hwid.slice(0, 8) + '-' + k.hwid.slice(-4) : '-', 18) + pad(k.id, 16) + (k.note || ''));
    }
    return;
  }
  if (cmd === 'stats') {
    const out = await call('GET', '/api/admin/stats');
    const s = out.stats;
    console.log('total ' + s.total + '  unused ' + s.unused + '  active ' + s.active + '  expired ' + s.expired + '  revoked ' + s.revoked);
    return;
  }
  if (cmd === 'revoke' || cmd === 'unrevoke' || cmd === 'reset' || cmd === 'delete') {
    const path2 = cmd === 'delete' ? '/api/admin/keys/' + encodeURIComponent(target) : '/api/admin/keys/' + encodeURIComponent(target) + '/' + cmd;
    await call(cmd === 'delete' ? 'DELETE' : 'POST', path2, cmd === 'delete' ? undefined : {});
    console.log(cmd + ' ok: ' + target);
    return;
  }
  console.error('Unknown command: ' + cmd);
  usage();
  process.exitCode = 1;
}

main().catch((err) => { console.error('Error: ' + err.message); process.exitCode = 1; });
