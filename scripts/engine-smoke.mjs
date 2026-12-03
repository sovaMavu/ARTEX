// Calls a running engine's /engine/v1 routes with a signed request, the way the platform does, to prove a deploy:
// node scripts/engine-smoke.mjs <command> [args]   with ENGINE_URL and ENGINE_SECRET in the environment.
// Commands: health | refuse | changes [cursor] | site-on <siteId> <orgId> <host> | site-off <siteId> <orgId> <host>
//           | site-delete <siteId> | sites | watch <seconds> [cursor]
import { createHash, createHmac, randomUUID } from 'node:crypto';

const base = (process.env.ENGINE_URL || '').replace(/\/+$/, '');
const secret = process.env.ENGINE_SECRET || '';
if (!base || !secret) {
  console.error('Set ENGINE_URL and ENGINE_SECRET.');
  process.exit(2);
}

function sign(method, path, body, now = Date.now()) {
  const seconds = Math.floor(now / 1000);
  const bodyHash = createHash('sha256').update(body).digest('hex');
  const v1 = createHmac('sha256', secret).update(`${seconds}\n${method}\n${path}\n${bodyHash}`).digest('hex');
  return `t=${seconds},v1=${v1}`;
}

async function call(method, path, payload, header) {
  const body = payload === undefined ? '' : JSON.stringify(payload);
  const res = await fetch(base + path, {
    method,
    headers: {
      'content-type': 'application/json',
      'x-webtoget-signature': header ?? sign(method, path, body),
    },
    body: method === 'GET' ? undefined : body,
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = text.slice(0, 200);
  }
  return { status: res.status, json };
}

function siteBody(orgId, host, state) {
  const start = `https://${host}/`;
  return {
    orgId,
    host,
    startUrl: start,
    state,
    config: { watchedPages: [], forms: [], checks: { links: true, forms: false, software: true, headers: true } },
    scopeVersion: 1,
  };
}

function expect(label, got, want) {
  const ok = got === want;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${got}${ok ? '' : ` (wanted ${want})`}`);
  if (!ok) process.exitCode = 1;
}

const [command, ...args] = process.argv.slice(2);

switch (command) {
  case 'health': {
    const r = await call('GET', '/engine/v1/health');
    console.log(r.status, JSON.stringify(r.json));
    if (r.status !== 200) process.exitCode = 1;
    break;
  }
  case 'refuse': {
    const path = '/engine/v1/changes';
    const body = JSON.stringify({ cursor: null, limit: 1 });
    const good = sign('POST', path, body);
    expect('no signature', (await call('POST', path, { cursor: null, limit: 1 }, '')).status, 401);
    expect('wrong secret', (await call('POST', path, { cursor: null, limit: 1 }, `${good.slice(0, -4)}0000`)).status, 401);
    expect('old signature', (await call('POST', path, { cursor: null, limit: 1 }, sign('POST', path, body, Date.now() - 600_000))).status, 401);
    expect('other body', (await call('POST', path, { cursor: null, limit: 2 }, good)).status, 401);
    expect('first use', (await call('POST', path, { cursor: null, limit: 1 }, good)).status, 200);
    expect('reused', (await call('POST', path, { cursor: null, limit: 1 }, good)).status, 401);
    break;
  }
  case 'changes': {
    const r = await call('POST', '/engine/v1/changes', { cursor: args[0] || null, limit: 100 });
    console.log(r.status, JSON.stringify(r.json, null, 2));
    break;
  }
  case 'site-on':
  case 'site-off': {
    const [siteId = randomUUID(), orgId = randomUUID(), host] = args;
    if (!host) throw new Error('Usage: site-on <siteId> <orgId> <host>');
    const state = command === 'site-on' ? 'on' : 'off';
    const r = await call('PUT', `/engine/v1/sites/${siteId}`, siteBody(orgId, host, state));
    console.log(r.status, JSON.stringify(r.json));
    break;
  }
  case 'site-delete': {
    const r = await call('DELETE', `/engine/v1/sites/${args[0]}`, {});
    console.log(r.status, JSON.stringify(r.json));
    break;
  }
  case 'sites': {
    const r = await call('POST', '/engine/v1/sites/list', {});
    console.log(r.status, JSON.stringify(r.json, null, 2));
    break;
  }
  case 'watch': {
    const until = Date.now() + Number(args[0] || 60) * 1000;
    let cursor = args[1] || null;
    while (Date.now() < until) {
      const r = await call('POST', '/engine/v1/changes', { cursor, limit: 100 });
      if (r.status !== 200) throw new Error(`changes answered ${r.status}`);
      for (const e of r.json.events) console.log(e.at, e.type, e.siteId || e.orderId || '', JSON.stringify(e.data).slice(0, 300));
      cursor = r.json.cursor;
      await new Promise((resolve) => setTimeout(resolve, 5000));
    }
    console.log(`cursor ${cursor}`);
    break;
  }
  default:
    console.error('Commands: health | refuse | changes [cursor] | site-on|site-off <siteId> <orgId> <host> | site-delete <siteId> | sites | watch <seconds> [cursor]');
    process.exitCode = 2;
}
