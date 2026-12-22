// End-to-end proof of engine-vakt (run by .github/workflows/engine-e2e.yml against the compose stack and its test
// website): signatures, a baseline within one tick, a run by hand, a site that refuses the engine, «nede» and «oppe
// igjen» in the feed and as signed pokes, and that pause stops every request to the site, read from the web-runner's
// own request log. Needs ENGINE_URL, ENGINE_SECRET and COMPOSE, and port 8799 free for the pokes.
import { execFileSync } from 'node:child_process';
import { createHash, createHmac, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';

const base = process.env.ENGINE_URL.replace(/\/+$/, '');
const secret = process.env.ENGINE_SECRET;
const compose = process.env.COMPOSE.split(' ');
const HOST = 'vakt-test.example';
const REFUSING_HOST = 'vakt-403.example';
const POKE_PATH = '/api/v1/internal/engine-poke';
const MINUTE = 60_000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const log = (...parts) => console.log(new Date().toISOString(), ...parts);

function sign(method, path, body, now = Date.now()) {
  const seconds = Math.floor(now / 1000);
  const hash = createHash('sha256').update(body).digest('hex');
  return `t=${seconds},v1=${createHmac('sha256', secret).update(`${seconds}\n${method}\n${path}\n${hash}`).digest('hex')}`;
}

async function call(method, path, payload, header) {
  const body = payload === undefined ? '' : JSON.stringify(payload);
  const res = await fetch(base + path, {
    method,
    headers: { 'content-type': 'application/json', 'x-webtoget-signature': header ?? sign(method, path, body) },
    body: method === 'GET' ? undefined : body,
  });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : null };
}

function docker(...args) {
  return execFileSync(compose[0], [...compose.slice(1), ...args], { encoding: 'utf8' });
}

const failures = [];
function check(label, ok, detail = '') {
  log(ok ? 'ok  ' : 'FAIL', label, detail);
  if (!ok) failures.push(label);
}

// The platform's end of the poke: counts the ones whose signature is right.
let pokes = 0;
const pokeServer = createServer((req, res) => {
  const header = String(req.headers['x-webtoget-signature'] ?? '');
  const seconds = Number(/^t=(\d+),/.exec(header)?.[1]);
  const right = req.method === 'POST' && req.url === POKE_PATH && header === sign('POST', POKE_PATH, '', seconds * 1000);
  log('poke', right ? 'signed' : `refused: ${req.method} ${req.url}`);
  if (right) pokes += 1;
  res.writeHead(right ? 202 : 401).end();
});

let cursor = null;
let looks = [];
const seen = [];
async function waitFor(label, match, timeoutMs) {
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    const r = await call('POST', '/engine/v1/changes', { cursor, limit: 500 });
    if (r.status !== 200) throw new Error(`changes answered ${r.status}`);
    if (!r.json.more) looks = r.json.sites;
    for (const event of r.json.events) {
      seen.push(event);
      log('event', event.type, JSON.stringify(event.data).slice(0, 200));
    }
    cursor = r.json.cursor;
    const hit = seen.find(match);
    if (hit) {
      check(label, true);
      return hit;
    }
    await sleep(5000);
  }
  check(label, false, `nothing within ${timeoutMs / MINUTE} minutes`);
  return null;
}

function requestsAfter(scope, since) {
  const raw = docker('exec', '-T', 'web-runner', 'sh', '-c', 'cat /artifacts/requests/*.jsonl 2>/dev/null || true');
  return raw
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line))
    .filter((entry) => entry.scope === scope && Date.parse(entry.ts) > since);
}

async function main() {
  await new Promise((resolve) => pokeServer.listen(8799, '0.0.0.0', resolve));
  const healthUntil = Date.now() + 3 * MINUTE;
  let health;
  while (Date.now() < healthUntil) {
    health = await call('GET', '/engine/v1/health').catch(() => null);
    if (health?.status === 200) break;
    await sleep(3000);
  }
  check('health answers 200 with build vakt', health?.status === 200 && health.json.build === 'vakt', JSON.stringify(health?.json));

  const path = '/engine/v1/changes';
  const body = JSON.stringify({ cursor: null, limit: 1 });
  const good = sign('POST', path, body);
  const payload = { cursor: null, limit: 1 };
  check('no signature is refused', (await call('POST', path, payload, '')).status === 401);
  check('an old signature is refused', (await call('POST', path, payload, sign('POST', path, body, Date.now() - 10 * MINUTE))).status === 401);
  check('a signature for another body is refused', (await call('POST', path, { cursor: null, limit: 2 }, good)).status === 401);
  check('the signature passes once', (await call('POST', path, payload, good)).status === 200);
  check('a reused signature is refused', (await call('POST', path, payload, good)).status === 401);

  const siteId = randomUUID();
  const scope = `site-${siteId}`;
  const site = (state) => ({
    orgId: randomUUID(),
    host: HOST,
    startUrl: `http://${HOST}/`,
    state,
    config: { watchedPages: [], forms: [], checks: { links: true, forms: false, software: true, headers: true } },
    scopeVersion: 1,
  });
  const orgId = site('on').orgId;
  const put = (state) => call('PUT', `/engine/v1/sites/${siteId}`, { ...site(state), orgId });
  const refusingId = randomUUID();
  const refusing = await call('PUT', `/engine/v1/sites/${refusingId}`, {
    ...site('on'),
    host: REFUSING_HOST,
    startUrl: `http://${REFUSING_HOST}/`,
  });
  check('PUT of the refusing site answers 200', refusing.status === 200, JSON.stringify(refusing.json));

  const on = await put('on');
  check('PUT site on answers 200', on.status === 200, JSON.stringify(on.json));
  const mine = (type, extra = () => true) => (e) => e.siteId === siteId && e.type === type && extra(e);
  if (!(await waitFor('baseline within one tick', mine('baseline.ready'), 4 * MINUTE))) {
    console.error('\nNo baseline: the rest would only wait. Stopping here.');
    process.exit(1);
  }
  await waitFor('the site is up', mine('check.result', (e) => e.data.check === 'up' && e.data.status === 'ok'), 7 * MINUTE);
  const look = looks.find((s) => s.siteId === siteId);
  check('the feed says when the site was last looked at', look?.lastUpStatus === 'ok' && Date.now() - Date.parse(look.lastUpAt) < 10 * MINUTE, JSON.stringify(look));

  const contents = () => seen.filter(mine('check.result', (e) => e.data.check === 'content')).length;
  const before = contents();
  const ran = await call('POST', `/engine/v1/sites/${siteId}/checks/content/run`, {});
  check('a run by hand is queued', ran.status === 200 && ran.json.run === 'queued', JSON.stringify(ran.json));
  await waitFor('its result comes although nothing changed', () => contents() > before, 4 * MINUTE);
  const sent = await call('POST', `/engine/v1/sites/${siteId}/requests`, { limit: 5 });
  check('the request log lists the last requests', sent.json?.requests?.length === 5, JSON.stringify(sent.json?.requests?.[0]));

  await waitFor(
    'a site that answers 403 is blocked',
    (e) => e.siteId === refusingId && e.type === 'check.result' && e.data.code === 'site_blocked',
    9 * MINUTE,
  );
  check('and not down', !seen.some((e) => e.siteId === refusingId && e.type === 'site.suspect_down'));
  await call('DELETE', `/engine/v1/sites/${refusingId}`, {});

  await sleep(3000);
  const pokesBefore = pokes;
  log('stopping the test website');
  docker('stop', 'testsite');
  await waitFor('suspect_down after two failures', mine('site.suspect_down'), 12 * MINUTE);
  check('the platform was poked with a right signature', pokes > pokesBefore, `${pokes} pokes`);
  log('starting the test website again');
  docker('start', 'testsite');
  await waitFor('up_again', mine('site.up_again'), 12 * MINUTE);

  check('the runner logged requests for the site', requestsAfter(scope, 0).length > 0);
  const off = await put('off');
  check('PUT site off answers 200', off.status === 200, JSON.stringify(off.json));
  const offAt = Date.now() + 5000;
  log('waiting one tick and a minute after pause');
  await sleep(6 * MINUTE);
  const after = requestsAfter(scope, offAt);
  check('no request to the site after pause', after.length === 0, after.slice(0, 3).map((e) => e.url).join(' '));

  const listed = await call('POST', '/engine/v1/sites/list', {});
  check('the site is listed as off', listed.json?.sites?.some((s) => s.siteId === siteId && s.state === 'off'));
  const gone = await call('DELETE', `/engine/v1/sites/${siteId}`, {});
  check('DELETE answers deleted', gone.json?.state === 'deleted');

  pokeServer.close();
  if (failures.length) {
    console.error(`\n${failures.length} failed: ${failures.join('; ')}`);
    process.exit(1);
  }
  log('all checks passed');
}

await main();
