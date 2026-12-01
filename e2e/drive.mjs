// Plays the browser: login through the real OP, hit a protected route, replay the callback, log out.
const RP = process.env.RP ?? 'http://localhost:3000';
const jar = new Map();
const log = (...a) => console.log(...a);
async function go(url, init = {}) {
  const cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
  const res = await fetch(url, { ...init, redirect: 'manual', headers: { ...(init.headers ?? {}), cookie } });
  for (const sc of res.headers.getSetCookie()) {
    const [kv] = sc.split(';'); const i = kv.indexOf('=');
    const k = kv.slice(0, i), v = kv.slice(i + 1);
    if (/max-age=0/i.test(sc) || v === '') jar.delete(k); else jar.set(k, v);
    if (k.startsWith('__Host-')) log('  set-cookie', sc);
  }
  return res;
}
const loc = (res, base) => new URL(res.headers.get('location'), base).toString();
function check(cond, msg) { if (!cond) { console.error('FAIL', msg); process.exit(1); } log('ok  ', msg); }

let res = await go(`${RP}/me`);
check(res.status === 401, `/me without session -> ${res.status}`);

res = await go(`${RP}/auth/login?return_to=/me`);
check(res.status === 303 || res.status === 302, `/auth/login -> ${res.status}`);
const authz = new URL(loc(res, RP));
log('  authorize', authz.toString());
check(authz.searchParams.get('code_challenge_method') === 'S256' && authz.searchParams.get('nonce') && authz.searchParams.get('state'), 'authorize has S256, nonce, state');

let url = authz.toString(), callback;
for (let hop = 0; hop < 12; hop++) {
  res = await go(url);
  if (res.status >= 300 && res.status < 400) {
    url = loc(res, url);
    if (url.startsWith(`${RP}/auth/callback`)) { callback = url; break; }
    continue;
  }
  const html = await res.text();
  const action = new URL((html.match(/<form[^>]*action="([^"]+)"/) ?? [])[1], url).toString();
  const body = html.includes('name="login"') ? 'prompt=login&login=alice&password=x' : 'prompt=consent';
  res = await go(action, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body });
  url = loc(res, url);
}
check(callback, 'OP redirected back to the callback');
log('  callback', callback);
check(new URL(callback).searchParams.get('iss') === 'http://localhost:4000', 'callback carries RFC 9207 iss');

res = await go(callback);
check(res.status === 303, `callback -> ${res.status} to ${res.headers.get('location')}`);
check(res.headers.get('location') === '/me', 'callback returns to /me');

res = await go(`${RP}/me`);
const me = await res.text();
check(res.status === 200, `/me with session -> ${res.status} ${me}`);
res = await go(`${RP}/auth/session`);
const s = await res.json();
check(res.status === 200 && s.sub === 'alice' && s.claims?.nonce, `/auth/session -> sub=${s.sub} claims=${Object.keys(s.claims ?? {}).join(',')}`);

const saved = new Map(jar);
res = await go(callback);
check(res.status === 400, `replayed callback -> ${res.status}`);
jar.clear(); for (const [k, v] of saved) jar.set(k, v);

res = await go(`${RP}/auth/logout`, { method: 'POST' });
const end = new URL(loc(res, RP));
check(res.status === 303 && end.pathname === '/session/end', `logout -> ${res.status} ${end.origin}${end.pathname}`);
check(end.searchParams.get('id_token_hint') && end.searchParams.get('post_logout_redirect_uri') === `${RP}/`, 'end_session has id_token_hint and post_logout_redirect_uri');
res = await go(`${RP}/auth/session`);
check(res.status === 401, `/auth/session after logout -> ${res.status}`);

// The OP shows a logout confirmation form; submit it and expect the redirect back to the RP.
res = await go(end.toString());
const form = await res.text();
const xsrf = (form.match(/name="xsrf" value="([^"]+)"/) ?? [])[1];
res = await go(new URL('/session/end/confirm', end).toString(), { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `xsrf=${xsrf}&logout=yes` });
let back = loc(res, end);
while (!back.startsWith(RP)) { res = await go(back); back = loc(res, back); }
check(back === `${RP}/`, `OP sent the browser back to ${back}`);
log('ALL PASS');
