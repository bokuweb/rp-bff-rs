// Plays the browser against examples/app and a real OP.
//   RP          the instance the login runs on (default http://localhost:3000)
//   RP_B        optional second instance sharing the session store
//   REVOCATION  "revoked" (store modes) or "alive" (cookie mode): what a saved
//               copy of the session cookie does after logout
//   BACKCHANNEL "1" when the RP serves Back-Channel Logout (store modes): the
//               user's session is then ended at the OP, not through the RP
const RP = process.env.RP ?? 'http://localhost:3000';
const RP_B = process.env.RP_B;
const REVOCATION = process.env.REVOCATION ?? 'revoked';
const BACKCHANNEL = process.env.BACKCHANNEL === '1';
const OP = 'http://localhost:4000';
const form = { 'content-type': 'application/x-www-form-urlencoded' };

const jar = new Map();
const log = (...a) => console.log(...a);
function check(cond, msg) {
  if (!cond) { console.error('FAIL', msg); process.exit(1); }
  log('ok  ', msg);
}
async function go(url, init = {}) {
  const cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
  const res = await fetch(url, { ...init, redirect: 'manual', headers: { ...(init.headers ?? {}), cookie } });
  for (const sc of res.headers.getSetCookie()) {
    const [kv] = sc.split(';');
    const i = kv.indexOf('=');
    const k = kv.slice(0, i), v = kv.slice(i + 1);
    if (/max-age=0/i.test(sc) || v === '') jar.delete(k); else jar.set(k, v);
  }
  return res;
}
const loc = (res, base) => new URL(res.headers.get('location'), base).toString();
const sessionCookies = () => new Map([...jar].filter(([k]) => k.startsWith('__Host-bff-sess')));

let res = await go(`${RP}/`);
check(res.status === 200 && (await res.text()).includes('/auth/login'), 'logged-out page links to login');
res = await go(`${RP}/api/me`);
check(res.status === 401, `/api/me without a session -> ${res.status}`);

// Follows the OP's pages from an authorize URL to the RP's callback URL,
// answering its login form (and its consent form) as the user would.
// `askedForPassword` says whether the OP showed its login form on the way.
let askedForPassword = false;
async function authorize(authzUrl) {
  askedForPassword = false;
  let url = authzUrl, callback;
  for (let hop = 0; hop < 12 && !callback; hop++) {
    let r = await go(url);
    if (r.status >= 300 && r.status < 400) {
      url = loc(r, url);
      if (url.startsWith(`${RP}/auth/callback`)) callback = url;
      continue;
    }
    const html = await r.text();
    const action = new URL((html.match(/<form[^>]*action="([^"]+)"/) ?? [])[1], url).toString();
    askedForPassword ||= html.includes('name="login"');
    const body = html.includes('name="login"') ? 'prompt=login&login=alice&password=x' : 'prompt=consent';
    r = await go(action, { method: 'POST', headers: form, body });
    url = loc(r, url);
    if (url.startsWith(`${RP}/auth/callback`)) callback = url;
  }
  return callback;
}

res = await go(`${RP}/auth/login?return_to=/`);
const authz = new URL(loc(res, RP));
check(res.status === 303, `/auth/login -> ${res.status}`);
check(authz.searchParams.get('code_challenge_method') === 'S256' && authz.searchParams.get('nonce') && authz.searchParams.get('state'),
  'authorize request has S256, nonce and state');
check(!authz.searchParams.has('prompt') && !authz.searchParams.has('max_age'), 'a plain login sends neither prompt nor max_age');

const callback = await authorize(authz.toString());
check(callback, 'OP sent the browser back to the callback');
check(new URL(callback).searchParams.get('iss') === 'http://localhost:4000', 'callback carries the RFC 9207 iss');

res = await go(callback);
check(res.status === 303 && res.headers.get('location') === '/', `callback -> ${res.status} ${res.headers.get('location')}`);
res = await go(`${RP}/`);
check((await res.text()).includes('alice'), 'logged-in page shows the user');
res = await go(`${RP}/api/me`);
check(res.status === 200 && (await res.json()).sub === 'alice', '/api/me returns sub=alice');

res = await go(`${RP}/api/notes`, { method: 'POST', headers: { ...form, origin: RP, 'sec-fetch-site': 'same-origin' }, body: 'text=hello' });
check(res.status === 303, `same-origin note POST -> ${res.status}`);
res = await go(`${RP}/api/notes`);
check((await res.json()).includes('hello'), 'the note was saved');
res = await go(`${RP}/api/notes`, { method: 'POST', headers: { ...form, origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' }, body: 'text=x' });
check(res.status === 403, `cross-site note POST -> ${res.status}`);

// prompt and max_age. The OP now has a session for alice, so only an explicit
// prompt=login makes it ask for the password again.
res = await go(`${RP}/auth/login?return_to=/sensitive&prompt=none&max_age=-1`);
const dropped = new URL(loc(res, RP)).searchParams;
check(res.status === 303 && !dropped.has('prompt') && !dropped.has('max_age'),
  'prompt=none and max_age=-1 are not forwarded to the OP');

res = await go(`${RP}/sensitive`);
const reauth = new URL(loc(res, RP));
check(res.status === 303 && reauth.pathname === '/auth/login' && reauth.searchParams.get('prompt') === 'login',
  `/sensitive without a recent login sends the browser to /auth/login?prompt=login (${res.status} ${reauth.pathname}${reauth.search})`);

res = await go(reauth.toString());
const reauthz = new URL(loc(res, RP));
check(res.status === 303 && reauthz.searchParams.get('prompt') === 'login' && reauthz.searchParams.get('max_age') === '0',
  'the authorize request carries prompt=login and max_age=0');
const reCallback = await authorize(reauthz.toString());
check(askedForPassword, 'the OP asked for the password again despite its session');
check(reCallback, 'the OP sent the browser back after the second login');
res = await go(reCallback);
check(res.status === 303 && res.headers.get('location') === '/sensitive', `second callback -> ${res.status} ${res.headers.get('location')}`);
res = await go(`${RP}/sensitive`);
check(res.status === 200 && (await res.text()).includes('Recent login confirmed'), `/sensitive after the prompt=login login -> ${res.status}`);

if (RP_B) {
  res = await go(`${RP_B}/api/me`);
  check(res.status === 200 && (await res.json()).sub === 'alice', `the other instance (${RP_B}) sees the same session`);
}

// The live session under a percent-encoded name, as a sibling subdomain could
// plant it: the browser sees no __Host- prefix, so the RP must not either.
const encoded = [...sessionCookies()].map(([k, v]) => `${k.replace('__Host-', '__%48ost-')}=${v}`).join('; ');
res = await fetch(`${RP}/api/me`, { headers: { cookie: encoded } });
check(res.status === 401, `the session under an encoded cookie name -> ${res.status}`);

const saved = new Map(jar);
res = await go(callback);
check(res.status === 400, `replayed callback -> ${res.status}`);
jar.clear(); for (const [k, v] of saved) jar.set(k, v);

// A logout form on a sibling subdomain: same site, so the browser sends the
// Lax session cookie along. It must not end the session.
res = await go(`${RP}/auth/logout`, { method: 'POST', headers: { ...form, origin: 'http://evil.localhost:3000', 'sec-fetch-site': 'same-site' } });
check(res.status === 403 && res.headers.getSetCookie().length === 0, `same-site, cross-origin logout -> ${res.status}`);
res = await go(`${RP}/api/me`);
check(res.status === 200, `the session survives it -> ${res.status}`);

const stolen = sessionCookies();
res = await go(`${RP}/auth/logout`, { method: 'POST', headers: { ...form, origin: RP, 'sec-fetch-site': 'same-origin' } });
const end = new URL(loc(res, RP));
check(res.status === 303 && end.pathname === '/session/end' && end.searchParams.get('id_token_hint'),
  'logout -> end_session_endpoint with id_token_hint');
res = await go(`${RP}/api/me`);
check(res.status === 401, `/api/me after logout -> ${res.status}`);
if (RP_B) {
  res = await go(`${RP_B}/api/me`);
  check(res.status === 401, `the other instance after logout -> ${res.status}`);
}

// A copy of the session cookie taken before logout: the store modes revoke
// it, the cookie mode cannot (docs/sessions.md).
const fresh = new Map(jar);
for (const [k, v] of stolen) jar.set(k, v);
res = await go(`${RP}/api/me`);
const expected = REVOCATION === 'revoked' ? 401 : 200;
check(res.status === expected, `a saved copy of the session cookie after logout -> ${res.status} (expected ${expected}: ${REVOCATION})`);
jar.clear(); for (const [k, v] of fresh) jar.set(k, v);

res = await go(end.toString());
const xsrf = ((await res.text()).match(/name="xsrf" value="([^"]+)"/) ?? [])[1];
res = await go(new URL('/session/end/confirm', end).toString(), { method: 'POST', headers: form, body: `xsrf=${xsrf}&logout=yes` });
let back = loc(res, end);
while (!back.startsWith(RP)) { res = await go(back); back = loc(res, back); }
check(back === `${RP}/`, `OP sent the browser back to ${back}`);

if (BACKCHANNEL) {
  // Back-Channel Logout 1.0. The user's session ends at the OP itself (the
  // OP's end-session page, not the RP's /auth/logout), and the OP tells the RP
  // with a logout token. The OP registered only the first instance's
  // backchannel_logout_uri, so on a shared store the other instance learns of
  // it through the store.
  const rps = RP_B ? [RP, RP_B] : [RP];
  const signIn = async (what) => {
    jar.clear();
    res = await go(`${RP}/auth/login?return_to=/`);
    const cb = await authorize(loc(res, RP));
    res = await go(cb);
    check(res.status === 303, `${what}: signed in`);
    for (const rp of rps) {
      res = await go(`${rp}/api/me`);
      check(res.status === 200 && (await res.json()).sub === 'alice', `${what}: /api/me on ${rp} is alice`);
    }
    return new Map(jar);
  };
  const use = (saved) => { jar.clear(); for (const [k, v] of saved) jar.set(k, v); };
  const status = async (saved, rp) => { use(saved); return (await go(`${rp}/api/me`)).status; };

  // Two browsers, one user, two sessions at the OP and so two at the RP.
  const first = await signIn('first browser');
  const second = await signIn('second browser');

  // End the first browser's session at the OP, as the OP's own page does.
  use(first);
  res = await go(`${OP}/session/end`);
  const opXsrf = ((await res.text()).match(/name="xsrf" value="([^"]+)"/) ?? [])[1];
  check(res.status === 200 && opXsrf, 'the OP asks to confirm the logout');
  res = await go(`${OP}/session/end/confirm`, { method: 'POST', headers: form, body: `xsrf=${opXsrf}&logout=yes` });
  check(res.status >= 300 && res.status < 400, `the OP ended the session -> ${res.status}`);

  for (const rp of rps) {
    check(await status(first, rp) === 401, `the first browser's session on ${rp} ended by the OP's logout token`);
    check(await status(second, rp) === 200, `the second browser's session on ${rp} (another OP session) survives`);
  }

  // The user signs in again: a session made after the logout is not caught by it.
  const again = await signIn('after the OP logout');
  for (const rp of rps) {
    check(await status(again, rp) === 200, `the new session on ${rp} lives`);
  }
}
log('ALL PASS');
