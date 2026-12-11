import Provider from 'oidc-provider';
const port = Number(process.env.OP_PORT ?? 4000);
const rps = ['http://localhost:3000', 'http://localhost:3001'];
const provider = new Provider(`http://localhost:${port}`, {
  clients: [{
    client_id: 'bff',
    client_secret: 'bff-secret-for-local-test-only-0123456789',
    redirect_uris: rps.map((rp) => `${rp}/auth/callback`),
    post_logout_redirect_uris: rps.map((rp) => `${rp}/`),
    token_endpoint_auth_method: process.env.AUTH_METHOD ?? 'client_secret_basic',
    response_types: ['code'],
    grant_types: ['authorization_code'],
    // Back-Channel Logout: the OP posts a logout token here when the user's
    // session at the OP ends. The RP's cookie mode serves no such route.
    backchannel_logout_uri: `${rps[0]}/auth/backchannel-logout`,
    backchannel_logout_session_required: true,
  }],
  pkce: { required: () => true },
  // The OP refuses to call a loopback address by default (SSRF protection), and
  // the RP under test is on localhost. The dispatcher it adds is what refuses.
  fetch: (url, options) => { const { dispatcher, ...rest } = options; return globalThis.fetch(url, rest); },
  features: { devInteractions: { enabled: true }, rpInitiatedLogout: { enabled: true }, backchannelLogout: { enabled: true } },
  findAccount: async (ctx, id) => ({ accountId: id, claims: async () => ({ sub: id, email: `${id}@example.test`, email_verified: true }) }),
  claims: { openid: ['sub'], email: ['email', 'email_verified'] },
});
provider.on('grant.success', (ctx) => console.log('grant.success'));
provider.on('authorization.accepted', (ctx) => console.log('authorize params', JSON.stringify(ctx.oidc.params)));
provider.on('backchannel.success', (ctx, client, accountId, sid) => console.log('backchannel.success', client.clientId, accountId, sid));
provider.on('backchannel.error', (ctx, err, client, accountId, sid) => console.log('backchannel.error', client.clientId, accountId, sid, String(err), err.cause ? String(err.cause) : ''));
provider.on('server_error', (ctx, err) => console.error('server_error', err));
provider.listen(port, () => console.log(`op listening ${port}`));
