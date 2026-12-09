// The application owns endpoint selection, its credential, and the tenant boundary.
function trustedUrl(value) {
  const url = new URL(value);
  if (url.username || url.password || url.search || url.hash ||
      (url.protocol !== 'https:' && !(url.protocol === 'http:' &&
        ['127.0.0.1', '[::1]'].includes(url.hostname)))) {
    throw new Error('Invalid application endpoint: use HTTPS or a loopback test address');
  }
  return url;
}

export class ReportDecisionClient {
  constructor({ endpoint, credential, tenant, business, profile, timeoutMs = 3000, tokenEndpoint, clientId }) {
    if (![credential, tenant, business, profile].every(v => typeof v === 'string' && v.length)) {
      throw new Error('Missing report service configuration');
    }
    if (Boolean(tokenEndpoint) !== Boolean(clientId)) throw new Error('OAuth requires a token endpoint and client ID');
    Object.assign(this, { endpoint: trustedUrl(endpoint), credential, tenant, business, profile, timeoutMs,
      tokenEndpoint: tokenEndpoint ? trustedUrl(tokenEndpoint) : undefined, clientId });
  }

  async applicationCredential() {
    if (!this.tokenEndpoint) return this.credential;
    if (this.access && this.access.refreshAfter > Date.now()) return this.access.token;
    if (!this.exchange) {
      this.exchange = this.exchangeApplicationToken().finally(() => { this.exchange = undefined; });
    }
    return this.exchange;
  }

  async exchangeApplicationToken() {
    const response = await fetch(this.tokenEndpoint, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(this.timeoutMs),
      headers: {authorization: 'Basic ' + Buffer.from(this.clientId + ':' + this.credential).toString('base64')},
      body: new URLSearchParams({grant_type: 'client_credentials', scope: 'decisions.check'}),
    });
    const data = await response.json();
    if (!response.ok || typeof data.access_token !== 'string' || data.token_type?.toLowerCase() !== 'bearer' ||
        !Number.isSafeInteger(data.expires_in) || data.expires_in <= 0 || data.scope !== 'decisions.check') {
      throw new Error('Application token exchange failed');
    }
    this.access = {token: data.access_token, refreshAfter: Date.now() + Math.max(0,data.expires_in - 15) * 1000};
    return this.access.token;
  }

  async decide(subjectToken, ids) {
    if (!ids.length || ids.length > 100) throw new RangeError('Expected 1 to 100 report IDs');
    const body = JSON.stringify({ business_id: this.business, token_profile: this.profile,
      subject_token: subjectToken,
      checks: ids.map(resource_id => ({ resource_type: 'report', action: 'read', resource_id })) });
    const send = credential => fetch(this.endpoint, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(this.timeoutMs),
      headers: { authorization: 'Bearer ' + credential, 'content-type': 'application/json' }, body,
    });
    try {
      const credential = await this.applicationCredential();
      let response = await send(credential);
      if (this.tokenEndpoint && response.status === 401 &&
          /\berror="invalid_token"/.test(response.headers.get('www-authenticate') ?? '')) {
        if (this.access?.token === credential) this.access = undefined;
        response = await send(await this.applicationCredential());
      }
      const data = await response.json();
      if (response.status === 401 && data?.error === 'invalid_subject_token') return { status: 401 };
      if (response.status === 403 && data?.error === 'service_scope_denied') return { status: 403 };
      if (response.status !== 200 || data?.tenant_id !== this.tenant ||
          data.business_id !== this.business || !Array.isArray(data.results) ||
          data.results.length !== ids.length || !data.results.every((item, i) =>
            item?.index === i && ['allow', 'deny'].includes(item.decision))) return { status: 503 };
      return { status: 200, tenant: data.tenant_id, allowed: data.results.map(r => r.decision === 'allow') };
    } catch {
      return { status: 503 };
    }
  }
}
