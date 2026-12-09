import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { ReportDecisionClient } from './client.mjs';

// This example uses its own small report collection in place of a product database.
export function reportServer(client, reports) {
  const send = (res, status, value) => {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'private, no-store' });
    res.end(JSON.stringify(value));
  };
  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      const item = /^\/api\/reports\/([a-zA-Z0-9_-]{1,256})$/.exec(url.pathname);
      if (req.method !== 'GET' || (!item && url.pathname !== '/api/reports')) return send(res, 404, {});
      const bearer = /^Bearer ([^\s,]+)$/i.exec(req.headers.authorization ?? '');
      if (!bearer || bearer[1].length > 16384) return send(res, 401, {});
      const ids = item ? [item[1]] : reports.filter(r => r.tenant_id === client.tenant).map(r => r.report_id);
      // The fixture is one bounded page. No unverified token grants even an empty result.
      if (!ids.length || ids.length > 100) return send(res, 503, {});
      const result = await client.decide(bearer[1], ids);
      if (result.status !== 200) return send(res, result.status, {});
      const read = id => reports.find(r => r.tenant_id === result.tenant && r.report_id === id);
      if (item) {
        if (!result.allowed[0]) return send(res, 403, {});
        const report = read(ids[0]);
        return report ? send(res, 200, report) : send(res, 404, {});
      }
      const visible = ids.filter((_, i) => result.allowed[i]).map(read);
      return send(res, 200, { items: visible, next_cursor: null });
    } catch {
      return send(res, 503, {});
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env;
  const credential = (await readFile(env.REPORT_CREDENTIAL_FILE, 'utf8')).trim();
  const client = new ReportDecisionClient({ endpoint: env.REPORT_DECISIONS_URL, credential,
    tenant: env.REPORT_TENANT, business: env.REPORT_BUSINESS, profile: env.REPORT_TOKEN_PROFILE,
    tokenEndpoint: env.REPORT_TOKEN_ENDPOINT, clientId: env.REPORT_CLIENT_ID,
    timeoutMs: env.REPORT_TIMEOUT_MS === undefined ? undefined : Number(env.REPORT_TIMEOUT_MS) });
  const reports = JSON.parse(await readFile(new URL('./reports.json', import.meta.url), 'utf8'));
  const app = reportServer(client, reports);
  app.listen(Number(env.REPORT_PORT ?? 4080), '127.0.0.1', () => console.log(JSON.stringify({port: app.address().port})));
}
