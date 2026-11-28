import { createServer } from 'node:http';
import { randomBytes, createHmac, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { pathToFileURL } from 'node:url';
import { runMatrix } from './check.mjs';

// Isolated diagnostics: no application code, dependencies, database or credentials.
// Client addresses are pseudonymized with an in-memory key discarded on restart.
export function createProbe({ lifetimeMs = 60 * 60 * 1000 } = {}) {
  const key = randomBytes(32);
  const boot = randomUUID();
  const deadline = Date.now() + lifetimeMs;
  let windowStart = Date.now();
  let requests = 0;
  let secondOriginUsed = false;
  const fingerprint = value => createHmac('sha256', key).update(value).digest('hex').slice(0, 24);
  const marker = value => ['192.0.2.10', '198.51.100.20', '2001:db8::10'].includes(value);
  const classifyIp = value => marker(value) ? { marker: value }
    : isIP(value) ? { family: isIP(value), fingerprint: fingerprint(value) }
      : { invalid: true };
  const protocol = value => ['http', 'https'].includes(value) ? value : 'other';
  const server = createServer({ maxHeaderSize: 8192, requestTimeout: 5000, headersTimeout: 5000 }, (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const reply = (status, value) => { res.writeHead(status); res.end(JSON.stringify(value)); };
    if (req.method === 'GET' && req.url === '/health') return reply(200, { ok: true });
    if (req.method !== 'GET' || !['/probe', '/second-origin'].includes(req.url)) return reply(404, { error: 'not_found' });
    if (Date.now() > deadline) return reply(410, { error: 'probe_expired' });
    if (Date.now() - windowStart >= 60000) { windowStart = Date.now(); requests = 0; }
    if (++requests > 120) return reply(429, { error: 'probe_rate_limit' });
    if (req.url === '/second-origin') {
      if (secondOriginUsed) return reply(409, { error: 'already_used' });
      secondOriginUsed = true;
      // Fixed destination from the provider, never a client URL. Once per boot only.
      void runMatrix(process.env.RENDER_EXTERNAL_URL)
        .then(results => reply(200, { origin: 'render-outbound', results }))
        .catch(() => reply(502, { error: 'second_origin_failed' }));
      return;
    }
    const rawCount = name => req.rawHeaders.filter((_, index) => index % 2 === 0 && req.rawHeaders[index].toLowerCase() === name).length;
    const xff = String(req.headers['x-forwarded-for'] ?? '').split(',').map(value => value.trim()).filter(Boolean);
    const xfp = String(req.headers['x-forwarded-proto'] ?? '').split(',').map(value => protocol(value.trim()));
    return reply(200, {
      boot,
      // Necessary infrastructure evidence for the immediate trusted peer; not an XFF client address.
      peer: req.socket.remoteAddress,
      socketTls: Boolean(req.socket.encrypted),
      hostMatchesProvider: req.headers.host === (() => {
        try { return new URL(process.env.RENDER_EXTERNAL_URL).host; } catch { return null; }
      })(),
      xffCount: xff.length,
      xffHeaderCount: rawCount('x-forwarded-for'),
      xff: xff.slice(0, 16).map(classifyIp),
      xfpHeaderCount: rawCount('x-forwarded-proto'),
      xfp: xfp.slice(0, 16),
      cfConnectingIp: req.headers['cf-connecting-ip'] ? classifyIp(String(req.headers['cf-connecting-ip'])) : null,
      cfConnectingIpHeaderCount: rawCount('cf-connecting-ip'),
      trueClientIp: req.headers['true-client-ip'] ? classifyIp(String(req.headers['true-client-ip'])) : null,
      xRealIp: req.headers['x-real-ip'] ? classifyIp(String(req.headers['x-real-ip'])) : null,
      cfWorkerPresent: 'cf-worker' in req.headers,
      forwardedPresent: 'forwarded' in req.headers,
      forwardedHostPresent: 'x-forwarded-host' in req.headers,
    });
  });
  server.keepAliveTimeout = 5000;
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = createProbe();
  server.listen(Number(process.env.PORT ?? 10000), '0.0.0.0', () => console.log('Isolated proxy probe ready; request logging disabled.'));
}
