import { connect } from 'node:http2';
const origin = 'https://sgci-render-proxy-probe-20261128.onrender.com';
const cases = [
  ['baseline-h2', {}],
  ['xff-h2', { 'x-forwarded-for': '192.0.2.10, 198.51.100.20' }],
  ['xfp-h2', { 'x-forwarded-proto': 'http' }],
  ['cf-h2', { 'cf-connecting-ip': '192.0.2.10' }],
  ['other-ip-h2', { 'true-client-ip': '192.0.2.10', 'x-real-ip': '192.0.2.10' }],
];
for (const [name, headers] of cases) {
  const session = connect(origin, { rejectUnauthorized: true });
  try {
    const result = await new Promise((resolve, reject) => {
      session.on('error', reject);
      const req = session.request({ ':method': 'GET', ':path': '/probe', ...headers });
      let status, server, data = '';
      req.setTimeout(90000, () => req.destroy(new Error('HTTP2 timeout')));
      req.on('response', headers => { status = headers[':status']; server = headers.server; });
      req.setEncoding('utf8');
      req.on('data', chunk => { data += chunk; if (data.length > 16384) req.destroy(new Error('Response too large')); });
      req.on('error', reject);
      req.on('end', () => {
        try { resolve({ status, server, tlsAuthorized: session.socket.authorized,
          protocol: session.alpnProtocol, body: status === 200 ? JSON.parse(data) : undefined }); }
        catch { reject(new Error('Unexpected response')); }
      });
      req.end();
    });
    console.log(JSON.stringify({ case: name, ...result }));
  } finally { session.close(); }
}
