import { request } from 'node:https';
import { pathToFileURL } from 'node:url';

export async function runMatrix(origin) {
const target = new URL(origin);
if (target.protocol !== 'https:' || !target.hostname.endsWith('.onrender.com') || target.port ||
    target.username || target.password || target.pathname !== '/' || target.search || target.hash) {
  throw new Error('Supply only the HTTPS origin of the owned isolated Render probe.');
}
const cases = [
  ['baseline', {}],
  ['xff-single', { 'X-Forwarded-For': '192.0.2.10' }],
  ['xff-chain', { 'X-Forwarded-For': '192.0.2.10, 198.51.100.20' }],
  ['xff-duplicate', { 'X-Forwarded-For': ['192.0.2.10', '198.51.100.20'] }],
  ['xff-ipv6', { 'X-Forwarded-For': '2001:db8::10' }],
  ['xff-invalid', { 'X-Forwarded-For': 'invalid' }],
  ['xfp-http', { 'X-Forwarded-Proto': 'http' }],
  ['xfp-list', { 'X-Forwarded-Proto': 'https, http' }],
  ['xfp-duplicate', { 'X-Forwarded-Proto': ['http', 'https'] }],
  ['forwarded', { Forwarded: 'for=192.0.2.10;proto=http;host=spoof.invalid', 'X-Forwarded-Host': 'spoof.invalid' }],
  ['combined', { 'X-Forwarded-For': '192.0.2.10', 'X-Forwarded-Proto': 'http', Forwarded: 'for=192.0.2.10;proto=http', 'X-Forwarded-Host': 'spoof.invalid' }],
  ['cf-client', { 'CF-Connecting-IP': '192.0.2.10' }],
  ['cf-duplicate', { 'CF-Connecting-IP': ['192.0.2.10', '198.51.100.20'] }],
  ['cf-invalid', { 'CF-Connecting-IP': 'invalid' }],
  ['all-client-headers', { 'CF-Connecting-IP': '192.0.2.10', 'True-Client-IP': '192.0.2.10', 'X-Real-IP': '192.0.2.10', 'X-Forwarded-For': '192.0.2.10', 'X-Forwarded-Proto': 'http' }],
  ['real-ip', { 'X-Real-IP': '192.0.2.10' }],
  ['baseline-after', {}],
];
const results = [];
for (const [name, headers] of cases) {
  const result = await new Promise((resolve, reject) => {
    const req = request(new URL('/probe', target), { headers, timeout: 90000, agent: false }, res => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', chunk => { data += chunk; if (data.length > 16384) res.destroy(new Error('Response too large')); });
      res.on('error', reject);
      res.on('end', () => {
        try { resolve({ status: res.statusCode, server: res.headers.server, body: res.statusCode === 200 ? JSON.parse(data) : undefined }); }
        catch { reject(new Error('Unexpected probe response')); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('Probe request timed out')));
    req.on('error', reject);
    req.end();
  });
  results.push({ case: name, ...result });
}
return results;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const result of await runMatrix(process.argv[2])) console.log(JSON.stringify(result));
}
