import test from 'node:test';
import assert from 'node:assert/strict';
import { createProbe } from './server.mjs';

test('diagnostics preserve spoof markers and redact client addresses and unrelated data', async t => {
  const server = createProbe();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const read = async () => {
    const response = await fetch(`${origin}/probe`, { headers: {
      'X-Forwarded-For': '192.0.2.10, 203.0.113.123',
      'X-Forwarded-Proto': 'https, http',
      Authorization: 'Bearer TEST_VALUE_NOT_A_CREDENTIAL',
      Cookie: 'test=TEST_VALUE_NOT_A_CREDENTIAL',
    } });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    return response.json();
  };
  const first = await read();
  const second = await read();
  assert.deepEqual(first.xff[0], { marker: '192.0.2.10' });
  assert.deepEqual(first.xfp, ['https', 'http']);
  assert.equal(first.xff[1].fingerprint, second.xff[1].fingerprint);
  assert.equal(JSON.stringify(first).includes('203.0.113.123'), false);
  assert.equal(JSON.stringify(first).includes('TEST_VALUE_NOT_A_CREDENTIAL'), false);
  assert.equal((await fetch(`${origin}/probe?private=value`)).status, 404);
});

test('expired probe stops diagnostics while health stays available', async t => {
  const server = createProbe({ lifetimeMs: -1 });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const origin = `http://127.0.0.1:${server.address().port}`;
  assert.equal((await fetch(`${origin}/probe`)).status, 410);
  assert.equal((await fetch(`${origin}/health`)).status, 200);
});
