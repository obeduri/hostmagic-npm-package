import assert from 'node:assert';
import http from 'node:http';
import { ReverseProxyServer } from '../src/core/proxy.js';
import { formatBlock, isValidHostsDomain, sanitizeHostsLabel } from '../src/core/hosts.js';

function sendRawRequest(
  port: number,
  method: string,
  path: string,
  headers: Record<string, string> = {},
  body?: string
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const reqHeaders: Record<string, string | number> = {
      Connection: 'close',
      ...headers,
    };
    if (body !== undefined) {
      reqHeaders['Content-Length'] = Buffer.byteLength(body);
    }

    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method,
        path,
        headers: reqHeaders,
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => {
          data += chunk;
        });
        res.on('end', () => {
          resolve({ status: res.statusCode || 0, body: data });
        });
      }
    );
    req.on('error', reject);
    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

async function runTests() {
  console.log('Running Hostmagic Security tests...');

  // 1. Hosts file injection prevention (CWE-93)
  console.log('Test 1: Hosts domain validation and label sanitization');
  assert.strictEqual(isValidHostsDomain('app.test'), true);
  assert.strictEqual(isValidHostsDomain('api.my-app.test'), true);
  assert.strictEqual(isValidHostsDomain('svc.test\n203.0.113.9 bank.example'), false);
  assert.strictEqual(isValidHostsDomain('svc.test 203.0.113.9'), false);
  assert.strictEqual(isValidHostsDomain('svc.test#comment'), false);
  assert.strictEqual(isValidHostsDomain(''), false);

  const sanitizedLabel = sanitizeHostsLabel('demo\n127.0.0.1 evil.com\r\n#injected');
  assert.ok(!sanitizedLabel.includes('\n') && !sanitizedLabel.includes('\r') && !sanitizedLabel.includes('#'));

  const block = formatBlock(
    'demo\n203.0.113.9 injected.example',
    ['good.test', 'bad.test\n203.0.113.9 bank.example', 'with space.test', 'hash#bad.test'],
    '\n'
  );
  assert.ok(block.includes('127.0.0.1  good.test'));
  assert.ok(!block.includes('bank.example'));
  assert.ok(!block.includes('with space.test'));
  assert.ok(!block.includes('hash#bad.test'));
  assert.strictEqual(block.split('\n').length, 3, 'Should contain only BEGIN, good.test, and END lines');

  // Spin up an upstream marker server and ReverseProxyServer on ephemeral ports
  const upstreamPort = 49321;
  const gatewayPort = 49322;
  const oauthPort = 49323;

  const upstream = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('UPSTREAM-OK');
  });
  await new Promise<void>((resolve) => upstream.listen(upstreamPort, '127.0.0.1', resolve));

  const proxy = new ReverseProxyServer({
    name: 'sec-demo',
    routes: [{ domain: 'sec-demo.test', targetPort: upstreamPort, serviceName: 'web', type: 'frontend' }],
    frontendPort: upstreamPort,
  });
  await proxy.start(gatewayPort, oauthPort);

  try {
    // 2. Reject foreign Host header on control plane
    console.log('Test 2: Reject foreign/LAN Host headers on control plane');
    const lanRoute = await sendRawRequest(
      gatewayPort,
      'POST',
      '/__hostmagic/api/routes',
      { Host: '192.168.0.10', 'Content-Type': 'application/json' },
      JSON.stringify({ domain: 'pwn.test', targetPort: upstreamPort, name: 'pwn' })
    );
    assert.strictEqual(lanRoute.status, 403);

    const lanDashboard = await sendRawRequest(gatewayPort, 'GET', '/__hostmagic', {
      Host: '192.168.0.10',
    });
    assert.strictEqual(lanDashboard.status, 403);

    const evilHostStatus = await sendRawRequest(gatewayPort, 'GET', '/__hostmagic/status', {
      Host: 'evil.example',
    });
    assert.strictEqual(evilHostStatus.status, 403);

    // 3. Reject cross-origin and null Origin headers
    console.log('Test 3: Reject foreign Origin, null Origin, and scheme/port mismatch');
    for (const badOrigin of [
      'http://evil.example',
      'null',
      'https://hostmagic.settings',
      `http://hostmagic.settings:${gatewayPort + 1}`,
    ]) {
      const res = await sendRawRequest(
        gatewayPort,
        'POST',
        '/__hostmagic/api/refresh-settings',
        {
          Host: `hostmagic.settings:${gatewayPort}`,
          Origin: badOrigin,
          'Content-Type': 'application/json',
        },
        JSON.stringify({ template: '<p>HACKED</p>' })
      );
      assert.strictEqual(res.status, 403, `Expected 403 for Origin=${badOrigin}`);
    }

    // 4. Reject cross-site Fetch Metadata
    console.log('Test 4: Reject Sec-Fetch-Site: cross-site');
    const crossSite = await sendRawRequest(gatewayPort, 'GET', '/__hostmagic/api/status', {
      Host: `hostmagic.settings:${gatewayPort}`,
      'Sec-Fetch-Site': 'cross-site',
    });
    assert.strictEqual(crossSite.status, 403);

    // 5. Reject text/plain simple-CORS POSTs
    console.log('Test 5: Reject text/plain mutating API requests');
    const simpleCors = await sendRawRequest(
      gatewayPort,
      'POST',
      '/__hostmagic/api/routes',
      {
        Host: `hostmagic.settings:${gatewayPort}`,
        'Content-Type': 'text/plain',
      },
      JSON.stringify({ domain: 'csrf.test', targetPort: upstreamPort })
    );
    assert.strictEqual(simpleCors.status, 403);

    // 6. Reject proxied/tunneled requests with forwarding headers
    console.log('Test 6: Reject X-Forwarded-For / Forwarded / CF-Connecting-IP on control plane');
    for (const fwdHeader of [
      { 'X-Forwarded-For': '203.0.113.5' },
      { Forwarded: 'for=203.0.113.5' },
      { 'CF-Connecting-IP': '203.0.113.5' },
    ]) {
      const res = await sendRawRequest(gatewayPort, 'GET', '/__hostmagic/api/status', {
        Host: `hostmagic.settings:${gatewayPort}`,
        ...fwdHeader,
      });
      assert.strictEqual(res.status, 403);
    }

    // 7. Reject remote peer address directly via authorizeControlPlaneRequest
    console.log('Test 7: Reject non-loopback peer IP in authorizeControlPlaneRequest');
    const fakeRemoteReq = {
      method: 'GET',
      headers: { host: 'hostmagic.settings' },
      socket: { remoteAddress: '192.168.1.42' },
    } as any;
    const allowedRemote = await (proxy as any).authorizeControlPlaneRequest(fakeRemoteReq);
    assert.strictEqual(allowedRemote, false);

    // 8. Reject malicious hosts domain in POST /__hostmagic/api/routes even from local origin
    console.log('Test 8: Reject injected newline/space domain in POST /__hostmagic/api/routes');
    const badDomainRes = await sendRawRequest(
      gatewayPort,
      'POST',
      '/__hostmagic/api/routes',
      {
        Host: `hostmagic.settings:${gatewayPort}`,
        Origin: `http://hostmagic.settings:${gatewayPort}`,
        'Content-Type': 'application/json',
      },
      JSON.stringify({ domain: 'svc.test\n203.0.113.9 bank.example', targetPort: upstreamPort })
    );
    assert.strictEqual(badDomainRes.status, 400);

    // 9. Legitimate local control-plane requests still succeed
    console.log('Test 9: Legitimate local loopback control-plane requests succeed');
    const okStatus = await sendRawRequest(gatewayPort, 'GET', '/__hostmagic/api/status', {
      Host: `hostmagic.settings:${gatewayPort}`,
      Origin: `http://hostmagic.settings:${gatewayPort}`,
      'Sec-Fetch-Site': 'same-origin',
    });
    assert.strictEqual(okStatus.status, 200);

    const okDashboard = await sendRawRequest(gatewayPort, 'GET', '/', {
      Host: `hostmagic.settings:${gatewayPort}`,
    });
    assert.strictEqual(okDashboard.status, 200);
    assert.ok(!okDashboard.body.includes('HACKED'));

    // 10. Proxied application traffic remains accessible
    console.log('Test 10: Proxied application route still responds 200');
    const proxied = await sendRawRequest(gatewayPort, 'GET', '/', {
      Host: `sec-demo.test:${gatewayPort}`,
    });
    assert.strictEqual(proxied.status, 200);
    assert.strictEqual(proxied.body, 'UPSTREAM-OK');

    console.log('✅ All Hostmagic Security tests passed successfully!');
  } finally {
    await proxy.stop();
    await new Promise<void>((resolve) => upstream.close(() => resolve()));
  }
}

runTests().catch((err) => {
  console.error('❌ Security tests failed:', err);
  process.exit(1);
});
