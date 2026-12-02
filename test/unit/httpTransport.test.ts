import * as assert from 'assert';
import * as http from 'http';
import * as net from 'net';
import { HttpTransport, HttpTransportOptions } from '../../src/agent/httpTransport';
import { McpHttpRequest, McpHttpResponse } from '../../src/agent/mcpServer';

const TOKEN = 'correct-horse-battery-staple';

interface Reply {
  status: number;
  headers: http.IncomingHttpHeaders;
  text: string;
  json: any;
}

interface SendOptions {
  method?: string;
  path?: string;
  headers?: Record<string, string>;
  /** Raw body; an object is sent as JSON. */
  body?: string | Buffer | object;
  agent?: http.Agent;
  /** Send without Content-Length. */
  chunked?: boolean;
}

function send(port: number, opts: SendOptions = {}): Promise<Reply> {
  return new Promise<Reply>((resolve, reject) => {
    const payload =
      opts.body === undefined
        ? undefined
        : typeof opts.body === 'string' || Buffer.isBuffer(opts.body)
          ? Buffer.from(opts.body)
          : Buffer.from(JSON.stringify(opts.body));
    const headers: Record<string, string> = {
      authorization: `Bearer ${TOKEN}`,
      'content-type': 'application/json',
      ...opts.headers,
    };
    for (const name of Object.keys(headers)) if (headers[name] === '') delete headers[name];
    if (payload && !opts.chunked) headers['content-length'] = String(payload.length);
    const req = http.request(
      { host: '127.0.0.1', port, method: opts.method ?? 'POST', path: opts.path ?? '/mcp', headers, agent: opts.agent },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json: unknown;
          try {
            json = text === '' ? undefined : JSON.parse(text);
          } catch {
            json = undefined;
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json });
        });
        res.on('error', reject);
      },
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe('HttpTransport', () => {
  let transport: HttpTransport | undefined;
  let rejections: string[];
  let seen: McpHttpRequest[];
  let handler: (req: McpHttpRequest) => Promise<McpHttpResponse>;

  async function start(overrides: Partial<HttpTransportOptions> = {}): Promise<number> {
    transport = new HttpTransport({
      port: 0,
      token: () => TOKEN,
      handler: (req) => {
        seen.push(req);
        return handler(req);
      },
      onReject: (reason) => rejections.push(reason),
      ...overrides,
    });
    return transport.start();
  }

  beforeEach(() => {
    rejections = [];
    seen = [];
    handler = async (req) => ({ status: 200, body: { jsonrpc: '2.0', id: 1, result: { echo: req.body } } });
  });

  afterEach(async () => {
    await transport?.stop();
    transport = undefined;
  });

  it('serves an authenticated JSON POST and passes headers and body to the handler', async () => {
    const port = await start();
    assert.ok(port > 0);
    assert.strictEqual(transport!.port, port);

    const reply = await send(port, {
      body: { jsonrpc: '2.0', id: 1, method: 'ping' },
      headers: { 'MCP-Protocol-Version': '2025-06-18', 'content-type': 'application/json; charset=utf-8' },
    });
    assert.strictEqual(reply.status, 200);
    assert.match(String(reply.headers['content-type']), /^application\/json/);
    assert.deepStrictEqual(reply.json, { jsonrpc: '2.0', id: 1, result: { echo: { jsonrpc: '2.0', id: 1, method: 'ping' } } });
    assert.strictEqual(seen.length, 1);
    assert.strictEqual(seen[0].headers['mcp-protocol-version'], '2025-06-18');
    assert.deepStrictEqual(rejections, []);
    // Never any CORS or OAuth advertisement.
    assert.strictEqual(reply.headers['access-control-allow-origin'], undefined);
    assert.strictEqual(reply.headers['www-authenticate'], undefined);
  });

  it('accepts localhost as the Host name and a query string on the path', async () => {
    const port = await start();
    const reply = await send(port, { body: {}, path: '/mcp?x=1', headers: { host: `LOCALHOST:${port}` } });
    assert.strictEqual(reply.status, 200);
  });

  it('listens on the loopback interface only', async () => {
    await start();
    const address = (transport as any).server.address() as net.AddressInfo;
    assert.strictEqual(address.address, '127.0.0.1');
  });

  it('refuses a missing token with 401 and no WWW-Authenticate', async () => {
    const port = await start();
    const reply = await send(port, { body: {}, headers: { authorization: '' } });
    assert.strictEqual(reply.status, 401);
    assert.strictEqual(reply.headers['www-authenticate'], undefined);
    assert.strictEqual(seen.length, 0);
    assert.deepStrictEqual(rejections, ['missing bearer token']);
  });

  it('refuses a wrong token, and never reports the presented value', async () => {
    const port = await start();
    const attempts = ['Bearer wrong-token-value', `Basic ${TOKEN}`, `Bearer ${TOKEN}x`, `Bearer ${TOKEN.slice(0, -1)}`, 'Bearer', TOKEN];
    for (const authorization of attempts) {
      const reply = await send(port, { body: {}, headers: { authorization } });
      assert.strictEqual(reply.status, 401, authorization);
    }
    assert.strictEqual(seen.length, 0);
    assert.strictEqual(rejections.length, attempts.length);
    for (const reason of rejections) {
      assert.strictEqual(reason, 'invalid bearer token');
      assert.ok(!reason.includes('wrong-token-value'));
    }
  });

  it('accepts a case-insensitive Bearer scheme and follows token rotation', async () => {
    let current = TOKEN;
    const port = await start({ token: () => current });
    assert.strictEqual((await send(port, { body: {}, headers: { authorization: `bearer ${TOKEN}` } })).status, 200);
    current = 'rotated';
    assert.strictEqual((await send(port, { body: {} })).status, 401);
    assert.strictEqual((await send(port, { body: {}, headers: { authorization: 'Bearer rotated' } })).status, 200);
  });

  it('refuses everything while the configured token is empty', async () => {
    const port = await start({ token: () => '' });
    assert.strictEqual((await send(port, { body: {}, headers: { authorization: 'Bearer ' } })).status, 401);
    assert.strictEqual((await send(port, { body: {}, headers: { authorization: '' } })).status, 401);
  });

  it('refuses a foreign Host header with 403, before looking at the token', async () => {
    const port = await start();
    for (const host of ['evil.example', `evil.example:${port}`, '127.0.0.1', `127.0.0.1:${port + 1}`, `[::1]:${port}`]) {
      const reply = await send(port, { body: {}, headers: { host, authorization: 'Bearer nope' } });
      assert.strictEqual(reply.status, 403, host);
    }
    assert.strictEqual(seen.length, 0);
    assert.ok(rejections.every((r) => /Host header/.test(r)));
  });

  it('refuses any request carrying an Origin header with 403', async () => {
    const port = await start();
    for (const origin of ['https://evil.example', `http://127.0.0.1:${port}`, 'null']) {
      const reply = await send(port, { body: {}, headers: { origin } });
      assert.strictEqual(reply.status, 403, origin);
      assert.strictEqual(reply.headers['access-control-allow-origin'], undefined);
    }
    assert.strictEqual(seen.length, 0);
    assert.ok(rejections.every((r) => /Origin/.test(r)));
  });

  it('answers a browser preflight without any CORS header', async () => {
    const port = await start();
    const withOrigin = await send(port, {
      method: 'OPTIONS',
      headers: { origin: 'https://evil.example', 'access-control-request-method': 'POST' },
    });
    assert.strictEqual(withOrigin.status, 403);
    const bare = await send(port, { method: 'OPTIONS' });
    assert.strictEqual(bare.status, 405);
    for (const reply of [withOrigin, bare]) {
      assert.ok(!Object.keys(reply.headers).some((h) => h.startsWith('access-control-')));
    }
  });

  it('answers an unknown path with 404', async () => {
    const port = await start();
    for (const path of ['/', '/mcp/', '/mcpx', '/.well-known/oauth-protected-resource', '/other?/mcp']) {
      assert.strictEqual((await send(port, { body: {}, path })).status, 404, path);
    }
    assert.strictEqual(seen.length, 0);
    assert.ok(rejections.every((r) => r === 'unknown path'));
  });

  it('honours a custom path', async () => {
    const port = await start({ path: '/agent' });
    assert.strictEqual((await send(port, { body: {}, path: '/agent' })).status, 200);
    assert.strictEqual((await send(port, { body: {}, path: '/mcp' })).status, 404);
  });

  it('answers GET, DELETE and other methods with 405 and Allow: POST', async () => {
    const port = await start();
    for (const method of ['GET', 'DELETE', 'PUT']) {
      const reply = await send(port, { method });
      assert.strictEqual(reply.status, 405, method);
      assert.strictEqual(reply.headers.allow, 'POST');
    }
    assert.strictEqual(seen.length, 0);
    assert.deepStrictEqual(rejections, ['method GET not allowed', 'method DELETE not allowed', 'method PUT not allowed']);
  });

  it('refuses a non-JSON content type with 415', async () => {
    const port = await start();
    for (const type of ['text/plain', 'application/x-www-form-urlencoded', 'application/jsonx', '']) {
      const reply = await send(port, { body: '{}', headers: { 'content-type': type } });
      assert.strictEqual(reply.status, 415, type);
    }
    assert.strictEqual(seen.length, 0);
  });

  it('refuses an oversized body with 413 (declared length)', async () => {
    const port = await start({ maxBodyBytes: 1024 });
    const reply = await send(port, { body: JSON.stringify({ pad: 'x'.repeat(4096) }) });
    assert.strictEqual(reply.status, 413);
    assert.strictEqual(reply.headers.connection, 'close');
    assert.strictEqual(seen.length, 0);
    assert.deepStrictEqual(rejections, ['request body exceeds 1024 bytes']);
  });

  it('refuses an oversized body with 413 (chunked, no declared length)', async () => {
    const port = await start({ maxBodyBytes: 1024 });
    const reply = await send(port, { body: JSON.stringify({ pad: 'x'.repeat(8192) }), chunked: true });
    assert.strictEqual(reply.status, 413);
    assert.strictEqual(seen.length, 0);
  });

  it('accepts a body exactly at the limit', async () => {
    const body = JSON.stringify({ pad: 'x'.repeat(100) });
    const port = await start({ maxBodyBytes: Buffer.byteLength(body) });
    assert.strictEqual((await send(port, { body })).status, 200);
  });

  it('answers invalid JSON with 400 and a JSON-RPC parse error', async () => {
    const port = await start();
    for (const body of ['{not json', '']) {
      const reply = await send(port, { body, headers: { 'content-length': String(body.length) } });
      assert.strictEqual(reply.status, 400);
      assert.strictEqual(reply.json.jsonrpc, '2.0');
      assert.strictEqual(reply.json.id, null);
      assert.strictEqual(reply.json.error.code, -32700);
    }
    assert.strictEqual(seen.length, 0);
    assert.deepStrictEqual(rejections, ['request body is not valid JSON', 'request body is not valid JSON']);
  });

  it('passes a 202 through without a body', async () => {
    const port = await start();
    handler = async () => ({ status: 202, body: { ignored: true } });
    const reply = await send(port, { body: { jsonrpc: '2.0', method: 'notifications/initialized' } });
    assert.strictEqual(reply.status, 202);
    assert.strictEqual(reply.text, '');
  });

  it('passes the handler status, body and extra headers through', async () => {
    const port = await start();
    handler = async () => ({ status: 400, body: { jsonrpc: '2.0', id: 3, error: { code: -32022, message: 'x' } }, headers: { 'X-Extra': 'yes' } });
    const reply = await send(port, { body: {} });
    assert.strictEqual(reply.status, 400);
    assert.strictEqual(reply.json.error.code, -32022);
    assert.strictEqual(reply.headers['x-extra'], 'yes');
  });

  it('answers a throwing handler with a generic 500', async () => {
    const port = await start();
    handler = async () => {
      throw new Error('secret detail at C:\\path\\file.ts');
    };
    const reply = await send(port, { body: {} });
    assert.strictEqual(reply.status, 500);
    assert.strictEqual(reply.json.error.code, -32603);
    assert.ok(!reply.text.includes('secret detail'));
  });

  it('survives a throwing onReject hook', async () => {
    const port = await start({
      onReject: () => {
        throw new Error('audit down');
      },
    });
    assert.strictEqual((await send(port, { method: 'GET' })).status, 405);
  });

  it('serves several requests on one keep-alive connection', async () => {
    const port = await start();
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    try {
      for (let i = 0; i < 3; i++) assert.strictEqual((await send(port, { body: { i }, agent })).status, 200);
      assert.strictEqual((transport as any).sockets.size, 1);
    } finally {
      agent.destroy();
    }
  });

  it('stop() resolves promptly with an idle keep-alive socket open', async () => {
    const port = await start();
    const agent = new http.Agent({ keepAlive: true });
    try {
      assert.strictEqual((await send(port, { body: {}, agent })).status, 200);
      assert.ok((transport as any).sockets.size >= 1, 'keep-alive socket should still be open');
      const started = Date.now();
      await transport!.stop();
      assert.ok(Date.now() - started < 1000, 'stop() must not wait for the keep-alive timeout');
      assert.strictEqual(transport!.port, undefined);
      await assert.rejects(send(port, { body: {} }));
    } finally {
      agent.destroy();
    }
  });

  it('stop() resolves promptly with a request still in flight', async () => {
    const port = await start();
    let entered: () => void = () => undefined;
    const inHandler = new Promise<void>((resolve) => (entered = resolve));
    handler = () => {
      entered();
      return new Promise<McpHttpResponse>(() => undefined);
    };
    const pending = send(port, { body: {} });
    pending.catch(() => undefined);
    await inHandler;
    const started = Date.now();
    await transport!.stop();
    assert.ok(Date.now() - started < 1000);
    await assert.rejects(pending);
  });

  it('stop() is idempotent and start() can follow it', async () => {
    const port = await start();
    await transport!.stop();
    await transport!.stop();
    const again = await transport!.start();
    assert.ok(again > 0);
    assert.strictEqual((await send(again, { body: {} })).status, 200);
    assert.ok(port > 0);
  });

  it('rejects start() with EADDRINUSE when the port is taken', async () => {
    const port = await start();
    const second = new HttpTransport({ port, token: () => TOKEN, handler });
    await assert.rejects(second.start(), (err: NodeJS.ErrnoException) => {
      assert.strictEqual(err.code, 'EADDRINUSE');
      return true;
    });
    assert.strictEqual(second.port, undefined);
    await second.stop();
    // The first listener is unaffected.
    assert.strictEqual((await send(port, { body: {} })).status, 200);
  });

  /** Open a raw TCP connection and report when (and whether) the server closes it. */
  function rawConnect(port: number): Promise<{ socket: net.Socket; closed: Promise<void>; isClosed: () => boolean }> {
    return new Promise((resolve, reject) => {
      const socket = net.connect(port, '127.0.0.1');
      let done = false;
      const closed = new Promise<void>((r) =>
        socket.once('close', () => {
          done = true;
          r();
        }),
      );
      socket.on('error', () => undefined);
      socket.once('error', reject);
      socket.once('connect', () => resolve({ socket, closed, isClosed: () => done }));
    });
  }

  function within(promise: Promise<void>, ms: number, what: string): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`${what} did not happen within ${ms} ms`)), ms);
      promise.then(() => {
        clearTimeout(timer);
        resolve();
      }, reject);
    });
  }

  function sleep(ms: number): Promise<void> {
    return new Promise((r) => setTimeout(r, ms));
  }

  it('applies the default connection cap and deadlines', async () => {
    await start();
    const server = (transport as any).server as http.Server;
    assert.strictEqual(server.maxConnections, 32);
    assert.strictEqual(server.timeout, 30_000);
    assert.strictEqual((transport as any).firstByteTimeoutMs, 10_000);
  });

  it('reaps a connection that never sends a byte', async () => {
    // The idle timeout is far away, so only the first-byte deadline can do this.
    const port = await start({ firstByteTimeoutMs: 80, idleTimeoutMs: 60_000 });
    const conn = await rawConnect(port);
    try {
      await within(conn.closed, 2000, 'closing the silent connection');
      await sleep(20);
      assert.strictEqual((transport as any).sockets.size, 0);
      assert.strictEqual(seen.length, 0);
    } finally {
      conn.socket.destroy();
    }
  });

  it('the first-byte deadline leaves a connection that has spoken alone', async () => {
    const port = await start({ firstByteTimeoutMs: 80, idleTimeoutMs: 60_000 });
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    try {
      // A slow handler keeps the connection busy well past the deadline.
      handler = () => new Promise((resolve) => setTimeout(() => resolve({ status: 200, body: { ok: true } }), 300));
      const reply = await send(port, { body: {}, agent });
      assert.strictEqual(reply.status, 200);
    } finally {
      agent.destroy();
    }
  });

  it('reaps a connection that stalls part-way through its request headers', async () => {
    const port = await start({ firstByteTimeoutMs: 60_000, idleTimeoutMs: 80 });
    const conn = await rawConnect(port);
    try {
      conn.socket.write('POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n');
      await within(conn.closed, 2000, 'closing the stalled connection');
      assert.strictEqual(seen.length, 0);
    } finally {
      conn.socket.destroy();
    }
  });

  it('keeps a slow authenticated tool call alive past the idle deadline', async function () {
    this.timeout(5000);
    const port = await start({ firstByteTimeoutMs: 50, idleTimeoutMs: 100 });
    handler = () => new Promise((resolve) => setTimeout(() => resolve({ status: 200, body: { ok: true } }), 600));
    const reply = await send(port, { body: {} });
    assert.strictEqual(reply.status, 200);
    assert.deepStrictEqual(reply.json, { ok: true });
  });

  it('puts a kept-alive connection back under the idle deadline after a slow call', async function () {
    this.timeout(5000);
    const port = await start({ idleTimeoutMs: 100 });
    handler = () => new Promise((resolve) => setTimeout(() => resolve({ status: 200, body: { ok: true } }), 300));
    const conn = await rawConnect(port);
    try {
      const body = '{}';
      conn.socket.write(
        `POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TOKEN}\r\n` +
          `Content-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n${body}`,
      );
      let received = '';
      const answered = new Promise<void>((resolve) =>
        conn.socket.on('data', (chunk: Buffer) => {
          received += chunk.toString('utf8');
          if (received.includes('{"ok":true}')) resolve();
        }),
      );
      await sleep(150);
      const [serverSide] = [...((transport as any).sockets as Set<net.Socket>)];
      // While the call runs there is no inactivity timeout at all...
      assert.strictEqual(serverSide.timeout, 0);
      await within(answered, 3000, 'the response');
      assert.match(received, /^HTTP\/1\.1 200 /);
      await sleep(20);
      // ...and once it is answered the exemption is gone: the connection is
      // on a finite clock again (the idle or the keep-alive timeout).
      assert.ok(!conn.isClosed());
      assert.ok((serverSide.timeout ?? 0) > 0, `socket timeout was ${serverSide.timeout}`);
    } finally {
      conn.socket.destroy();
    }
  });

  it('a request whose body never arrives does not get the idle deadline lifted', async () => {
    const port = await start({ idleTimeoutMs: 100 });
    const conn = await rawConnect(port);
    try {
      // Right token, but the body never arrives: no tool call is running, so
      // this is just another silent connection.
      conn.socket.write(
        `POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TOKEN}\r\n` +
          'Content-Type: application/json\r\nContent-Length: 10\r\n\r\n',
      );
      await within(conn.closed, 2000, 'closing the connection');
      assert.strictEqual(seen.length, 0);
    } finally {
      conn.socket.destroy();
    }
  });

  it('drops connections beyond the cap and serves again once one is released', async () => {
    const port = await start({ maxConnections: 2, firstByteTimeoutMs: 60_000, idleTimeoutMs: 60_000 });
    const a = await rawConnect(port);
    const b = await rawConnect(port);
    try {
      await sleep(30);
      assert.strictEqual((transport as any).sockets.size, 2);
      // The third is accepted by the OS and closed at once by the listener,
      // without ever being tracked or served.
      const c = await rawConnect(port);
      try {
        await within(c.closed, 2000, 'dropping the connection over the cap');
      } finally {
        c.socket.destroy();
      }
      assert.strictEqual((transport as any).sockets.size, 2);
      assert.ok(!a.isClosed() && !b.isClosed(), 'connections within the cap stay open');

      a.socket.destroy();
      await a.closed;
      await sleep(30);
      assert.strictEqual((await send(port, { body: {} })).status, 200);
    } finally {
      a.socket.destroy();
      b.socket.destroy();
    }
  });

  it('does not time out a slow handler', async function () {
    this.timeout(5000);
    const port = await start();
    handler = () => new Promise((resolve) => setTimeout(() => resolve({ status: 200, body: { ok: true } }), 1200));
    const reply = await send(port, { body: {} });
    assert.strictEqual(reply.status, 200);
    assert.deepStrictEqual(reply.json, { ok: true });
  });
});
