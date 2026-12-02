import * as assert from 'assert';
import {
  McpHttpResponse,
  McpServer,
  SUPPORTED_PROTOCOL_VERSIONS,
  ToolCallContext,
  ToolCallEvent,
  ToolDefinition,
  ToolError,
  validateArguments,
} from '../../src/agent/mcpServer';

const MODERN = '2026-07-28';
const META_VERSION = 'io.modelcontextprotocol/protocolVersion';
const META_CLIENT = 'io.modelcontextprotocol/clientInfo';
const META_SERVER = 'io.modelcontextprotocol/serverInfo';

interface Harness {
  server: McpServer;
  events: ToolCallEvent[];
  contexts: ToolCallContext[];
}

function makeTools(contexts: ToolCallContext[]): ToolDefinition[] {
  return [
    {
      name: 'echo',
      title: 'Echo',
      description: 'Returns its input.',
      inputSchema: {
        type: 'object',
        properties: {
          text: { type: 'string', minLength: 1, maxLength: 10, description: 'What to echo' },
          count: { type: 'integer', minimum: 1, maximum: 3 },
          ratio: { type: 'number' },
          loud: { type: 'boolean' },
          mode: { type: 'string', enum: ['plain', 'fancy'] },
          tags: { type: 'array', items: { type: 'string' }, maxItems: 2 },
          opts: { type: 'object', properties: { depth: { type: 'integer' } }, required: ['depth'], additionalProperties: false },
        },
        required: ['text'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true },
      handler: (args, ctx) => {
        contexts.push(ctx);
        return { text: `echo:${String(args.text)}` };
      },
    },
    {
      name: 'refuse',
      description: 'Always fails in an expected way.',
      inputSchema: { type: 'object', properties: {} },
      handler: () => {
        throw new ToolError('Not connected. Ask the administrator to connect.');
      },
    },
    {
      name: 'crash',
      description: 'Always fails in an unexpected way.',
      inputSchema: { type: 'object', properties: {} },
      handler: async () => {
        throw new Error('boom');
      },
    },
    {
      name: 'soft-fail',
      description: 'Returns an error result without throwing.',
      inputSchema: { type: 'object', properties: {} },
      handler: () => ({ text: 'nope', isError: true }),
    },
  ];
}

function harness(overrides: { instructions?: string; title?: string } = { instructions: 'Use wisely.', title: 'Test Server' }): Harness {
  const events: ToolCallEvent[] = [];
  const contexts: ToolCallContext[] = [];
  const server = new McpServer({
    name: 'test-server',
    version: '1.2.3',
    ...overrides,
    tools: () => makeTools(contexts),
    onToolCall: (e) => events.push(e),
  });
  return { server, events, contexts };
}

function rpc(method: string, params?: Record<string, unknown>, id: string | number = 1): Record<string, unknown> {
  const msg: Record<string, unknown> = { jsonrpc: '2.0', id, method };
  if (params !== undefined) msg.params = params;
  return msg;
}

/** A legacy-era request: at most the negotiated version header. */
function legacy(server: McpServer, body: unknown, version?: string): Promise<McpHttpResponse> {
  return server.handle({ headers: version ? { 'mcp-protocol-version': version } : {}, body });
}

/** A well-formed 2026-07-28 request: version in _meta, mirrored headers. */
function modern(
  server: McpServer,
  method: string,
  params: Record<string, unknown> = {},
  headerOverrides: Record<string, string | undefined> = {},
): Promise<McpHttpResponse> {
  const headers: Record<string, string | undefined> = { 'mcp-protocol-version': MODERN, 'mcp-method': method };
  if (typeof params.name === 'string') headers['mcp-name'] = params.name;
  const meta = { [META_VERSION]: MODERN, [META_CLIENT]: { name: 'modern-client', version: '9' }, ...(params._meta as object | undefined) };
  return server.handle({ headers: { ...headers, ...headerOverrides }, body: rpc(method, { ...params, _meta: meta }) });
}

function resultOf(res: McpHttpResponse): any {
  const body = res.body as any;
  assert.ok(body && body.result !== undefined, `expected a result, got ${JSON.stringify(res)}`);
  return body.result;
}

function errorOf(res: McpHttpResponse): any {
  const body = res.body as any;
  assert.ok(body && body.error !== undefined, `expected an error, got ${JSON.stringify(res)}`);
  return body.error;
}

async function callText(h: Harness, name: string, args?: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const res = await legacy(h.server, rpc('tools/call', args === undefined ? { name } : { name, arguments: args }));
  assert.strictEqual(res.status, 200);
  const result = resultOf(res);
  assert.strictEqual(result.content.length, 1);
  assert.strictEqual(result.content[0].type, 'text');
  return { text: result.content[0].text, isError: result.isError === true };
}

describe('McpServer', () => {
  describe('legacy era: lifecycle', () => {
    it('echoes a supported protocol version on initialize', async () => {
      const h = harness();
      for (const version of ['2025-03-26', '2025-06-18', '2025-11-25']) {
        const res = await legacy(
          h.server,
          rpc('initialize', { protocolVersion: version, capabilities: {}, clientInfo: { name: 'c', version: '1' } }, 'init-1'),
        );
        assert.strictEqual(res.status, 200);
        assert.deepStrictEqual(res.body, {
          jsonrpc: '2.0',
          id: 'init-1',
          result: {
            protocolVersion: version,
            capabilities: { tools: {} },
            serverInfo: { name: 'test-server', title: 'Test Server', version: '1.2.3' },
            instructions: 'Use wisely.',
          },
        });
        // Stateless: no session is ever issued.
        assert.strictEqual(res.headers, undefined);
      }
    });

    it('answers an unsupported version with the newest handshake-based one', async () => {
      const h = harness();
      for (const requested of ['2024-11-05', '1999-01-01', MODERN, undefined]) {
        const res = await legacy(h.server, rpc('initialize', { protocolVersion: requested, capabilities: {} }));
        assert.strictEqual(resultOf(res).protocolVersion, '2025-11-25');
      }
    });

    it('omits optional serverInfo.title and instructions when not configured', async () => {
      const h = harness({});
      const result = resultOf(await legacy(h.server, rpc('initialize', { protocolVersion: '2025-06-18' })));
      assert.deepStrictEqual(result.serverInfo, { name: 'test-server', version: '1.2.3' });
      assert.ok(!('instructions' in result));
    });

    it('accepts notifications with 202 and no body', async () => {
      const h = harness();
      for (const method of ['notifications/initialized', 'notifications/cancelled', 'notifications/roots/list_changed']) {
        const res = await legacy(h.server, { jsonrpc: '2.0', method }, '2025-06-18');
        assert.deepStrictEqual(res, { status: 202 });
      }
    });

    it('accepts a client JSON-RPC response with 202', async () => {
      const h = harness();
      assert.deepStrictEqual(await legacy(h.server, { jsonrpc: '2.0', id: 7, result: {} }), { status: 202 });
    });

    it('answers ping with an empty result', async () => {
      const h = harness();
      const res = await legacy(h.server, rpc('ping', undefined, 42), '2025-11-25');
      assert.deepStrictEqual(res, { status: 200, body: { jsonrpc: '2.0', id: 42, result: {} } });
    });

    it('serves requests without any version header (2025-03-26 clients)', async () => {
      const h = harness();
      assert.strictEqual(resultOf(await legacy(h.server, rpc('tools/list'))).tools.length, 4);
    });

    it('rejects an unsupported MCP-Protocol-Version header with 400', async () => {
      const h = harness();
      const res = await legacy(h.server, rpc('tools/list'), '2019-01-01');
      assert.strictEqual(res.status, 400);
      assert.strictEqual(errorOf(res).code, -32022);
      const note = await legacy(h.server, { jsonrpc: '2.0', method: 'notifications/initialized' }, '2019-01-01');
      assert.strictEqual(note.status, 400);
    });
  });

  describe('tools/list', () => {
    it('lists the tools in the order given, with only the public fields', async () => {
      const h = harness();
      const result = resultOf(await legacy(h.server, rpc('tools/list', {}), '2025-06-18'));
      assert.deepStrictEqual(Object.keys(result), ['tools']);
      assert.deepStrictEqual(result.tools.map((t: any) => t.name), ['echo', 'refuse', 'crash', 'soft-fail']);
      const echo = result.tools[0];
      assert.deepStrictEqual(Object.keys(echo), ['name', 'title', 'description', 'inputSchema', 'annotations']);
      assert.strictEqual(echo.title, 'Echo');
      assert.strictEqual(echo.inputSchema.type, 'object');
      assert.deepStrictEqual(echo.inputSchema.required, ['text']);
      assert.deepStrictEqual(echo.annotations, { readOnlyHint: true });
      assert.deepStrictEqual(Object.keys(result.tools[1]), ['name', 'description', 'inputSchema']);
      // The handler must never be serialised.
      assert.ok(!JSON.stringify(result).includes('handler'));
    });
  });

  describe('tools/call', () => {
    it('returns the handler text as a text content block', async () => {
      const h = harness();
      const res = await legacy(h.server, rpc('tools/call', { name: 'echo', arguments: { text: 'hi' } }, 5));
      assert.deepStrictEqual(res, {
        status: 200,
        body: { jsonrpc: '2.0', id: 5, result: { content: [{ type: 'text', text: 'echo:hi' }] } },
      });
    });

    it('passes through an isError result returned by the handler', async () => {
      const h = harness();
      assert.deepStrictEqual(await callText(h, 'soft-fail'), { text: 'nope', isError: true });
    });

    it('turns a ToolError into an isError result with its message', async () => {
      const h = harness();
      assert.deepStrictEqual(await callText(h, 'refuse'), {
        text: 'Not connected. Ask the administrator to connect.',
        isError: true,
      });
    });

    it('turns any other exception into "Internal error" without a stack', async () => {
      const h = harness();
      const out = await callText(h, 'crash', {});
      assert.deepStrictEqual(out, { text: 'Internal error: boom', isError: true });
      assert.ok(!out.text.includes(' at '));
    });

    it('rejects an unknown tool with JSON-RPC -32602', async () => {
      const h = harness();
      const res = await legacy(h.server, rpc('tools/call', { name: 'nope', arguments: {} }));
      assert.strictEqual(res.status, 200);
      assert.deepStrictEqual(errorOf(res), { code: -32602, message: 'Unknown tool: nope' });
    });

    it('rejects a malformed call with -32602', async () => {
      const h = harness();
      assert.strictEqual(errorOf(await legacy(h.server, rpc('tools/call', { arguments: {} }))).code, -32602);
      assert.strictEqual(errorOf(await legacy(h.server, rpc('tools/call', { name: 'echo', arguments: [1] }))).code, -32602);
      assert.strictEqual(errorOf(await legacy(h.server, rpc('tools/call', { name: 'echo', arguments: 'x' }))).code, -32602);
    });

    it('treats missing arguments as an empty object', async () => {
      const h = harness();
      const out = await callText(h, 'echo');
      assert.strictEqual(out.isError, true);
      assert.match(out.text, /missing required argument "text"/);
    });

    describe('argument validation', () => {
      const cases: Array<[string, Record<string, unknown>, RegExp]> = [
        ['required', {}, /missing required argument "text"/],
        ['type string', { text: 5 }, /argument "text" must be a string \(got integer\)/],
        ['type integer', { text: 'a', count: 1.5 }, /argument "count" must be an integer \(got number\)/],
        ['type integer from string', { text: 'a', count: '2' }, /argument "count" must be an integer \(got string\)/],
        ['type number', { text: 'a', ratio: 'x' }, /argument "ratio" must be a number/],
        ['type boolean', { text: 'a', loud: 'yes' }, /argument "loud" must be a boolean/],
        ['type array', { text: 'a', tags: 'x' }, /argument "tags" must be an array/],
        ['type object', { text: 'a', opts: [] }, /argument "opts" must be an object \(got array\)/],
        ['null is not a string', { text: null }, /argument "text" must be a string \(got null\)/],
        ['enum', { text: 'a', mode: 'weird' }, /argument "mode" must be one of "plain", "fancy"/],
        ['minimum', { text: 'a', count: 0 }, /argument "count" must be >= 1/],
        ['maximum', { text: 'a', count: 4 }, /argument "count" must be <= 3/],
        ['minLength', { text: '' }, /argument "text" must be at least 1 character/],
        ['maxLength', { text: 'abcdefghijk' }, /argument "text" must be at most 10 character/],
        ['maxItems', { text: 'a', tags: ['a', 'b', 'c'] }, /argument "tags" must have at most 2 item/],
        ['items', { text: 'a', tags: ['a', 7] }, /argument "tags\[1\]" must be a string/],
        ['additionalProperties', { text: 'a', extra: 1 }, /unknown argument "extra" \(allowed: text, count/],
        ['nested required', { text: 'a', opts: {} }, /missing required argument "opts.depth"/],
        ['nested additionalProperties', { text: 'a', opts: { depth: 1, x: 1 } }, /unknown argument "opts.x"/],
        ['prototype key', { text: 'a', constructor: 1 }, /unknown argument "constructor"/],
      ];
      for (const [label, args, pattern] of cases) {
        it(`reports ${label} as an isError result naming the argument`, async () => {
          const h = harness();
          const out = await callText(h, 'echo', args);
          assert.strictEqual(out.isError, true);
          assert.match(out.text, /^Invalid arguments for tool "echo": /);
          assert.match(out.text, pattern);
          assert.strictEqual(h.contexts.length, 0, 'handler must not run');
        });
      }

      it('accepts a fully populated valid call', async () => {
        const h = harness();
        const out = await callText(h, 'echo', {
          text: 'ok',
          count: 3,
          ratio: 0.5,
          loud: false,
          mode: 'fancy',
          tags: ['a', 'b'],
          opts: { depth: 2 },
        });
        assert.deepStrictEqual(out, { text: 'echo:ok', isError: false });
      });

      it('ignores unknown keywords and tolerates extra properties unless forbidden', () => {
        const schema = { type: 'object', properties: { a: { type: 'string', pattern: '^x$', format: 'email' } } };
        assert.strictEqual(validateArguments({ a: 'not-matching', b: 1 }, schema), undefined);
      });
    });

    describe('onToolCall', () => {
      it('reports a successful call', async () => {
        const h = harness();
        await callText(h, 'echo', { text: 'hello' });
        assert.strictEqual(h.events.length, 1);
        const e = h.events[0];
        assert.strictEqual(e.tool, 'echo');
        assert.deepStrictEqual(e.args, { text: 'hello' });
        assert.strictEqual(e.isError, false);
        assert.strictEqual(e.resultChars, 'echo:hello'.length);
        assert.ok(e.durationMs >= 0);
        assert.strictEqual(e.error, undefined);
      });

      it('reports failures of every kind, with the reason', async () => {
        const h = harness();
        await callText(h, 'refuse');
        await callText(h, 'crash');
        await callText(h, 'echo', { text: 1 });
        await callText(h, 'soft-fail');
        await legacy(h.server, rpc('tools/call', { name: 'ghost', arguments: { a: 1 } }));
        assert.deepStrictEqual(
          h.events.map((e) => [e.tool, e.isError]),
          [
            ['refuse', true],
            ['crash', true],
            ['echo', true],
            ['soft-fail', true],
            ['ghost', true],
          ],
        );
        assert.strictEqual(h.events[0].error, 'Not connected. Ask the administrator to connect.');
        assert.strictEqual(h.events[1].error, 'Internal error: boom');
        assert.match(h.events[2].error ?? '', /argument "text"/);
        assert.deepStrictEqual(h.events[2].args, { text: 1 });
        assert.strictEqual(h.events[4].error, 'Unknown tool: ghost');
      });

      it('survives a throwing audit sink', async () => {
        const server = new McpServer({
          name: 's',
          version: '1',
          tools: () => makeTools([]),
          onToolCall: () => {
            throw new Error('sink down');
          },
        });
        const res = await legacy(server, rpc('tools/call', { name: 'echo', arguments: { text: 'x' } }));
        assert.strictEqual(resultOf(res).content[0].text, 'echo:x');
      });

      it('labels legacy calls with the client named in the last initialize', async () => {
        const h = harness();
        await callText(h, 'echo', { text: 'a' });
        await legacy(h.server, rpc('initialize', { protocolVersion: '2025-06-18', clientInfo: { name: 'claude-code', version: '2.1.0' } }));
        await callText(h, 'echo', { text: 'b' });
        assert.deepStrictEqual(h.events.map((e) => e.clientName), [undefined, 'claude-code']);
        assert.deepStrictEqual(h.contexts.map((c) => c.clientName), [undefined, 'claude-code']);
      });
    });
  });

  describe('JSON-RPC envelope', () => {
    it('answers an unknown method with -32601', async () => {
      const h = harness();
      const res = await legacy(h.server, rpc('resources/list', {}, 9));
      assert.strictEqual(res.status, 200);
      assert.deepStrictEqual(res.body, { jsonrpc: '2.0', id: 9, error: { code: -32601, message: 'Method not found: resources/list' } });
    });

    it('rejects batches with -32600', async () => {
      const h = harness();
      const res = await legacy(h.server, [rpc('ping'), rpc('tools/list', {}, 2)]);
      assert.strictEqual(res.status, 400);
      assert.strictEqual(errorOf(res).code, -32600);
      assert.strictEqual((res.body as any).id, null);
      assert.strictEqual((await legacy(h.server, [])).status, 400);
    });

    it('rejects malformed messages with -32600', async () => {
      const h = harness();
      const bad: unknown[] = [
        null,
        'ping',
        7,
        {},
        { id: 1, method: 'ping' },
        { jsonrpc: '1.0', id: 1, method: 'ping' },
        { jsonrpc: '2.0', id: 1 },
        { jsonrpc: '2.0', id: 1, method: 5 },
        { jsonrpc: '2.0', id: { a: 1 }, method: 'ping' },
        { jsonrpc: '2.0', id: null, method: 'ping' },
        { jsonrpc: '2.0', id: 1, method: 'tools/call', params: ['echo'] },
        { jsonrpc: '2.0', id: 1, method: 'tools/call', params: 'echo' },
      ];
      for (const body of bad) {
        const res = await legacy(h.server, body);
        assert.strictEqual(res.status, 400, JSON.stringify(body));
        assert.strictEqual(errorOf(res).code, -32600, JSON.stringify(body));
      }
    });
  });

  describe('modern era (2026-07-28)', () => {
    it('lists the modern revision first among the supported versions', () => {
      assert.deepStrictEqual([...SUPPORTED_PROTOCOL_VERSIONS], [MODERN, '2025-11-25', '2025-06-18', '2025-03-26']);
    });

    it('answers server/discover', async () => {
      const h = harness();
      const res = await modern(h.server, 'server/discover');
      assert.strictEqual(res.status, 200);
      assert.deepStrictEqual(resultOf(res), {
        resultType: 'complete',
        supportedVersions: [...SUPPORTED_PROTOCOL_VERSIONS],
        capabilities: { tools: {} },
        instructions: 'Use wisely.',
        ttlMs: 0,
        cacheScope: 'private',
        _meta: { [META_SERVER]: { name: 'test-server', title: 'Test Server', version: '1.2.3' } },
      });
    });

    it('serves tools/list without a handshake, with resultType and caching hints', async () => {
      const h = harness();
      const result = resultOf(await modern(h.server, 'tools/list'));
      assert.strictEqual(result.resultType, 'complete');
      assert.strictEqual(result.ttlMs, 0);
      assert.strictEqual(result.cacheScope, 'private');
      assert.deepStrictEqual(result.tools.map((t: any) => t.name), ['echo', 'refuse', 'crash', 'soft-fail']);
      assert.strictEqual(result._meta[META_SERVER].name, 'test-server');
    });

    it('serves tools/call and takes the client name from the request', async () => {
      const h = harness();
      const res = await modern(h.server, 'tools/call', { name: 'echo', arguments: { text: 'hi' } });
      const result = resultOf(res);
      assert.strictEqual(result.resultType, 'complete');
      assert.deepStrictEqual(result.content, [{ type: 'text', text: 'echo:hi' }]);
      assert.ok(!('ttlMs' in result));
      assert.strictEqual(h.events[0].clientName, 'modern-client');
      assert.strictEqual(h.contexts[0].clientName, 'modern-client');
    });

    it('marks tool execution errors with resultType too', async () => {
      const h = harness();
      const result = resultOf(await modern(h.server, 'tools/call', { name: 'refuse' }));
      assert.strictEqual(result.resultType, 'complete');
      assert.strictEqual(result.isError, true);
    });

    it('accepts a base64-encoded Mcp-Name header', async () => {
      const h = harness();
      const encoded = `=?base64?${Buffer.from('echo', 'utf8').toString('base64')}?=`;
      const res = await modern(h.server, 'tools/call', { name: 'echo', arguments: { text: 'x' } }, { 'mcp-name': encoded });
      assert.strictEqual(resultOf(res).content[0].text, 'echo:x');
    });

    it('rejects a version header that disagrees with the body (-32020)', async () => {
      const h = harness();
      const res = await modern(h.server, 'tools/list', {}, { 'mcp-protocol-version': '2025-11-25' });
      assert.strictEqual(res.status, 400);
      assert.strictEqual(errorOf(res).code, -32020);
      assert.match(errorOf(res).message, /MCP-Protocol-Version/);
    });

    it('rejects missing or mismatching mirrored headers (-32020)', async () => {
      const h = harness();
      const call = { name: 'echo', arguments: { text: 'x' } };
      const attempts: Array<[string, Record<string, unknown>, Record<string, string | undefined>, RegExp]> = [
        ['tools/list', {}, { 'mcp-protocol-version': undefined }, /MCP-Protocol-Version header is missing/],
        ['tools/list', {}, { 'mcp-method': undefined }, /Mcp-Method header is missing/],
        ['tools/list', {}, { 'mcp-method': 'tools/call' }, /Mcp-Method header value 'tools\/call' does not match body value 'tools\/list'/],
        ['tools/call', call, { 'mcp-name': undefined }, /Mcp-Name header is missing/],
        ['tools/call', call, { 'mcp-name': 'crash' }, /Mcp-Name header value 'crash' does not match body value 'echo'/],
      ];
      for (const [method, params, headers, pattern] of attempts) {
        const res = await modern(h.server, method, params, headers);
        assert.strictEqual(res.status, 400, String(pattern));
        assert.strictEqual(errorOf(res).code, -32020, String(pattern));
        assert.match(errorOf(res).message, pattern);
      }
      assert.strictEqual(h.events.length, 0, 'no tool may run on a rejected request');
    });

    it('rejects a modern header without the body metadata (-32020)', async () => {
      const h = harness();
      const res = await h.server.handle({
        headers: { 'mcp-protocol-version': MODERN, 'mcp-method': 'tools/list' },
        body: rpc('tools/list'),
      });
      assert.strictEqual(res.status, 400);
      assert.strictEqual(errorOf(res).code, -32020);
    });

    it('rejects an unsupported version with -32022 and the supported list', async () => {
      const h = harness();
      const res = await h.server.handle({
        headers: { 'mcp-protocol-version': '2030-01-01', 'mcp-method': 'tools/list' },
        body: rpc('tools/list', { _meta: { [META_VERSION]: '2030-01-01' } }, 'r1'),
      });
      assert.strictEqual(res.status, 400);
      assert.deepStrictEqual(res.body, {
        jsonrpc: '2.0',
        id: 'r1',
        error: {
          code: -32022,
          message: 'Unsupported protocol version',
          data: { supported: [...SUPPORTED_PROTOCOL_VERSIONS], requested: '2030-01-01' },
        },
      });
    });

    it('answers removed and unknown methods with 404 and -32601', async () => {
      const h = harness();
      for (const method of ['ping', 'resources/list']) {
        const res = await modern(h.server, method);
        assert.strictEqual(res.status, 404);
        assert.strictEqual(errorOf(res).code, -32601);
      }
    });

    it('still serves initialize as a legacy handshake whatever the request looks like', async () => {
      const h = harness();
      const res = await h.server.handle({
        headers: { 'mcp-protocol-version': MODERN },
        body: rpc('initialize', { protocolVersion: MODERN, capabilities: {} }),
      });
      const result = resultOf(res);
      assert.strictEqual(result.protocolVersion, '2025-11-25');
      assert.ok(!('resultType' in result));
    });

    it('serves a legacy version named in _meta with legacy semantics', async () => {
      const h = harness();
      const res = await h.server.handle({
        headers: { 'mcp-protocol-version': '2025-11-25' },
        body: rpc('tools/list', { _meta: { [META_VERSION]: '2025-11-25' } }),
      });
      assert.deepStrictEqual(Object.keys(resultOf(res)), ['tools']);
    });
  });
});
