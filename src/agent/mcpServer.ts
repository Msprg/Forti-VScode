/**
 * A small, tools-only Model Context Protocol server core.
 *
 * It is a pure function from one HTTP-shaped request to one HTTP-shaped
 * response (`McpServer.handle`), so everything protocol-related can be tested
 * without a socket; `httpTransport.ts` supplies the listener, authentication
 * and body handling. Hand-rolled on purpose: the extension ships with zero
 * extra dependencies and needs only a sliver of the protocol (no resources,
 * prompts, sampling, streaming or sessions).
 *
 * Two protocol eras are served on the same endpoint, as the specification
 * allows for a "dual-era" server:
 *
 *  - Legacy (2025-03-26, 2025-06-18, 2025-11-25): the client opens with an
 *    `initialize` handshake, then sends `notifications/initialized`,
 *    `tools/list`, `tools/call`, `ping`.
 *  - Modern (2026-07-28): no handshake. Every request names its protocol
 *    version in `params._meta` and mirrors it, the method and the tool name
 *    into HTTP headers; results carry `resultType`, and `server/discover`
 *    replaces `initialize` as the way to learn about the server.
 *
 * The server is stateless in both eras: it never issues an `Mcp-Session-Id`
 * and answers every request on its own, always as a single JSON object (never
 * an SSE stream). The one thing remembered between requests is the name of the
 * client that last sent `initialize`, which is only used to label audit events.
 *
 * This module must not import `vscode`.
 */

export interface ToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface ToolResult {
  text: string;
  isError?: boolean;
}

export interface ToolCallContext {
  clientName?: string;
}

export interface JsonSchemaObject {
  type: 'object';
  properties: Record<string, unknown>;
  required?: string[];
  additionalProperties?: boolean;
}

export interface ToolDefinition {
  name: string;
  title?: string;
  description: string;
  inputSchema: JsonSchemaObject;
  annotations?: ToolAnnotations;
  handler(args: Record<string, unknown>, ctx: ToolCallContext): Promise<ToolResult> | ToolResult;
}

/** Throw from a tool handler for an expected, user-facing failure; becomes an isError result with this message. */
export class ToolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ToolError';
  }
}

export interface ToolCallEvent {
  tool: string;
  args: Record<string, unknown>;
  isError: boolean;
  resultChars: number;
  durationMs: number;
  clientName?: string;
  error?: string;
}

export interface McpServerOptions {
  name: string;
  title?: string;
  version: string;
  instructions?: string;
  /** Called for every tools/list and tools/call, so the tool set can follow settings changes. */
  tools: () => ToolDefinition[];
  /** Audit hook, called once per tools/call. Arguments are passed as received: the sink redacts. */
  onToolCall?: (e: ToolCallEvent) => void;
}

export interface McpHttpRequest {
  /** Header names lower-cased. */
  headers: Record<string, string | undefined>;
  /** The parsed JSON body. */
  body: unknown;
}

export interface McpHttpResponse {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
}

/** Revisions that use per-request metadata instead of a handshake, newest first. */
const MODERN_VERSIONS: readonly string[] = ['2026-07-28'];
/** Revisions that open with `initialize`, newest first. */
const LEGACY_VERSIONS: readonly string[] = ['2025-11-25', '2025-06-18', '2025-03-26'];

/** Every protocol revision this server speaks, newest first. */
export const SUPPORTED_PROTOCOL_VERSIONS: readonly string[] = [...MODERN_VERSIONS, ...LEGACY_VERSIONS];

const META_PROTOCOL_VERSION = 'io.modelcontextprotocol/protocolVersion';
const META_CLIENT_INFO = 'io.modelcontextprotocol/clientInfo';
const META_SERVER_INFO = 'io.modelcontextprotocol/serverInfo';

const ERR_INVALID_REQUEST = -32600;
const ERR_METHOD_NOT_FOUND = -32601;
const ERR_INVALID_PARAMS = -32602;
/** HTTP headers and request body disagree, or a required header is missing (2026-07-28). */
const ERR_HEADER_MISMATCH = -32020;
/** The requested protocol revision is not one of ours (2026-07-28). */
const ERR_UNSUPPORTED_VERSION = -32022;

type JsonRpcId = string | number | null;

interface CallToolResult {
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
}

/** An outcome of method dispatch: either a JSON-RPC result or a JSON-RPC error with its HTTP status. */
type Outcome =
  | { result: Record<string, unknown> }
  | { status: number; code: number; message: string; data?: unknown };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasOwn(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return typeof err === 'string' ? err : 'unknown error';
}

/**
 * Decode an `Mcp-Name` header value. Names that are not header-safe travel as
 * `=?base64?<utf-8 as base64>?=`; the spec requires decoding before comparing
 * with the body.
 */
function decodeHeaderValue(value: string): string {
  const m = /^=\?base64\?([A-Za-z0-9+/]*={0,2})\?=$/.exec(value);
  return m ? Buffer.from(m[1], 'base64').toString('utf8') : value;
}

// ---------------------------------------------------------------------------
// Argument validation
// ---------------------------------------------------------------------------

function typeName(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'number' && Number.isInteger(value)) return 'integer';
  return typeof value;
}

function matchesType(value: unknown, type: string): boolean {
  switch (type) {
    case 'string':
      return typeof value === 'string';
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value);
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'boolean':
      return typeof value === 'boolean';
    case 'array':
      return Array.isArray(value);
    case 'object':
      return isRecord(value);
    case 'null':
      return value === null;
    default:
      // A type this validator does not know cannot be judged; do not reject on it.
      return true;
  }
}

function article(type: string): string {
  return /^[aeiou]/.test(type) ? `an ${type}` : `a ${type}`;
}

/**
 * Validate `value` against the subset of JSON Schema the tools use. Returns a
 * sentence naming the offending argument, or undefined when valid.
 *
 * Supported: type (string/integer/number/boolean/array/object/null, or a list
 * of them), properties, required, additionalProperties:false, enum,
 * minimum/maximum, minLength/maxLength, minItems/maxItems, items. Anything
 * else is ignored, so a schema may carry `description`, `default` and the like.
 *
 * Why validate here rather than in each tool: handlers can then trust the
 * shape of their arguments, and the model gets one consistent, specific
 * message to correct itself with.
 */
export function validateArguments(value: unknown, schema: unknown, path = ''): string | undefined {
  if (!isRecord(schema)) return undefined;
  const where = path === '' ? 'arguments' : `argument "${path}"`;

  const type = schema.type;
  const types = typeof type === 'string' ? [type] : Array.isArray(type) ? type.filter((t): t is string => typeof t === 'string') : [];
  if (types.length > 0 && !types.some((t) => matchesType(value, t))) {
    const wanted = types.length === 1 ? article(types[0]) : `one of ${types.join(', ')}`;
    return `${where} must be ${wanted} (got ${typeName(value)})`;
  }

  if (Array.isArray(schema.enum) && !schema.enum.some((allowed) => allowed === value)) {
    return `${where} must be one of ${schema.enum.map((v) => JSON.stringify(v)).join(', ')}`;
  }

  if (typeof value === 'number') {
    if (typeof schema.minimum === 'number' && value < schema.minimum) return `${where} must be >= ${schema.minimum}`;
    if (typeof schema.maximum === 'number' && value > schema.maximum) return `${where} must be <= ${schema.maximum}`;
  }

  if (typeof value === 'string') {
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
      return `${where} must be at least ${schema.minLength} character(s) long`;
    }
    if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) {
      return `${where} must be at most ${schema.maxLength} character(s) long (got ${value.length})`;
    }
  }

  if (Array.isArray(value)) {
    if (typeof schema.minItems === 'number' && value.length < schema.minItems) {
      return `${where} must have at least ${schema.minItems} item(s)`;
    }
    if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) {
      return `${where} must have at most ${schema.maxItems} item(s) (got ${value.length})`;
    }
    if (isRecord(schema.items)) {
      for (let i = 0; i < value.length; i++) {
        const problem = validateArguments(value[i], schema.items, `${path}[${i}]`);
        if (problem) return problem;
      }
    }
  }

  if (isRecord(value)) {
    const properties = isRecord(schema.properties) ? schema.properties : {};
    if (Array.isArray(schema.required)) {
      for (const key of schema.required) {
        if (typeof key === 'string' && (!hasOwn(value, key) || value[key] === undefined)) {
          return `missing required argument "${path === '' ? key : `${path}.${key}`}"`;
        }
      }
    }
    for (const key of Object.keys(value)) {
      const childPath = path === '' ? key : `${path}.${key}`;
      // hasOwn, not `in`: an argument named "constructor" or "__proto__" must
      // not be mistaken for a declared property.
      if (hasOwn(properties, key)) {
        const problem = validateArguments(value[key], properties[key], childPath);
        if (problem) return problem;
      } else if (schema.additionalProperties === false) {
        const known = Object.keys(properties);
        return `unknown argument "${childPath}"` + (known.length > 0 ? ` (allowed: ${known.join(', ')})` : ' (none are accepted)');
      }
    }
  }

  return undefined;
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

export class McpServer {
  /**
   * Name of the client that most recently sent `initialize`. Legacy requests
   * after the handshake do not identify their sender and there are no
   * sessions to hang it on, so with several legacy clients connected the
   * label can name the wrong one. It is used for audit labelling only, never
   * for a decision.
   */
  private legacyClientName: string | undefined;

  constructor(private readonly options: McpServerOptions) {}

  async handle(req: McpHttpRequest): Promise<McpHttpResponse> {
    const body = req.body;

    // Batching was removed from the protocol in 2025-06-18 and no client we
    // care about uses it; supporting it would only add a way to multiply work
    // per HTTP request.
    if (Array.isArray(body)) {
      return this.error(400, null, ERR_INVALID_REQUEST, 'Invalid Request: JSON-RPC batches are not supported; send one message per HTTP request.');
    }
    if (!isRecord(body) || body.jsonrpc !== '2.0') {
      return this.error(400, null, ERR_INVALID_REQUEST, 'Invalid Request: expected a JSON-RPC 2.0 message object.');
    }

    const hasId = hasOwn(body, 'id');
    const rawId = body.id;
    const idValid = !hasId || typeof rawId === 'string' || typeof rawId === 'number';
    const id: JsonRpcId = hasId && (typeof rawId === 'string' || typeof rawId === 'number') ? rawId : null;

    if (typeof body.method !== 'string') {
      // A JSON-RPC response from the client. This server never sends requests,
      // so there is nothing it could answer, but legacy revisions say to
      // accept responses with 202; do so rather than break a chatty client.
      if (hasId && idValid && (hasOwn(body, 'result') || hasOwn(body, 'error'))) return { status: 202 };
      return this.error(400, id, ERR_INVALID_REQUEST, 'Invalid Request: "method" must be a string.');
    }
    if (!idValid) {
      return this.error(400, null, ERR_INVALID_REQUEST, 'Invalid Request: "id" must be a string or a number.');
    }
    if (hasOwn(body, 'params') && body.params !== undefined && !isRecord(body.params)) {
      return this.error(400, id, ERR_INVALID_REQUEST, 'Invalid Request: "params" must be an object.');
    }

    const method = body.method;
    const params: Record<string, unknown> = isRecord(body.params) ? body.params : {};
    const headerVersion = req.headers['mcp-protocol-version']?.trim() || undefined;

    if (!hasId) {
      // A notification. Nothing a client can notify us of changes anything
      // here (initialized, cancelled, roots changed), so all are accepted and
      // dropped. The version header is still checked because the legacy
      // revisions make rejecting an unsupported one a MUST.
      if (headerVersion !== undefined && !SUPPORTED_PROTOCOL_VERSIONS.includes(headerVersion)) {
        return this.unsupportedVersion(null, headerVersion);
      }
      return { status: 202 };
    }

    const meta = isRecord(params._meta) ? params._meta : {};
    const metaVersion = typeof meta[META_PROTOCOL_VERSION] === 'string' ? (meta[META_PROTOCOL_VERSION] as string) : undefined;

    // `initialize` always selects legacy semantics. Its version lives in the
    // params and is negotiated, so the header (which a client only has a value
    // for after negotiating) is not consulted.
    if (method === 'initialize') {
      return this.reply(id, this.initialize(params));
    }

    let modern: boolean;
    if (metaVersion !== undefined) {
      if (headerVersion !== undefined && headerVersion !== metaVersion) {
        return this.error(
          400,
          id,
          ERR_HEADER_MISMATCH,
          `Header mismatch: MCP-Protocol-Version header value '${headerVersion}' does not match body value '${metaVersion}'`,
        );
      }
      if (MODERN_VERSIONS.includes(metaVersion)) {
        modern = true;
      } else if (LEGACY_VERSIONS.includes(metaVersion)) {
        // A legacy revision named in _meta: nothing in those revisions forbids
        // extra _meta keys, so serve it as the legacy request it is.
        modern = false;
      } else {
        return this.unsupportedVersion(id, metaVersion);
      }
    } else if (headerVersion === undefined) {
      // Neither says anything: a 2025-03-26 client, which predates the header.
      modern = false;
    } else if (MODERN_VERSIONS.includes(headerVersion)) {
      return this.error(
        400,
        id,
        ERR_HEADER_MISMATCH,
        `Header mismatch: MCP-Protocol-Version header is '${headerVersion}' but the request body has no _meta["${META_PROTOCOL_VERSION}"]`,
      );
    } else if (LEGACY_VERSIONS.includes(headerVersion)) {
      modern = false;
    } else {
      return this.unsupportedVersion(id, headerVersion);
    }

    if (modern) {
      const mismatch = this.checkModernHeaders(req.headers, method, params);
      if (mismatch) return this.error(400, id, ERR_HEADER_MISMATCH, mismatch);
    }

    const clientInfo = meta[META_CLIENT_INFO];
    const clientName = modern
      ? isRecord(clientInfo) && typeof clientInfo.name === 'string'
        ? clientInfo.name
        : undefined
      : this.legacyClientName;

    return this.reply(id, await this.dispatch(method, params, modern, { clientName }), modern);
  }

  /**
   * The 2026-07-28 transport mirrors body fields into headers so that
   * intermediaries can route without parsing the body, and obliges the server
   * to reject any disagreement, so that no two components act on different
   * values. Returns the error message, or undefined when consistent.
   */
  private checkModernHeaders(
    headers: Record<string, string | undefined>,
    method: string,
    params: Record<string, unknown>,
  ): string | undefined {
    if (headers['mcp-protocol-version'] === undefined) {
      return 'Header mismatch: required MCP-Protocol-Version header is missing';
    }
    const headerMethod = headers['mcp-method']?.trim();
    if (headerMethod === undefined || headerMethod === '') return 'Header mismatch: required Mcp-Method header is missing';
    if (headerMethod !== method) {
      return `Header mismatch: Mcp-Method header value '${headerMethod}' does not match body value '${method}'`;
    }
    if (method === 'tools/call' && typeof params.name === 'string') {
      const raw = headers['mcp-name']?.trim();
      if (raw === undefined || raw === '') return 'Header mismatch: required Mcp-Name header is missing';
      const headerName = decodeHeaderValue(raw);
      if (headerName !== params.name) {
        return `Header mismatch: Mcp-Name header value '${headerName}' does not match body value '${params.name}'`;
      }
    }
    return undefined;
  }

  private initialize(params: Record<string, unknown>): Outcome {
    const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : undefined;
    // Echo the client's revision when we speak it, otherwise offer our newest
    // handshake-based one and let the client decide whether it can live with
    // that. A modern revision is never the answer to `initialize`: that
    // revision has no handshake.
    const protocolVersion = requested !== undefined && LEGACY_VERSIONS.includes(requested) ? requested : LEGACY_VERSIONS[0];

    const clientInfo = params.clientInfo;
    this.legacyClientName = isRecord(clientInfo) && typeof clientInfo.name === 'string' ? clientInfo.name : undefined;

    const result: Record<string, unknown> = {
      protocolVersion,
      capabilities: { tools: {} },
      serverInfo: this.serverInfo(),
    };
    if (this.options.instructions) result.instructions = this.options.instructions;
    return { result };
  }

  private serverInfo(): Record<string, unknown> {
    const info: Record<string, unknown> = { name: this.options.name };
    if (this.options.title) info.title = this.options.title;
    info.version = this.options.version;
    return info;
  }

  private async dispatch(
    method: string,
    params: Record<string, unknown>,
    modern: boolean,
    ctx: ToolCallContext,
  ): Promise<Outcome> {
    switch (method) {
      case 'ping':
        // Removed in 2026-07-28; falls through to "method not found" there.
        if (!modern) return { result: {} };
        break;
      case 'server/discover': {
        // Mandatory in the modern era. Also answered for a legacy-looking
        // request: it reveals nothing `initialize` does not, and a client
        // probing for the era gets a useful answer.
        const result: Record<string, unknown> = {
          supportedVersions: [...SUPPORTED_PROTOCOL_VERSIONS],
          capabilities: { tools: {} },
        };
        if (this.options.instructions) result.instructions = this.options.instructions;
        return { result: { ...result, ...CACHE_HINTS } };
      }
      case 'tools/list': {
        const tools = this.options.tools().map((tool) => {
          const entry: Record<string, unknown> = { name: tool.name };
          if (tool.title) entry.title = tool.title;
          entry.description = tool.description;
          entry.inputSchema = tool.inputSchema;
          if (tool.annotations) entry.annotations = tool.annotations;
          return entry;
        });
        return { result: modern ? { tools, ...CACHE_HINTS } : { tools } };
      }
      case 'tools/call':
        return this.callTool(params, ctx);
    }
    // Modern clients tell a server that lacks a method from a legacy endpoint
    // by the 404 plus JSON-RPC body; legacy clients expect a plain JSON-RPC
    // error response.
    return { status: modern ? 404 : 200, code: ERR_METHOD_NOT_FOUND, message: `Method not found: ${method}` };
  }

  private async callTool(params: Record<string, unknown>, ctx: ToolCallContext): Promise<Outcome> {
    const started = Date.now();
    const name = params.name;
    if (typeof name !== 'string' || name === '') {
      return { status: 200, code: ERR_INVALID_PARAMS, message: 'Invalid params: tools/call requires a string "name".' };
    }
    const rawArgs = params.arguments;
    if (rawArgs !== undefined && rawArgs !== null && !isRecord(rawArgs)) {
      return { status: 200, code: ERR_INVALID_PARAMS, message: 'Invalid params: tools/call "arguments" must be an object.' };
    }
    const args: Record<string, unknown> = isRecord(rawArgs) ? rawArgs : {};

    const audit = (isError: boolean, resultChars: number, error?: string): void => {
      if (!this.options.onToolCall) return;
      const event: ToolCallEvent = { tool: name, args, isError, resultChars, durationMs: Date.now() - started };
      if (ctx.clientName !== undefined) event.clientName = ctx.clientName;
      if (error !== undefined) event.error = error;
      try {
        this.options.onToolCall(event);
      } catch {
        // A failing audit sink must not turn a finished tool call into an error.
      }
    };
    const failed = (text: string): Outcome => {
      audit(true, text.length, text);
      const result: CallToolResult = { content: [{ type: 'text', text }], isError: true };
      return { result: result as unknown as Record<string, unknown> };
    };

    let tool: ToolDefinition | undefined;
    try {
      tool = this.options.tools().find((t) => t.name === name);
    } catch (err) {
      return failed(`Internal error: ${errorMessage(err)}`);
    }
    if (!tool) {
      // A protocol error rather than a tool result, as the spec prescribes:
      // the model cannot fix a tool that does not exist by adjusting arguments.
      const message = `Unknown tool: ${name}`;
      audit(true, 0, message);
      return { status: 200, code: ERR_INVALID_PARAMS, message };
    }

    // An argument problem, by contrast, is reported as a tool result so that
    // the model sees it and can correct the call.
    const problem = validateArguments(args, tool.inputSchema);
    if (problem) return failed(`Invalid arguments for tool "${name}": ${problem}.`);

    let outcome: ToolResult;
    try {
      outcome = await tool.handler(args, ctx);
    } catch (err) {
      // ToolError carries a message written for the agent. Anything else is a
      // bug or an unexpected failure: pass on the message, which is the useful
      // part, but never the stack, which would leak local paths.
      return failed(err instanceof ToolError ? err.message : `Internal error: ${errorMessage(err)}`);
    }

    const text = typeof outcome?.text === 'string' ? outcome.text : '';
    const isError = outcome?.isError === true;
    audit(isError, text.length);
    const result: CallToolResult = { content: [{ type: 'text', text }] };
    if (isError) result.isError = true;
    return { result: result as unknown as Record<string, unknown> };
  }

  /** Turn a dispatch outcome into the HTTP response, adding the fields every modern result carries. */
  private reply(id: JsonRpcId, outcome: Outcome, modern = false): McpHttpResponse {
    if (!('result' in outcome)) {
      return this.error(outcome.status, id, outcome.code, outcome.message, outcome.data);
    }
    const result = modern
      ? { resultType: 'complete', ...outcome.result, _meta: { [META_SERVER_INFO]: this.serverInfo() } }
      : outcome.result;
    return { status: 200, body: { jsonrpc: '2.0', id, result } };
  }

  private unsupportedVersion(id: JsonRpcId, requested: string): McpHttpResponse {
    // One answer for both eras: 400 is what the legacy revisions require for
    // an unsupported MCP-Protocol-Version header, and the body is the modern
    // UnsupportedProtocolVersionError that tells a client what to retry with.
    return this.error(400, id, ERR_UNSUPPORTED_VERSION, 'Unsupported protocol version', {
      supported: [...SUPPORTED_PROTOCOL_VERSIONS],
      // Client-supplied text is echoed back: cap it so a huge header cannot be
      // used to inflate responses.
      requested: requested.slice(0, 64),
    });
  }

  private error(status: number, id: JsonRpcId, code: number, message: string, data?: unknown): McpHttpResponse {
    const error: Record<string, unknown> = { code, message };
    if (data !== undefined) error.data = data;
    return { status, body: { jsonrpc: '2.0', id, error } };
  }
}

/**
 * Caching hints required on `server/discover` and `tools/list` results in
 * 2026-07-28. The tool set follows the administrator's settings and can change
 * at any moment without a notification channel to announce it, so results are
 * declared immediately stale; "private" because they sit behind a bearer
 * token and are nobody else's business.
 */
const CACHE_HINTS = { ttlMs: 0, cacheScope: 'private' } as const;
