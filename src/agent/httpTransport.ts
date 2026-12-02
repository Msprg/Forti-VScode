/**
 * The HTTP front door of the agent (MCP) server: a `node:http` listener on the
 * loopback interface that authenticates each request and hands the parsed JSON
 * body to a handler (`McpServer.handle`).
 *
 * Threat model. The listener exposes firewall configuration and diagnostics,
 * so it must be reachable by the one local MCP client the administrator
 * configured and by nothing else:
 *
 *  - Other machines: the socket is bound to 127.0.0.1, hard-coded.
 *  - Web pages in a local browser (DNS rebinding, cross-site fetch): the Host
 *    header must name the loopback address and our port, and any request
 *    carrying an Origin header is refused. Real MCP clients are not browsers
 *    and do not send Origin. No CORS header is ever emitted, and OPTIONS is
 *    answered 405 like every other non-POST method (or 403, since a browser
 *    preflight carries Origin), so a preflight can never succeed.
 *  - Other local processes: a bearer token, compared in constant time.
 *    Connecting needs no token, though, so connections themselves are
 *    rationed: a cap on how many are open, a deadline for the first byte and
 *    an inactivity timeout that is lifted only while an authenticated request
 *    is being handled. Otherwise any local process could exhaust the file
 *    descriptors of the extension host, which all extensions share.
 *
 * The Host and Origin checks deliberately run before authentication so that a
 * browser-borne request is turned away without its credentials being looked at.
 *
 * This module must not import `vscode`.
 */
import { createHash, timingSafeEqual } from 'crypto';
import * as http from 'http';
import { AddressInfo, Socket } from 'net';
import { McpHttpRequest, McpHttpResponse } from './mcpServer';

export interface HttpTransportOptions {
  /** Port to listen on; 0 = any free port. */
  port: number;
  /** Returns the current bearer token. Read per request, so rotation takes effect immediately. */
  token: () => string;
  handler: (req: McpHttpRequest) => Promise<McpHttpResponse>;
  /** Endpoint path, default '/mcp'. */
  path?: string;
  /** Largest accepted request body, default 1 MiB. */
  maxBodyBytes?: number;
  /** Audit hook for refused requests. The reason never includes the presented token. */
  onReject?: (reason: string) => void;
  /** Most connections held open at once, default 32. Further ones are dropped by the listener. */
  maxConnections?: number;
  /** Time a new connection gets to send its first byte, default 10 s. */
  firstByteTimeoutMs?: number;
  /**
   * Socket inactivity timeout, default 30 s. Applies to every connection
   * except while an authenticated request is being handled.
   */
  idleTimeoutMs?: number;
}

/** The only address the listener ever binds to. Not configurable, on purpose. */
const LOOPBACK = '127.0.0.1';
const DEFAULT_PATH = '/mcp';
const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;

/** Time a client gets to send its request headers. */
const HEADERS_TIMEOUT_MS = 10_000;
/**
 * Time a client gets to send a complete request, body included. This clock
 * stops once the request has been received; it does not limit how long the
 * handler may take to answer.
 */
const REQUEST_TIMEOUT_MS = 30_000;
/** How long an idle keep-alive connection is kept open between requests. */
const KEEP_ALIVE_TIMEOUT_MS = 5_000;
/**
 * Connection cap. One MCP client needs one or two connections; the cap only
 * has to be large enough for a few clients and their reconnects. Without one,
 * any local process (no token needed) could park connections here until the
 * extension host, which every extension shares, runs out of file descriptors.
 */
const DEFAULT_MAX_CONNECTIONS = 32;
/**
 * Time a new connection gets to send its first byte. The header and request
 * timeouts above only start counting once a request has begun, so they never
 * fire for a connection that stays silent.
 */
const DEFAULT_FIRST_BYTE_TIMEOUT_MS = 10_000;
/**
 * Socket inactivity timeout outside of request handling: reaps a client that
 * stalls part-way through its headers or body sooner than node's periodic
 * header/request timeout check would.
 */
const DEFAULT_IDLE_TIMEOUT_MS = 30_000;
/** How long an over-limit upload is still read (and discarded) so that the 413 can reach the client. */
const REJECT_LINGER_MS = 500;

function sha256(text: string): Buffer {
  return createHash('sha256').update(text, 'utf8').digest();
}

function rpcError(code: number, message: string): unknown {
  return { jsonrpc: '2.0', id: null, error: { code, message } };
}

export class HttpTransport {
  private server: http.Server | undefined;
  private listeningPort: number | undefined;
  private readonly sockets = new Set<Socket>();
  private readonly path: string;
  private readonly maxBodyBytes: number;
  private readonly maxConnections: number;
  private readonly firstByteTimeoutMs: number;
  private readonly idleTimeoutMs: number;

  constructor(private readonly options: HttpTransportOptions) {
    this.path = options.path ?? DEFAULT_PATH;
    this.maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    this.maxConnections = options.maxConnections ?? DEFAULT_MAX_CONNECTIONS;
    this.firstByteTimeoutMs = options.firstByteTimeoutMs ?? DEFAULT_FIRST_BYTE_TIMEOUT_MS;
    this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
  }

  /** The port being listened on, or undefined while stopped. */
  get port(): number | undefined {
    return this.listeningPort;
  }

  /**
   * Start listening and resolve with the actual port. Rejects with the
   * listener's original error (so `code === 'EADDRINUSE'` can be told apart
   * by the caller) and leaves the transport stopped.
   */
  start(): Promise<number> {
    if (this.server && this.listeningPort !== undefined) return Promise.resolve(this.listeningPort);

    const server = http.createServer((req, res) => {
      this.serve(req, res).catch(() => {
        // serve() answers its own failures; this is the last line of defence
        // against an unhandled rejection taking down the extension host.
        req.socket.destroy();
      });
    });
    server.headersTimeout = HEADERS_TIMEOUT_MS;
    server.requestTimeout = REQUEST_TIMEOUT_MS;
    server.keepAliveTimeout = KEEP_ALIVE_TIMEOUT_MS;
    // A finite inactivity timeout for every socket; node destroys a socket
    // that hits it. serve() lifts it for the one case where silence is
    // legitimate: an authenticated request whose tool call is running.
    server.timeout = this.idleTimeoutMs;
    // Connections over the cap are closed by node as they are accepted.
    server.maxConnections = this.maxConnections;

    server.on('connection', (socket) => {
      // Tracked so that stop() can end keep-alive connections instead of
      // waiting for the clients to hang up.
      this.sockets.add(socket);
      // First-byte deadline. Anyone on this machine can connect without a
      // token; a connection that then says nothing is not a client. Checked
      // by byte count rather than a 'data' listener, which would take the
      // socket away from node's HTTP parser fast path.
      const firstByte = setTimeout(() => {
        if (socket.bytesRead === 0) socket.destroy();
      }, this.firstByteTimeoutMs);
      firstByte.unref();
      socket.on('close', () => {
        clearTimeout(firstByte);
        this.sockets.delete(socket);
      });
    });
    // A malformed request line or an expired header timeout: answer tersely
    // and drop the connection.
    server.on('clientError', (_err, socket) => {
      if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      else socket.destroy();
    });

    return new Promise<number>((resolve, reject) => {
      const onError = (err: Error): void => {
        server.removeAllListeners();
        reject(err);
      };
      server.once('error', onError);
      server.listen(this.options.port, LOOPBACK, () => {
        server.removeListener('error', onError);
        // Errors after a successful listen are per-connection matters handled
        // above; an unhandled 'error' event must never crash the host.
        server.on('error', () => undefined);
        this.server = server;
        this.listeningPort = (server.address() as AddressInfo).port;
        resolve(this.listeningPort);
      });
    });
  }

  /**
   * Stop listening and destroy every open connection, including idle
   * keep-alive ones and requests still in flight, so this resolves promptly.
   */
  stop(): Promise<void> {
    const server = this.server;
    if (!server) return Promise.resolve();
    this.server = undefined;
    this.listeningPort = undefined;
    return new Promise<void>((resolve) => {
      server.close(() => resolve());
      for (const socket of this.sockets) socket.destroy();
      this.sockets.clear();
    });
  }

  private reject(reason: string): void {
    try {
      this.options.onReject?.(reason);
    } catch {
      // The audit sink failing must not change how the request is answered.
    }
  }

  private send(res: http.ServerResponse, status: number, body?: unknown, headers?: Record<string, string>): void {
    if (res.headersSent || res.writableEnded || res.destroyed) return;
    const out: Record<string, string> = {
      // Responses carry configuration data: keep them out of any cache, and
      // stop a browser from ever treating one as something other than JSON.
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...headers,
    };
    if (body === undefined) {
      out['Content-Length'] = '0';
      res.writeHead(status, out);
      res.end();
      return;
    }
    const payload = Buffer.from(JSON.stringify(body), 'utf8');
    out['Content-Type'] = 'application/json';
    out['Content-Length'] = String(payload.length);
    res.writeHead(status, out);
    res.end(payload);
  }

  private async serve(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const port = this.listeningPort;

    // 1. Host. A page that rebinds its own name to 127.0.0.1 still sends that
    //    name here, so demanding the literal loopback authority defeats DNS
    //    rebinding. The port is part of the check: HTTP/1.1 clients always
    //    send it for a non-default port.
    const host = (req.headers.host ?? '').trim().toLowerCase();
    if (port === undefined || (host !== `${LOOPBACK}:${port}` && host !== `localhost:${port}`)) {
      this.reject('Host header is not the loopback address of this server');
      return this.send(res, 403, rpcError(-32600, 'Forbidden'));
    }

    // 2. Origin. Present on cross-site browser requests, absent from real MCP
    //    clients; there is no origin worth allowing, so any value is refused.
    if (req.headers.origin !== undefined) {
      this.reject('request carries an Origin header (browser request)');
      return this.send(res, 403, rpcError(-32600, 'Forbidden'));
    }

    // 3. Path and method. Legacy clients probe with GET (to open an event
    //    stream) and DELETE (to end a session); the spec has a server without
    //    those features answer 405. OPTIONS gets the same, without any CORS
    //    header, which makes a preflight fail.
    const url = req.url ?? '';
    const queryAt = url.indexOf('?');
    if ((queryAt === -1 ? url : url.slice(0, queryAt)) !== this.path) {
      this.reject('unknown path');
      return this.send(res, 404, rpcError(-32600, 'Not found'));
    }
    if (req.method !== 'POST') {
      this.reject(`method ${String(req.method).replace(/[^A-Za-z-]/g, '').slice(0, 16)} not allowed`);
      return this.send(res, 405, rpcError(-32600, 'Method not allowed'), { Allow: 'POST' });
    }

    // 4. Bearer token. Both sides are hashed first: timingSafeEqual needs
    //    equal lengths, and comparing digests hides the token's length too.
    //    No WWW-Authenticate header is sent: MCP clients read one as an
    //    invitation to start OAuth discovery, which this server does not offer.
    const expected = this.options.token();
    const match = /^Bearer[ \t]+(\S+)[ \t]*$/i.exec(req.headers.authorization ?? '');
    const presented = match ? match[1] : '';
    const equal = timingSafeEqual(sha256(presented), sha256(expected));
    // An empty configured token would otherwise be a password of "nothing".
    if (!match || expected === '' || !equal) {
      this.reject(req.headers.authorization === undefined ? 'missing bearer token' : 'invalid bearer token');
      return this.send(res, 401, rpcError(-32600, 'Unauthorized'));
    }

    // 5. Content type and body.
    const contentType = (req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (contentType !== 'application/json') {
      this.reject('Content-Type is not application/json');
      return this.send(res, 415, rpcError(-32600, 'Unsupported media type: send application/json'));
    }

    let raw: Buffer;
    try {
      raw = await this.readBody(req);
    } catch (err) {
      if (err instanceof BodyTooLargeError) {
        this.reject(`request body exceeds ${this.maxBodyBytes} bytes`);
        this.refuseUpload(req, res);
      } else {
        // The client went away mid-request; nobody is left to answer.
        req.socket.destroy();
      }
      return;
    }

    let body: unknown;
    try {
      body = JSON.parse(raw.toString('utf8'));
    } catch {
      this.reject('request body is not valid JSON');
      return this.send(res, 400, rpcError(-32700, 'Parse error: request body is not valid JSON'));
    }

    // 6. Hand over. Header names arrive lower-cased from node; repeated
    //    headers are joined the way HTTP defines.
    const headers: Record<string, string | undefined> = {};
    for (const [name, value] of Object.entries(req.headers)) {
      headers[name] = Array.isArray(value) ? value.join(', ') : value;
    }
    //    From here on the connection is legitimately silent for as long as
    //    the tool call takes (a traceroute, a sniffer capture, a human
    //    deciding on an approval prompt can take minutes), so the inactivity
    //    timeout is lifted. Only a request that presented the token and a
    //    complete, well-formed body gets this far.
    const socket = req.socket;
    socket.setTimeout(0);
    let response: McpHttpResponse;
    try {
      response = await this.options.handler({ headers, body });
    } catch {
      // Generic on purpose: whatever went wrong inside is not the client's to read.
      return this.send(res, 500, rpcError(-32603, 'Internal error'));
    } finally {
      // Back under the clock before the answer goes out; a kept-alive
      // connection is an unauthenticated one again until its next request.
      if (!socket.destroyed) socket.setTimeout(this.idleTimeoutMs);
    }
    this.send(res, response.status, response.status === 202 ? undefined : response.body, response.headers);
  }

  private readBody(req: http.IncomingMessage): Promise<Buffer> {
    return new Promise<Buffer>((resolve, reject) => {
      // A declared length over the limit is refused before reading a byte.
      const declared = Number(req.headers['content-length']);
      if (Number.isFinite(declared) && declared > this.maxBodyBytes) {
        reject(new BodyTooLargeError());
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      const cleanup = (): void => {
        req.removeListener('data', onData);
        req.removeListener('end', onEnd);
        req.removeListener('error', onFail);
        req.removeListener('aborted', onFail);
      };
      const onData = (chunk: Buffer): void => {
        size += chunk.length;
        if (size > this.maxBodyBytes) {
          cleanup();
          reject(new BodyTooLargeError());
          return;
        }
        chunks.push(chunk);
      };
      const onEnd = (): void => {
        cleanup();
        resolve(Buffer.concat(chunks));
      };
      const onFail = (): void => {
        cleanup();
        reject(new Error('request aborted'));
      };
      req.on('data', onData);
      req.on('end', onEnd);
      req.on('error', onFail);
      req.on('aborted', onFail);
    });
  }

  /**
   * Answer 413 and get rid of the connection. Nothing more of the upload is
   * kept, but it is still read and thrown away for a moment: closing a socket
   * with unread input makes the OS reset the connection, and the reset can
   * overtake the 413 so the client never learns why. After the grace period
   * the socket is destroyed whatever the client is doing.
   */
  private refuseUpload(req: http.IncomingMessage, res: http.ServerResponse): void {
    const socket = req.socket;
    req.on('error', () => undefined);
    req.resume();
    const timer = setTimeout(() => socket.destroy(), REJECT_LINGER_MS);
    timer.unref();
    socket.once('close', () => clearTimeout(timer));
    this.send(res, 413, rpcError(-32600, `Request body too large (limit ${this.maxBodyBytes} bytes)`), { Connection: 'close' });
  }
}

class BodyTooLargeError extends Error {}
