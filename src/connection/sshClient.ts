import { createHash } from 'crypto';
import { Client, ClientChannel, ConnectConfig } from 'ssh2';
import { Logger } from '../util/logger';
import { redactCommand, redactText } from '../util/redact';

export interface SshAuth {
  username: string;
  password?: string;
  privateKey?: Buffer | string;
  passphrase?: string;
}

/** What is needed to open and authenticate an SSH connection to a device. */
export interface SshConnectionOptions {
  host: string;
  port?: number;
  auth: SshAuth;
  /**
   * Pinned SHA256 fingerprint (base64, with or without the `SHA256:` prefix) for
   * host key verification. When absent the connection is refused with a
   * `HostKeyError` of reason `unknown` carrying the presented fingerprint, so
   * the caller can ask the user and pin it.
   */
  hostKeyFingerprint?: string;
  logger?: Logger;
}

export interface SshClientOptions extends SshConnectionOptions {
  /** Regex used to detect the appliance prompt. Defaults to `<hostname>[ (vdom)] #` as the whole last line. */
  promptRegex?: RegExp;
  /** Command timeout in milliseconds. */
  commandTimeoutMs?: number;
}

const DEFAULT_PROMPT = /^\s*([A-Za-z0-9_.\-]+)(?:\s*\([^)]*\))?\s*[#$]\s*$/;

/** How often the output buffer is polled for the prompt. */
const POLL_MS = 10;

/** Ctrl-V: makes the FortiOS line editor take the next character literally. */
const LITERAL_NEXT = '\x16';

const ERROR_PATTERNS: RegExp[] = [
  /Command fail\.\s+Return code\s+-?\d+/i,
  /command parse error/i,
  /Unknown action\s+\d+/i,
  /CLI Parsing Error/i,
  /entry not found in datasource/i,
  /object (does not exist|already exists)/i,
  /attribute '.*' MUST be set/i,
  /Permission denied/i,
];

/**
 * A command the device rejected. `command` and `output` are stored with secret
 * values redacted because this error is logged and shown to the user.
 */
export class CommandError extends Error {
  public readonly command: string;
  public readonly output: string;

  constructor(command: string, output: string, public readonly matched: string) {
    const safeCommand = redactCommand(command);
    const safeOutput = redactText(output);
    super(
      `FortiGate command failed: ${safeCommand}\n  matched: ${matched}\n  output:\n${safeOutput}`,
    );
    this.command = safeCommand;
    this.output = safeOutput;
  }
}

export class SshTimeoutError extends Error {
  public readonly command: string;

  constructor(command: string, public readonly ms: number) {
    const safeCommand = redactCommand(command);
    super(`Timed out after ${ms}ms waiting for FortiGate prompt after: ${safeCommand}`);
    this.command = safeCommand;
  }
}

/**
 * A raw command produced more output than the caller was prepared to take.
 * The command may still be running on the device; see `SshClient.runRaw`.
 */
export class OutputLimitError extends Error {}

/** Per-call limits for `SshClient.runRaw`. */
export interface RawCommandOptions {
  /** Overrides the client's `commandTimeoutMs` for this one command. */
  timeoutMs?: number;
  /** Give up with an `OutputLimitError` once more than this many bytes were received. */
  maxOutputBytes?: number;
}

/** How one wait for the prompt may differ from the default. Only `runRaw` sets any of these. */
interface WaitOptions {
  timeoutMs?: number;
  maxOutputBytes?: number;
  /** Answer a `--More--` pager prompt with a single `q`. */
  quitPager?: boolean;
  /** Answer a post-login disclaimer (`(Press 'a' to accept):`) with a single `a`. */
  acceptDisclaimer?: boolean;
}

/**
 * The server's host key could not be trusted: either no fingerprint is pinned
 * yet (`unknown`) or the presented key differs from the pinned one (`mismatch`).
 * `fingerprint` is the SHA256 fingerprint the server presented, in OpenSSH
 * `SHA256:<base64>` form.
 */
export class HostKeyError extends Error {
  constructor(
    public readonly reason: 'unknown' | 'mismatch',
    public readonly fingerprint: string,
    public readonly expected?: string,
  ) {
    super(
      reason === 'unknown'
        ? `Host key is not trusted yet (fingerprint ${fingerprint}).`
        : `Host key mismatch: the device presented ${fingerprint} but ${expected} is pinned. ` +
            'The device may have been replaced or re-keyed, or the connection is being intercepted. ' +
            'If the change is expected, remove the pinned hostKeyFingerprint from the profile and connect again.',
    );
  }
}

/**
 * Low-level SSH shell wrapper for a FortiGate CLI session.
 *
 * The class owns a single interactive shell channel and serialises commands
 * through it by detecting the device prompt at the end of the output buffer.
 * It is intentionally minimal and not FortiGate-semantics aware; higher-level
 * work (disable paging, show/apply) lives in `FortigateSession`.
 */
export class SshClient {
  private client: Client | undefined;
  private channel: ClientChannel | undefined;
  private buffer = '';
  private pending: Promise<unknown> = Promise.resolve();
  private promptRegex: RegExp;
  private readonly commandTimeoutMs: number;
  private readonly logger?: Logger;
  private connected = false;
  private closeHandlers: Array<() => void> = [];

  constructor(private readonly options: SshClientOptions) {
    this.promptRegex = options.promptRegex ?? DEFAULT_PROMPT;
    this.commandTimeoutMs = options.commandTimeoutMs ?? 30_000;
    this.logger = options.logger;
  }

  get isConnected(): boolean {
    return this.connected;
  }

  onClose(handler: () => void): void {
    this.closeHandlers.push(handler);
  }

  async connect(): Promise<void> {
    const client = new Client();
    this.client = client;
    const { cfg, hostKeyError } = buildConnectConfig(this.options);

    try {
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const done = (err?: Error) => {
          if (settled) return;
          settled = true;
          if (err) reject(err);
          else resolve();
        };
        client.on('ready', () => {
          client.shell({ term: 'xterm' }, (err, ch) => {
            if (err) return done(err);
            this.channel = ch;
            ch.on('data', (chunk: Buffer) => {
              this.buffer += chunk.toString('utf8');
            });
            ch.stderr.on('data', (chunk: Buffer) => {
              this.buffer += chunk.toString('utf8');
            });
            ch.on('close', () => this.handleClose());
            done();
          });
        });
        client.on('error', (err) => done(err));
        client.on('end', () => this.handleClose());
        client.on('close', () => {
          done(new Error('SSH connection closed before the shell was ready'));
          this.handleClose();
        });
        client.connect(cfg);
      });

      // Wait for the initial prompt before returning. If we see a banner first, keep waiting.
      // A device with `post-login-banner` enabled holds the shell back until the
      // disclaimer is accepted; nobody is there to press the key on this connection.
      await this.waitForPrompt('<initial banner>', { acceptDisclaimer: true });
    } catch (err) {
      // Never leave a half-open connection behind (e.g. the handshake worked
      // but the shell or the first prompt never arrived).
      await this.disconnect();
      throw hostKeyError() ?? err;
    }
    this.buffer = '';
    this.connected = true;
  }

  /**
   * Send a read-only `command` (`show`, `get`, ...) and wait until the prompt
   * reappears. Returns the command output with the echoed command line and
   * trailing prompt stripped.
   *
   * Error phrases are only looked for ahead of the first config line: the body
   * of a `show` is device data (comments, replacement messages, ...) and may
   * legitimately contain text such as "Permission denied".
   */
  runCommand(command: string): Promise<string> {
    return this.enqueue(async () => {
      const output = await this.exchange(command);
      const err = findError(leadingNonConfigText(output));
      if (err) throw new CommandError(command, output, err);
      return output;
    });
  }

  /**
   * Run each command in order, stopping at the first error. Returns concatenated output.
   * Caller is responsible for wrapping transactional sequences in `config`/`end`.
   *
   * On failure the shell is left wherever the failing line was typed, possibly
   * inside an open `config`/`edit` context. The caller must then call
   * `abortConfig()` and/or drop the connection before sending anything else.
   */
  runScript(lines: string[]): Promise<string> {
    return this.enqueue(async () => {
      let combined = '';
      for (const line of lines) {
        if (line.trim() === '') continue;
        const out = await this.exchange(line);
        const err = findError(out);
        if (err) throw new CommandError(line, out, err);
        combined += out;
      }
      return combined;
    });
  }

  /**
   * Send one `command` and return whatever the device printed, verbatim (echo
   * and trailing prompt stripped). Meant for diagnostics on a connection of
   * their own, not for the config session.
   *
   * Unlike `runCommand`/`runScript` there is NO error-pattern analysis:
   * diagnostic output legitimately contains phrases such as "Permission denied"
   * and the caller hands the device's text on as it is.
   *
   * Paging is not disabled on such a connection (that would take a config
   * change), so a `--More--` pager prompt is answered with a single `q`: the
   * output is then cut short at the first page and `pagerStopped` is set.
   *
   * After an `SshTimeoutError` or `OutputLimitError` the shell is in an unknown
   * state: the command may still be running and its late output would be taken
   * for the result of the next command. This method does not try to recover;
   * the caller must `destroy()` (or `disconnect()`) the client and open a new one.
   */
  runRaw(
    command: string,
    opts: RawCommandOptions = {},
  ): Promise<{ output: string; pagerStopped: boolean }> {
    return this.enqueue(async () => {
      this.assertChannel();
      this.buffer = '';
      this.channel!.write(encodeForCli(command) + '\n');
      const { pagerStopped } = await this.waitForPrompt(command, {
        timeoutMs: opts.timeoutMs,
        maxOutputBytes: opts.maxOutputBytes,
        quitPager: true,
      });
      const output = extractCommandOutput(this.buffer, command);
      this.buffer = '';
      return { output, pagerStopped };
    });
  }

  /**
   * Best-effort: leave the current `config`/`edit` shell without saving it.
   * Never throws; at top level it only produces a harmless CLI error.
   */
  abortConfig(): Promise<void> {
    return this.enqueue(async () => {
      if (!this.channel) return;
      try {
        await this.exchange('abort');
      } catch (err) {
        this.logger?.warn('Could not abort the open config shell', err);
      }
    });
  }

  async disconnect(): Promise<void> {
    this.connected = false;
    try {
      this.channel?.end();
    } catch {
      /* ignore */
    }
    try {
      this.client?.end();
    } catch {
      /* ignore */
    }
    this.channel = undefined;
    this.client = undefined;
  }

  /**
   * Tear the connection down immediately, without the orderly channel/session
   * close `disconnect()` asks for. For a shell stuck in a hung or still-running
   * command, where the device may not answer a polite close for a long time.
   * Like `disconnect()`, this does not fire the `onClose` handlers.
   */
  destroy(): void {
    const client = this.client;
    this.connected = false;
    this.channel = undefined;
    this.client = undefined;
    try {
      client?.destroy();
    } catch {
      /* ignore */
    }
  }

  private handleClose(): void {
    if (!this.connected && this.client === undefined) return;
    this.connected = false;
    this.channel = undefined;
    this.client = undefined;
    for (const h of this.closeHandlers) {
      try {
        h();
      } catch {
        /* ignore */
      }
    }
  }

  private assertChannel(): void {
    if (!this.channel) {
      throw new Error('SSH channel is not open');
    }
  }

  /** Type one line into the shell, wait for the prompt and return the output. */
  private async exchange(line: string): Promise<string> {
    this.assertChannel();
    this.buffer = '';
    this.channel!.write(encodeForCli(line) + '\n');
    await this.waitForPrompt(line);
    const output = extractCommandOutput(this.buffer, line);
    this.buffer = '';
    return output;
  }

  /**
   * Wait until the output buffer ends in the device prompt.
   *
   * The prompt must be the whole last line of the buffer (see `endsWithPrompt`)
   * and the buffer must then stay unchanged for one more poll. Together these
   * keep a chunk boundary inside a large `show` (for example right after a
   * value ending in `#` or `$`) from being mistaken for the end of the output.
   */
  private async waitForPrompt(
    description: string,
    opts: WaitOptions = {},
  ): Promise<{ pagerStopped: boolean }> {
    const timeoutMs = opts.timeoutMs ?? this.commandTimeoutMs;
    const deadline = Date.now() + timeoutMs;
    let promptSeenAt = -1;
    let pagerSeenAt = -1;
    let pagerStopped = false;
    let disclaimerSeenAt = -1;
    let disclaimerAccepted = false;
    while (true) {
      if (opts.acceptDisclaimer && !disclaimerAccepted && this.channel) {
        // Same one-more-poll rule as for the prompt, and one key only: a second
        // `a` would land in the line editor of the shell that follows.
        if (!isDisclaimerPrompt(this.buffer)) {
          disclaimerSeenAt = -1;
        } else if (disclaimerSeenAt !== this.buffer.length) {
          disclaimerSeenAt = this.buffer.length;
        } else {
          this.logger?.info('Accepting the post-login disclaimer of the device');
          this.channel.write('a');
          disclaimerAccepted = true;
        }
      }
      // Leaving the pager makes the device erase the `--More--` line with
      // backspaces or escape sequences; those would hide the prompt after it.
      if (pagerStopped) this.buffer = cleanLastLine(this.buffer);
      if (endsWithPrompt(this.buffer, this.promptRegex)) {
        if (promptSeenAt === this.buffer.length) return { pagerStopped };
        promptSeenAt = this.buffer.length;
      } else {
        promptSeenAt = -1;
      }
      if (opts.quitPager && !pagerStopped && this.channel) {
        // Same one-more-poll rule as for the prompt: a chunk boundary right
        // after an output line reading `--More--` must not make us type a `q`.
        if (!isPagerPrompt(this.buffer)) {
          pagerSeenAt = -1;
        } else if (pagerSeenAt !== this.buffer.length) {
          pagerSeenAt = this.buffer.length;
        } else {
          // Drop the pager line itself: it is not part of the command output.
          this.buffer = this.buffer.slice(0, this.buffer.lastIndexOf('\n') + 1);
          this.channel.write('q');
          pagerStopped = true;
        }
      }
      if (opts.maxOutputBytes !== undefined) {
        const received = bufferedBytes(this.buffer, opts.maxOutputBytes);
        if (received > opts.maxOutputBytes) {
          throw new OutputLimitError(
            `Output exceeded the limit of ${opts.maxOutputBytes} bytes ` +
              `(${received} bytes received so far); the command was abandoned.`,
          );
        }
      }
      if (!this.channel) {
        throw new Error(
          `SSH channel closed while waiting for prompt after: ${redactCommand(description)}`,
        );
      }
      if (Date.now() > deadline) {
        throw new SshTimeoutError(description, timeoutMs);
      }
      await sleep(POLL_MS);
    }
  }

  /** Serialise command execution across callers. */
  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = this.pending.then(task, task);
    this.pending = run.catch(() => undefined);
    return run;
  }
}

/**
 * Build the ssh2 connect configuration shared by every connection the
 * extension opens (the scripted config session and interactive terminals).
 *
 * The host key is always verified. Without a pinned fingerprint the connection
 * is refused, so credentials are never sent to an unverified host. When the
 * verifier refuses a key, `hostKeyError()` returns the reason; callers should
 * throw it in preference to the generic handshake error ssh2 reports.
 */
export function buildConnectConfig(options: SshConnectionOptions): {
  cfg: ConnectConfig;
  hostKeyError: () => HostKeyError | undefined;
} {
  const { auth, host, port } = options;

  const cfg: ConnectConfig = {
    host,
    port: port ?? 22,
    username: auth.username,
    readyTimeout: 15_000,
    keepaliveInterval: 15_000,
    tryKeyboard: false,
    algorithms: {
      // Broaden algorithm lists; older FortiGate versions still negotiate legacy ciphers.
      serverHostKey: [
        'ssh-ed25519',
        'ecdsa-sha2-nistp256',
        'ecdsa-sha2-nistp384',
        'ecdsa-sha2-nistp521',
        'rsa-sha2-512',
        'rsa-sha2-256',
        'ssh-rsa',
      ],
    },
  };
  if (auth.password !== undefined) cfg.password = auth.password;
  if (auth.privateKey !== undefined) {
    cfg.privateKey = auth.privateKey;
    if (auth.passphrase) cfg.passphrase = auth.passphrase;
  }

  let hostKeyError: HostKeyError | undefined;
  const pinned = options.hostKeyFingerprint
    ? normaliseFingerprint(options.hostKeyFingerprint)
    : undefined;
  // ssh2's runtime passes a Buffer here; @types/ssh2 narrows to string which
  // is not quite right, so we accept both and SHA256 whatever we get.
  const verify = (key: Buffer | string): boolean => {
    const keyBuffer = typeof key === 'string' ? Buffer.from(key) : key;
    const actual = createHash('sha256').update(keyBuffer).digest('base64').replace(/=+$/, '');
    if (pinned === undefined) {
      hostKeyError = new HostKeyError('unknown', `SHA256:${actual}`);
      return false;
    }
    if (actual !== pinned) {
      options.logger?.warn('Host key fingerprint mismatch', { expected: pinned, actual });
      hostKeyError = new HostKeyError('mismatch', `SHA256:${actual}`, `SHA256:${pinned}`);
      return false;
    }
    return true;
  };
  (cfg as { hostVerifier?: (key: unknown) => boolean }).hostVerifier = verify as (
    key: unknown,
  ) => boolean;

  return { cfg, hostKeyError: () => hostKeyError };
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * True if the last line of `buffer` is a device prompt and nothing but the
 * prompt. The device prints its prompt without a trailing newline, so a prompt
 * look-alike in the middle of the output, or one preceded by other text on the
 * same line (`set comment "see ticket #`), does not count.
 */
export function endsWithPrompt(buffer: string, promptRegex: RegExp): boolean {
  const lastLine = buffer.slice(buffer.lastIndexOf('\n') + 1);
  if (lastLine.trim() === '') return false;
  const m = promptRegex.exec(lastLine);
  return m !== null && lastLine.slice(0, m.index).trim() === '';
}

/** Escape sequences (CSI) and backspaces: what a terminal acts on rather than shows. */
const ESC = String.fromCharCode(0x1b);
const BACKSPACE = String.fromCharCode(0x08);
const TERMINAL_NOISE = new RegExp(`${ESC}\\[[0-9;?]*[A-Za-z]|${BACKSPACE}`, 'g');

/**
 * True if the last line of `buffer` is the FortiOS pager prompt (`--More--`)
 * and nothing else, give or take blanks, escape sequences and backspaces. The
 * pager waits for a key there, so no prompt will follow until it gets one.
 */
export function isPagerPrompt(buffer: string): boolean {
  const lastLine = buffer.slice(buffer.lastIndexOf('\n') + 1);
  return lastLine.replace(TERMINAL_NOISE, '').replace(/\r/g, '').trim() === '--More--';
}

/**
 * True if the last line of `buffer` is the FortiOS post-login disclaimer
 * prompt, `(Press 'a' to accept):`, and nothing else. With
 * `set post-login-banner enable` the device prints its disclaimer text after
 * authentication and gives no shell prompt until it gets that key. The prompt
 * line is fixed by FortiOS; only the text above it is configurable.
 */
export function isDisclaimerPrompt(buffer: string): boolean {
  const lastLine = buffer.slice(buffer.lastIndexOf('\n') + 1);
  const text = lastLine.replace(TERMINAL_NOISE, '').replace(/\r/g, '').trim();
  return /^\(Press 'a' to accept\):?$/i.test(text);
}

/** `buffer` with escape sequences and backspaces removed from its last line only. */
function cleanLastLine(buffer: string): string {
  const start = buffer.lastIndexOf('\n') + 1;
  const lastLine = buffer.slice(start);
  const cleaned = lastLine.replace(TERMINAL_NOISE, '');
  return cleaned === lastLine ? buffer : buffer.slice(0, start) + cleaned;
}

/**
 * UTF-8 size of `buffer`, computed only when it could exceed `limit`: a string
 * of n UTF-16 units encodes to at most 3n bytes, and this runs on every poll.
 */
function bufferedBytes(buffer: string, limit: number): number {
  return buffer.length * 3 <= limit ? buffer.length : Buffer.byteLength(buffer, 'utf8');
}

/**
 * Escape a CLI line for typing into the interactive FortiOS shell. A bare `?`
 * triggers context help there instead of being inserted, so it is prefixed
 * with Ctrl-V ("take the next character literally").
 */
export function encodeForCli(line: string): string {
  return line.replace(/\?/g, `${LITERAL_NEXT}?`);
}

/**
 * Given the full buffer slice captured between sending `command` and matching the
 * prompt, strip: the echoed command, the trailing prompt line, and carriage
 * returns. Returns the "body" output that follows the echo.
 */
export function extractCommandOutput(slice: string, command: string): string {
  let body = slice.replace(/\r/g, '');
  const cmd = command.replace(/\r/g, '');
  const echoIdx = body.indexOf(cmd);
  if (echoIdx === 0 || echoIdx === 1) {
    // Exact echo (the device may put one stray character in front of it).
    const nl = body.indexOf('\n', echoIdx + cmd.length);
    body = nl >= 0 ? body.slice(nl + 1) : '';
  } else if (!cmd.includes('\n')) {
    // The echo was altered in transit (e.g. control characters around a `?`).
    // Still drop it, so that a value we typed is never mistaken for an error
    // message from the device.
    const firstToken = /^\S+/.exec(cmd.trim())?.[0];
    const nl = body.indexOf('\n');
    if (firstToken && nl >= 0 && body.slice(0, nl).trim().startsWith(firstToken)) {
      body = body.slice(nl + 1);
    }
  }
  // The last line is the prompt that ended the wait.
  const lastNl = body.lastIndexOf('\n');
  return lastNl >= 0 ? body.slice(0, lastNl + 1) : '';
}

/**
 * The part of a read command's output that precedes the first config line
 * (`config ...`, or a `#config-version`-style header). A failed `show` or `get`
 * prints its error there; everything after is device data.
 */
export function leadingNonConfigText(output: string): string {
  const lines = output.split('\n');
  const end = lines.findIndex((l) => /^\s*(config\s|#)/.test(l));
  return (end >= 0 ? lines.slice(0, end) : lines).join('\n');
}

function findError(output: string): string | undefined {
  for (const re of ERROR_PATTERNS) {
    const m = re.exec(output);
    if (m) return m[0];
  }
  return undefined;
}

/** Bare base64 form of a SHA256 fingerprint, for comparing two spellings of it. */
export function normaliseFingerprint(fp: string): string {
  return fp.trim().replace(/^SHA256:/i, '').replace(/=+$/, '');
}
