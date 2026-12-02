import type { RawCommandOptions } from '../connection/sshClient';

/**
 * The slice of `SshClient` the runner needs. Kept as an interface so the runner
 * stays free of ssh2 and VS Code and can be driven by a fake in tests.
 */
export interface DiagnosticClient {
  readonly isConnected: boolean;
  connect(): Promise<void>;
  runRaw(
    command: string,
    opts?: RawCommandOptions,
  ): Promise<{ output: string; pagerStopped: boolean }>;
  disconnect(): Promise<void>;
  onClose(handler: () => void): void;
  /**
   * Tear the connection down at once. Preferred over `disconnect()` after a
   * failed command, because a shell stuck in a hung command may not answer an
   * orderly close for a long time.
   */
  destroy?(): void;
}

export interface DiagnosticsRunnerOptions {
  /** Builds a fresh, not yet connected client. Throws when there is no device to talk to. */
  createClient: () => DiagnosticClient | Promise<DiagnosticClient>;
  /** How long an unused connection is kept open. Default 60000. */
  idleMs?: number;
  /** Connect / disconnect / error notes. Never receives command output. */
  log?: (message: string) => void;
}

export interface DiagnosticResult {
  output: string;
  pagerStopped: boolean;
  durationMs: number;
}

const DEFAULT_IDLE_MS = 60_000;
/**
 * How many commands may wait behind the running one. Agents issue diagnostics
 * one or two at a time; a longer queue only means stale work that would still
 * reach the firewall long after it was asked for.
 */
export const MAX_QUEUED_COMMANDS = 8;
const DEFAULT_CANCEL_REASON = 'pending commands were dropped';

interface QueuedCommand {
  reject: (err: Error) => void;
}

/**
 * Runs agent-requested diagnostic commands on an SSH connection of their own.
 *
 * Why not the config session's shell: diagnostics (ping, traceroute, sniffer,
 * large `get` output) can hang or run long. On the shared prompt-driven shell a
 * timeout leaves the remote command running, and its late output would be
 * parsed as the result of the next command, possibly Apply's read-back
 * verification. Here a connection that misbehaves in any way is simply
 * destroyed, and the next command gets a clean shell.
 *
 * The runner never sends anything except the command it is given. In
 * particular it does NOT run the `config system console` paging script that
 * `FortigateSession.disablePaging()` sends: that would be a config change
 * issued on behalf of an agent. Paging is dealt with by `SshClient.runRaw`,
 * which leaves the pager with a single `q` and reports `pagerStopped`.
 *
 * Commands are never retried: one may have changed session-local state before
 * it failed, and the agent can re-issue it knowingly.
 *
 * The connection is closed after `idleMs` without a command, so that a second
 * admin session is not held open (FortiGates limit concurrent admin logins).
 *
 * Revocation. Commands wait in a queue, and a queued command would otherwise
 * open a fresh admin session and run minutes after the administrator disabled
 * agent access, rotated the token or switched device. `cancelPending()` and
 * `close()` therefore drop everything that has not been sent yet, and the
 * queue is capped so that an agent cannot pile up work behind a slow command.
 */
export class DiagnosticsRunner {
  private readonly idleMs: number;
  private client: DiagnosticClient | undefined;
  private queue: Promise<void> = Promise.resolve();
  private idleTimer: ReturnType<typeof setTimeout> | undefined;
  private disposed = false;
  /**
   * Bumped by every cancellation. A command remembers the value it was
   * accepted under and is refused once the two differ, which also catches the
   * one that had started but was still waiting for its connection.
   */
  private generation = 0;
  private cancelReason = DEFAULT_CANCEL_REASON;
  /** Accepted commands that have not started yet. */
  private readonly waiting = new Set<QueuedCommand>();
  /** Set while a command is being executed; lets close() fail it at once. */
  private inFlight: { abort: (err: Error) => void } | undefined;

  constructor(private readonly options: DiagnosticsRunnerOptions) {
    this.idleMs = options.idleMs ?? DEFAULT_IDLE_MS;
  }

  /**
   * Run one command; calls are serialised. Rejects with the client's own error
   * (timeout, output limit, closed channel, failed connect) after tearing the
   * connection down.
   *
   * At most `MAX_QUEUED_COMMANDS` commands may wait behind the running one; a
   * call beyond that is rejected immediately, without being queued. A command
   * dropped by `cancelPending()` or `close()` rejects with
   * "Diagnostics cancelled: <reason>" and is never sent.
   */
  run(
    command: string,
    opts: { timeoutMs: number; maxOutputBytes: number },
  ): Promise<DiagnosticResult> {
    if (this.disposed) return Promise.reject(disposedError());
    if (this.waiting.size + (this.inFlight ? 1 : 0) >= MAX_QUEUED_COMMANDS + 1) {
      return Promise.reject(
        new Error(
          `Too many diagnostic commands are waiting (limit: ${MAX_QUEUED_COMMANDS} queued behind the running one). ` +
            'Wait for earlier commands to finish before sending more.',
        ),
      );
    }
    const generation = this.generation;
    return new Promise<DiagnosticResult>((resolve, reject) => {
      const entry: QueuedCommand = { reject };
      this.waiting.add(entry);
      // Never rejects, so one command's failure cannot break the chain for
      // the commands behind it.
      const task = async (): Promise<void> => {
        // Cancelled (and already rejected) while it waited.
        if (!this.waiting.delete(entry)) return;
        try {
          resolve(await this.execute(command, opts, generation));
        } catch (err) {
          reject(err);
        }
      };
      this.queue = this.queue.then(task);
    });
  }

  /**
   * Drop every command that has not been sent to the device yet. Each of them
   * rejects at once with "Diagnostics cancelled: <reason>", and none of them
   * connects. That includes a command that had started but was still setting
   * up its connection: it is refused before anything is sent.
   *
   * A command already running on the device is left alone; `close()` is what
   * aborts it. The runner stays usable for new `run()` calls.
   */
  cancelPending(reason?: string): void {
    this.generation++;
    this.cancelReason = reason?.trim() || DEFAULT_CANCEL_REASON;
    if (this.waiting.size === 0) return;
    const err = cancelledError(this.cancelReason);
    const dropped = [...this.waiting];
    this.waiting.clear();
    this.log(`Diagnostics cancelled, ${dropped.length} queued command(s) dropped: ${this.cancelReason}`);
    for (const entry of dropped) entry.reject(err);
  }

  /**
   * Revoke: drop all queued commands (see `cancelPending`), abort the command
   * in flight, if any, by destroying its connection, and close the connection.
   * Nothing that was requested before this call is sent to the device after
   * it.
   *
   * The runner itself stays usable: a `run()` made after `close()` connects
   * again and works normally.
   */
  async close(reason?: string): Promise<void> {
    this.cancelPending(reason ?? 'the diagnostics connection was closed');
    const inFlight = this.inFlight;
    if (!inFlight) {
      await this.closeConnection();
      return;
    }
    // An orderly disconnect could wait a long time on a shell that is busy
    // with the command, so the connection is destroyed, and the command is
    // failed here whether or not the client reports the loss itself.
    this.clearIdleTimer();
    const client = this.client;
    this.client = undefined;
    if (client) {
      this.log('Diagnostics connection closed, the running command was aborted');
      this.teardown(client);
    }
    inFlight.abort(cancelledError(this.cancelReason));
  }

  /** Synchronous best-effort teardown. Afterwards `run()` rejects. */
  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.generation++;
    this.clearIdleTimer();
    const dropped = [...this.waiting];
    this.waiting.clear();
    for (const entry of dropped) entry.reject(disposedError());
    const client = this.client;
    this.client = undefined;
    if (client) this.teardown(client);
  }

  /** Orderly close of a connection nothing is running on. Leaves the queue alone. */
  private async closeConnection(): Promise<void> {
    this.clearIdleTimer();
    const client = this.client;
    if (!client) return;
    this.client = undefined;
    this.log('Diagnostics connection closed');
    try {
      await client.disconnect();
    } catch (err) {
      this.log(`Diagnostics disconnect failed: ${message(err)}`);
    }
  }

  private async execute(
    command: string,
    opts: { timeoutMs: number; maxOutputBytes: number },
    generation: number,
  ): Promise<DiagnosticResult> {
    // Queued behind a command when dispose() came.
    if (this.disposed) throw disposedError();
    this.clearIdleTimer();

    let abort!: (err: Error) => void;
    const aborted = new Promise<never>((_resolve, reject) => (abort = reject));
    // Only ever raced against: an abort that arrives while connecting, or
    // after the command settled, must not become an unhandled rejection.
    aborted.catch(() => undefined);
    const inFlight = { abort };
    this.inFlight = inFlight;

    let client: DiagnosticClient | undefined;
    try {
      client = await this.acquire(generation);
      const started = Date.now();
      const running = client.runRaw(command, {
        timeoutMs: opts.timeoutMs,
        maxOutputBytes: opts.maxOutputBytes,
      });
      // When the abort wins the race, the command's own late failure has
      // nobody left to report to.
      running.catch(() => undefined);
      const { output, pagerStopped } = await Promise.race([running, aborted]);
      return { output, pagerStopped, durationMs: Date.now() - started };
    } catch (err) {
      if (client) {
        // Whatever went wrong, the shell can no longer be trusted: the command
        // may still be running and would answer in place of the next one.
        this.log(`Diagnostic command failed, dropping the connection: ${message(err)}`);
        if (this.client === client) this.client = undefined;
        this.teardown(client);
      }
      throw err;
    } finally {
      if (this.inFlight === inFlight) this.inFlight = undefined;
      this.armIdleTimer();
    }
  }

  /** The open client, or a newly connected one. */
  private async acquire(generation: number): Promise<DiagnosticClient> {
    if (this.client?.isConnected) return this.client;
    if (this.client) {
      // Closed without telling us; make sure nothing of it lingers.
      this.teardown(this.client);
      this.client = undefined;
    }

    let client: DiagnosticClient;
    try {
      client = await this.options.createClient();
    } catch (err) {
      this.log(`Diagnostics connection could not be set up: ${message(err)}`);
      throw err;
    }
    // Cancelled while the client was being built (credentials looked up):
    // do not even open the session.
    if (this.disposed || generation !== this.generation) {
      this.teardown(client);
      throw this.disposed ? disposedError() : cancelledError(this.cancelReason);
    }
    client.onClose(() => {
      if (this.client !== client) return;
      this.client = undefined;
      this.clearIdleTimer();
      this.log('Diagnostics connection was closed by the device');
    });
    try {
      await client.connect();
    } catch (err) {
      this.log(`Diagnostics connection failed: ${message(err)}`);
      this.teardown(client);
      throw err;
    }
    if (this.disposed) {
      this.teardown(client);
      throw disposedError();
    }
    // Cancelled while connecting: the command must not be sent, and a session
    // nobody is asking for any more must not stay open.
    if (generation !== this.generation) {
      this.teardown(client);
      throw cancelledError(this.cancelReason);
    }
    this.client = client;
    this.log('Diagnostics connection opened');
    return client;
  }

  /** Get rid of a client without waiting for it and without ever throwing. */
  private teardown(client: DiagnosticClient): void {
    try {
      if (client.destroy) {
        client.destroy();
      } else {
        client.disconnect().catch(() => undefined);
      }
    } catch {
      /* ignore */
    }
  }

  private armIdleTimer(): void {
    this.clearIdleTimer();
    if (!this.client || this.disposed) return;
    this.idleTimer = setTimeout(() => {
      this.idleTimer = undefined;
      this.log('Diagnostics connection idle');
      // Not close(): going idle is no reason to cancel anything.
      void this.closeConnection();
    }, this.idleMs);
    // An open diagnostics connection must not keep the process alive.
    this.idleTimer.unref?.();
  }

  private clearIdleTimer(): void {
    if (this.idleTimer !== undefined) {
      clearTimeout(this.idleTimer);
      this.idleTimer = undefined;
    }
  }

  private log(text: string): void {
    try {
      this.options.log?.(text);
    } catch {
      /* a broken log sink must not fail a command */
    }
  }
}

function cancelledError(reason: string): Error {
  return new Error(`Diagnostics cancelled: ${reason}`);
}

function disposedError(): Error {
  return new Error('The diagnostics runner has been disposed');
}

function message(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
