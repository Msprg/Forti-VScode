import * as vscode from 'vscode';
import { Document, parse } from '../parser';
import { Logger } from '../util/logger';
import { ProfileStore, ResolvedProfile } from './profileStore';
import { HostKeyError, normaliseFingerprint, SshClient } from './sshClient';

/**
 * Wraps a single SSH connection to a FortiGate and exposes the few high-level
 * operations the rest of the extension needs: fetch full config, fetch a subtree,
 * run a script, disconnect.
 *
 * The session is self-healing: every public operation first calls
 * `ensureConnected()` which re-establishes the SSH shell if it has been dropped
 * (FortiGate's `admintimeout` kills idle CLI sessions after ~5 minutes by
 * default). In addition we send a lightweight `get system status` keepalive
 * every `keepaliveMs` so an idle editor never hits the admin timeout in the
 * first place.
 */
export class FortigateSession implements vscode.Disposable {
  private ssh: SshClient | undefined;
  private cached: Document | undefined;
  private keepaliveTimer: NodeJS.Timeout | undefined;
  /** Default FortiOS `admintimeout` is 5 minutes; ping more often than that. */
  private readonly keepaliveMs = 3 * 60 * 1000;
  private reconnecting = false;
  private readonly emitter = new vscode.EventEmitter<void>();
  /** Fires whenever the underlying SSH connection state may have changed. */
  readonly onDidChangeConnection = this.emitter.event;
  private readonly documentEmitter = new vscode.EventEmitter<void>();
  /** Fires whenever the cached configuration has been re-read from the device. */
  readonly onDidChangeDocument = this.documentEmitter.event;

  constructor(
    public readonly profile: ResolvedProfile,
    private readonly logger: Logger,
  ) {}

  get connected(): boolean {
    return this.ssh?.isConnected ?? false;
  }

  async connect(): Promise<void> {
    if (this.ssh?.isConnected) return;
    const cfg = vscode.workspace.getConfiguration('fortigate');
    const promptRegexStr = cfg.get<string>('readyPromptRegex');
    const timeout = cfg.get<number>('commandTimeoutMs');
    const ssh = new SshClient({
      host: this.profile.host,
      port: this.profile.port,
      auth: {
        username: this.profile.username,
        password: this.profile.password,
        privateKey: this.profile.privateKey,
        passphrase: this.profile.passphrase,
      },
      hostKeyFingerprint: this.profile.hostKeyFingerprint,
      promptRegex: promptRegexStr ? new RegExp(promptRegexStr) : undefined,
      commandTimeoutMs: timeout,
      logger: this.logger,
    });
    ssh.onClose(() => {
      // The remote (or the network) closed the channel. Drop our handle so the
      // next operation triggers a full reconnect.
      if (this.ssh === ssh) {
        this.logger.warn('FortiGate SSH channel closed unexpectedly');
        this.ssh = undefined;
        this.clearKeepalive();
        this.emitter.fire();
      }
    });
    this.ssh = ssh;
    try {
      await ssh.connect();
    } catch (err) {
      // `SshClient.connect` has already torn the connection down; just make
      // sure we do not keep pointing at the dead client.
      if (this.ssh === ssh) this.ssh = undefined;
      throw err;
    }
    await this.disablePaging();
    this.scheduleKeepalive();
    this.emitter.fire();
  }

  async disconnect(): Promise<void> {
    this.clearKeepalive();
    const old = this.ssh;
    this.ssh = undefined;
    this.cached = undefined;
    if (old) {
      try {
        await old.disconnect();
      } catch {
        /* ignore */
      }
    }
    this.emitter.fire();
  }

  dispose(): void {
    this.emitter.dispose();
    this.documentEmitter.dispose();
    void this.disconnect();
  }

  /** Fetch the full `show` and parse into a Document. */
  async showAll(): Promise<Document> {
    const doc = await this.runWithReconnect(
      async () => {
        // Paging is disabled on connect via `config system console / set output standard`.
        // We avoid `| no-more` here: not all FortiOS versions support that pipe.
        const text = await this.ssh!.runCommand('show');
        return parse(text);
      },
      { retryOnDropMidCommand: true },
    );
    this.cached = doc;
    this.documentEmitter.fire();
    return doc;
  }

  /**
   * Fetch `show <path...>` for a single top-level path, parse and return the
   * resulting document (or an empty one if the block does not exist).
   */
  async showPath(path: string[]): Promise<Document> {
    return this.runWithReconnect(
      async () => {
        const text = await this.ssh!.runCommand(`show ${path.join(' ')}`);
        return parse(text);
      },
      { retryOnDropMidCommand: true },
    );
  }

  /**
   * Execute a script as-is. Reconnects first if the session has been dropped,
   * but never retries mid-flight because individual commands may have already
   * been applied on the device.
   *
   * If any line fails, the shell may still be inside the `config`/`edit`
   * context the script opened. Leaving it there would make the next `show`
   * return only that context, and a later `end` would commit the half-typed
   * edit. So we abort the open context and then drop the SSH connection
   * (which discards anything not yet saved); the next operation reconnects
   * into a clean top-level shell.
   */
  async runScript(lines: string[]): Promise<string> {
    try {
      return await this.runWithReconnect(async () => this.ssh!.runScript(lines), {
        retryOnDropMidCommand: false,
      });
    } catch (err) {
      this.logger.warn('FortiGate script failed; aborting the open config context and resetting the session');
      const ssh = this.ssh;
      if (ssh?.isConnected && !isConnectionError(err)) await ssh.abortConfig();
      await this.hardReset();
      throw err;
    }
  }

  /** Get the last cached Document from showAll(), if any. */
  cachedDocument(): Document | undefined {
    return this.cached;
  }

  /**
   * Ensure the SSH session is up, then run `fn`. Pre-emptive reconnects are
   * always safe (nothing has been written yet). Mid-flight drops are only
   * retried for idempotent read operations: `runScript` opts out because
   * earlier commands in a batch may already have taken effect on the device.
   */
  private async runWithReconnect<T>(
    fn: () => Promise<T>,
    opts: { retryOnDropMidCommand: boolean },
  ): Promise<T> {
    await this.ensureConnected();
    try {
      const result = await fn();
      this.scheduleKeepalive();
      return result;
    } catch (err) {
      if (!opts.retryOnDropMidCommand || !isConnectionError(err) || this.reconnecting) {
        throw err;
      }
      this.logger.warn('FortiGate session dropped mid-command; reconnecting and retrying once', err);
      await this.hardReset();
      await this.ensureConnected();
      const result = await fn();
      this.scheduleKeepalive();
      return result;
    }
  }

  private async ensureConnected(): Promise<void> {
    if (this.ssh?.isConnected) return;
    if (this.reconnecting) {
      // Wait for the ongoing reconnect to finish.
      while (this.reconnecting) await sleep(50);
      if (this.ssh?.isConnected) return;
    }
    this.reconnecting = true;
    try {
      await this.hardReset();
      this.logger.info('Reconnecting to FortiGate...');
      await this.connect();
    } finally {
      this.reconnecting = false;
    }
  }

  private async hardReset(): Promise<void> {
    this.clearKeepalive();
    const old = this.ssh;
    this.ssh = undefined;
    if (old) {
      try {
        await old.disconnect();
      } catch {
        /* ignore */
      }
    }
    this.emitter.fire();
  }

  /**
   * Tell the console to emit the full output without paging so `show` returns
   * everything in a single buffer. Non-fatal: if it fails, a very large config
   * may still be truncated at the --More-- pager.
   */
  private async disablePaging(): Promise<void> {
    if (!this.ssh?.isConnected) return;
    try {
      await this.ssh.runScript(['config system console', 'set output standard', 'end']);
    } catch (err) {
      this.logger.warn('Could not disable console paging', err);
      // Do not stay inside `config system console` if the script got that far.
      await this.ssh?.abortConfig();
    }
  }

  /**
   * Reset the CLI-level keepalive timer. The timer fires a trivial command
   * (`get system status`) just before FortiGate's default 5-minute
   * `admintimeout` would kill the shell, which resets the timeout server-side.
   */
  private scheduleKeepalive(): void {
    this.clearKeepalive();
    this.keepaliveTimer = setTimeout(() => {
      void this.sendKeepalive();
    }, this.keepaliveMs);
    // Node setTimeout keeps the event loop alive; `.unref()` so the extension
    // host can exit cleanly if everything else is idle.
    this.keepaliveTimer.unref?.();
  }

  private clearKeepalive(): void {
    if (this.keepaliveTimer) {
      clearTimeout(this.keepaliveTimer);
      this.keepaliveTimer = undefined;
    }
  }

  private async sendKeepalive(): Promise<void> {
    if (!this.ssh?.isConnected || this.reconnecting) return;
    try {
      await this.ssh.runCommand('get system status');
      this.logger.debug('FortiGate keepalive ok');
      this.scheduleKeepalive();
    } catch (err) {
      this.logger.warn('FortiGate keepalive failed; session will be reconnected on next use', err);
      await this.hardReset();
    }
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function isConnectionError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const m = err.message ?? '';
  return (
    m.includes('FortiGate session is not connected') ||
    m.includes('SSH channel is not open') ||
    m.includes('SSH channel closed') ||
    m.includes('Timed out after') ||
    m.includes('ECONNRESET') ||
    m.includes('ECONNREFUSED') ||
    m.includes('ETIMEDOUT') ||
    m.includes('socket hang up') ||
    m.includes('Client network socket disconnected') ||
    m.includes('Connection lost') ||
    /Not connected/i.test(m)
  );
}

/** The user backed out of a prompt (password, host key) that connecting needed. */
export class ConnectCancelledError extends Error {}

/**
 * Single active session at a time. Future work: map-of-sessions for multi-connect.
 */
export class SessionManager implements vscode.Disposable {
  private session: FortigateSession | undefined;
  private sessionSub: vscode.Disposable | undefined;
  private readonly emitter = new vscode.EventEmitter<FortigateSession | undefined>();

  readonly onDidChange = this.emitter.event;
  private readonly documentEmitter = new vscode.EventEmitter<void>();
  /** Fires whenever the active session's cached configuration was re-read from the device. */
  readonly onDidChangeDocument = this.documentEmitter.event;

  constructor(
    private readonly profiles: ProfileStore,
    private readonly logger: Logger,
  ) {}

  activeProfile(): ResolvedProfile | undefined {
    return this.session?.profile;
  }

  active(): FortigateSession | undefined {
    return this.session;
  }

  async connect(profileId: string): Promise<FortigateSession> {
    if (this.session) {
      await this.disconnect();
    }
    const profile = await this.resolveProfile(profileId);
    const session = new FortigateSession(profile, this.logger);
    try {
      try {
        await session.connect();
      } catch (err) {
        if (!(err instanceof HostKeyError) || err.reason !== 'unknown') throw err;
        // First contact with this device: nothing was sent yet. Ask the user to
        // confirm the fingerprint, pin it, and connect again with it enforced.
        await this.trustHostKey(profile, err.fingerprint);
        await session.connect();
      }
    } catch (err) {
      // Do not leak the half-built session (socket, timers, emitter).
      session.dispose();
      throw err;
    }
    this.sessionSub = vscode.Disposable.from(
      session.onDidChangeConnection(() => this.emitter.fire(session)),
      session.onDidChangeDocument(() => this.documentEmitter.fire()),
    );
    this.session = session;
    this.emitter.fire(session);
    return session;
  }

  /**
   * Load a profile with its secrets, asking for the password if none is saved.
   * The entered password only lives on the returned object.
   */
  async resolveProfile(profileId: string): Promise<ResolvedProfile> {
    const profile = await this.profiles.resolve(profileId);
    if ((profile.authMethod ?? 'password') === 'password' && profile.password === undefined) {
      const pw = await vscode.window.showInputBox({
        prompt: `Password for ${profile.username}@${profile.host}`,
        password: true,
        ignoreFocusOut: true,
        placeHolder: 'No password is saved for this profile — enter it for this session',
      });
      if (pw === undefined) {
        throw new ConnectCancelledError('FortiGate connect cancelled: no password provided.');
      }
      // Kept in memory only, on the session or terminal that uses this
      // profile. Their reconnects reuse the same value; a fresh
      // `SessionManager.connect()` (e.g. after disconnect) will re-resolve
      // from SecretStorage and prompt again.
      profile.password = pw;
    }
    return profile;
  }

  /**
   * Trust-on-first-use: show the fingerprint the device presented and, if the
   * user accepts it, pin it on the profile (both the in-memory copy used for
   * auto-reconnects and the stored one). Also used by interactive terminals. Throws if the user declines.
   */
  async trustHostKey(profile: ResolvedProfile, fingerprint: string): Promise<void> {
    // `profile` may be an older snapshot (a terminal that has been open for a
    // while). If a key was pinned in the meantime, that pin decides: never
    // present a changed key as a first contact, and never overwrite the pin.
    const pinned = this.profiles.get(profile.id)?.hostKeyFingerprint;
    if (pinned) {
      if (normaliseFingerprint(pinned) !== normaliseFingerprint(fingerprint)) {
        throw new HostKeyError('mismatch', fingerprint, pinned);
      }
      profile.hostKeyFingerprint = pinned;
      return;
    }
    const trust = 'Trust and Connect';
    const choice = await vscode.window.showWarningMessage(
      `The identity of FortiGate ${profile.host}:${profile.port ?? 22} has not been verified yet.`,
      {
        modal: true,
        detail:
          `SSH host key fingerprint:\n${fingerprint}\n\n` +
          'Check it against the device before continuing. If you trust it, it is saved ' +
          'in the profile and every later connection is refused unless the device ' +
          'presents the same key.',
      },
      trust,
    );
    if (choice !== trust) {
      throw new ConnectCancelledError('FortiGate connect cancelled: host key was not trusted.');
    }
    profile.hostKeyFingerprint = fingerprint;
    // Persist on the stored profile only; `profile` also carries resolved secrets.
    const stored = this.profiles.get(profile.id);
    if (stored) await this.profiles.upsert({ ...stored, hostKeyFingerprint: fingerprint });
  }

  async disconnect(): Promise<void> {
    const s = this.session;
    this.session = undefined;
    this.sessionSub?.dispose();
    this.sessionSub = undefined;
    if (s) {
      await s.disconnect();
      this.emitter.fire(undefined);
    }
  }

  dispose(): void {
    this.sessionSub?.dispose();
    void this.disconnect();
    this.emitter.dispose();
    this.documentEmitter.dispose();
  }
}
