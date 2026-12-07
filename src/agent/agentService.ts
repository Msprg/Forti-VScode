/**
 * The VS Code side of agent access: owns the loopback MCP server, its token and
 * settings, the audit log, and the `AgentBackend` the tools run against.
 *
 * What an agent can reach is decided in two places, and neither is here:
 * `backend.ts` (the interface has no apply, no script execution, no
 * credentials) and `tools.ts`. This module only wires that surface to the live
 * session and staging area. It must never import `commit/applyRunner` or call
 * `runScript`: applying stays with the human administrator.
 */
import { execFile } from 'child_process';
import { randomBytes } from 'crypto';
import * as fs from 'fs';
import * as vscode from 'vscode';
import { FortigateSession, SessionManager } from '../connection/session';
import { SshClient } from '../connection/sshClient';
import { Document } from '../parser';
import { StagedChanges, StagedOverride, StagedTarget } from '../staging/stagedChanges';
import { Logger } from '../util/logger';
import { redactCliText, redactText } from '../util/redact';
import { notificationSafe, singleLine } from '../util/safeText';
import { stagedNoticeText } from '../commit/reviewGate';
import { AgentBackend, AgentSettings, BackendStatus, CommandMode, PendingOverride } from './backend';
import { DiagnosticClient, DiagnosticsRunner } from './diagnosticsRunner';
import { ApprovalGate, portInUseMessage, RequestLedger } from './guards';
import { HttpTransport } from './httpTransport';
import { McpServer, ToolCallEvent, ToolError } from './mcpServer';
import { createTools, SERVER_INSTRUCTIONS } from './tools';

const SETTINGS_SECTION = 'fortigate.agent';
const TOKEN_SECRET = 'fortigate.agent.token';
/** globalState key of the port chosen when `fortigate.agent.port` is 0. */
const PORT_STATE = 'fortigate.agent.port';
const MCP_PATH = '/mcp';
/** Name under which the server is registered with MCP clients. */
const SERVER_NAME = 'fortigate';
const SERVER_TITLE = 'FortiGate Live Config';
const PROVIDER_ID = 'fortigate.agentMcp';

const APPROVAL_TIMEOUT_MS = 60_000;
/** After a denied or expired approval request, further requests are refused unasked for this long. */
const APPROVAL_COOLDOWN_MS = 30_000;
const STAGE_NOTICE_DELAY_MS = 1500;
const CLAUDE_CLI_TIMEOUT_MS = 20_000;
/** A misbehaving local process must not be able to flood the audit channel. */
const MAX_REJECT_LINES_PER_MINUTE = 20;

const COMMAND_MODES: readonly CommandMode[] = ['off', 'allowlist', 'ask', 'askAlways'];

export interface AgentState {
  /** `fortigate.agent.enabled`, as set in the user's own settings. */
  enabled: boolean;
  listening: boolean;
  port?: number;
  error?: string;
}

// Re-exported for callers that already import it from here.
export { singleLine } from '../util/safeText';

/**
 * Read one `fortigate.agent.*` setting from the user's own settings only.
 * The settings are declared application-scoped, so a workspace (for example a
 * cloned repository's `.vscode/settings.json`) cannot set them; going through
 * `inspect()` keeps that true on a host that would merge workspace values anyway.
 */
function userSetting(key: string): unknown {
  const info = vscode.workspace.getConfiguration(SETTINGS_SECTION).inspect<unknown>(key);
  return info?.globalValue ?? info?.defaultValue;
}

function boolSetting(key: string, fallback: boolean): boolean {
  const v = userSetting(key);
  return typeof v === 'boolean' ? v : fallback;
}

function intSetting(key: string, fallback: number, min: number, max: number): number {
  const v = userSetting(key);
  if (typeof v !== 'number' || !Number.isInteger(v)) return fallback;
  return Math.min(max, Math.max(min, v));
}

function readAgentSettings(): AgentSettings {
  const mode = userSetting('commands');
  const extra = userSetting('extraAllowedCommands');
  return {
    allowStaging: boolSetting('allowStaging', true),
    commandMode: COMMAND_MODES.includes(mode as CommandMode) ? (mode as CommandMode) : 'allowlist',
    extraAllowedCommands: Array.isArray(extra)
      ? extra.filter((x): x is string => typeof x === 'string')
      : [],
    redactSecrets: boolSetting('redactSecrets', true),
    maxOutputChars: intSetting('maxOutputChars', 40000, 2000, 200000),
  };
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function describeTarget(target: StagedTarget): string {
  const path = singleLine(target.path.join(' '), 120);
  return target.kind === 'entry' ? `${path} / edit ${singleLine(target.name, 80)}` : path;
}

/**
 * Arguments as written to the audit log: long strings cut, and staged scripts
 * passed through secret redaction first, since the log is an ordinary output
 * channel. Command lines are kept whole so the log shows exactly what was asked.
 */
function auditValue(tool: string, key: string, value: unknown, depth = 0): unknown {
  if (typeof value === 'string') {
    let text = value;
    if (tool === 'fortigate_stage_changes' && key === 'script') {
      // redactCliText follows multi-line quoted secrets; redactText covers the plain `set` lines.
      text = redactText(redactCliText(text));
    }
    const max = tool === 'fortigate_run_command' && key === 'command' ? 2000 : 300;
    return text.length > max ? `${text.slice(0, max)}...[+${text.length - max} chars]` : text;
  }
  if (depth > 4) return '[...]';
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => auditValue(tool, key, v, depth + 1));
  if (typeof value === 'object' && value !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = auditValue(tool, k, v, depth + 1);
    return out;
  }
  return value;
}

export class AgentService implements vscode.Disposable {
  private readonly sessions: SessionManager;
  private readonly staged: StagedChanges;
  private readonly logger: Logger;
  private readonly channel: vscode.OutputChannel;
  private readonly emitter = new vscode.EventEmitter<void>();
  readonly onDidChangeState = this.emitter.event;
  private readonly subs: vscode.Disposable[] = [];

  private readonly server: McpServer;
  private readonly runner: DiagnosticsRunner;
  private readonly version: string;
  private transport: HttpTransport | undefined;
  private current: AgentState = { enabled: false, listening: false };
  private token: string | undefined;
  /** Start/stop requests run one after another so two triggers cannot interleave. */
  private queue: Promise<unknown> = Promise.resolve();
  private disposed = false;

  private configLoadedAt: number | undefined;
  /** The session whose document `configLoadedAt` and the diagnostics connection belong to. */
  private knownSession: FortigateSession | undefined;

  private readonly approvals: ApprovalGate;
  /** Which device session each queued diagnostic was requested for. */
  private readonly diagnosticRequests = new RequestLedger<FortigateSession>();
  private stageNotice: { count: number; timer: NodeJS.Timeout } | undefined;
  private rejectWindow = { started: 0, lines: 0 };

  constructor(
    private readonly context: vscode.ExtensionContext,
    deps: { sessions: SessionManager; staged: StagedChanges; logger: Logger },
  ) {
    this.sessions = deps.sessions;
    this.staged = deps.staged;
    this.logger = deps.logger;
    this.channel = vscode.window.createOutputChannel('FortiGate Agent');
    const packageJson = context.extension?.packageJSON as { version?: unknown } | undefined;
    this.version = typeof packageJson?.version === 'string' ? packageJson.version : '0.0.0';

    this.approvals = new ApprovalGate({
      prompt: (command, reason) => this.showApprovalDialog(command, reason),
      log: (message) => this.audit(message),
      timeoutMs: APPROVAL_TIMEOUT_MS,
      cooldownMs: APPROVAL_COOLDOWN_MS,
    });

    this.runner = new DiagnosticsRunner({
      createClient: () => this.createDiagnosticClient(),
      log: (message) => this.audit(`diagnostics: ${message}`),
    });

    const backend = this.createBackend();
    this.server = new McpServer({
      name: SERVER_NAME,
      title: SERVER_TITLE,
      version: this.version,
      instructions: SERVER_INSTRUCTIONS,
      tools: () => createTools(backend),
      onToolCall: (e) => this.auditToolCall(e),
    });

    this.subs.push(
      this.sessions.onDidChange((session) => this.onSessionChanged(session)),
      this.sessions.onDidChangeDocument(() => {
        this.configLoadedAt = Date.now();
      }),
      vscode.workspace.onDidChangeConfiguration((e) => {
        if (
          e.affectsConfiguration(`${SETTINGS_SECTION}.enabled`) ||
          e.affectsConfiguration(`${SETTINGS_SECTION}.port`)
        ) {
          void this.sync().catch((err) => this.logger.error('Agent server update failed', err));
        }
      }),
      // Another window rotated the token: keep serving with the current one.
      context.secrets.onDidChange((e) => {
        if (e.key === TOKEN_SECRET) void this.reloadToken();
      }),
    );
    this.registerDefinitionProvider();
  }

  /** Called on activation; starts the server only if `fortigate.agent.enabled`. */
  start(): Promise<void> {
    return this.sync();
  }

  state(): AgentState {
    return { ...this.current };
  }

  showLog(): void {
    this.channel.show(true);
  }

  dispose(): void {
    this.disposed = true;
    if (this.stageNotice) clearTimeout(this.stageNotice.timer);
    this.stageNotice = undefined;
    this.approvals.dispose();
    this.runner.dispose();
    const transport = this.transport;
    this.transport = undefined;
    if (transport) void transport.stop().catch(() => undefined);
    for (const s of this.subs) s.dispose();
    this.emitter.dispose();
    this.channel.dispose();
  }

  // ---------------------------------------------------------------- server

  /** Bring the listener in line with the settings. `force` restarts a running one. */
  private sync(force = false): Promise<void> {
    const run = this.queue.then(() => this.reconcile(force));
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async reconcile(force: boolean): Promise<void> {
    if (this.disposed) return;
    if (!boolSetting('enabled', false)) {
      await this.stopListening();
      // Also when nothing was listening: no diagnostic may outlive "off".
      await this.closeDiagnostics();
      this.setState({ enabled: false, listening: false });
      return;
    }

    const port = this.desiredPort();
    const running = this.transport?.port;
    if (!force && running !== undefined && (port === 0 || port === running)) {
      this.setState({ enabled: true, listening: true, port: running });
      return;
    }
    await this.stopListening();
    await this.ensureToken();

    const transport = new HttpTransport({
      port,
      // An empty token makes the transport refuse everything.
      token: () => this.token ?? '',
      handler: (req) => this.server.handle(req),
      path: MCP_PATH,
      onReject: (reason) => this.auditReject(reason),
    });
    try {
      const actual = await transport.start();
      if (this.disposed) {
        await transport.stop();
        return;
      }
      this.transport = transport;
      // Remember a freely chosen port: the agent's configuration names it and
      // must stay valid across restarts.
      if (configuredPort() === 0) await this.context.globalState.update(PORT_STATE, actual);
      this.audit(`server started on 127.0.0.1:${actual}`);
      this.setState({ enabled: true, listening: true, port: actual });
    } catch (err) {
      const inUse = (err as NodeJS.ErrnoException | undefined)?.code === 'EADDRINUSE';
      // No silent fallback to another port: the registered agents would keep
      // talking to whoever owns this one. Who that is cannot be told from
      // here, so the message does not pretend to know.
      const error = inUse ? portInUseMessage(port) : errorMessage(err);
      this.audit(`server could not start: ${error}`);
      this.setState({ enabled: true, listening: false, port: port || undefined, error });
      if (!inUse) this.logger.error('FortiGate agent server could not start', err);
      // Shown on every failed start, not once: the administrator must not be
      // left believing that the agents they see working are served by this
      // window. The status bar keeps showing the state afterwards.
      void vscode.window.showWarningMessage(
        `FortiGate agent access is NOT running in this window: ${notificationSafe(error, 400)}`,
      );
    }
  }

  /** The configured port, else the one remembered from an earlier start, else 0 (any free port). */
  private desiredPort(): number {
    const configured = configuredPort();
    if (configured !== 0) return configured;
    const remembered = this.context.globalState.get<unknown>(PORT_STATE);
    return typeof remembered === 'number' && Number.isInteger(remembered) && remembered > 0 && remembered < 65536
      ? remembered
      : 0;
  }

  private async stopListening(): Promise<void> {
    const transport = this.transport;
    this.transport = undefined;
    if (!transport) return;
    try {
      await transport.stop();
    } catch (err) {
      this.logger.warn('FortiGate agent server did not stop cleanly', err);
    }
    this.audit('server stopped');
    // Nobody is left to run diagnostics for. Tool calls already in flight are
    // not stopped by closing the listener, so what they queued is dropped here.
    await this.closeDiagnostics();
  }

  /**
   * Close the diagnostics connection and drop the commands queued for it.
   * Called whenever the reason those commands were accepted is gone: access
   * was disabled, the token was replaced, or the device session changed.
   */
  private async closeDiagnostics(): Promise<void> {
    try {
      await this.runner.close();
    } catch (err) {
      this.logger.warn('FortiGate diagnostics connection did not close cleanly', err);
    }
  }

  /** True while agents are meant to be served: enabled in the settings and listening. */
  private serving(): boolean {
    return !this.disposed && this.transport !== undefined && boolSetting('enabled', false);
  }

  private setState(next: AgentState): void {
    const changed =
      next.enabled !== this.current.enabled ||
      next.listening !== this.current.listening ||
      next.port !== this.current.port ||
      next.error !== this.current.error;
    this.current = next;
    if (changed && !this.disposed) this.emitter.fire();
  }

  // ----------------------------------------------------------------- token

  private async ensureToken(): Promise<string> {
    const stored = await this.context.secrets.get(TOKEN_SECRET);
    if (stored) {
      this.token = stored;
      return stored;
    }
    return this.newToken();
  }

  private async newToken(): Promise<string> {
    const token = randomBytes(32).toString('base64url');
    this.token = token;
    await this.context.secrets.store(TOKEN_SECRET, token);
    return token;
  }

  private async reloadToken(): Promise<void> {
    try {
      const stored = await this.context.secrets.get(TOKEN_SECRET);
      if (!stored || stored === this.token) return;
      this.token = stored;
      // Work accepted under the previous token is not carried over.
      await this.closeDiagnostics();
      // The definition handed to VS Code's own agents carries the token.
      if (!this.disposed) this.emitter.fire();
    } catch (err) {
      this.logger.warn('Could not reload the FortiGate agent token', err);
    }
  }

  /** URL and token of the running server, or undefined while it is not listening. */
  private endpoint(): { url: string; token: string } | undefined {
    const port = this.transport?.port;
    if (port === undefined || !this.token) return undefined;
    return { url: `http://127.0.0.1:${port}${MCP_PATH}`, token: this.token };
  }

  // ----------------------------------------------- VS Code's own MCP clients

  /**
   * Offer the server to agents built into VS Code (1.101+). Feature-detected at
   * runtime because the extension still supports hosts without the API.
   */
  private registerDefinitionProvider(): void {
    const api = vscode as unknown as {
      lm?: { registerMcpServerDefinitionProvider?: unknown };
      McpHttpServerDefinition?: unknown;
    };
    if (
      typeof api.lm?.registerMcpServerDefinitionProvider !== 'function' ||
      typeof api.McpHttpServerDefinition !== 'function'
    ) {
      return;
    }
    try {
      this.subs.push(
        vscode.lm.registerMcpServerDefinitionProvider(PROVIDER_ID, {
          onDidChangeMcpServerDefinitions: this.onDidChangeState,
          provideMcpServerDefinitions: () => {
            const endpoint = this.endpoint();
            if (!endpoint) return [];
            return [
              new vscode.McpHttpServerDefinition(
                SERVER_TITLE,
                vscode.Uri.parse(endpoint.url),
                { Authorization: `Bearer ${endpoint.token}` },
                this.version,
              ),
            ];
          },
        }),
      );
    } catch (err) {
      this.logger.warn('Could not register the FortiGate MCP server definition provider', err);
    }
  }

  // ----------------------------------------------------------------- audit

  private audit(message: string): void {
    if (this.disposed) return;
    this.channel.appendLine(`[${new Date().toISOString()}] ${message}`);
  }

  private auditToolCall(e: ToolCallEvent): void {
    let args: string;
    try {
      args = JSON.stringify(auditValue(e.tool, '', e.args));
    } catch {
      args = '[unserialisable]';
    }
    const client = singleLine(e.clientName ?? 'unknown', 80);
    const outcome = e.isError ? (e.error ? `error (${singleLine(e.error, 300)})` : 'error') : 'ok';
    this.audit(
      `client=${JSON.stringify(client)} tool=${singleLine(e.tool, 80)} args=${args} -> ${outcome}, ` +
        `${e.resultChars} chars, ${e.durationMs} ms`,
    );
  }

  private auditReject(reason: string): void {
    const now = Date.now();
    if (now - this.rejectWindow.started > 60_000) this.rejectWindow = { started: now, lines: 0 };
    this.rejectWindow.lines++;
    if (this.rejectWindow.lines > MAX_REJECT_LINES_PER_MINUTE) return;
    if (this.rejectWindow.lines === MAX_REJECT_LINES_PER_MINUTE) {
      this.audit('request rejected: further rejections in this minute are not logged');
      return;
    }
    this.audit(`request rejected: ${singleLine(reason, 300)}`);
  }

  // --------------------------------------------------------------- backend

  private onSessionChanged(session: FortigateSession | undefined): void {
    // Fires for connection changes of the same session too. A diagnostics
    // connection, and anything queued for it, must never outlive its device
    // session nor carry over to the next device, so it goes whenever the
    // session is a different one, is gone, or has lost its connection.
    if (session !== this.knownSession || !session?.connected) void this.closeDiagnostics();
    if (session === this.knownSession) return;
    this.knownSession = session;
    this.configLoadedAt = undefined;
  }

  /**
   * A fresh SSH connection for diagnostics, with the credentials the session
   * already holds in memory. Never prompts and never trusts a new host key:
   * without the fingerprint pinned by the administrator the connect fails.
   */
  private createDiagnosticClient(): DiagnosticClient {
    // The runner asks for a connection when a queued command's turn comes,
    // which can be long after the tool call was accepted.
    if (!this.serving()) throw new ToolError('Agent access is disabled.');
    const session = this.sessions.active();
    const active = this.sessions.activeProfile();
    if (!session || !active) throw new ToolError('Not connected to a FortiGate.');
    if (this.diagnosticRequests.current() !== session) {
      throw new ToolError('The FortiGate session changed; the command was not run.');
    }
    const profile = { ...active };
    const cfg = vscode.workspace.getConfiguration('fortigate');
    const promptRegex = cfg.get<string>('readyPromptRegex');
    const ssh = new SshClient({
      host: profile.host,
      port: profile.port,
      auth: {
        username: profile.username,
        password: profile.password,
        privateKey: profile.privateKey,
        passphrase: profile.passphrase,
      },
      hostKeyFingerprint: profile.hostKeyFingerprint,
      promptRegex: promptRegex ? new RegExp(promptRegex) : undefined,
      commandTimeoutMs: cfg.get<number>('commandTimeoutMs'),
      logger: this.logger,
    });
    const sessions = this.sessions;
    // Only the four operations diagnostics need are passed on, and each command
    // re-checks that agent access is still on and that three things are the
    // same object: the device session this connection was opened for, the one
    // active now, and the one that was active when the agent asked for the
    // command. A connect or a queued command that was in flight while the
    // administrator switched devices must reach neither the previous device
    // nor the next one.
    return {
      get isConnected() {
        return ssh.isConnected;
      },
      connect: () => ssh.connect(),
      runRaw: async (command, opts) => {
        if (!this.serving()) {
          ssh.destroy();
          throw new ToolError('Agent access is disabled.');
        }
        if (sessions.active() !== session || this.diagnosticRequests.current() !== session) {
          ssh.destroy();
          throw new ToolError('The FortiGate session changed; the command was not run.');
        }
        return ssh.runRaw(command, opts);
      },
      disconnect: () => ssh.disconnect(),
      onClose: (handler) => ssh.onClose(handler),
      destroy: () => ssh.destroy(),
    };
  }

  private createBackend(): AgentBackend {
    const sessions = this.sessions;
    const staged = this.staged;
    return {
      status: (): BackendStatus => {
        const session = sessions.active();
        if (!session) return { connected: false, reconnecting: false, configLoaded: false };
        const p = session.profile;
        const configLoaded = session.cachedDocument() !== undefined;
        return {
          connected: session.connected,
          reconnecting: !session.connected,
          // Identity only; credentials never cross this boundary.
          profile: { id: p.id, name: p.name ?? p.id, host: p.host },
          workspace: vscode.workspace.name,
          configLoaded,
          configLoadedAt: configLoaded ? this.configLoadedAt : undefined,
        };
      },
      settings: () => readAgentSettings(),
      deviceDocument: (): Document | undefined => sessions.active()?.cachedDocument(),
      stagedDocument: (): Document | undefined => {
        const device = sessions.active()?.cachedDocument();
        return device ? staged.compose(device) : undefined;
      },
      refreshConfig: async (): Promise<void> => {
        const session = sessions.active();
        if (!session) throw new ToolError('Not connected to a FortiGate.');
        // A re-read replaces the configuration the administrator is looking at.
        if (staged.reviewLocked) {
          throw new ToolError(
            'The administrator is reviewing or applying staged changes; the configuration cannot be refreshed now.',
          );
        }
        await session.showAll();
      },
      runDiagnostic: async (command, opts) => {
        if (!this.serving()) throw new ToolError('Agent access is disabled.');
        // The session the agent is asking about, pinned now: the command may
        // wait in the runner's queue while the administrator switches devices.
        const session = sessions.active();
        if (!session) throw new ToolError('Not connected to a FortiGate.');
        return this.diagnosticRequests.track(session, () => this.runner.run(command, opts));
      },
      requestCommandApproval: (command, reason) => this.requestCommandApproval(command, reason),
      pending: (): PendingOverride[] =>
        staged.list().map((o) => {
          const target: StagedTarget =
            o.kind === 'entry'
              ? { kind: 'entry', path: o.path.slice(), name: o.name }
              : { kind: 'block', path: o.path.slice() };
          return { target, origin: o.origin ?? 'user', note: o.note };
        }),
      reviewLocked: () => staged.reviewLocked,
      stage: (overrides: StagedOverride[], note: string): void => {
        this.assertStagingOpen();
        if (overrides.length === 0) return;
        staged.setMany(overrides, 'agent', note);
        this.announceStaged(overrides.length);
      },
      unstage: (targets: StagedTarget[]): void => {
        this.assertStagingOpen();
        for (const target of targets) staged.delete(target);
      },
    };
  }

  private assertStagingOpen(): void {
    if (!readAgentSettings().allowStaging) {
      throw new ToolError('Staging is disabled by the administrator (fortigate.agent.allowStaging).');
    }
    if (this.staged.reviewLocked) {
      throw new ToolError(
        'The administrator is reviewing or applying the staged changes; staging is locked until that is finished.',
      );
    }
  }

  /**
   * Ask the administrator about one exact command line. Whether a dialog is
   * shown at all is decided by the `ApprovalGate`: one dialog at a time, one
   * request waiting, a pause after every denial, and a 60 second limit.
   */
  private requestCommandApproval(command: string, reason: string): Promise<boolean> {
    if (!this.serving()) {
      this.audit(`approval refused without asking (agent access is off): ${JSON.stringify(singleLine(command, 600))}`);
      return Promise.resolve(false);
    }
    return this.approvals.request(singleLine(command, 2000), reason);
  }

  /**
   * The approval dialog. `Deny` comes first on purpose: in a modal VS Code
   * message the first item is the default button, the one Enter activates, so
   * an administrator who is typing when the dialog appears denies by accident
   * rather than approves. Esc and the Cancel button VS Code adds resolve
   * undefined, which is a denial as well. (`Deny` must stay a plain item:
   * marked `isCloseAffordance` it would be moved last and `Run Once` would
   * become the default.)
   */
  private async showApprovalDialog(command: string, reason: string): Promise<boolean> {
    const deny = 'Deny';
    const runOnce = 'Run Once';
    const choice = await vscode.window.showWarningMessage(
      'An AI agent asks to run a command on the FortiGate that is not on the allowlist.',
      {
        modal: true,
        detail:
          `Command line that will be typed on the device:\n${command}\n\n` +
          `Why approval is needed: ${singleLine(reason, 600)}\n\n` +
          'The extension cannot tell whether this command changes the device. ' +
          'It runs once, exactly as shown, with your session\'s credentials. ' +
          'This request expires after 60 seconds; denying it pauses further requests for 30 seconds.',
      },
      deny,
      runOnce,
    );
    return choice === runOnce;
  }

  /**
   * One notification for a burst of staging calls instead of one per call.
   *
   * The text is fixed apart from the count. The agent's note is NOT shown
   * here: a non-modal notification turns `[label](command:...)` into a link
   * that runs any VS Code command, so agent-written text in it would let the
   * agent choose both the label and the command. The note is shown in the
   * preview header and in the Apply dialog's detail, which are plain text.
   */
  private announceStaged(count: number): void {
    if (this.stageNotice) {
      this.stageNotice.count += count;
      return;
    }
    const timer = setTimeout(() => {
      const notice = this.stageNotice;
      this.stageNotice = undefined;
      if (!notice || this.disposed) return;
      const review = 'Review';
      void vscode.window
        .showInformationMessage(stagedNoticeText(notice.count), review)
        .then((choice) => {
          if (choice === review) void vscode.commands.executeCommand('fortigate.showPendingChanges');
        });
    }, STAGE_NOTICE_DELAY_MS);
    this.stageNotice = { count, timer };
  }

  // -------------------------------------------------------------- commands

  /** "FortiGate: Set Up Agent Access". */
  async setup(): Promise<void> {
    if (!boolSetting('enabled', false)) {
      const enable = 'Enable Agent Access';
      const choice = await vscode.window.showWarningMessage(
        'Allow AI agents to work with the connected FortiGate through this VS Code window?',
        {
          modal: true,
          detail:
            'Agents will be able to:\n' +
            '  - read the configuration, with secret values redacted\n' +
            '  - run read-only diagnostic commands from a built-in allowlist\n' +
            '  - stage proposed changes for your review\n\n' +
            'Agents cannot apply anything. Staged changes reach the device only when you ' +
            'review them and run Apply Changes yourself.\n\n' +
            'The server listens on 127.0.0.1 only and requires an access token. ' +
            'Every tool call is recorded in the "FortiGate Agent" output channel.',
        },
        enable,
      );
      if (choice !== enable) return;
      if (!(await this.writeEnabled(true))) return;
    }
    // Also retries a start that failed earlier (for example a port that was busy).
    await this.sync();
    const endpoint = this.endpoint();
    if (!endpoint) {
      // A failed start has already been reported by reconcile(); this covers
      // the cases in which nothing was attempted.
      if (!this.current.error) {
        void vscode.window.showErrorMessage(
          'FortiGate agent access could not be started: the server is not listening.',
        );
      }
      return;
    }

    const folder = vscode.workspace.workspaceFolders?.find((f) => f.uri.scheme === 'file');
    type Action = 'local' | 'user' | 'copyCommand' | 'copyJson';
    const items: Array<vscode.QuickPickItem & { action: Action }> = [];
    if (folder) {
      items.push({
        label: 'Register with Claude Code for this workspace',
        description: folder.name,
        detail:
          'Runs "claude mcp add --scope local": private to you, stored outside the repository. ' +
          'The token is passed to the command as an argument.',
        action: 'local',
      });
    }
    items.push(
      {
        label: 'Register with Claude Code for all projects (user scope)',
        detail: 'Runs "claude mcp add --scope user". The token is passed to the command as an argument.',
        action: 'user',
      },
      {
        label: "Copy 'claude mcp add' command",
        detail: 'Copies the command, including the access token, to the clipboard.',
        action: 'copyCommand',
      },
      {
        label: 'Copy JSON configuration (other MCP clients)',
        detail: 'Copies an "mcpServers" entry, including the access token, to the clipboard.',
        action: 'copyJson',
      },
    );
    const picked = await vscode.window.showQuickPick(items, {
      placeHolder: `Agent access is on at ${endpoint.url}. How should the agent be connected?`,
    });
    if (!picked) return;

    const tokenWarning =
      'It contains the access token: do not put it in a shared .mcp.json or commit it.';
    const reconnectHint = 'Restart the agent session, or reconnect with /mcp, to pick it up.';
    switch (picked.action) {
      case 'local':
      case 'user': {
        const scope = picked.action;
        // Local scope is filed per directory spelling; cover every spelling a
        // session in this folder may see (see `projectDirectories`).
        const cwds: Array<string | undefined> =
          folder && scope === 'local' ? projectDirectories(folder.uri.fsPath) : [folder?.uri.fsPath];
        let failure: string | undefined;
        for (const cwd of cwds) {
          failure = await registerWithClaudeCode(scope, endpoint, cwd);
          if (failure !== undefined) break;
        }
        if (failure === undefined) {
          this.audit(`registered with Claude Code (${scope} scope)`);
          void vscode.window.showInformationMessage(
            `Registered "${SERVER_NAME}" with Claude Code (${scope} scope). ${reconnectHint} ` +
              'The access token is stored in your Claude Code configuration; keep it out of a shared .mcp.json.',
          );
          return;
        }
        // The token never goes into the log, and stderr may echo the arguments.
        this.logger.warn(
          'Could not run the claude CLI',
          failure.split(endpoint.token).join('<token>'),
        );
        // The token goes to the clipboard only when asked for, not as a side effect of a failure.
        const copy = 'Copy Command';
        const choice = await vscode.window.showWarningMessage(
          'The claude command could not be run from VS Code (is it on the PATH?). ' +
            `You can copy the 'claude mcp add' command and run it in a terminal${
              scope === 'local' ? ' in the project directory' : ''
            }. ${tokenWarning} ${reconnectHint}`,
          copy,
        );
        if (choice === copy) await vscode.env.clipboard.writeText(claudeAddCommand(scope, endpoint));
        return;
      }
      case 'copyCommand':
        await vscode.env.clipboard.writeText(claudeAddCommand(folder ? 'local' : 'user', endpoint));
        void vscode.window.showInformationMessage(
          `Copied. Run it in a terminal${folder ? ' in the project directory' : ''}. ${tokenWarning} ${reconnectHint}`,
        );
        return;
      case 'copyJson':
        await vscode.env.clipboard.writeText(
          JSON.stringify(
            {
              mcpServers: {
                [SERVER_NAME]: {
                  type: 'http',
                  url: endpoint.url,
                  headers: { Authorization: `Bearer ${endpoint.token}` },
                },
              },
            },
            null,
            2,
          ),
        );
        void vscode.window.showInformationMessage(
          `Copied the MCP client configuration. ${tokenWarning} ${reconnectHint}`,
        );
        return;
    }
  }

  /**
   * Write the on/off switch to the user settings. VS Code refuses the write
   * ("not a registered configuration") in a window that was already open when
   * the extension was updated to a version that introduced the setting: the
   * new code runs after "Restart Extensions", but the window only learns about
   * newly contributed settings when it is reloaded. Say so instead of showing
   * the raw error. Returns false if nothing was written.
   */
  private async writeEnabled(value: boolean): Promise<boolean> {
    try {
      await vscode.workspace
        .getConfiguration(SETTINGS_SECTION)
        .update('enabled', value, vscode.ConfigurationTarget.Global);
      return true;
    } catch (err) {
      if (!/not a registered configuration/i.test(errorMessage(err))) throw err;
      const reload = 'Reload Window';
      const choice = await vscode.window.showErrorMessage(
        'FortiGate agent access: this window was open while the extension was updated and does not ' +
          'know its new settings yet. Reload the window, then run the command again.',
        reload,
      );
      if (choice === reload) await vscode.commands.executeCommand('workbench.action.reloadWindow');
      return false;
    }
  }

  /** "FortiGate: Disable Agent Access". The token is kept so re-enabling needs no new setup. */
  async disable(): Promise<void> {
    if (!(await this.writeEnabled(false))) return;
    await this.sync();
    void vscode.window.showInformationMessage('FortiGate agent access is off.');
  }

  /** "FortiGate: Rotate Agent Access Token". */
  async rotateToken(): Promise<void> {
    await this.newToken();
    this.audit('access token rotated');
    // Commands accepted under the old token do not run under the new one.
    await this.closeDiagnostics();
    if (boolSetting('enabled', false)) {
      // Restart so connections opened with the old token are dropped.
      await this.sync(true);
      // The state may be unchanged (same port), but the token in it is not.
      if (!this.disposed) this.emitter.fire();
    }
    void vscode.window.showInformationMessage(
      'The FortiGate agent access token was replaced. Agents registered with the old token are ' +
        'refused: run "FortiGate: Set Up Agent Access" again to register the new one.',
    );
  }

  /** "FortiGate: Discard Agent-Staged Changes". */
  async discardAgentStaged(): Promise<void> {
    const involved = this.staged.agentInvolved();
    if (involved.length === 0) {
      void vscode.window.showInformationMessage('No staged changes were proposed by an AI agent.');
      return;
    }
    if (this.staged.reviewLocked) {
      void vscode.window.showWarningMessage(
        'Staged changes are being reviewed or applied; finish that before discarding.',
      );
      return;
    }
    const agentOnly = involved.filter((o) => o.origin === 'agent');
    let mixed = involved.filter((o) => o.origin === 'mixed');
    if (mixed.length > 0) {
      // These also hold your own edits, so they are only dropped when you say so.
      const names = mixed.slice(0, 15).map((o) => `  - ${describeTarget(o)}`);
      if (mixed.length > 15) names.push(`  ... and ${mixed.length - 15} more`);
      const discard = 'Discard These Too';
      const keep = 'Keep Them';
      const choice = await vscode.window.showWarningMessage(
        `${mixed.length} staged change set(s) contain both your edits and an AI agent's. Discard them as well?`,
        { modal: true, detail: `${names.join('\n')}\n\nDiscarding them drops your own edits to these, too.` },
        discard,
        keep,
      );
      if (choice === undefined) return;
      if (choice !== discard) mixed = [];
      if (this.staged.reviewLocked) return;
    }
    let removed = 0;
    for (const o of [...agentOnly, ...mixed]) {
      // Only drop what was shown: skip anything restaged while the dialog was open.
      if (this.staged.get(o) !== o) continue;
      this.staged.delete(o);
      removed++;
    }
    this.audit(`administrator discarded ${removed} agent-staged change set(s)`);
    void vscode.window.showInformationMessage(`Discarded ${removed} agent-staged change set(s).`);
  }
}

function configuredPort(): number {
  return intSetting('port', 0, 0, 65535);
}

/** The command a user can run by hand. The token is base64url, so it needs no shell quoting beyond the header's quotes. */
function claudeAddCommand(scope: 'local' | 'user', endpoint: { url: string; token: string }): string {
  return (
    `claude mcp add --transport http --scope ${scope} ${SERVER_NAME} ${endpoint.url} ` +
    `--header "Authorization: Bearer ${endpoint.token}"`
  );
}

/**
 * Register the server through the `claude` CLI. Resolves undefined on success,
 * or a description of the failure.
 *
 * Arguments go to `execFile` as an array, never through a shell, so the token
 * is not interpolated into a command string. That also means a Windows install
 * that only has a `claude.cmd` shim cannot be run from here (Node refuses to
 * spawn .cmd files without a shell); the caller then falls back to copying the
 * command for the user to run.
 */
async function registerWithClaudeCode(
  scope: 'local' | 'user',
  endpoint: { url: string; token: string },
  cwd: string | undefined,
): Promise<string | undefined> {
  // Replace an earlier registration (for example one with a rotated token).
  // Failing because there is none is expected; a missing CLI is not.
  const removed = await runClaude(['mcp', 'remove', '--scope', scope, SERVER_NAME], cwd);
  if (removed.notFound) return removed.message;
  const added = await runClaude(
    [
      'mcp',
      'add',
      '--transport',
      'http',
      '--scope',
      scope,
      SERVER_NAME,
      endpoint.url,
      '--header',
      `Authorization: Bearer ${endpoint.token}`,
    ],
    cwd,
  );
  return added.ok ? undefined : added.message;
}

function runClaude(
  args: string[],
  cwd: string | undefined,
): Promise<{ ok: boolean; notFound: boolean; message: string }> {
  return new Promise((resolve) => {
    try {
      execFile(
        'claude',
        args,
        { cwd, timeout: CLAUDE_CLI_TIMEOUT_MS, windowsHide: true },
        (err, _stdout, stderr) => {
          if (!err) {
            resolve({ ok: true, notFound: false, message: '' });
            return;
          }
          const code = (err as NodeJS.ErrnoException).code;
          resolve({
            ok: false,
            notFound: code === 'ENOENT' || code === 'EINVAL' || code === 'EACCES',
            message: `${String(code ?? 'failed')}: ${String(stderr ?? '').trim().slice(0, 500)}`,
          });
        },
      );
    } catch (err) {
      resolve({ ok: false, notFound: true, message: errorMessage(err) });
    }
  });
}

export function registerAgentCommands(context: vscode.ExtensionContext, service: AgentService): void {
  const register = (id: string, run: () => unknown): void => {
    context.subscriptions.push(
      vscode.commands.registerCommand(id, async () => {
        try {
          await run();
        } catch (err) {
          void vscode.window.showErrorMessage(`FortiGate agent access: ${notificationSafe(errorMessage(err))}`);
        }
      }),
    );
  };
  register('fortigate.agent.setup', () => service.setup());
  register('fortigate.agent.disable', () => service.disable());
  register('fortigate.agent.rotateToken', () => service.rotateToken());
  register('fortigate.agent.showLog', () => service.showLog());
  register('fortigate.agent.discardStaged', () => service.discardAgentStaged());
}

/**
 * The spellings of a workspace folder that Claude Code may know it by. Claude
 * Code files a local-scope MCP server under the directory it was registered
 * from and compares that directory literally. On Windows the same folder has
 * two spellings in practice: VS Code (and so a Claude Code session in the VS
 * Code panel) reports a lower-case drive letter (`c:\...`), while a session
 * started from a terminal sees the operating system's `C:\...`. Registering
 * under only one of them leaves the other kind of session without the server.
 */
function projectDirectories(fsPath: string): string[] {
  let canonical = fsPath;
  try {
    canonical = fs.realpathSync.native(fsPath);
  } catch {
    canonical = fsPath.replace(/^[a-z]:/, (drive) => drive.toUpperCase());
  }
  return canonical === fsPath ? [fsPath] : [fsPath, canonical];
}
