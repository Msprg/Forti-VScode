import * as vscode from 'vscode';
import { HostKeyError } from '../connection/sshClient';
import type { ShellDimensions, ShellHandlers } from '../connection/sshShell';

/** The part of `InteractiveShell` the terminal drives. */
export interface TerminalShell {
  connect(dimensions?: ShellDimensions): Promise<void>;
  write(data: string): void;
  resize(columns: number, rows: number): void;
  dispose(): void;
}

export interface FortigateTerminalOptions {
  /** How the device is named in status lines, e.g. `admin@10.0.0.1`. */
  label: string;
  /** Create a not-yet-connected shell. Called once per connection attempt. */
  createShell(handlers: ShellHandlers): TerminalShell;
  /**
   * Called when the device's host key is not pinned yet. Resolve once the
   * fingerprint has been pinned, so that the next `createShell` enforces it;
   * reject if the user does not trust it.
   */
  trustHostKey?(fingerprint: string): Promise<void>;
  /**
   * Called before the next attempt after the device rejected the credentials,
   * so that `createShell` does not blindly repeat a login that cannot succeed
   * (each failure counts towards the device's admin lockout). Reject to stay
   * disconnected.
   */
  refreshCredentials?(): Promise<void>;
  /**
   * A shell session is over (ended remotely or the terminal was closed).
   * `commandsEntered` tells whether the user submitted at least one line.
   */
  onSessionEnd?(commandsEntered: boolean): void;
}

type State = 'idle' | 'connecting' | 'connected' | 'disconnected' | 'closed';

/**
 * A VS Code terminal wired straight to a FortiGate CLI shell.
 *
 * Output and keystrokes are passed through untouched. The only things added
 * are status lines while there is no shell: during connect, and after the
 * shell ended, when Enter opens a new one (FortiOS drops idle admin sessions
 * after `admintimeout`, 5 minutes by default).
 */
export class FortigateTerminal implements vscode.Pseudoterminal {
  private readonly writeEmitter = new vscode.EventEmitter<string>();
  private readonly closeEmitter = new vscode.EventEmitter<number | void>();
  readonly onDidWrite = this.writeEmitter.event;
  readonly onDidClose = this.closeEmitter.event;

  private state: State = 'idle';
  private shell: TerminalShell | undefined;
  private dimensions: ShellDimensions | undefined;
  private commandsEntered = false;
  private credentialsRejected = false;
  /** Bumped whenever a connection attempt starts or the terminal closes; stale attempts check it and back off. */
  private attempt = 0;

  constructor(private readonly options: FortigateTerminalOptions) {}

  open(initialDimensions: vscode.TerminalDimensions | undefined): void {
    if (initialDimensions) this.dimensions = toShellDimensions(initialDimensions);
    void this.start();
  }

  close(): void {
    if (this.state === 'closed') return;
    const wasConnected = this.state === 'connected';
    this.state = 'closed';
    this.attempt++;
    this.shell?.dispose();
    this.shell = undefined;
    if (wasConnected) this.endSession();
    this.writeEmitter.dispose();
    this.closeEmitter.dispose();
  }

  handleInput(data: string): void {
    if (this.state === 'connected') {
      if (data.includes('\r')) this.commandsEntered = true;
      this.shell?.write(data);
    } else if (this.state === 'disconnected' && data === '\r') {
      void this.start();
    }
    // Keystrokes typed while connecting are dropped: replaying them into a
    // shell the user has not seen yet could run a half-typed command.
  }

  setDimensions(dimensions: vscode.TerminalDimensions): void {
    this.dimensions = toShellDimensions(dimensions);
    if (this.state === 'connected') this.shell?.resize(dimensions.columns, dimensions.rows);
  }

  private async start(): Promise<void> {
    if (this.state !== 'idle' && this.state !== 'disconnected') return;
    const attempt = ++this.attempt;
    this.state = 'connecting';
    this.status(`Connecting to ${this.options.label}...`);

    let shell: TerminalShell;
    try {
      if (this.credentialsRejected && this.options.refreshCredentials) {
        await this.options.refreshCredentials();
        if (attempt !== this.attempt) return;
      }
      this.credentialsRejected = false;
      shell = await this.openShell(attempt);
    } catch (err) {
      if (attempt !== this.attempt) return;
      this.shell = undefined;
      this.state = 'disconnected';
      if (isAuthenticationFailure(err)) this.credentialsRejected = true;
      this.status(`Connection failed: ${err instanceof Error ? err.message : String(err)}`);
      this.status('Press Enter to try again, or close this terminal.');
      return;
    }
    if (attempt !== this.attempt) {
      shell.dispose();
      return;
    }
    this.state = 'connected';
    this.commandsEntered = false;
    // The panel may have been resized while the shell was being opened.
    if (this.dimensions) shell.resize(this.dimensions.columns, this.dimensions.rows);
  }

  /** Open a shell, asking the user to trust the host key first if it is not pinned yet. */
  private async openShell(attempt: number): Promise<TerminalShell> {
    try {
      return await this.connectShell();
    } catch (err) {
      if (!(err instanceof HostKeyError) || err.reason !== 'unknown') throw err;
      if (!this.options.trustHostKey || attempt !== this.attempt) throw err;
      await this.options.trustHostKey(err.fingerprint);
      if (attempt !== this.attempt) throw err;
      return this.connectShell();
    }
  }

  private async connectShell(): Promise<TerminalShell> {
    const shell: TerminalShell = this.options.createShell({
      onData: (text) => {
        if (this.shell === shell) this.writeEmitter.fire(text);
      },
      onClose: (reason) => this.handleShellClosed(shell, reason),
    });
    this.shell = shell;
    try {
      await shell.connect(this.dimensions);
    } catch (err) {
      shell.dispose();
      if (this.shell === shell) this.shell = undefined;
      throw err;
    }
    return shell;
  }

  private handleShellClosed(shell: TerminalShell, reason: string | undefined): void {
    if (this.shell !== shell || this.state === 'closed') return;
    shell.dispose();
    this.shell = undefined;
    this.attempt++;
    this.state = 'disconnected';
    this.status('');
    this.status(`Connection to ${this.options.label} closed${reason ? `: ${reason}` : '.'}`);
    this.status('Press Enter to reconnect, or close this terminal.');
    this.endSession();
  }

  private endSession(): void {
    const commandsEntered = this.commandsEntered;
    this.commandsEntered = false;
    try {
      this.options.onSessionEnd?.(commandsEntered);
    } catch {
      /* a listener must not break the terminal */
    }
  }

  /**
   * Print one line of our own (not device output). Control characters are
   * removed: error texts can carry strings sent by a host that has not passed
   * host key verification, and must not be able to drive the terminal.
   */
  private status(message: string): void {
    // eslint-disable-next-line no-control-regex
    const printable = message.replace(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/g, '');
    this.writeEmitter.fire(printable.replace(/\n/g, '\r\n') + '\r\n');
  }
}

/** ssh2 marks the error raised when every authentication method was refused. */
function isAuthenticationFailure(err: unknown): boolean {
  return (err as { level?: unknown } | undefined)?.level === 'client-authentication';
}

function toShellDimensions(d: vscode.TerminalDimensions): ShellDimensions {
  return { columns: d.columns, rows: d.rows };
}
