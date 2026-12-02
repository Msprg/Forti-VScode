import { StringDecoder } from 'string_decoder';
import { Client, ClientChannel } from 'ssh2';
import { buildConnectConfig, SshConnectionOptions } from './sshClient';

export interface ShellDimensions {
  columns: number;
  rows: number;
}

export interface ShellHandlers {
  /** Raw terminal output from the device (escape sequences included). */
  onData(text: string): void;
  /**
   * The shell ended after it had been opened: the user typed `exit`, the device
   * timed the session out, or the network dropped (`reason` is then set).
   * Never called for a failed `connect()` or after `dispose()`.
   */
  onClose(reason?: string): void;
}

/**
 * A raw interactive shell on a dedicated SSH connection, for a terminal the
 * user types into. Nothing is interpreted here: bytes go to the device as they
 * are typed and come back as the device prints them, so context help (`?`),
 * tab completion, paging and line editing behave exactly as in a native SSH
 * client.
 *
 * It deliberately does not share the connection used by `SshClient`: that one
 * is driven by prompt detection and must never see keystrokes or output it did
 * not ask for.
 */
export class InteractiveShell {
  private client: Client | undefined;
  private channel: ClientChannel | undefined;
  private opened = false;
  private ended = false;
  private lastError: string | undefined;

  constructor(
    private readonly options: SshConnectionOptions,
    private readonly handlers: ShellHandlers,
  ) {}

  /**
   * Connect, authenticate and open the shell. Rejects with a `HostKeyError`
   * when the device's host key is not (or no longer) trusted.
   */
  async connect(dimensions?: ShellDimensions): Promise<void> {
    if (this.client || this.ended) throw new Error('This shell has already been used');
    const client = new Client();
    this.client = client;
    const { cfg, hostKeyError } = buildConnectConfig(this.options);
    // A multi-byte character may be split across two chunks.
    const stdout = new StringDecoder('utf8');
    const stderr = new StringDecoder('utf8');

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
          if (this.ended) return done(new Error('Connection cancelled'));
          client.shell(
            {
              term: 'xterm-256color',
              cols: dimensions?.columns ?? 80,
              rows: dimensions?.rows ?? 24,
            },
            (err, ch) => {
              if (err) return done(err);
              if (this.ended) {
                ch.end();
                return done(new Error('Connection cancelled'));
              }
              this.channel = ch;
              ch.on('data', (chunk: Buffer) => this.emit(stdout.write(chunk)));
              ch.stderr.on('data', (chunk: Buffer) => this.emit(stderr.write(chunk)));
              ch.on('close', () => this.finish());
              this.opened = true;
              done();
            },
          );
        });
        // A pre-login banner arrives outside the shell channel; a native client prints it.
        client.on('banner', (message: string) => this.emit(message.replace(/\r?\n/g, '\r\n')));
        client.on('error', (err) => {
          this.lastError = err.message;
          done(err);
        });
        client.on('end', () => this.finish());
        client.on('close', () => {
          done(new Error('SSH connection closed before the shell was ready'));
          this.finish();
        });
        client.connect(cfg);
      });
    } catch (err) {
      this.dispose();
      throw hostKeyError() ?? err;
    }
  }

  /** Send keystrokes (or pasted text) to the device. */
  write(data: string): void {
    if (this.ended) return;
    this.channel?.write(data);
  }

  /** Tell the device the terminal size changed, so paging and line wrap follow it. */
  resize(columns: number, rows: number): void {
    if (this.ended) return;
    this.channel?.setWindow(rows, columns, 0, 0);
  }

  /** Close the connection. `onClose` is not called. */
  dispose(): void {
    this.ended = true;
    this.teardown();
  }

  private emit(text: string): void {
    if (text !== '' && !this.ended) this.handlers.onData(text);
  }

  /** The remote side (or the network) ended an open shell. */
  private finish(): void {
    if (!this.opened || this.ended) return;
    this.ended = true;
    this.teardown();
    this.handlers.onClose(this.lastError);
  }

  private teardown(): void {
    const { channel, client } = this;
    this.channel = undefined;
    this.client = undefined;
    try {
      channel?.end();
    } catch {
      /* ignore */
    }
    try {
      client?.end();
    } catch {
      /* ignore */
    }
  }
}
