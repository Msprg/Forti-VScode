import * as assert from 'assert';
import { AddressInfo } from 'net';
import { Server, ServerChannel, utils } from 'ssh2';
import { HostKeyError } from '../../src/connection/sshClient';
import { InteractiveShell } from '../../src/connection/sshShell';

interface Pty {
  term?: string;
  cols?: number;
  rows?: number;
}

// One key for the whole file. ECDSA rather than ed25519: ssh2 occasionally
// generates an ed25519 key that its own parser then rejects.
const HOST_KEY = utils.generateKeyPairSync('ecdsa', { bits: 256 }).private;

/**
 * A throwaway in-process SSH server standing in for the device: password auth,
 * one shell that prints a prompt and echoes input; `exit\r` closes it.
 */
class FakeDevice {
  readonly server: Server;
  pty: Pty | undefined;
  resizes: Array<[number, number]> = [];
  received = '';
  channel: ServerChannel | undefined;
  authAttempts = 0;

  constructor() {
    this.server = new Server({ hostKeys: [HOST_KEY], banner: 'Authorised use only\n' }, (client) => {
      client.on('authentication', (ctx) => {
        this.authAttempts++;
        if (ctx.method === 'password' && ctx.username === 'admin' && ctx.password === 'secret') {
          ctx.accept();
        } else {
          ctx.reject(['password']);
        }
      });
      client.on('ready', () => {
        client.on('session', (accept) => {
          const session = accept();
          session.on('pty', (acceptPty, _reject, info) => {
            this.pty = info;
            acceptPty?.();
          });
          session.on('window-change', (acceptChange, _reject, info) => {
            this.resizes.push([info.cols, info.rows]);
            acceptChange?.();
          });
          session.on('shell', (acceptShell) => {
            const ch = acceptShell();
            this.channel = ch;
            ch.write('fw-01 # ');
            ch.on('data', (d: Buffer) => {
              this.received += d.toString('utf8');
              ch.write(d);
              if (this.received.endsWith('exit\r')) {
                ch.exit(0);
                ch.end();
              }
            });
          });
        });
      });
      client.on('error', () => undefined);
    });
  }

  listen(): Promise<number> {
    return new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(0, '127.0.0.1', () => resolve((this.server.address() as AddressInfo).port));
    });
  }

  close(): Promise<void> {
    return new Promise((resolve) => this.server.close(() => resolve()));
  }
}

async function until(condition: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 5000;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`Timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 5));
  }
}

describe('InteractiveShell', () => {
  let device: FakeDevice;
  let port: number;
  const shells: InteractiveShell[] = [];

  function makeShell(overrides: { password?: string; hostKeyFingerprint?: string } = {}) {
    const state = { output: '', closed: 0, reason: undefined as string | undefined };
    const shell = new InteractiveShell(
      {
        host: '127.0.0.1',
        port,
        auth: { username: 'admin', password: overrides.password ?? 'secret' },
        hostKeyFingerprint: overrides.hostKeyFingerprint,
      },
      {
        onData: (text) => {
          state.output += text;
        },
        onClose: (reason) => {
          state.closed++;
          state.reason = reason;
        },
      },
    );
    shells.push(shell);
    return { shell, state };
  }

  /** Learn the device's fingerprint the way the extension does: from the refusal. */
  async function fingerprint(): Promise<string> {
    const { shell } = makeShell();
    try {
      await shell.connect();
    } catch (err) {
      if (err instanceof HostKeyError) return err.fingerprint;
      throw err;
    }
    throw new Error('Connected without a pinned host key');
  }

  beforeEach(async () => {
    device = new FakeDevice();
    port = await device.listen();
  });

  afterEach(async () => {
    for (const s of shells.splice(0)) s.dispose();
    await device.close();
  });

  it('refuses an unpinned host key before any credentials are sent', async () => {
    const { shell, state } = makeShell();
    await assert.rejects(shell.connect(), (err: unknown) => {
      assert.ok(err instanceof HostKeyError);
      assert.strictEqual(err.reason, 'unknown');
      assert.match(err.fingerprint, /^SHA256:/);
      return true;
    });
    assert.strictEqual(device.authAttempts, 0);
    assert.strictEqual(state.closed, 0);
  });

  it('refuses a host key that differs from the pinned one', async () => {
    const { shell } = makeShell({ hostKeyFingerprint: 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' });
    await assert.rejects(shell.connect(), (err: unknown) => {
      assert.ok(err instanceof HostKeyError);
      assert.strictEqual(err.reason, 'mismatch');
      return true;
    });
    assert.strictEqual(device.authAttempts, 0);
  });

  it('opens a pty of the requested size and relays keystrokes, output and resizes', async () => {
    const fp = await fingerprint();
    const { shell, state } = makeShell({ hostKeyFingerprint: fp });
    await shell.connect({ columns: 132, rows: 43 });
    assert.strictEqual(device.pty?.cols, 132);
    assert.strictEqual(device.pty?.rows, 43);
    assert.strictEqual(device.pty?.term, 'xterm-256color');
    // The pre-login banner comes first, as in a native client.
    await until(() => state.output.endsWith('fw-01 # '), 'the prompt');
    assert.match(state.output, /^Authorised use only(\r\n)+fw-01 # $/);

    shell.write('get sys?\t');
    await until(() => device.received === 'get sys?\t', 'the keystrokes');
    await until(() => state.output.endsWith('fw-01 # get sys?\t'), 'the echo');

    shell.resize(100, 30);
    await until(() => device.resizes.length === 1, 'the resize');
    assert.deepStrictEqual(device.resizes, [[100, 30]]);
    assert.strictEqual(state.closed, 0);
  });

  it('does not split multi-byte characters across chunks', async () => {
    const fp = await fingerprint();
    const { shell, state } = makeShell({ hostKeyFingerprint: fp });
    await shell.connect();
    await until(() => device.channel !== undefined, 'the shell');
    const bytes = Buffer.from('č€', 'utf8');
    device.channel!.write(bytes.subarray(0, 1));
    await new Promise((r) => setTimeout(r, 30));
    device.channel!.write(bytes.subarray(1, 3));
    await new Promise((r) => setTimeout(r, 30));
    device.channel!.write(bytes.subarray(3));
    await until(() => state.output.endsWith('č€'), 'the characters');
    assert.ok(!state.output.includes('�'));
  });

  it('reports the end of the shell exactly once', async () => {
    const fp = await fingerprint();
    const { shell, state } = makeShell({ hostKeyFingerprint: fp });
    await shell.connect();
    shell.write('exit\r');
    await until(() => state.closed > 0, 'the close');
    await new Promise((r) => setTimeout(r, 50));
    assert.strictEqual(state.closed, 1);
    assert.strictEqual(state.reason, undefined);
    // Writing to an ended shell is a no-op, not an error.
    shell.write('x');
    shell.resize(80, 24);
  });

  it('rejects on wrong credentials without reporting a close', async () => {
    const fp = await fingerprint();
    const { shell, state } = makeShell({ hostKeyFingerprint: fp, password: 'wrong' });
    await assert.rejects(shell.connect(), /authentication/i);
    assert.strictEqual(state.closed, 0);
  });

  it('stays silent after dispose', async () => {
    const fp = await fingerprint();
    const { shell, state } = makeShell({ hostKeyFingerprint: fp });
    await shell.connect();
    await until(() => state.output !== '', 'the prompt');
    shell.dispose();
    await new Promise((r) => setTimeout(r, 50));
    assert.strictEqual(state.closed, 0);
  });
});
