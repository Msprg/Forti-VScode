import * as assert from 'assert';
import { HostKeyError } from '../../src/connection/sshClient';
import type { ShellDimensions, ShellHandlers } from '../../src/connection/sshShell';
import { FortigateTerminal, TerminalShell } from '../../src/terminal/fortigateTerminal';

/** A shell whose `connect()` settles only when the test says so. */
class FakeShell implements TerminalShell {
  written: string[] = [];
  sizes: Array<[number, number]> = [];
  connectDimensions: ShellDimensions | undefined;
  disposed = false;
  private settle: { resolve: () => void; reject: (err: Error) => void } | undefined;

  constructor(readonly handlers: ShellHandlers) {}

  connect(dimensions?: ShellDimensions): Promise<void> {
    this.connectDimensions = dimensions;
    return new Promise<void>((resolve, reject) => {
      this.settle = { resolve, reject };
    });
  }
  write(data: string): void {
    this.written.push(data);
  }
  resize(columns: number, rows: number): void {
    this.sizes.push([columns, rows]);
  }
  dispose(): void {
    this.disposed = true;
  }

  async succeed(): Promise<void> {
    this.settle!.resolve();
    await flush();
  }
  async fail(err: Error): Promise<void> {
    this.settle!.reject(err);
    await flush();
  }
}

/** Let pending promise continuations run. */
async function flush(): Promise<void> {
  for (let i = 0; i < 5; i++) await new Promise<void>((r) => setImmediate(r));
}

function setup(
  extra: {
    trustHostKey?: (fp: string) => Promise<void>;
    refreshCredentials?: () => Promise<void>;
  } = {},
) {
  const shells: FakeShell[] = [];
  const ended: boolean[] = [];
  let output = '';
  const terminal = new FortigateTerminal({
    label: 'admin@fw-01',
    createShell: (handlers) => {
      const shell = new FakeShell(handlers);
      shells.push(shell);
      return shell;
    },
    onSessionEnd: (commandsEntered) => ended.push(commandsEntered),
    ...extra,
  });
  terminal.onDidWrite((text) => {
    output += text;
  });
  return { terminal, shells, ended, output: () => output };
}

describe('FortigateTerminal', () => {
  it('opens a shell with the panel size and passes output and input through untouched', async () => {
    const t = setup();
    t.terminal.open({ columns: 120, rows: 40 });
    assert.strictEqual(t.shells.length, 1);
    assert.deepStrictEqual(t.shells[0].connectDimensions, { columns: 120, rows: 40 });
    assert.match(t.output(), /Connecting to admin@fw-01/);
    await t.shells[0].succeed();

    t.shells[0].handlers.onData('fw-01 # \x1b[K');
    assert.ok(t.output().endsWith('fw-01 # \x1b[K'));

    t.terminal.handleInput('get sys?');
    t.terminal.handleInput('\t');
    t.terminal.handleInput('\x03');
    assert.deepStrictEqual(t.shells[0].written, ['get sys?', '\t', '\x03']);
  });

  it('forwards resizes, including one that happened while connecting', async () => {
    const t = setup();
    t.terminal.open({ columns: 80, rows: 24 });
    t.terminal.setDimensions({ columns: 100, rows: 30 });
    assert.deepStrictEqual(t.shells[0].sizes, []);
    await t.shells[0].succeed();
    assert.deepStrictEqual(t.shells[0].sizes, [[100, 30]]);
    t.terminal.setDimensions({ columns: 90, rows: 20 });
    assert.deepStrictEqual(t.shells[0].sizes, [
      [100, 30],
      [90, 20],
    ]);
  });

  it('drops keystrokes typed before the shell is open', async () => {
    const t = setup();
    t.terminal.open(undefined);
    t.terminal.handleInput('execute reboot\r');
    await t.shells[0].succeed();
    assert.deepStrictEqual(t.shells[0].written, []);
  });

  it('stays open when the shell ends and reconnects on Enter only', async () => {
    const t = setup();
    t.terminal.open(undefined);
    await t.shells[0].succeed();
    t.terminal.handleInput('exit\r');
    t.shells[0].handlers.onClose();
    assert.strictEqual(t.shells[0].disposed, true);
    assert.match(t.output(), /Connection to admin@fw-01 closed\./);
    assert.match(t.output(), /Press Enter to reconnect/);
    assert.deepStrictEqual(t.ended, [true]);

    t.terminal.handleInput('x');
    assert.strictEqual(t.shells.length, 1);
    t.terminal.handleInput('\r');
    assert.strictEqual(t.shells.length, 2);
    // Enter pressed again while the new shell is still connecting does nothing.
    t.terminal.handleInput('\r');
    assert.strictEqual(t.shells.length, 2);
    await t.shells[1].succeed();

    t.terminal.handleInput('get system status\r');
    assert.deepStrictEqual(t.shells[1].written, ['get system status\r']);
    // Late events from the old shell are ignored.
    t.shells[0].handlers.onData('stale');
    t.shells[0].handlers.onClose();
    assert.ok(!t.output().includes('stale'));
    assert.deepStrictEqual(t.ended, [true]);
  });

  it('reports the reason when the connection dropped, and whether commands were entered', async () => {
    const t = setup();
    t.terminal.open(undefined);
    await t.shells[0].succeed();
    t.terminal.handleInput('g');
    t.shells[0].handlers.onClose('read ECONNRESET');
    assert.match(t.output(), /closed: read ECONNRESET/);
    assert.deepStrictEqual(t.ended, [false]);
  });

  it('shows a failed connection and lets the user retry', async () => {
    const t = setup();
    t.terminal.open(undefined);
    await t.shells[0].fail(new Error('All configured authentication methods failed'));
    assert.strictEqual(t.shells[0].disposed, true);
    assert.match(t.output(), /Connection failed: All configured authentication methods failed\r\n/);
    assert.deepStrictEqual(t.ended, []);

    t.terminal.handleInput('\r');
    assert.strictEqual(t.shells.length, 2);
    await t.shells[1].succeed();
    t.terminal.handleInput('a');
    assert.deepStrictEqual(t.shells[1].written, ['a']);
  });

  it('asks to trust an unknown host key, then connects again', async () => {
    const asked: string[] = [];
    const t = setup({
      trustHostKey: async (fp) => {
        asked.push(fp);
      },
    });
    t.terminal.open(undefined);
    await t.shells[0].fail(new HostKeyError('unknown', 'SHA256:abc'));
    assert.deepStrictEqual(asked, ['SHA256:abc']);
    assert.strictEqual(t.shells.length, 2);
    await t.shells[1].succeed();
    t.terminal.handleInput('a');
    assert.deepStrictEqual(t.shells[1].written, ['a']);
  });

  it('does not connect when the host key is declined or does not match', async () => {
    const declined = setup({
      trustHostKey: async () => {
        throw new Error('host key was not trusted');
      },
    });
    declined.terminal.open(undefined);
    await declined.shells[0].fail(new HostKeyError('unknown', 'SHA256:abc'));
    assert.strictEqual(declined.shells.length, 1);
    assert.match(declined.output(), /Connection failed: host key was not trusted/);

    let asked = false;
    const mismatch = setup({
      trustHostKey: async () => {
        asked = true;
      },
    });
    mismatch.terminal.open(undefined);
    await mismatch.shells[0].fail(new HostKeyError('mismatch', 'SHA256:new', 'SHA256:old'));
    assert.strictEqual(asked, false);
    assert.strictEqual(mismatch.shells.length, 1);
    assert.match(mismatch.output(), /Host key mismatch/);
  });

  it('refreshes the credentials before retrying a rejected login, and only then', async () => {
    let refreshed = 0;
    let allow = true;
    const t = setup({
      refreshCredentials: async () => {
        refreshed++;
        if (!allow) throw new Error('no password provided');
      },
    });
    const authError = Object.assign(new Error('All configured authentication methods failed'), {
      level: 'client-authentication',
    });
    t.terminal.open(undefined);
    assert.strictEqual(refreshed, 0);
    await t.shells[0].fail(authError);

    // Backing out of the prompt: no login attempt is made with the old credentials.
    allow = false;
    t.terminal.handleInput('\r');
    await flush();
    assert.strictEqual(refreshed, 1);
    assert.strictEqual(t.shells.length, 1);
    assert.match(t.output(), /Connection failed: no password provided/);

    allow = true;
    t.terminal.handleInput('\r');
    await flush();
    assert.strictEqual(refreshed, 2);
    assert.strictEqual(t.shells.length, 2);
    await t.shells[1].succeed();

    // An ordinary reconnect (idle timeout) does not ask again.
    t.shells[1].handlers.onClose();
    t.terminal.handleInput('\r');
    await flush();
    assert.strictEqual(refreshed, 2);
    assert.strictEqual(t.shells.length, 3);
  });

  it('strips control sequences from error text but not from device output', async () => {
    const t = setup();
    t.terminal.open(undefined);
    await t.shells[0].fail(new Error('\x1b[2J\x1b]0;pwned\x07Connected.\nFGT # '));
    assert.ok(!t.output().includes('\x1b'));
    assert.ok(!t.output().includes('\x07'));
    assert.match(t.output(), /Connection failed: \[2J\]0;pwnedConnected\.\r\nFGT # \r\n/);

    t.terminal.handleInput('\r');
    await t.shells[1].succeed();
    t.shells[1].handlers.onData('\x1b[32mok\x1b[0m');
    assert.ok(t.output().endsWith('\x1b[32mok\x1b[0m'));
  });

  it('closes the shell with the terminal', async () => {
    const t = setup();
    t.terminal.open(undefined);
    await t.shells[0].succeed();
    t.terminal.handleInput('show\r');
    t.terminal.close();
    assert.strictEqual(t.shells[0].disposed, true);
    assert.deepStrictEqual(t.ended, [true]);
    t.terminal.handleInput('\r');
    assert.strictEqual(t.shells.length, 1);
  });

  it('abandons a connection that completes after the terminal was closed', async () => {
    const t = setup();
    t.terminal.open(undefined);
    t.terminal.close();
    assert.strictEqual(t.shells[0].disposed, true);
    await t.shells[0].succeed();
    t.terminal.handleInput('a');
    assert.deepStrictEqual(t.shells[0].written, []);
    assert.deepStrictEqual(t.ended, []);
  });
});
