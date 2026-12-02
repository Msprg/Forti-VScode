import * as assert from 'assert';
import { DiagnosticClient, DiagnosticsRunner, MAX_QUEUED_COMMANDS } from '../../src/agent/diagnosticsRunner';

const OPTS = { timeoutMs: 1000, maxOutputBytes: 10_000 };

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/** Scriptable stand-in for an SshClient: records what the runner does to it. */
class FakeClient implements DiagnosticClient {
  isConnected = false;
  connects = 0;
  disconnects = 0;
  destroys = 0;
  commands: string[] = [];
  seenOpts: unknown[] = [];
  closeHandlers: Array<() => void> = [];
  /** What the next runRaw calls do; default is to answer `out:<command>`. */
  script: Array<(command: string) => Promise<{ output: string; pagerStopped: boolean }>> = [];
  connectError: Error | undefined;

  async connect(): Promise<void> {
    this.connects++;
    if (this.connectError) throw this.connectError;
    this.isConnected = true;
  }

  async runRaw(command: string, opts?: unknown): Promise<{ output: string; pagerStopped: boolean }> {
    this.commands.push(command);
    this.seenOpts.push(opts);
    const step = this.script.shift();
    if (step) return step(command);
    return { output: `out:${command}`, pagerStopped: false };
  }

  async disconnect(): Promise<void> {
    this.disconnects++;
    this.isConnected = false;
  }

  destroy(): void {
    this.destroys++;
    this.isConnected = false;
  }

  onClose(handler: () => void): void {
    this.closeHandlers.push(handler);
  }

  /** The device hung up. */
  dropByDevice(): void {
    this.isConnected = false;
    for (const h of this.closeHandlers) h();
  }
}

function setup(idleMs?: number) {
  const clients: FakeClient[] = [];
  const logs: string[] = [];
  const runner = new DiagnosticsRunner({
    createClient: () => {
      const c = new FakeClient();
      clients.push(c);
      return c;
    },
    idleMs,
    log: (m) => logs.push(m),
  });
  return { runner, clients, logs };
}

describe('DiagnosticsRunner', () => {
  const runners: DiagnosticsRunner[] = [];
  function make(idleMs?: number) {
    const s = setup(idleMs);
    runners.push(s.runner);
    return s;
  }

  afterEach(() => {
    for (const r of runners.splice(0)) r.dispose();
  });

  it('connects lazily and reuses the connection', async () => {
    const { runner, clients } = make();
    assert.strictEqual(clients.length, 0);

    const first = await runner.run('get system status', OPTS);
    assert.strictEqual(first.output, 'out:get system status');
    assert.strictEqual(first.pagerStopped, false);
    assert.ok(first.durationMs >= 0);
    await runner.run('get system performance status', OPTS);

    assert.strictEqual(clients.length, 1);
    assert.strictEqual(clients[0].connects, 1);
    // Only the commands it was given, with the caller's limits.
    assert.deepStrictEqual(clients[0].commands, ['get system status', 'get system performance status']);
    assert.deepStrictEqual(clients[0].seenOpts[0], OPTS);
  });

  it('passes pagerStopped through and measures the duration of the command', async () => {
    const { runner, clients } = make();
    await runner.run('get system status', OPTS);
    clients[0].script.push(async () => {
      await sleep(40);
      return { output: 'page one\n', pagerStopped: true };
    });
    const result = await runner.run('get router info routing-table all', OPTS);
    assert.strictEqual(result.pagerStopped, true);
    assert.strictEqual(result.output, 'page one\n');
    assert.ok(result.durationMs >= 30, `durationMs was ${result.durationMs}`);
  });

  it('runs one command at a time', async () => {
    const { runner, clients } = make();
    await runner.run('warm up', OPTS);
    const client = clients[0];
    const events: string[] = [];
    let release!: () => void;
    client.script.push(async () => {
      events.push('first started');
      await new Promise<void>((r) => (release = r));
      events.push('first finished');
      return { output: '1', pagerStopped: false };
    });
    client.script.push(async () => {
      events.push('second started');
      return { output: '2', pagerStopped: false };
    });

    const a = runner.run('first', OPTS);
    const b = runner.run('second', OPTS);
    await sleep(30);
    assert.deepStrictEqual(events, ['first started']);
    release();
    assert.strictEqual((await a).output, '1');
    assert.strictEqual((await b).output, '2');
    assert.deepStrictEqual(events, ['first started', 'first finished', 'second started']);
  });

  it('destroys the connection on an error, rethrows it and does not retry', async () => {
    const { runner, clients, logs } = make();
    await runner.run('warm up', OPTS);
    const boom = new Error('Timed out after 1000ms waiting for FortiGate prompt after: execute ping 10.0.0.1');
    clients[0].script.push(async () => {
      throw boom;
    });

    await assert.rejects(runner.run('execute ping 10.0.0.1', OPTS), (err) => err === boom);
    assert.strictEqual(clients[0].destroys, 1);
    // Sent once; not re-issued on this or a new connection.
    assert.deepStrictEqual(clients[0].commands, ['warm up', 'execute ping 10.0.0.1']);
    assert.strictEqual(clients.length, 1);
    assert.ok(logs.some((l) => l.includes('Timed out after')));

    const next = await runner.run('get system status', OPTS);
    assert.strictEqual(next.output, 'out:get system status');
    assert.strictEqual(clients.length, 2);
    assert.strictEqual(clients[1].connects, 1);
    assert.deepStrictEqual(clients[1].commands, ['get system status']);
  });

  it('a failed command does not fail the ones queued behind it', async () => {
    const { runner, clients } = make();
    await runner.run('warm up', OPTS);
    clients[0].script.push(async () => {
      throw new Error('SSH channel closed');
    });
    const a = runner.run('bad', OPTS);
    const b = runner.run('good', OPTS);
    await assert.rejects(a, /SSH channel closed/);
    assert.strictEqual((await b).output, 'out:good');
    assert.strictEqual(clients.length, 2);
  });

  it('falls back to disconnect() for a client without destroy()', async () => {
    const clients: FakeClient[] = [];
    const runner = new DiagnosticsRunner({
      createClient: () => {
        const c = new FakeClient();
        (c as { destroy?: unknown }).destroy = undefined;
        clients.push(c);
        return c;
      },
    });
    runners.push(runner);
    await runner.run('warm up', OPTS);
    clients[0].script.push(async () => {
      throw new Error('nope');
    });
    await assert.rejects(runner.run('x', OPTS), /nope/);
    assert.strictEqual(clients[0].disconnects, 1);
  });

  it('drops the handle when the device closes the connection', async () => {
    const { runner, clients } = make();
    await runner.run('one', OPTS);
    clients[0].dropByDevice();
    await runner.run('two', OPTS);
    assert.strictEqual(clients.length, 2);
    assert.deepStrictEqual(clients[1].commands, ['two']);
    // A late close event from the old connection must not drop the new one.
    clients[0].dropByDevice();
    await runner.run('three', OPTS);
    assert.strictEqual(clients.length, 2);
  });

  it('closes the connection after the idle time and reconnects on demand', async () => {
    const { runner, clients } = make(30);
    await runner.run('one', OPTS);
    assert.strictEqual(clients[0].disconnects, 0);
    await sleep(120);
    assert.strictEqual(clients[0].disconnects, 1);
    await runner.run('two', OPTS);
    assert.strictEqual(clients.length, 2);
  });

  it('does not idle-close while a command is running', async () => {
    const { runner, clients } = make(20);
    await runner.run('warm up', OPTS);
    clients[0].script.push(async () => {
      await sleep(100);
      return { output: 'slow', pagerStopped: false };
    });
    const result = await runner.run('slow', OPTS);
    assert.strictEqual(result.output, 'slow');
    assert.strictEqual(clients[0].disconnects, 0);
  });

  it('close() disconnects and leaves the runner usable', async () => {
    const { runner, clients } = make();
    await runner.close(); // nothing open: no-op
    await runner.run('one', OPTS);
    await runner.close();
    assert.strictEqual(clients[0].disconnects, 1);
    await runner.run('two', OPTS);
    assert.strictEqual(clients.length, 2);
  });

  /** Start a command that stays in flight until `release()` is called. */
  async function holdOne(runner: DiagnosticsRunner, clients: FakeClient[]) {
    await runner.run('warm up', OPTS);
    let release!: () => void;
    clients[0].script.push(async () => {
      await new Promise<void>((r) => (release = r));
      return { output: 'held', pagerStopped: false };
    });
    const held = runner.run('held', OPTS);
    await sleep(5);
    return { held, release: () => release() };
  }

  it('cancelPending() rejects queued commands at once, without sending them or connecting', async () => {
    const { runner, clients, logs } = make();
    const { held, release } = await holdOne(runner, clients);
    const b = runner.run('queued one', OPTS);
    const c = runner.run('queued two', OPTS);
    b.catch(() => undefined);
    c.catch(() => undefined);

    runner.cancelPending('agent access was disabled');
    // Rejected while the first command is still running, not after it.
    await assert.rejects(b, (err: Error) => err.message === 'Diagnostics cancelled: agent access was disabled');
    await assert.rejects(c, /^Error: Diagnostics cancelled: agent access was disabled$/);

    // The command already on the device is left to finish.
    release();
    assert.strictEqual((await held).output, 'held');
    await sleep(10);
    assert.deepStrictEqual(clients[0].commands, ['warm up', 'held']);
    assert.strictEqual(clients.length, 1);
    assert.ok(logs.some((l) => /2 queued command\(s\) dropped/.test(l)));

    // The runner is not poisoned: later calls run normally.
    assert.strictEqual((await runner.run('after', OPTS)).output, 'out:after');
    assert.strictEqual(clients.length, 1);
  });

  it('cancelPending() without a reason still gives a clear message and is a no-op on an empty queue', async () => {
    const { runner, clients } = make();
    runner.cancelPending();
    const { release } = await holdOne(runner, clients);
    const b = runner.run('queued', OPTS);
    b.catch(() => undefined);
    runner.cancelPending('   ');
    await assert.rejects(b, /^Error: Diagnostics cancelled: \S/);
    release();
  });

  it('a queued command cancelled while nothing is connected never creates a client', async () => {
    let created = 0;
    let unblock!: () => void;
    const blocked = new Promise<void>((r) => (unblock = r));
    const client = new FakeClient();
    const runner = new DiagnosticsRunner({
      createClient: async () => {
        created++;
        await blocked;
        return client;
      },
    });
    runners.push(runner);
    // The first command is in flight, stuck setting up its connection; the
    // second waits behind it.
    const a = runner.run('first', OPTS);
    const b = runner.run('second', OPTS);
    a.catch(() => undefined);
    b.catch(() => undefined);
    await sleep(5);
    assert.strictEqual(created, 1);

    runner.cancelPending('the device session changed');
    await assert.rejects(b, /Diagnostics cancelled: the device session changed/);
    unblock();
    // The one that was still connecting is refused too: nothing is opened or sent.
    await assert.rejects(a, /Diagnostics cancelled: the device session changed/);
    assert.strictEqual(created, 1);
    assert.strictEqual(client.connects, 0);
    assert.deepStrictEqual(client.commands, []);
  });

  it('a command cancelled while its connection is being opened is not sent and the session is torn down', async () => {
    let unblock!: () => void;
    const blocked = new Promise<void>((r) => (unblock = r));
    const clients: FakeClient[] = [];
    const runner = new DiagnosticsRunner({
      createClient: () => {
        const c = new FakeClient();
        if (clients.length === 0) {
          const connect = c.connect.bind(c);
          c.connect = async () => {
            await blocked;
            return connect();
          };
        }
        clients.push(c);
        return c;
      },
    });
    runners.push(runner);
    const a = runner.run('first', OPTS);
    a.catch(() => undefined);
    await sleep(5);
    void runner.close('the access token was rotated');
    unblock();
    await assert.rejects(a, /Diagnostics cancelled: the access token was rotated/);
    assert.deepStrictEqual(clients[0].commands, []);
    assert.strictEqual(clients[0].destroys, 1);
    // A new call afterwards gets a connection of its own.
    assert.strictEqual((await runner.run('next', OPTS)).output, 'out:next');
    assert.strictEqual(clients.length, 2);
  });

  it('close() drops queued commands, aborts the one in flight and leaves the runner usable', async () => {
    const { runner, clients } = make();
    // The held command never settles on its own, like a shell that hangs.
    const { held } = await holdOne(runner, clients);
    const b = runner.run('queued', OPTS);
    held.catch(() => undefined);
    b.catch(() => undefined);

    await runner.close('agent access was disabled');
    await assert.rejects(b, /Diagnostics cancelled: agent access was disabled/);
    await assert.rejects(held, /Diagnostics cancelled: agent access was disabled/);
    // Destroyed, not asked politely: the shell is busy with the command.
    assert.ok(clients[0].destroys >= 1);
    assert.strictEqual(clients[0].disconnects, 0);
    await sleep(10);
    assert.deepStrictEqual(clients[0].commands, ['warm up', 'held']);
    assert.strictEqual(clients.length, 1);

    // New run() calls work again, on a fresh connection.
    assert.strictEqual((await runner.run('after', OPTS)).output, 'out:after');
    assert.strictEqual(clients.length, 2);
    assert.deepStrictEqual(clients[1].commands, ['after']);
  });

  it('going idle closes the connection without cancelling anything', async () => {
    const { runner, clients, logs } = make(20);
    await runner.run('one', OPTS);
    await sleep(80);
    assert.strictEqual(clients[0].disconnects, 1);
    assert.ok(!logs.some((l) => /cancelled/i.test(l)));
    assert.strictEqual((await runner.run('two', OPTS)).output, 'out:two');
  });

  it('caps the queue at 8 commands behind the running one', async () => {
    const { runner, clients } = make();
    const { held, release } = await holdOne(runner, clients);
    const queued = Array.from({ length: MAX_QUEUED_COMMANDS }, (_, i) => runner.run(`q${i}`, OPTS));
    assert.strictEqual(MAX_QUEUED_COMMANDS, 8);

    await assert.rejects(runner.run('one too many', OPTS), /Too many diagnostic commands are waiting \(limit: 8 queued/);
    await assert.rejects(runner.run('and another', OPTS), /Too many diagnostic commands/);

    release();
    await held;
    const results = await Promise.all(queued);
    assert.deepStrictEqual(results.map((r) => r.output), queued.map((_, i) => `out:q${i}`));
    // The refused ones were never sent.
    assert.ok(!clients[0].commands.includes('one too many'));
    assert.strictEqual(clients[0].commands.length, 2 + MAX_QUEUED_COMMANDS);
    // Room again once the queue has drained.
    assert.strictEqual((await runner.run('later', OPTS)).output, 'out:later');
  });

  it('applies the cap to a burst sent while idle: one runs, 8 wait, the rest are refused', async () => {
    const { runner, clients } = make();
    const calls = Array.from({ length: 12 }, (_, i) => runner.run(`c${i}`, OPTS));
    const settled = await Promise.allSettled(calls);
    assert.deepStrictEqual(
      settled.map((s) => s.status),
      [...Array(9).fill('fulfilled'), ...Array(3).fill('rejected')],
    );
    assert.strictEqual(clients[0].commands.length, 9);
  });

  it('cancelling frees the queue for new commands', async () => {
    const { runner, clients } = make();
    const { held, release } = await holdOne(runner, clients);
    const queued = Array.from({ length: MAX_QUEUED_COMMANDS }, (_, i) => runner.run(`q${i}`, OPTS));
    for (const q of queued) q.catch(() => undefined);
    runner.cancelPending('x');
    const fresh = runner.run('fresh', OPTS);
    release();
    await held;
    assert.strictEqual((await fresh).output, 'out:fresh');
    assert.deepStrictEqual(clients[0].commands, ['warm up', 'held', 'fresh']);
  });

  it('rejects after dispose and tears the connection down', async () => {
    const { runner, clients } = make();
    await runner.run('one', OPTS);
    runner.dispose();
    assert.strictEqual(clients[0].destroys, 1);
    await assert.rejects(runner.run('two', OPTS), /disposed/);
    assert.strictEqual(clients.length, 1);
    runner.dispose(); // idempotent
    assert.strictEqual(clients[0].destroys, 1);
  });

  it('a command queued behind a running one is not sent after dispose', async () => {
    const { runner, clients } = make();
    await runner.run('warm up', OPTS);
    let release!: () => void;
    clients[0].script.push(async () => {
      await new Promise<void>((r) => (release = r));
      return { output: '1', pagerStopped: false };
    });
    const a = runner.run('first', OPTS);
    const b = runner.run('second', OPTS);
    await sleep(10);
    runner.dispose();
    release();
    await a;
    await assert.rejects(b, /disposed/);
    assert.deepStrictEqual(clients[0].commands, ['warm up', 'first']);
  });

  it('surfaces a createClient rejection and tries again next time', async () => {
    let attempts = 0;
    const client = new FakeClient();
    const runner = new DiagnosticsRunner({
      createClient: async () => {
        attempts++;
        if (attempts === 1) throw new Error('Not connected to a FortiGate');
        return client;
      },
    });
    runners.push(runner);
    await assert.rejects(runner.run('get system status', OPTS), /Not connected to a FortiGate/);
    const result = await runner.run('get system status', OPTS);
    assert.strictEqual(result.output, 'out:get system status');
    assert.strictEqual(attempts, 2);
  });

  it('surfaces a connect failure without keeping the client', async () => {
    const clients: FakeClient[] = [];
    const runner = new DiagnosticsRunner({
      createClient: () => {
        const c = new FakeClient();
        if (clients.length === 0) c.connectError = new Error('All configured authentication methods failed');
        clients.push(c);
        return c;
      },
    });
    runners.push(runner);
    await assert.rejects(runner.run('x', OPTS), /authentication methods failed/);
    assert.strictEqual(clients[0].destroys, 1);
    assert.deepStrictEqual(clients[0].commands, []);
    await runner.run('x', OPTS);
    assert.strictEqual(clients.length, 2);
  });

  it('never logs command output', async () => {
    const { runner, clients, logs } = make();
    await runner.run('warm up', OPTS);
    clients[0].script.push(async () => ({ output: 'TOP-SECRET-OUTPUT', pagerStopped: false }));
    await runner.run('get something', OPTS);
    await runner.close();
    assert.ok(logs.length > 0);
    assert.ok(!logs.join('\n').includes('TOP-SECRET-OUTPUT'));
  });
});
