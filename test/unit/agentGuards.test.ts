import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import { ApprovalGate, portInUseMessage, RequestLedger } from '../../src/agent/guards';

const tick = (ms = 0): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/** A prompt the test answers by hand, recording what was shown. */
function manualPrompt(): {
  prompt: (command: string, reason: string) => Promise<boolean>;
  shown: string[];
  answer: (approved: boolean) => void;
} {
  const shown: string[] = [];
  const waiting: Array<(approved: boolean) => void> = [];
  return {
    shown,
    prompt: (command) => {
      shown.push(command);
      return new Promise<boolean>((resolve) => waiting.push(resolve));
    },
    answer: (approved) => {
      const next = waiting.shift();
      assert.ok(next, 'no dialog is open');
      next(approved);
    },
  };
}

describe('ApprovalGate (finding 25: back-pressure for command-approval dialogs)', () => {
  it('grants only on an explicit approval', async () => {
    const ui = manualPrompt();
    const gate = new ApprovalGate({ prompt: ui.prompt });
    const p = gate.request('get system status', 'why');
    await tick();
    assert.deepStrictEqual(ui.shown, ['get system status']);
    ui.answer(true);
    assert.strictEqual(await p, true);
  });

  it('shows one dialog, queues one request, and refuses the rest at once without a dialog', async () => {
    const ui = manualPrompt();
    const log: string[] = [];
    const gate = new ApprovalGate({ prompt: ui.prompt, log: (m) => log.push(m) });
    const first = gate.request('diagnose a', 'r');
    const second = gate.request('diagnose b', 'r');
    const third = gate.request('diagnose c', 'r');
    const fourth = gate.request('diagnose d', 'r');
    assert.strictEqual(await third, false);
    assert.strictEqual(await fourth, false);
    await tick();
    assert.deepStrictEqual(ui.shown, ['diagnose a'], 'only one dialog at a time');
    assert.ok(log.some((l) => /refused without asking.*"diagnose c"/.test(l)), log.join('\n'));

    ui.answer(true);
    assert.strictEqual(await first, true);
    await tick();
    assert.deepStrictEqual(ui.shown, ['diagnose a', 'diagnose b']);
    ui.answer(true);
    assert.strictEqual(await second, true);

    // Slots are free again.
    const fifth = gate.request('diagnose e', 'r');
    await tick();
    ui.answer(true);
    assert.strictEqual(await fifth, true);
  });

  it('after a denial, refuses the waiting request and new ones without prompting until the cooldown is over', async () => {
    const ui = manualPrompt();
    const log: string[] = [];
    let now = 1_000_000;
    const gate = new ApprovalGate({ prompt: ui.prompt, log: (m) => log.push(m), cooldownMs: 30_000, now: () => now });
    const first = gate.request('diagnose a', 'r');
    const queued = gate.request('diagnose b', 'r');
    await tick();
    ui.answer(false);
    assert.strictEqual(await first, false);
    assert.strictEqual(await queued, false);
    assert.deepStrictEqual(ui.shown, ['diagnose a'], 'the queued request must not be shown after a denial');

    now += 29_000;
    assert.strictEqual(await gate.request('diagnose c', 'r'), false);
    assert.deepStrictEqual(ui.shown, ['diagnose a']);
    assert.ok(log.some((l) => /refused without asking.*"diagnose c"/.test(l)), log.join('\n'));

    now += 2_000;
    const later = gate.request('diagnose d', 'r');
    await tick();
    assert.deepStrictEqual(ui.shown, ['diagnose a', 'diagnose d']);
    ui.answer(true);
    assert.strictEqual(await later, true);
  });

  it('denies on timeout, ignores a late click on the stale dialog, and cools down', async () => {
    const ui = manualPrompt();
    const log: string[] = [];
    const gate = new ApprovalGate({ prompt: ui.prompt, log: (m) => log.push(m), timeoutMs: 20, cooldownMs: 60_000 });
    const p = gate.request('diagnose slow', 'r');
    assert.strictEqual(await p, false);
    assert.ok(log.some((l) => /timed out \(denied\)/.test(l)), log.join('\n'));
    // The administrator clicks "Run Once" on the dialog that is still open.
    ui.answer(true);
    await tick();
    assert.ok(log.some((l) => /answer ignored/.test(l)), log.join('\n'));
    assert.strictEqual(await gate.request('diagnose next', 'r'), false);
    assert.deepStrictEqual(ui.shown, ['diagnose slow']);
  });

  it('treats a failing dialog as a denial', async () => {
    const gate = new ApprovalGate({ prompt: () => Promise.reject(new Error('window closed')) });
    assert.strictEqual(await gate.request('diagnose a', 'r'), false);
  });

  it('refuses everything once disposed, including an approval clicked afterwards', async () => {
    const ui = manualPrompt();
    const gate = new ApprovalGate({ prompt: ui.prompt });
    const p = gate.request('diagnose a', 'r');
    await tick();
    gate.dispose();
    ui.answer(true);
    assert.strictEqual(await p, false);
    assert.strictEqual(await gate.request('diagnose b', 'r'), false);
  });

  it('the dialog in agentService offers Deny first (the default button) and Run Once second', () => {
    const source = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'agent', 'agentService.ts'), 'utf8');
    const body = source.slice(source.indexOf('private async showApprovalDialog'));
    assert.match(body, /modal: true/);
    assert.match(body, /\},\s*deny,\s*runOnce,\s*\);\s*return choice === runOnce;/);
    assert.doesNotMatch(body.slice(0, body.indexOf('return choice === runOnce')), /isCloseAffordance:/);
  });
});

describe('RequestLedger (finding 12: a queued diagnostic stays bound to the session it was requested for)', () => {
  it('reports the session of the oldest outstanding request and forgets settled ones', async () => {
    const ledger = new RequestLedger<{ name: string }>();
    const a = { name: 'A' };
    const b = { name: 'B' };
    let finishA: (v: string) => void = () => undefined;
    let failB: (e: Error) => void = () => undefined;
    const pa = ledger.track(a, () => new Promise<string>((resolve) => (finishA = resolve)));
    const pb = ledger.track(b, () => new Promise<string>((_, reject) => (failB = reject)));
    assert.strictEqual(ledger.current(), a);
    assert.strictEqual(ledger.size, 2);

    finishA('done');
    assert.strictEqual(await pa, 'done');
    // The command of the request made under A is over; the next one belongs to B.
    assert.strictEqual(ledger.current(), b);

    failB(new Error('cancelled'));
    await assert.rejects(pb, /cancelled/);
    assert.strictEqual(ledger.current(), undefined);
    assert.strictEqual(ledger.size, 0);
  });

  it('a request cancelled out of order does not shift the binding of the one in flight', async () => {
    const ledger = new RequestLedger<string>();
    let finish: () => void = () => undefined;
    const running = ledger.track('A', () => new Promise<void>((resolve) => (finish = resolve)));
    const cancelled = ledger.track('B', () => Promise.reject(new Error('queue dropped')));
    await assert.rejects(cancelled);
    assert.strictEqual(ledger.current(), 'A');
    finish();
    await running;
    assert.strictEqual(ledger.current(), undefined);
  });

  it('drops the entry when starting the work throws', async () => {
    const ledger = new RequestLedger<string>();
    await assert.rejects(
      ledger.track('A', () => {
        throw new Error('disposed');
      }),
      /disposed/,
    );
    assert.strictEqual(ledger.size, 0);
  });

  it('agentService refuses diagnostics when access is off or the session is not the requested one', () => {
    // Glue that needs the VS Code host cannot run here; pin its shape instead.
    const source = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'agent', 'agentService.ts'), 'utf8');
    const factory = source.slice(source.indexOf('private createDiagnosticClient()'), source.indexOf('private createBackend()'));
    assert.match(factory, /if \(!this\.serving\(\)\) throw new ToolError\('Agent access is disabled\.'\)/);
    assert.match(factory, /this\.diagnosticRequests\.current\(\) !== session/);
    assert.match(factory, /sessions\.active\(\) !== session \|\| this\.diagnosticRequests\.current\(\) !== session/);
    const backend = source.slice(source.indexOf('private createBackend()'), source.indexOf('private assertStagingOpen()'));
    assert.match(backend, /this\.diagnosticRequests\.track\(session, \(\) => this\.runner\.run\(command, opts\)\)/);
    // Disable, token rotation (here and in another window) and session changes all drop the queue.
    for (const name of ['reconcile', 'stopListening', 'reloadToken', 'onSessionChanged', 'rotateToken']) {
      const at = source.search(new RegExp(`(?:private )?(?:async )?${name}\\(`));
      assert.ok(at >= 0, name);
      const next = source.indexOf('\n  }\n', at);
      assert.match(source.slice(at, next), /closeDiagnostics\(\)/, `${name} must close the diagnostics runner`);
    }
  });
});

describe('port-in-use wording (findings 11/14)', () => {
  it('does not claim to know who holds the port, and says agents are not talking to this window', () => {
    const text = portInUseMessage(51234);
    assert.strictEqual(
      text,
      'port 51234 on 127.0.0.1 is already in use — by another VS Code window serving agents, or by another program. ' +
        'Agents configured for this port are NOT talking to this window.',
    );
  });

  it('the warning is shown on every failed start, not once', () => {
    const source = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'agent', 'agentService.ts'), 'utf8');
    assert.doesNotMatch(source, /warnedPortInUse/);
  });
});
