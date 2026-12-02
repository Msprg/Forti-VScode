import * as assert from 'assert';
import { AddressInfo } from 'net';
import { Server, ServerChannel, utils } from 'ssh2';
import {
  CommandError,
  encodeForCli,
  endsWithPrompt,
  extractCommandOutput,
  HostKeyError,
  isDisclaimerPrompt,
  isPagerPrompt,
  leadingNonConfigText,
  OutputLimitError,
  SshClient,
  SshTimeoutError,
} from '../../src/connection/sshClient';
import { redactCommand } from '../../src/util/redact';

const PROMPT = /^\s*([A-Za-z0-9_.\-]+)(?:\s*\([^)]*\))?\s*[#$]\s*$/;
// The unanchored default shipped in package.json (fortigate.readyPromptRegex).
const SETTINGS_PROMPT = /[\w.\-]+(?:\s*\([^)]*\))?\s*[#$]\s*$/;

describe('ssh prompt detection', () => {
  for (const re of [PROMPT, SETTINGS_PROMPT]) {
    it(`accepts a prompt on its own last line (${re.source.slice(0, 12)}...)`, () => {
      assert.strictEqual(endsWithPrompt('show\r\nconfig system global\r\nend\r\n\r\nfw-01 # ', re), true);
      assert.strictEqual(endsWithPrompt('config firewall policy\r\nfw-01 (policy) # ', re), true);
      assert.strictEqual(endsWithPrompt('fw-01 $ ', re), true);
    });

    it(`rejects prompt look-alikes inside the output (${re.source.slice(0, 12)}...)`, () => {
      // Chunk ends right after a line that merely ends in `#` / `$`.
      assert.strictEqual(endsWithPrompt('    set comment "see ticket #\r\n', re), false);
      assert.strictEqual(endsWithPrompt('    set comment foo#\n', re), false);
      // Chunk ends mid-line, after text that ends like a prompt.
      assert.strictEqual(endsWithPrompt('config x\r\n    set comment "ask bob #', re), false);
      assert.strictEqual(endsWithPrompt('    set password ENC abc$', re), false);
      assert.strictEqual(endsWithPrompt('', re), false);
    });
  }
});

describe('ssh output extraction', () => {
  it('strips the echo and the trailing prompt', () => {
    const slice = 'show system global\r\nconfig system global\r\n    set hostname "fw"\r\nend\r\n\r\nfw-01 # ';
    assert.strictEqual(
      extractCommandOutput(slice, 'show system global'),
      'config system global\n    set hostname "fw"\nend\n\n',
    );
  });

  it('returns nothing for a silent command', () => {
    assert.strictEqual(extractCommandOutput('    set status enable\r\nfw-01 (1) # ', '    set status enable'), '');
  });

  it('drops an echo that came back altered', () => {
    const slice = 'set url "http://x/y^V?z=1"\r\nfw-01 (1) # ';
    assert.strictEqual(extractCommandOutput(slice, 'set url "http://x/y?z=1"'), '');
  });

  it('strips the whole echo of a multi-line command', () => {
    const cmd = 'set certificate "-----BEGIN\nabc\n-----END"';
    const slice = cmd.replace(/\n/g, '\r\n') + '\r\nfw-01 (1) # ';
    assert.strictEqual(extractCommandOutput(slice, cmd), '');
  });
});

describe('ssh read-command error scope', () => {
  it('keeps error text that precedes any config line', () => {
    const out = 'command parse error before \'bogus\'\nCommand fail. Return code -61\n';
    assert.strictEqual(leadingNonConfigText(out), out);
  });

  it('ignores error phrases inside the config body', () => {
    const out = 'config system replacemsg admin "pre_admin-disclaimer-text"\n    set buffer "Permission denied"\nend\n';
    assert.strictEqual(leadingNonConfigText(out), '');
    const withHeader = '#config-version=FGT60F-7.2.8\nconfig system global\n    set alias "object already exists"\nend\n';
    assert.strictEqual(leadingNonConfigText(withHeader), '');
  });
});

describe('cli encoding and redaction', () => {
  it('prefixes ? with Ctrl-V so it is typed literally', () => {
    assert.strictEqual(encodeForCli('set url "http://x/y?z=1"'), 'set url "http://x/y\x16?z=1"');
    assert.strictEqual(encodeForCli('set name "plain"'), 'set name "plain"');
  });

  it('redacts secret values but leaves other lines alone', () => {
    assert.strictEqual(redactCommand('        set password hunter2'), '        set password <redacted>');
    assert.strictEqual(redactCommand('set psksecret "a b c"'), 'set psksecret <redacted>');
    assert.strictEqual(redactCommand('set private-key "-----BEGIN\nxyz"'), 'set private-key <redacted>');
    assert.strictEqual(redactCommand('set foo ENC AAAAbbbb'), 'set foo <redacted>');
    assert.strictEqual(redactCommand('set hostname "fw"'), 'set hostname "fw"');
    assert.strictEqual(redactCommand('unset password'), 'unset password');
    assert.strictEqual(redactCommand('edit "key"'), 'edit "key"');
  });

  it('keeps secrets out of CommandError', () => {
    const err = new CommandError('set password hunter2', 'set password hunter2\nCommand fail. Return code -1', 'Command fail. Return code -1');
    assert.ok(!err.message.includes('hunter2'));
    assert.ok(!JSON.stringify({ ...err }).includes('hunter2'));
  });
});

describe('pager prompt detection', () => {
  it('recognises --More-- as the whole last line', () => {
    assert.strictEqual(isPagerPrompt('line 1\r\nline 2\r\n--More--'), true);
    assert.strictEqual(isPagerPrompt('line 1\r\n--More-- '), true);
    assert.strictEqual(isPagerPrompt('--More--'), true);
    assert.strictEqual(isPagerPrompt('line\r\n  --More--  \r'), true);
  });

  it('tolerates escape sequences and backspaces around it', () => {
    assert.strictEqual(isPagerPrompt('line\r\n\x1b[7m--More--\x1b[0m '), true);
    assert.strictEqual(isPagerPrompt('line\r\n\x1b[K--More--\x08 '), true);
  });

  it('rejects look-alikes', () => {
    assert.strictEqual(isPagerPrompt(''), false);
    assert.strictEqual(isPagerPrompt('--More--\r\n'), false);
    assert.strictEqual(isPagerPrompt('--More--\r\nnext line'), false);
    assert.strictEqual(isPagerPrompt('    set comment "--More--'), false);
    assert.strictEqual(isPagerPrompt('--More-- fw-01 # '), false);
    assert.strictEqual(isPagerPrompt('fw-01 # '), false);
  });
});

describe('disclaimer prompt detection', () => {
  it('recognises the accept line as the whole last line', () => {
    assert.strictEqual(isDisclaimerPrompt("Posledné neúspešné prihlásenie:\r\n\r\n\r\n(Press 'a' to accept):"), true);
    assert.strictEqual(isDisclaimerPrompt("text\r\n(Press 'a' to accept): "), true);
    assert.strictEqual(isDisclaimerPrompt("text\r\n\x1b[K(Press 'a' to accept):\r"), true);
  });

  it('rejects look-alikes', () => {
    assert.strictEqual(isDisclaimerPrompt(''), false);
    assert.strictEqual(isDisclaimerPrompt("(Press 'a' to accept):\r\n"), false);
    assert.strictEqual(isDisclaimerPrompt("(Press 'a' to accept):\r\nfw-01 # "), false);
    assert.strictEqual(isDisclaimerPrompt("    set buffer \"(Press 'a' to accept):"), false);
  });
});

// ECDSA rather than ed25519: ssh2 occasionally generates an ed25519 key that
// its own parser then rejects.
const HOST_KEY = utils.generateKeyPairSync('ecdsa', { bits: 256 }).private;

type Responder = (command: string, ch: ServerChannel, prompt: () => void) => void;

/**
 * A throwaway in-process SSH server standing in for the device: one shell that
 * prints a prompt, echoes each typed line and lets `respond` produce the output.
 * Keys typed outside a line (the pager's `q`) are recorded in `keys`.
 */
class ScriptedDevice {
  readonly server: Server;
  commands: string[] = [];
  keys = '';
  /** Set by a responder that stopped at a pager; gets the next key instead of the line editor. */
  onKey: ((key: string) => void) | undefined;
  respond: Responder = (_command, _ch, prompt) => prompt();
  /** Post-login disclaimer text: the shell prompt is then held back until `a` is pressed. */
  disclaimer: string | undefined;

  constructor() {
    this.server = new Server({ hostKeys: [HOST_KEY] }, (client) => {
      client.on('authentication', (ctx) => ctx.accept());
      client.on('ready', () => {
        client.on('session', (accept) => {
          const session = accept();
          session.on('pty', (acceptPty) => acceptPty?.());
          session.on('shell', (acceptShell) => {
            const ch = acceptShell();
            const prompt = () => ch.write('fw-01 # ');
            let line = '';
            if (this.disclaimer !== undefined) {
              ch.write(`${this.disclaimer}\r\n\r\n(Press 'a' to accept):`);
              this.onKey = (key) => {
                if (key !== 'a') return ch.close();
                ch.write('\r\n\r\n');
                prompt();
              };
            } else {
              prompt();
            }
            ch.on('data', (d: Buffer) => {
              for (const c of d.toString('utf8')) {
                if (this.onKey) {
                  const handler = this.onKey;
                  this.onKey = undefined;
                  this.keys += c;
                  handler(c);
                } else if (c === '\n') {
                  const command = line;
                  line = '';
                  this.commands.push(command);
                  ch.write(`${command}\r\n`);
                  this.respond(command, ch, prompt);
                } else {
                  line += c;
                }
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

describe('SshClient.runRaw', () => {
  let device: ScriptedDevice;
  let port: number;
  const clients: SshClient[] = [];

  /** Connect with the device's host key pinned, learnt the way the extension does: from the refusal. */
  async function connect(commandTimeoutMs = 2000): Promise<SshClient> {
    const base = { host: '127.0.0.1', port, auth: { username: 'admin', password: 'x' }, commandTimeoutMs };
    let fingerprint: string | undefined;
    try {
      await new SshClient(base).connect();
    } catch (err) {
      if (!(err instanceof HostKeyError)) throw err;
      fingerprint = err.fingerprint;
    }
    assert.ok(fingerprint, 'connected without a pinned host key');
    const client = new SshClient({ ...base, hostKeyFingerprint: fingerprint });
    clients.push(client);
    await client.connect();
    return client;
  }

  beforeEach(async () => {
    device = new ScriptedDevice();
    port = await device.listen();
  });

  afterEach(async () => {
    for (const c of clients.splice(0)) c.destroy();
    await device.close();
  });

  it('accepts a post-login disclaimer with a single a', async () => {
    device.disclaimer =
      'Prístup do tohto systému je povolený výlučne v rozsahu pridelených oprávnení.\r\n\r\n' +
      'Posledné úspešné prihlásenie:\r\n\r\nPosledné neúspešné prihlásenie:\r\n';
    device.respond = (_command, ch, prompt) => {
      ch.write('ok\r\n');
      prompt();
    };
    const client = await connect();
    assert.strictEqual(device.keys, 'a');
    // Nothing of the disclaimer, and no stray key, leaks into the first command.
    assert.deepStrictEqual(await client.runRaw('get system status'), { output: 'ok\n', pagerStopped: false });
    assert.deepStrictEqual(device.commands, ['get system status']);
  });

  it('does not answer a disclaimer look-alike once connected', async () => {
    device.respond = (_command, ch) => {
      ch.write("(Press 'a' to accept):");
      device.onKey = () => undefined;
    };
    const client = await connect(150);
    await assert.rejects(client.runRaw('execute something'), SshTimeoutError);
    assert.strictEqual(device.keys, '');
  });

  it('returns the output verbatim, without error-pattern analysis', async () => {
    device.respond = (_command, ch, prompt) => {
      ch.write('Permission denied\r\nCommand fail. Return code -37\r\n\r\n');
      prompt();
    };
    const client = await connect();
    const result = await client.runRaw('diagnose debug crashlog read');
    assert.deepStrictEqual(result, {
      output: 'Permission denied\nCommand fail. Return code -37\n\n',
      pagerStopped: false,
    });
    // The same text is an error for the config session's methods.
    await assert.rejects(client.runCommand('get something'), CommandError);
    assert.deepStrictEqual(device.commands, ['diagnose debug crashlog read', 'get something']);
  });

  it('leaves a pager with a single q and reports it', async () => {
    device.respond = (_command, ch, prompt) => {
      ch.write('line 1\r\nline 2\r\n--More-- ');
      device.onKey = () => {
        // What FortiOS does on a key: erase the pager line, then carry on.
        ch.write('\r         \r');
        prompt();
      };
    };
    const client = await connect();
    const result = await client.runRaw('get router info routing-table all');
    assert.strictEqual(result.pagerStopped, true);
    assert.strictEqual(result.output, 'line 1\nline 2\n');
    assert.strictEqual(device.keys, 'q');

    // The shell is usable afterwards and nothing stray was typed into it.
    device.respond = (_command, ch, prompt) => {
      ch.write('ok\r\n');
      prompt();
    };
    assert.deepStrictEqual(await client.runRaw('get system status'), { output: 'ok\n', pagerStopped: false });
    assert.deepStrictEqual(device.commands, ['get router info routing-table all', 'get system status']);
  });

  it('finds the prompt behind a pager line erased with backspaces', async () => {
    device.respond = (_command, ch, prompt) => {
      ch.write('page\r\n--More--');
      device.onKey = () => {
        ch.write('\x08 \x08'.repeat(8) + '\x1b[K');
        prompt();
      };
    };
    const client = await connect();
    const result = await client.runRaw('show full-configuration');
    assert.deepStrictEqual(result, { output: 'page\n', pagerStopped: true });
  });

  it('does not answer a pager in runCommand', async () => {
    device.respond = (_command, ch) => {
      ch.write('line 1\r\n--More-- ');
      device.onKey = () => undefined;
    };
    const client = await connect(150);
    await assert.rejects(client.runCommand('show'), SshTimeoutError);
    assert.strictEqual(device.keys, '');
  });

  it('times out after the per-call timeout, not the client default', async () => {
    device.respond = (_command, ch) => {
      ch.write('PING 10.0.0.1 (10.0.0.1): 56 data bytes\r\n');
    };
    const client = await connect(30_000);
    const started = Date.now();
    await assert.rejects(client.runRaw('execute ping 10.0.0.1', { timeoutMs: 120 }), (err: unknown) => {
      assert.ok(err instanceof SshTimeoutError);
      assert.strictEqual(err.ms, 120);
      return true;
    });
    assert.ok(Date.now() - started < 5000);
  });

  it('gives up once the output exceeds maxOutputBytes', async () => {
    device.respond = (_command, ch) => {
      // No prompt: the command is still producing output when the limit hits.
      ch.write(('x'.repeat(78) + '\r\n').repeat(100));
    };
    const client = await connect();
    await assert.rejects(client.runRaw('diagnose sniffer packet any', { maxOutputBytes: 2000 }), (err: unknown) => {
      assert.ok(err instanceof OutputLimitError);
      assert.match(err.message, /limit of 2000 bytes/);
      return true;
    });
  });

  it('counts bytes, not characters, against the limit', async () => {
    device.respond = (_command, ch, prompt) => {
      ch.write('č'.repeat(600) + '\r\n');
      prompt();
    };
    const client = await connect();
    // 600 two-byte characters: under 1000 characters, over 1000 bytes.
    await assert.rejects(client.runRaw('get x', { maxOutputBytes: 1000 }), OutputLimitError);
  });

  it('destroy() ends a hung command at once and silently', async () => {
    device.respond = () => undefined;
    const client = await connect(30_000);
    let closed = 0;
    client.onClose(() => closed++);
    const hung = client.runRaw('execute traceroute 10.0.0.1');
    await new Promise((r) => setTimeout(r, 50));
    client.destroy();
    assert.strictEqual(client.isConnected, false);
    await assert.rejects(hung, /SSH channel closed/);
    await assert.rejects(client.runRaw('get system status'), /SSH channel is not open/);
    await new Promise((r) => setTimeout(r, 50));
    assert.strictEqual(closed, 0);
    client.destroy(); // idempotent
  });
});
