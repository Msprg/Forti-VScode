import * as assert from 'assert';
import {
  CommandError,
  encodeForCli,
  endsWithPrompt,
  extractCommandOutput,
  leadingNonConfigText,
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
