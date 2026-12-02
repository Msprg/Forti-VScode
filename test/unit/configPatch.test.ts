import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import { Document, findBlock, parse, serialize } from '../../src/parser';
import { build } from '../../src/commit/diffEngine';
import { StagedChanges } from '../../src/staging/stagedChanges';
import {
  MAX_SET_LINE_CHARS,
  MAX_SET_VALUES,
  PatchError,
  applyPatch,
  hasUnsafeChars,
  toOverrides,
} from '../../src/agent/configPatch';

const FIXTURES = path.join(__dirname, '..', 'fixtures');
const fixture = (name: string): string => fs.readFileSync(path.join(FIXTURES, name), 'utf8');

const BASE_TEXT = `config system global
    set hostname "fgt"
    set admintimeout 60
    config sub-settings
        set mode one
    end
end
config firewall policy
    edit 1
        set name "allow-out"
        set srcintf "port1"
        set service "HTTPS" "HTTP"
        set comments "old"
    next
    edit 2
        set name "block-guest"
        set action deny
    next
end
config firewall addrgrp
    edit "grp"
        set member "a" "b"
        config tagging
            edit "t1"
                set category "c"
            next
        end
    next
end
`;

const base = (): Document => parse(BASE_TEXT);

/** Asserts that the patch is refused, the message matches, and the line number is reported. */
function refuses(script: string, pattern: RegExp, line?: number, doc: Document = base()): PatchError {
  let caught: unknown;
  try {
    applyPatch(doc, script);
  } catch (e) {
    caught = e;
  }
  assert.ok(caught instanceof PatchError, `expected a PatchError for:\n${script}`);
  assert.match(caught.message, pattern);
  if (line !== undefined) {
    assert.strictEqual(caught.line, line);
    assert.ok(caught.message.startsWith(`line ${line}: `));
  }
  return caught;
}

/** Stage the patch the way the agent tool does and return the CLI the diff engine would emit. */
function emitted(doc: Document, script: string): string[] {
  const staged = new StagedChanges();
  staged.setMany(toOverrides(applyPatch(doc, script)), 'agent', 'test');
  return build(doc, staged.compose(doc)).allCommands();
}

describe('config patch: merge', () => {
  it('set replaces one setting in an existing entry and keeps everything else', () => {
    const r = applyPatch(base(), 'config firewall policy\n  edit 1\n    set comments "new text"\n  next\nend\n');
    const policy = findBlock(r.document, ['firewall', 'policy'])!;
    const e1 = policy.entries.get('1')!;
    assert.deepStrictEqual(e1.settings.get('comments')!.values, ['new text']);
    assert.deepStrictEqual(e1.settings.get('service')!.values, ['HTTPS', 'HTTP']);
    assert.deepStrictEqual(Array.from(e1.settings.keys()), ['name', 'srcintf', 'service', 'comments']);
    assert.deepStrictEqual(Array.from(policy.entries.keys()), ['1', '2']);
    assert.deepStrictEqual(r.touched, [
      {
        path: ['firewall', 'policy'],
        isNew: false,
        settingsChanged: false,
        entries: [{ name: '1', change: 'modified' }],
      },
    ]);
    assert.deepStrictEqual(r.warnings, []);
    // Untouched sections are carried over as they were.
    assert.strictEqual(
      serialize({ blocks: [findBlock(r.document, ['system', 'global'])!] }),
      serialize({ blocks: [findBlock(base(), ['system', 'global'])!] }),
    );
  });

  it('does not mutate the base document', () => {
    const doc = base();
    const before = serialize(doc);
    applyPatch(
      doc,
      [
        'config firewall policy',
        'edit 1',
        'set comments x',
        'unset srcintf',
        'next',
        'delete 2',
        'edit 9',
        'set name nine',
        'next',
        'end',
        'config system global',
        'set hostname other',
        'config sub-settings',
        'set mode two',
        'end',
        'end',
        'config firewall addrgrp',
        'edit grp',
        'config tagging',
        'delete t1',
        'end',
        'next',
        'end',
      ].join('\n'),
    );
    assert.strictEqual(serialize(doc), before);
  });

  it('unset removes an existing setting and warns for an absent one', () => {
    const r = applyPatch(base(), 'config firewall policy\nedit 1\nunset comments\nunset nosuch\nnext\nend');
    const e1 = findBlock(r.document, ['firewall', 'policy'])!.entries.get('1')!;
    assert.strictEqual(e1.settings.has('comments'), false);
    assert.strictEqual(r.warnings.length, 1);
    assert.match(r.warnings[0], /unset nosuch.*no effect/);
    assert.deepStrictEqual(r.touched[0].entries, [{ name: '1', change: 'modified' }]);
  });

  it('delete removes an entry and warns that references are not checked', () => {
    const r = applyPatch(base(), 'config firewall policy\ndelete 2\nend');
    const policy = findBlock(r.document, ['firewall', 'policy'])!;
    assert.deepStrictEqual(Array.from(policy.entries.keys()), ['1']);
    assert.deepStrictEqual(r.touched[0].entries, [{ name: '2', change: 'deleted' }]);
    assert.strictEqual(r.touched[0].settingsChanged, false);
    assert.match(r.warnings.join('\n'), /references.*not checked/);
  });

  it('refuses to delete an entry that does not exist', () => {
    refuses('config firewall policy\ndelete 77\nend', /no such entry/, 2);
  });

  it('edit creates a new entry', () => {
    const r = applyPatch(base(), 'config firewall policy\nedit 3\nset name "three"\nset action accept\nnext\nend');
    const e3 = findBlock(r.document, ['firewall', 'policy'])!.entries.get('3')!;
    assert.deepStrictEqual(e3.settings.get('name')!.values, ['three']);
    assert.deepStrictEqual(r.touched[0].entries, [{ name: '3', change: 'added' }]);
  });

  it('an empty new entry still counts as a change (the device would create it)', () => {
    const r = applyPatch(base(), 'config firewall policy\nedit 3\nnext\nend');
    assert.deepStrictEqual(r.touched[0].entries, [{ name: '3', change: 'added' }]);
  });

  it('merges a nested config inside an entry', () => {
    const r = applyPatch(
      base(),
      'config firewall addrgrp\nedit "grp"\nconfig tagging\nedit "t2"\nset category "d"\nnext\nend\nnext\nend',
    );
    const grp = findBlock(r.document, ['firewall', 'addrgrp'])!.entries.get('grp')!;
    assert.strictEqual(grp.children.length, 1);
    assert.deepStrictEqual(Array.from(grp.children[0].entries.keys()), ['t1', 't2']);
    assert.deepStrictEqual(grp.settings.get('member')!.values, ['a', 'b']);
    assert.deepStrictEqual(r.touched[0].entries, [{ name: 'grp', change: 'modified' }]);
    assert.strictEqual(r.touched[0].settingsChanged, false);
  });

  it('creates a nested config inside an entry when it does not exist yet', () => {
    const r = applyPatch(
      base(),
      'config firewall policy\nedit 1\nconfig extras\nset flag enable\nend\nnext\nend',
    );
    const e1 = findBlock(r.document, ['firewall', 'policy'])!.entries.get('1')!;
    assert.deepStrictEqual(e1.children.map((c) => c.path), [['extras']]);
    assert.deepStrictEqual(r.touched[0].entries, [{ name: '1', change: 'modified' }]);
  });

  it('merges a nested config inside a block and reports it as a settings change', () => {
    const r = applyPatch(base(), 'config system global\nconfig sub-settings\nset mode two\nend\nend');
    const global = findBlock(r.document, ['system', 'global'])!;
    assert.deepStrictEqual(global.children[0].settings.get('mode')!.values, ['two']);
    assert.deepStrictEqual(global.settings.get('hostname')!.values, ['fgt']);
    assert.deepStrictEqual(r.touched, [
      { path: ['system', 'global'], isNew: false, settingsChanged: true, entries: [] },
    ]);
  });

  it('a patch that changes nothing touches nothing and says so', () => {
    const r = applyPatch(
      base(),
      'config firewall policy\nedit 1\nset service HTTPS HTTP\nset comments "old"\nnext\nend\nconfig system global\nset admintimeout 60\nconfig sub-settings\nend\nend',
    );
    assert.deepStrictEqual(r.touched, []);
    assert.match(r.warnings.join('\n'), /changes nothing/);
    assert.deepStrictEqual(toOverrides(r), []);
    assert.strictEqual(serialize(r.document), serialize(base()));
  });

  it('value order matters', () => {
    const r = applyPatch(base(), 'config firewall policy\nedit 1\nset service HTTP HTTPS\nnext\nend');
    assert.deepStrictEqual(r.touched[0].entries, [{ name: '1', change: 'modified' }]);
  });

  it('an empty section that is not on the device leaves no trace', () => {
    const r = applyPatch(base(), 'config system nosuch\nend');
    assert.deepStrictEqual(r.touched, []);
    assert.strictEqual(findBlock(r.document, ['system', 'nosuch']), undefined);
  });

  it('warns about a section that does not exist on the device', () => {
    const r = applyPatch(base(), 'config system nosuch\nset a b\nend');
    assert.deepStrictEqual(r.touched, [
      { path: ['system', 'nosuch'], isNew: true, settingsChanged: true, entries: [] },
    ]);
    assert.match(r.warnings.join('\n'), /section does not exist on the device; the device may reject it at apply time/);
  });

  it('warns when a secret is set in plaintext', () => {
    const r = applyPatch(base(), 'config system global\nset admin-password "hunter2hunter2"\nend');
    assert.match(r.warnings.join('\n'), /visible in the pending-changes preview/);
  });

  it('ignores blank lines and comments, and accepts tabs and CRLF', () => {
    const r = applyPatch(
      base(),
      '# header\r\n\r\nconfig firewall policy\r\n\tedit 1\r\n\t\tset comments\tnew\r\n\tnext\r\nend\r\n\r\n# done\r\n',
    );
    const e1 = findBlock(r.document, ['firewall', 'policy'])!.entries.get('1')!;
    assert.deepStrictEqual(e1.settings.get('comments')!.values, ['new']);
  });

  it('several blocks for the same section merge into one', () => {
    const r = applyPatch(
      base(),
      'config firewall policy\nedit 1\nset comments a\nnext\nend\nconfig firewall policy\nedit 2\nset comments b\nnext\nend',
    );
    assert.strictEqual(r.touched.length, 1);
    assert.deepStrictEqual(r.touched[0].entries, [
      { name: '1', change: 'modified' },
      { name: '2', change: 'modified' },
    ]);
  });
});

describe('config patch: strictness', () => {
  it('refuses commands that are not config edits', () => {
    const verbs = [
      'purge',
      'rename a to b',
      'clone a to b',
      'get',
      'show',
      'execute reboot',
      'diagnose x',
      'abort',
      'exit',
      'SET a b',
      'se a b',
    ];
    for (const verb of verbs) {
      refuses(`config firewall policy\n${verb}\nend`, /not supported|unsupported|cannot be part of a patch/, 2);
    }
  });

  it('explains what to do instead of move/append/unselect', () => {
    for (const verb of ['move 2 before 1', 'append member c', 'unselect member a', 'select member a', 'clear member']) {
      const body = verb.startsWith('move') ? verb : `edit 1\n${verb}\nnext`;
      const e = refuses(`config firewall policy\n${body}\nend`, /restate its full value with 'set/);
      assert.match(e.message, /Entry order.*cannot be changed through staging/);
    }
  });

  it('refuses content outside a config block', () => {
    refuses('set hostname x', /must be inside a 'config/, 1);
    refuses('unset hostname', /must be inside a 'config/, 1);
    refuses('edit 1', /must be inside a 'config/, 1);
    refuses('delete 1', /must be inside a 'config/, 1);
    refuses('next', /no matching 'edit'/, 1);
    refuses('end', /no matching 'config'/, 1);
    refuses('config system global\nset hostname x\nend\nset alias y', /must be inside a 'config/, 4);
    refuses('config system global\nset hostname x\nend\nend', /no matching 'config'/, 4);
    refuses('hello world', /unsupported command/, 1);
  });

  it('refuses commands in the wrong scope', () => {
    refuses('config firewall policy\nnext\nend', /unexpected 'next'/, 2);
    refuses('config firewall policy\nedit 1\nend', /unexpected 'end'.*missing its 'next'/, 3);
    refuses('config firewall policy\nedit 1\nedit 2\nnext\nnext\nend', /unexpected 'edit'/, 3);
    refuses('config firewall policy\nedit 1\ndelete 2\nnext\nend', /'delete' is not valid inside/, 3);
  });

  it('refuses unbalanced blocks', () => {
    refuses('config firewall policy\nedit 1\nset comments x\nnext', /missing its 'end'/);
    refuses('config firewall policy\nedit 1\nset comments x', /missing its 'next'/);
    refuses('config firewall policy\nend extra', /'end' takes no arguments/, 2);
    refuses('config firewall policy\nedit 1\nnext 2\nend', /'next' takes no arguments/, 3);
  });

  it('validates config path tokens and setting names', () => {
    refuses('config', /requires a path/, 1);
    refuses('config "firewall policy"\nend', /invalid config path token/, 1);
    refuses('config firewall policy;x\nend', /invalid config path token/, 1);
    refuses('config system global\nconfig a/b\nend\nend', /invalid config path token/, 2);
    refuses('config system global\nset "host name" x\nend', /invalid setting name/, 2);
    refuses('config system global\nset host$name x\nend', /invalid setting name/, 2);
    refuses('config system global\nunset host|name\nend', /invalid setting name/, 2);
  });

  it('validates set and unset arity', () => {
    refuses('config system global\nset\nend', /requires a key/, 2);
    refuses('config system global\nset hostname\nend', /has no value/, 2);
    refuses('config system global\nunset\nend', /exactly one key/, 2);
    refuses('config system global\nunset hostname admintimeout\nend', /exactly one key/, 2);
    // An explicit empty string is a value.
    const r = applyPatch(base(), 'config system global\nset alias ""\nend');
    assert.deepStrictEqual(findBlock(r.document, ['system', 'global'])!.settings.get('alias')!.values, ['']);
  });

  it('validates entry names', () => {
    refuses('config firewall policy\nedit\nend', /exactly one entry name/, 2);
    refuses('config firewall policy\nedit a b\nnext\nend', /exactly one entry name/, 2);
    refuses('config firewall policy\nedit ""\nnext\nend', /non-empty entry name/, 2);
    refuses(`config firewall policy\nedit "${'n'.repeat(257)}"\nnext\nend`, /longer than 256/, 2);
    refuses('config firewall policy\ndelete\nend', /exactly one entry name/, 2);
    refuses('config firewall policy\ndelete 1 2\nend', /exactly one entry name/, 2);
    const ok = applyPatch(base(), `config firewall policy\nedit "${'n'.repeat(256)}"\nnext\nend`);
    assert.strictEqual(ok.touched[0].entries[0].change, 'added');
  });

  it('refuses control characters anywhere in a token', () => {
    const codes = [0x00, 0x07, 0x08, 0x09, 0x0a, 0x0d, 0x1b, 0x1f, 0x7f, 0x85, 0x2028, 0x2029];
    for (const code of codes) {
      const c = String.fromCharCode(code);
      refuses(`config system global\nset alias "a${c}b"\nend`, /control characters/, 2);
      refuses(`config firewall policy\nedit "a${c}b"\nnext\nend`, /control characters/, 2);
    }
    // Outside quotes too (tab and line breaks are separators there, everything else is refused).
    refuses(`config system global\nset alias a${String.fromCharCode(0x1b)}b\nend`, /control characters/, 2);
    refuses(`config system global\nset al${String.fromCharCode(0x03)}ias ab\nend`, /control characters/, 2);
  });

  it('says that multi-line values cannot be staged by an agent', () => {
    const pem =
      'config vpn certificate local\nedit "c"\nset certificate "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"\nnext\nend';
    refuses(pem, /Multi-line values such as certificates.*cannot be staged by an agent/, 3);
    // An unclosed quote swallows the following lines and is reported the same way.
    refuses('config system global\nset alias "oops\nend', /missing closing double quote/, 2);
  });

  it('refuses a redacted secret being written back', () => {
    refuses(
      'config system global\nset admin-password <redacted>\nend',
      /cannot write back a redacted secret; leave the setting out to keep its current value/,
      2,
    );
    refuses('config system global\nset alias "x <REDACTED> y"\nend', /redacted secret/, 2);
  });

  it('refuses device-encrypted values', () => {
    refuses('config system global\nset admin-password ENC AAAAbbbbCCCC\nend', /device-encrypted values/, 2);
    refuses('config system global\nset admin-password "ENC" AAAA\nend', /device-encrypted values/, 2);
  });

  it('enforces size limits', () => {
    refuses(`config system global\nset alias "${'v'.repeat(4097)}"\nend`, /longer than 4096/, 2);
    // A value at the per-value limit is still refused, by the line-length limit.
    refuses(`config system global\nset alias "${'v'.repeat(4096)}"\nend`, /line of 4106 characters, more than 1000/, 2);

    const many = ['config firewall address'];
    for (let i = 0; i < 300; i++) many.push(`edit "a${i}"`, 'set subnet 10.0.0.0/8', 'next');
    many.push('end');
    refuses(many.join('\n'), /more than 500 operations/);

    const big = `config system global\n${'# padding padding padding padding\n'.repeat(2100)}end`;
    const e = refuses(big, /larger than 64 KiB/);
    assert.strictEqual(e.line, undefined);
  });

  it('accepts quotes and backslashes that survive a round trip, exactly', () => {
    const bs = String.fromCharCode(0x5c);
    const patchValue = `"say ${bs}"hi${bs}" c:${bs}${bs}temp"`;
    const r = applyPatch(base(), `config system global\nset alias ${patchValue}\nset other a${bs}b\nend`);
    const g = findBlock(r.document, ['system', 'global'])!;
    assert.deepStrictEqual(g.settings.get('alias')!.values, [`say "hi" c:${bs}temp`]);
    const script = build(base(), r.document).allCommands();
    assert.deepStrictEqual(script, [
      'config system global',
      `    set alias ${patchValue}`,
      `    set other "a${bs}${bs}b"`,
      'end',
    ]);
    // What gets emitted parses back to the same merged document.
    const reparsed = applyPatch(base(), script.join('\n'));
    assert.strictEqual(serialize(reparsed.document), serialize(r.document));
  });

  it('keeps command-looking text inside one quoted token of one line', () => {
    const r = applyPatch(base(), 'config system global\nset alias "a; execute reboot"\nend');
    assert.deepStrictEqual(build(base(), r.document).allCommands(), [
      'config system global',
      '    set alias "a; execute reboot"',
      'end',
    ]);
  });
});

describe('config patch: reviewability', () => {
  /** The line the diff engine types for the one 'set' of `script`, without indentation. */
  const typedSet = (script: string): string => {
    const lines = build(base(), applyPatch(base(), script).document).allCommands();
    return lines.filter((l) => l.trim().startsWith('set '))[0].trim();
  };

  it('refuses a set whose typed line is longer than the reviewable width', () => {
    assert.strictEqual(MAX_SET_LINE_CHARS, 1000);
    // 'set alias ' is 10 characters; an unquoted value brings no quotes.
    const fits = `config system global\nset alias ${'v'.repeat(990)}\nend`;
    assert.strictEqual(typedSet(fits).length, 1000);
    const e = refuses(
      `config system global\nset alias ${'v'.repeat(991)}\nend`,
      /line of 1001 characters, more than 1000/,
      2,
    );
    assert.match(e.message, /administrator must be able to review the whole line in the pending-changes preview/);
    assert.match(e.message, /Split the objects into groups/);
  });

  it('measures the line as it is typed, including the quotes the diff engine adds', () => {
    // 986 characters with a space: quoted on output, so 10 + 986 + 2 = 998.
    const value = `${'v'.repeat(980)} words`;
    assert.strictEqual(typedSet(`config system global\nset alias "${value}"\nend`).length, 998);
    // 989 raw characters would fit unquoted, but the two quotes push the line to 1001.
    refuses(`config system global\nset alias "${'v'.repeat(983)} words"\nend`, /line of 1001 characters/, 2);
    // Many values: the dangerous one must not be able to hide at the far end.
    const padded = Array.from({ length: 100 }, (_, i) => `"object-number-${i}"`).join(' ');
    refuses(
      `config firewall policy\nedit 1\nset srcaddr ${padded} all\nnext\nend`,
      /more than 1000.*Split the objects into groups/,
      3,
    );
  });

  it('refuses a set with more values than can be reviewed', () => {
    assert.strictEqual(MAX_SET_VALUES, 128);
    const members = (n: number): string => Array.from({ length: n }, (_, i) => `a${i}`).join(' ');
    const ok = applyPatch(base(), `config firewall addrgrp\nedit grp\nset member ${members(128)}\nnext\nend`);
    const grp = findBlock(ok.document, ['firewall', 'addrgrp'])!.entries.get('grp')!;
    assert.strictEqual(grp.settings.get('member')!.values.length, 128);
    const e = refuses(
      `config firewall addrgrp\nedit grp\nset member ${members(129)}\nnext\nend`,
      /'set member' has 129 values, more than 128/,
      3,
    );
    assert.match(e.message, /administrator must be able to review/);
  });

  it('hasUnsafeChars flags controls, invisible, bidi and non-ASCII space characters', () => {
    const unsafe = [
      0x00, 0x09, 0x0a, 0x0d, 0x1b, 0x1f, 0x7f, 0x80, 0x85, 0x9f, 0x2028, 0x2029, 0x00ad, 0x200b, 0x200c, 0x200d,
      0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2060, 0x2061, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069,
      0xfeff, 0x00a0, 0x1680, 0x2000, 0x2005, 0x200a, 0x202f, 0x205f, 0x3000,
    ];
    for (const code of unsafe) {
      assert.strictEqual(hasUnsafeChars(`a${String.fromCharCode(code)}b`), true, `U+${code.toString(16)}`);
    }
    // Ordinary text, including non-ASCII letters and punctuation, stays allowed.
    for (const ok of ['', 'plain text', 'Zürich-büro', 'süd/ost_1.2:3', '日本語', 'a–b', 'x\u00e9y', '\u2010', '\u2070']) {
      assert.strictEqual(hasUnsafeChars(ok), false, JSON.stringify(ok));
    }
  });

  it('refuses invisible, bidi and non-ASCII space characters in values, names, keys and paths', () => {
    const codes = [0x00ad, 0x200b, 0x200f, 0x202a, 0x202e, 0x2060, 0x2066, 0x2069, 0xfeff, 0x00a0, 0x1680, 0x2003, 0x202f, 0x205f, 0x3000];
    for (const code of codes) {
      const c = String.fromCharCode(code);
      const label = `U\\+${code.toString(16).toUpperCase().padStart(4, '0')}`;
      const named = new RegExp(`character ${label} is not allowed: invisible characters`);
      refuses(`config system global\nset alias "a${c}b"\nend`, named, 2);
      refuses(`config system global\nset alias a${c}b\nend`, named, 2);
      refuses(`config firewall policy\nedit 1\nset srcaddr all "all${c}"\nnext\nend`, named, 3);
      refuses(`config firewall address\nedit "all${c}x"\nnext\nend`, named, 2);
      refuses(`config firewall policy\ndelete "1${c}1"\nend`, named, 2);
      refuses(`config system global\nset al${c}ias x\nend`, named, 2);
      refuses(`config system global\nunset al${c}ias\nend`, named, 2);
      refuses(`config system glo${c}bal\nend`, named, 1);
    }
  });

  it('names the code point of a refused control character', () => {
    refuses('config system global\nset alias "a\u001bb"\nend', /character U\+001B is not allowed: control characters/, 2);
    refuses('config system global\nset alias "a\u2028b"\nend', /character U\+2028 is not allowed: control characters/, 2);
    refuses('config system global\nset alias "a\tb"\nend', /character U\+0009 is not allowed/, 2);
  });

  it('refuses entry names that start or end with whitespace', () => {
    refuses('config firewall address\nedit " trusted"\nnext\nend', /starts or ends with whitespace/, 2);
    refuses('config firewall address\nedit "trusted "\nnext\nend', /starts or ends with whitespace/, 2);
    refuses('config firewall address\nedit " "\nnext\nend', /starts or ends with whitespace/, 2);
    refuses('config firewall policy\ndelete "1 "\nend', /starts or ends with whitespace/, 2);
    // Inner spaces are fine.
    const r = applyPatch(base(), 'config firewall address\nedit "my trusted host"\nnext\nend');
    assert.deepStrictEqual(r.touched[0].entries, [{ name: 'my trusted host', change: 'added' }]);
  });
});

describe('config patch: entries that cannot be staged as shown', () => {
  it('refuses delete followed by edit of the same entry in one patch', () => {
    const e = refuses(
      'config firewall addrgrp\ndelete grp\nedit grp\nset member c\nnext\nend',
      /delete and re-create of the same entry cannot be staged in one patch: change it in place with set\/unset; nested config of the old entry would silently survive on the device/,
      3,
    );
    assert.match(e.message, /"grp"/);
    // Quoting does not matter, and neither does closing and reopening the section.
    refuses('config firewall policy\ndelete 2\nedit "2"\nnext\nend', /delete and re-create/, 3);
    refuses(
      'config firewall policy\ndelete 2\nend\nconfig firewall policy\nedit 2\nset name again\nnext\nend',
      /delete and re-create/,
      5,
    );
    // An entry created and deleted in the same patch cannot come back either.
    refuses('config firewall policy\nedit 9\nnext\ndelete 9\nedit 9\nnext\nend', /delete and re-create/, 5);
  });

  it('refuses delete and re-create inside a nested table', () => {
    refuses(
      'config firewall addrgrp\nedit grp\nconfig tagging\ndelete t1\nedit t1\nset category z\nnext\nend\nnext\nend',
      /delete and re-create of the same entry/,
      5,
    );
  });

  it('tracks deleted names per table, not globally', () => {
    const doc = parse(`${BASE_TEXT}config firewall address\n    edit "2"\n        set subnet 10.0.0.0 255.0.0.0\n    next\nend\n`);
    const r = applyPatch(
      doc,
      'config firewall policy\ndelete 2\nedit 1\nset comments x\nnext\nend\nconfig firewall address\nedit 2\nset comment y\nnext\nend',
    );
    assert.deepStrictEqual(
      r.touched.map((t) => [t.path.join(' '), t.entries]),
      [
        ['firewall policy', [{ name: '1', change: 'modified' }, { name: '2', change: 'deleted' }]],
        ['firewall address', [{ name: '2', change: 'modified' }]],
      ],
    );
  });

  it('the rename, clone and move help does not suggest deleting and re-creating the same name', () => {
    const rename = refuses('config firewall policy\nrename a to b\nend', /not supported/, 2);
    assert.match(rename.message, /edit <new-name>/);
    assert.match(rename.message, /delete <old-name>/);
    assert.doesNotMatch(rename.message, /edit <name>/);
    const clone = refuses('config firewall policy\nclone a to b\nend', /not supported/, 2);
    assert.match(clone.message, /edit <new-name>/);
    assert.doesNotMatch(clone.message, /delete <|old-name/);
    const move = refuses('config firewall policy\nmove 2 before 1\nend', /not supported/, 2);
    assert.match(move.message, /deleting an entry and creating it again under the same name does not move it and is refused/);
  });

  it('refuses numeric ids with leading zeros', () => {
    const e = refuses('config firewall policy\nedit 01\nset comments x\nnext\nend', /use the canonical id \('edit 1'\)/, 2);
    assert.match(e.message, /leading zeros/);
    refuses('config firewall policy\nedit 007\nnext\nend', /use the canonical id \('edit 7'\)/, 2);
    refuses('config firewall policy\nedit "02"\nnext\nend', /use the canonical id \('edit 2'\)/, 2);
    refuses('config firewall policy\nedit 00\nnext\nend', /use the canonical id \('edit 0'\)/, 2);
    refuses('config firewall policy\ndelete 02\nend', /use the canonical id \('delete 2'\)/, 2);
    // Nested tables are id-keyed just as often.
    refuses('config firewall addrgrp\nedit grp\nconfig tagging\nedit 01\nnext\nend\nnext\nend', /use the canonical id/, 4);
    // Not all digits: an ordinary name.
    const r = applyPatch(base(), 'config firewall address\nedit 0a\nnext\nedit 10\nnext\nedit "0.0.0.0"\nnext\nend');
    assert.deepStrictEqual(r.touched[0].entries.map((t) => t.name), ['0a', '10', '0.0.0.0']);
  });

  it("refuses 'edit 0' because the device assigns the id", () => {
    const e = refuses(
      'config firewall policy\nedit 0\nset name auto\nnext\nend',
      /FortiOS auto-assigns the next free id for 0, so the entry that would be created cannot be reviewed or verified/,
      2,
    );
    assert.match(e.message, /explicit unused id/);
    assert.match(e.message, /fortigate_list_config entries=true/);
    refuses('config firewall policy\nedit "0"\nnext\nend', /auto-assigns/, 2);
    // 'delete 0' creates nothing: it is the ordinary missing-entry refusal.
    refuses('config firewall policy\ndelete 0\nend', /no such entry/, 2);
  });

  it('still addresses an entry the device itself lists under such a name', () => {
    // A name-keyed table can really hold "007" or "0"; an existing name is not an alias.
    const doc = parse('config firewall address\n    edit "007"\n        set comment "a"\n    next\n    edit "0"\n        set comment "b"\n    next\nend\n');
    const r = applyPatch(doc, 'config firewall address\nedit 007\nset comment x\nnext\nedit 0\nset comment y\nnext\nend');
    assert.deepStrictEqual(r.touched[0].entries, [
      { name: '007', change: 'modified' },
      { name: '0', change: 'modified' },
    ]);
    const d = applyPatch(doc, 'config firewall address\ndelete 007\nend');
    assert.deepStrictEqual(d.touched[0].entries, [{ name: '007', change: 'deleted' }]);
  });
});

describe('config patch: staged unset markers', () => {
  /** The base as the agent tool sees it after a human staged an explicit 'unset comments' on policy 1. */
  const withMarker = (): Document => {
    const doc = base();
    const e1 = findBlock(doc, ['firewall', 'policy'])!.entries.get('1')!;
    e1.settings.set('comments', { key: 'comments', values: [], unset: true });
    const global = findBlock(doc, ['system', 'global'])!;
    global.settings.set('alias', { key: 'alias', values: [], unset: true });
    return doc;
  };

  it("an agent 'unset' of an already staged unset leaves the marker in place and says so", () => {
    const r = applyPatch(withMarker(), 'config firewall policy\nedit 1\nunset comments\nnext\nend');
    const e1 = findBlock(r.document, ['firewall', 'policy'])!.entries.get('1')!;
    assert.deepStrictEqual(e1.settings.get('comments'), { key: 'comments', values: [], unset: true });
    assert.deepStrictEqual(r.touched, []);
    assert.deepStrictEqual(toOverrides(r), []);
    assert.ok(r.warnings.includes("firewall policy / edit 1: 'unset comments' is already staged"), r.warnings.join('\n'));
    assert.doesNotMatch(r.warnings.join('\n'), /has no effect/);
    // The pending unset is still what gets typed.
    assert.ok(build(base(), r.document).allCommands().includes('        unset comments'));
  });

  it('the same holds for a block-level setting', () => {
    const r = applyPatch(withMarker(), 'config system global\nunset alias\nend');
    assert.strictEqual(findBlock(r.document, ['system', 'global'])!.settings.get('alias')!.unset, true);
    assert.deepStrictEqual(r.touched, []);
    assert.match(r.warnings.join('\n'), /system global: 'unset alias' is already staged/);
  });

  it('staging the same unset twice is a no-op both times', () => {
    const script = 'config firewall policy\nedit 1\nunset comments\nnext\nend';
    const first = applyPatch(withMarker(), script);
    const second = applyPatch(first.document, script);
    assert.deepStrictEqual(first.touched, []);
    assert.deepStrictEqual(second.touched, []);
    assert.strictEqual(serialize(second.document), serialize(withMarker()));
  });

  it('a real value is still removed, and a set replaces a marker', () => {
    const r = applyPatch(
      withMarker(),
      'config firewall policy\nedit 1\nunset srcintf\nset comments "back"\nnext\nend',
    );
    const e1 = findBlock(r.document, ['firewall', 'policy'])!.entries.get('1')!;
    assert.strictEqual(e1.settings.has('srcintf'), false);
    assert.deepStrictEqual(e1.settings.get('comments'), { key: 'comments', values: ['back'] });
    assert.deepStrictEqual(r.touched[0].entries, [{ name: '1', change: 'modified' }]);
    assert.doesNotMatch(r.warnings.join('\n'), /already staged/);
  });
});

describe('config patch: staging overrides', () => {
  it('entry changes in an existing table become entry overrides with the merged entry', () => {
    const r = applyPatch(
      base(),
      'config firewall policy\nedit 1\nset comments new\nnext\nedit 3\nset name three\nnext\nend',
    );
    const overrides = toOverrides(r);
    assert.deepStrictEqual(
      overrides.map((o) => [o.kind, o.path.join(' '), o.kind === 'entry' ? o.name : '']),
      [
        ['entry', 'firewall policy', '1'],
        ['entry', 'firewall policy', '3'],
      ],
    );
    const first = overrides[0];
    assert.ok(first.kind === 'entry');
    // Fully merged: untouched settings of the entry are carried.
    assert.deepStrictEqual(first.entry.settings.get('name')!.values, ['allow-out']);
    assert.deepStrictEqual(first.entry.settings.get('comments')!.values, ['new']);
    // A copy, not the result document's own node.
    assert.notStrictEqual(first.entry, findBlock(r.document, ['firewall', 'policy'])!.entries.get('1'));
  });

  it('a deletion turns the whole table into a block override', () => {
    const r = applyPatch(base(), 'config firewall policy\nedit 1\nset comments new\nnext\ndelete 2\nend');
    const overrides = toOverrides(r);
    assert.strictEqual(overrides.length, 1);
    const o = overrides[0];
    assert.ok(o.kind === 'block');
    assert.deepStrictEqual(Array.from(o.block.entries.keys()), ['1']);
    assert.notStrictEqual(o.block, findBlock(r.document, ['firewall', 'policy']));
  });

  it('singleton settings and new sections become block overrides', () => {
    const r = applyPatch(
      base(),
      'config system global\nset hostname new\nend\nconfig system nosuch\nedit 1\nset a b\nnext\nend',
    );
    const overrides = toOverrides(r);
    assert.deepStrictEqual(
      overrides.map((o) => [o.kind, o.path.join(' ')]),
      [
        ['block', 'system global'],
        ['block', 'system nosuch'],
      ],
    );
    const g = overrides[0];
    assert.ok(g.kind === 'block');
    assert.deepStrictEqual(g.block.settings.get('admintimeout')!.values, ['60']);
  });
});

describe('config patch: end to end with the diff engine', () => {
  it('a set in an existing entry emits exactly that set', () => {
    const doc = parse(fixture('firewall-policy.conf'));
    assert.deepStrictEqual(
      emitted(doc, 'config firewall policy\n    edit 1\n        set logtraffic disable\n    next\nend'),
      ['config firewall policy', '    edit 1', '        set logtraffic disable', '    next', 'end'],
    );
  });

  it('an unset emits exactly that unset', () => {
    const doc = parse(fixture('firewall-policy.conf'));
    assert.deepStrictEqual(emitted(doc, 'config firewall policy\nedit 1\nunset logtraffic\nnext\nend'), [
      'config firewall policy',
      '    edit 1',
      '        unset logtraffic',
      '    next',
      'end',
    ]);
  });

  it('a delete emits exactly that delete', () => {
    const doc = parse(fixture('firewall-policy.conf'));
    assert.deepStrictEqual(emitted(doc, 'config firewall policy\ndelete 2\nend'), [
      'config firewall policy',
      '    delete 2',
      'end',
    ]);
  });

  it('a new entry emits the entry and nothing else', () => {
    const doc = parse(fixture('firewall-policy.conf'));
    assert.deepStrictEqual(
      emitted(
        doc,
        'config firewall policy\nedit 3\nset name "to dmz"\nset srcintf "port1"\nset service "HTTPS" "SSH"\nnext\nend',
      ),
      [
        'config firewall policy',
        '    edit 3',
        '        set name "to dmz"',
        '        set srcintf port1',
        '        set service HTTPS SSH',
        '    next',
        'end',
      ],
    );
  });

  it('a singleton set emits exactly that set', () => {
    const doc = parse(fixture('system-global.conf'));
    assert.deepStrictEqual(emitted(doc, 'config system global\nset admintimeout 30\nend'), [
      'config system global',
      '    set admintimeout 30',
      'end',
    ]);
  });

  it('a nested edit inside an entry emits only the nested change', () => {
    assert.deepStrictEqual(
      emitted(
        base(),
        'config firewall addrgrp\nedit grp\nconfig tagging\nedit t1\nset category z\nnext\nend\nnext\nend',
      ),
      [
        'config firewall addrgrp',
        '    edit "grp"',
        '        config tagging',
        '            edit "t1"',
        '                set category z',
        '            next',
        '        end',
        '    next',
        'end',
      ],
    );
  });

  it('a no-op patch emits nothing', () => {
    const doc = parse(fixture('system-interface.conf'));
    assert.deepStrictEqual(emitted(doc, 'config system interface\nedit port1\nset alias lan\nnext\nend'), []);
  });
});
