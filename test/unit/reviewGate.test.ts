import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import {
  buildPendingPreview,
  LONG_LINE_CHARS,
  previewFreshness,
  reviewNoticeText,
  scriptDigest,
  stagedNoticeText,
} from '../../src/commit/reviewGate';
import { notificationSafe, singleLine } from '../../src/util/safeText';

/**
 * The link syntax VS Code recognises in notification text (its
 * `parseLinkedText`): `[label](href)` with an http(s), command or file href.
 */
const VSCODE_LINK = /\[([^\]]+)\]\(((?:https?:\/\/|command:|file:)[^)\s]+)(?: (["'])(.+?)(\3))?\)/i;

const HOSTILE = [
  '[Open diff](command:workbench.action.terminal.sendSequence?%7B%22text%22%3A%22execute%20reboot%5Cr%22%7D)',
  'see [details](https://evil.example/x "hover") now',
  '[a](file:///etc/passwd)',
  '[[x]](command:a) [y]((command:b))',
  '[lab\u200bel]\u200b(command:fortigate.applyChanges)',
  '[label]\n(command:fortigate.applyChanges)',
  '`[x](command:y)`',
];

describe('notification-safe text (finding 22: no agent text as a command link)', () => {
  it('the hostile samples really are links to VS Code before they are neutralised', () => {
    assert.match(HOSTILE[0], VSCODE_LINK);
    assert.match(HOSTILE[1], VSCODE_LINK);
  });

  it('notificationSafe leaves nothing VS Code would turn into a link', () => {
    for (const text of HOSTILE) {
      const safe = notificationSafe(text);
      assert.doesNotMatch(safe, VSCODE_LINK, safe);
      assert.doesNotMatch(safe, /[[\]()`]/, safe);
    }
  });

  it('notificationSafe keeps the readable part, on one line, within the limit', () => {
    assert.strictEqual(notificationSafe('connect ECONNREFUSED 10.0.0.1:22 (code 5)'), 'connect ECONNREFUSED 10.0.0.1:22 code 5');
    assert.strictEqual(notificationSafe('a\r\nb\tc'), 'a b c');
    assert.strictEqual(notificationSafe('x'.repeat(50), 10), `${'x'.repeat(10)}...`);
  });

  it('singleLine alone does NOT make text notification-safe (it keeps brackets), so it must not be used for that', () => {
    assert.match(singleLine(HOSTILE[0], 500), VSCODE_LINK);
  });

  it('singleLine drops control, bidi and zero-width characters and collapses exotic spaces', () => {
    assert.strictEqual(singleLine('a\u202eb\u2066c\u200bd\ufeffe\u00adf\u2060g', 100), 'a b c d e f g');
    assert.strictEqual(singleLine('line1\nline2 line3', 100), 'line1 line2 line3');
    assert.strictEqual(singleLine('a\u00a0\u3000b', 100), 'a b');
  });

  it('the "agent staged" notification text contains only the count', () => {
    assert.strictEqual(stagedNoticeText(3), 'An AI agent staged 3 change set(s) for your review.');
    assert.doesNotMatch(stagedNoticeText(3), VSCODE_LINK);
  });

  it('the review notification is fixed text that states whether the script was seen before', () => {
    const base = 'FortiGate: review the pending changes in the preview. 2 of 5 change set(s) were proposed by an AI agent';
    assert.strictEqual(reviewNoticeText(2, 5, 'seen'), `${base}.`);
    assert.strictEqual(reviewNoticeText(2, 5, 'changed'), `${base}; they CHANGED since you last opened the preview.`);
    assert.strictEqual(reviewNoticeText(2, 5, 'never'), `${base}; you have not opened a preview of these changes before.`);
  });

  it('no non-modal message in the glue code interpolates agent- or device-derived text unsanitised', () => {
    // Source-level guard: in agentService.ts and commands/index.ts, a template
    // literal passed to a show*Message call may only interpolate numbers,
    // constants, or something wrapped in notificationSafe(). Modal messages
    // are not linkified and are exempt.
    const root = path.join(__dirname, '..', '..', 'src');
    const allowed = /^(?:notificationSafe\(.*\)|[\w.]*(?:count|length|removed|commandsSent)\b.*|SERVER_NAME|scope|tokenWarning|reconnectHint|c\.staged\.count\(\)|byAgent\.length === 1 \? 'was' : 'were'|folder \? ' in the project directory' : ''|\s*scope === 'local' \? ' in the project directory' : ''\s*)$/s;
    for (const rel of ['agent/agentService.ts', 'commands/index.ts']) {
      const source = fs.readFileSync(path.join(root, rel), 'utf8');
      const call = /show(?:Information|Warning|Error)Message\(/g;
      while (call.exec(source) !== null) {
        // The call's argument text, up to the matching parenthesis.
        let depth = 1;
        let i = call.lastIndex;
        for (; i < source.length && depth > 0; i++) {
          if (source[i] === '(') depth++;
          else if (source[i] === ')') depth--;
        }
        const args = source.slice(call.lastIndex, i - 1);
        if (/\bmodal:\s*true\b/.test(args)) continue;
        // Arguments that are plain identifiers (prebuilt messages) are checked where they are built.
        for (const interp of args.matchAll(/\$\{((?:[^{}]|\{[^{}]*\})*)\}/g)) {
          assert.match(interp[1], allowed, `${rel}: \${${interp[1]}} in a non-modal message: ${args.slice(0, 120)}`);
        }
      }
    }
  });
});

describe('review gate (findings 6/23: what is applied is what was reviewed)', () => {
  const pristine = {};

  it('the digest identifies the exact script', () => {
    const a = scriptDigest(['config firewall policy', 'edit 1', 'set action accept', 'next', 'end']);
    const b = scriptDigest(['config firewall policy', 'edit 1', 'set action deny', 'next', 'end']);
    assert.match(a, /^[0-9a-f]{64}$/);
    assert.notStrictEqual(a, b);
    assert.strictEqual(a, scriptDigest(['config firewall policy', 'edit 1', 'set action accept', 'next', 'end']));
  });

  it('a script restaged with different content after the preview is reported as changed', () => {
    const seen = { digest: scriptDigest(['set comment "harmless"']), pristine };
    const swapped = { digest: scriptDigest(['set action accept', 'set srcaddr "all"']), pristine };
    assert.strictEqual(previewFreshness(seen, swapped), 'changed');
    assert.strictEqual(previewFreshness(seen, { ...seen }), 'seen');
    assert.strictEqual(previewFreshness(undefined, seen), 'never');
  });

  it('the same script against a re-read device configuration is not the reviewed one', () => {
    const digest = scriptDigest(['set comment "x"']);
    assert.strictEqual(previewFreshness({ digest, pristine }, { digest, pristine: {} }), 'changed');
  });
});

describe('pending-changes preview text (finding 7: nothing hidden off-screen)', () => {
  const commands = ['config firewall policy', '    edit 1', '        set action accept', '    next', 'end'];

  it('states the total number of command lines and the agent share', () => {
    const text = buildPendingPreview({ commands, changeSets: 2, agentLines: ['firewall policy / edit 1 — tidy up'] });
    const lines = text.split('\n');
    assert.strictEqual(lines[0], '# FortiGate pending-changes preview (generated).');
    assert.ok(lines.includes('# 5 command line(s) in total, from 2 staged change set(s); 1 of them proposed by an AI agent.'), text);
    assert.ok(lines.includes('# Proposed by an AI agent (unverified): firewall policy / edit 1 — tidy up'), text);
    assert.ok(text.endsWith(`\n\n${commands.join('\n')}\n`), text);
  });

  it('warns about every over-long line, with the line number the editor shows', () => {
    const member = `        set member ${Array.from({ length: 60 }, (_, i) => `"addr-${i}"`).join(' ')} "all"`;
    assert.ok(member.length > LONG_LINE_CHARS);
    const script = ['config firewall addrgrp', '    edit "g"', member, '    next', 'end'];
    const text = buildPendingPreview({ commands: script, changeSets: 1, agentLines: ['firewall addrgrp / edit g'] });
    const lines = text.split('\n');
    const note = lines.find((l) => l.startsWith('# NOTE: line '));
    assert.ok(note, text);
    const m = /^# NOTE: line (\d+) is (\d+) characters long — scroll or enable word wrap to read all of it$/.exec(note);
    assert.ok(m, note);
    assert.strictEqual(lines[Number(m[1]) - 1], member, 'the note must point at the long line itself');
    assert.strictEqual(Number(m[2]), member.length);
    // The note is part of the header, above the first command.
    assert.ok(lines.indexOf(note) < lines.indexOf('config firewall addrgrp'));
  });

  it('counts the lines of a multi-line command separately', () => {
    const cert = `        set certificate "-----BEGIN CERTIFICATE-----\n${'A'.repeat(250)}\n-----END CERTIFICATE-----"`;
    const text = buildPendingPreview({ commands: ['config x', cert, 'end'], changeSets: 1, agentLines: [] });
    const lines = text.split('\n');
    assert.ok(lines.includes('# 5 command line(s) in total, from 1 staged change set(s).'), text);
    const m = /# NOTE: line (\d+) is 250 characters long/.exec(text);
    assert.ok(m, text);
    assert.strictEqual(lines[Number(m[1]) - 1], 'A'.repeat(250));
  });

  it('has no notes for a script of ordinary lines, and says so when nothing is pending', () => {
    assert.doesNotMatch(buildPendingPreview({ commands, changeSets: 1, agentLines: [] }), /# NOTE/);
    const empty = buildPendingPreview({ commands: [], changeSets: 0, agentLines: [] });
    assert.ok(empty.endsWith('# No pending changes.\n'), empty);
    assert.doesNotMatch(empty, /in total/);
  });

  it('package.json turns word wrap on for the preview language', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'package.json'), 'utf8'));
    assert.strictEqual(pkg.contributes.configurationDefaults['[fortigate-cli]']['editor.wordWrap'], 'on');
  });
});
