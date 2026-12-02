import {
  ConfigBlock,
  ConfigEntry,
  Document,
  Setting,
  findBlock,
  newBlock,
  newEntry,
  pathKey,
  quoteIfNeeded,
  splitLogicalLines,
  tokenizeValues,
} from '../parser';
import { quoteEditName } from '../parser/serializer';
// Type-only: stagedChanges.ts imports 'vscode' and this module must stay vscode-free.
import type { StagedOverride } from '../staging/stagedChanges';
import { REDACTED, isSecretKey } from '../util/redact';

/**
 * The agent's edit format: the FortiOS CLI it would type, merged onto the
 * current configuration and turned into staging overrides.
 *
 * This is deliberately NOT the lenient `parse()` used for `show` output. That
 * parser silently ignores commands it does not know, which is right for device
 * output and wrong here: whatever passes this module is later re-emitted by the
 * diff engine and typed, line by line, into the SSH shell of a production
 * firewall. So the grammar is closed (config/edit/set/unset/delete/next/end and
 * nothing else), every token is validated, and anything that cannot be
 * expressed safely is refused with a message that tells the agent what to do
 * instead.
 */

/** A refused patch. `line` is the 1-based logical line of the offending command. */
export class PatchError extends Error {
  constructor(message: string, public readonly line?: number) {
    super(line === undefined ? message : `line ${line}: ${message}`);
    this.name = 'PatchError';
  }
}

export interface TouchedEntry {
  name: string;
  change: 'added' | 'modified' | 'deleted';
}

export interface TouchedBlock {
  path: string[];
  /** The top-level section does not exist in the base document. */
  isNew: boolean;
  /** Block-level settings or block-level nested config blocks differ from base. */
  settingsChanged: boolean;
  entries: TouchedEntry[];
}

export interface PatchResult {
  document: Document;
  touched: TouchedBlock[];
  warnings: string[];
}

/** Upper bounds that keep one agent call reviewable by a human. */
export const MAX_SCRIPT_BYTES = 64 * 1024;
export const MAX_OPERATIONS = 500;
export const MAX_VALUE_CHARS = 4096;
export const MAX_NAME_CHARS = 256;
/**
 * Limits on one rendered `set` line. The pending-changes preview is the only
 * place the administrator sees what will be typed, and an editor does not
 * wrap long lines by default (and stops rendering them altogether far to the
 * right). A value hidden at the end of a very long line is a value nobody
 * reviewed, so a line has to stay short enough to be read in full.
 */
export const MAX_SET_LINE_CHARS = 1000;
export const MAX_SET_VALUES = 128;

/**
 * Keys and config path tokens are emitted raw (unquoted) by the diff engine,
 * so they must not be able to carry whitespace, quotes or anything else that
 * would change how the device tokenises the line.
 */
const IDENTIFIER = /^[A-Za-z0-9_.-]+$/;

/**
 * C0 controls, DEL, C1 controls and the Unicode line/paragraph separators. A
 * newline inside a token would become a second command when the line is typed
 * into the shell; a tab triggers CLI completion.
 */
function isControlCode(c: number): boolean {
  return c <= 0x1f || (c >= 0x7f && c <= 0x9f) || c === 0x2028 || c === 0x2029;
}

/**
 * Characters that are invisible, reorder the text around them, or look like a
 * plain space without being one. None of them changes how the device parses
 * the line; they change what the administrator sees in the preview. A value
 * can render reordered (bidi overrides, "Trojan Source"), and an entry name
 * can be the visual twin of an existing object (`all` plus a zero-width
 * space, or a name with a no-break space in it).
 */
function isDeceptiveCode(c: number): boolean {
  return (
    c === 0x00ad || // soft hyphen
    c === 0x061c || // Arabic letter mark (bidi)
    c === 0x180e || // Mongolian vowel separator (invisible)
    (c >= 0x200b && c <= 0x200f) || // zero-width space/joiners, LRM, RLM
    (c >= 0x202a && c <= 0x202e) || // bidi embeddings and overrides
    (c >= 0x2060 && c <= 0x2069) || // word joiner, invisible operators, bidi isolates
    c === 0xfeff || // zero-width no-break space / BOM
    // Spaces other than U+0020.
    c === 0x00a0 ||
    c === 0x1680 ||
    (c >= 0x2000 && c <= 0x200a) ||
    c === 0x202f ||
    c === 0x205f ||
    c === 0x3000
  );
}

/**
 * Index of the first character of `text` that may not appear in a key, value,
 * entry name or config path token, or -1. Every refused character is in the
 * Basic Multilingual Plane, so UTF-16 code units are enough. With `allowTab`
 * a tab is tolerated: between tokens it is plain whitespace and never reaches
 * the emitted command.
 */
function unsafeCharIndex(text: string, allowTab = false): number {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x09 && allowTab) continue;
    if (isControlCode(c) || isDeceptiveCode(c)) return i;
  }
  return -1;
}

/**
 * True if `s` contains a character that must not reach the device or the
 * review preview: C0/C1 controls, DEL, U+2028/U+2029, soft hyphen, zero-width
 * and bidi formatting characters, or a space other than U+0020.
 *
 * Exported so that every place that shows or stages agent-written text can
 * apply the same rule instead of keeping its own list.
 */
export function hasUnsafeChars(s: string): boolean {
  return unsafeCharIndex(s) !== -1;
}

const codePoint = (c: number): string => `U+${c.toString(16).toUpperCase().padStart(4, '0')}`;

const CONTROL_CHAR_HELP =
  'control characters (including newlines and tabs) are not allowed inside names, keys or values. ' +
  'Multi-line values such as certificates, private keys or multi-line banners cannot be staged by an agent: ' +
  'ask the administrator to enter them. If the value was meant to be a single line, check for a missing closing double quote';

const DECEPTIVE_CHAR_HELP =
  'invisible characters, bidirectional formatting characters and spaces other than the plain ASCII space ' +
  'are not allowed inside names, keys or values: they would make the line the administrator reviews look ' +
  'different from what is sent to the device. Remove the character, or replace it with a plain space';

/** Throws a PatchError naming the first unsafe character of `text`, if any. */
function refuseUnsafeChars(text: string, lineNo: number, allowTab = false): void {
  const at = unsafeCharIndex(text, allowTab);
  if (at === -1) return;
  const c = text.charCodeAt(at);
  throw new PatchError(
    `character ${codePoint(c)} is not allowed: ${isControlCode(c) ? CONTROL_CHAR_HELP : DECEPTIVE_CHAR_HELP}`,
    lineNo,
  );
}

/** Verbs that reorder or edit lists in place: not expressible as a merged end state. */
const ORDERING_VERBS = new Set(['move', 'append', 'unselect', 'select', 'clear']);

type Scope =
  | { kind: 'block'; node: ConfigBlock; line: number }
  | { kind: 'entry'; node: ConfigEntry; block: ConfigBlock; line: number };

/**
 * Merge a CLI patch onto `base` (never mutated) with device semantics:
 * omission never deletes, `set` replaces that one setting, `unset` removes a
 * setting, `edit` opens or creates an entry, `delete` removes an existing
 * entry, nested `config` blocks are found by path or created.
 *
 * What cannot be staged as the end state it describes is refused rather than
 * approximated: see the `edit` case for delete-then-re-create.
 *
 * Blocks that end up unchanged are not listed in `touched`.
 */
export function applyPatch(base: Document, script: string): PatchResult {
  if (Buffer.byteLength(script, 'utf8') > MAX_SCRIPT_BYTES) {
    throw new PatchError(
      `patch is larger than ${MAX_SCRIPT_BYTES / 1024} KiB; split the change into several smaller patches`,
    );
  }

  const doc: Document = { blocks: base.blocks.map(copyBlock) };
  const warnings: string[] = [];
  const warn = (message: string): void => {
    if (!warnings.includes(message)) warnings.push(message);
  };

  const lines = splitLogicalLines(script);
  const stack: Scope[] = [];
  let operations = 0;
  // Entry names removed by 'delete' in this patch, per table (the copies in
  // `doc`, so a section opened twice shares one set).
  const deleted = new WeakMap<ConfigBlock, Set<string>>();

  const describeOpen = (scope: Scope): string =>
    scope.kind === 'block'
      ? `'config ${pathKey(scope.node.path)}' (line ${scope.line}) is missing its 'end'`
      : `'edit ${scope.node.name}' (line ${scope.line}) is missing its 'next'`;

  /** Human-readable location of the current scope, for warnings. */
  const where = (): string =>
    stack
      .map((s) => (s.kind === 'block' ? pathKey(s.node.path) : `edit ${s.node.name}`))
      .join(' / ');

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;

    // Checked on the whole line before tokenising, so nothing odd can hide
    // between tokens either. A logical line only contains a newline when a
    // quoted value spans lines (or a quote was never closed).
    refuseUnsafeChars(trimmed, lineNo, true);

    const verb = /^\S+/.exec(trimmed)![0];
    const args = tokenizeValues(trimmed.slice(verb.length));
    for (const token of args) refuseUnsafeChars(token, lineNo);
    const top = stack[stack.length - 1];

    const countOperation = (): void => {
      if (++operations > MAX_OPERATIONS) {
        throw new PatchError(
          `patch has more than ${MAX_OPERATIONS} operations; split the change into several smaller patches`,
          lineNo,
        );
      }
    };

    switch (verb) {
      case 'config': {
        countOperation();
        if (args.length === 0) {
          throw new PatchError("'config' requires a path, e.g. 'config firewall policy'", lineNo);
        }
        for (const token of args) {
          if (!IDENTIFIER.test(token)) {
            throw new PatchError(
              `invalid config path token ${JSON.stringify(token)}: path tokens may only contain letters, digits, '_', '.' and '-'`,
              lineNo,
            );
          }
        }
        let block: ConfigBlock | undefined;
        if (!top) {
          block = findBlock(doc, args);
          if (!block) {
            block = newBlock(args);
            doc.blocks.push(block);
          }
        } else {
          const key = pathKey(args);
          block = top.node.children.find((c) => pathKey(c.path) === key);
          if (!block) {
            block = newBlock(args);
            top.node.children.push(block);
          }
        }
        stack.push({ kind: 'block', node: block, line: lineNo });
        break;
      }

      case 'end': {
        if (args.length > 0) throw new PatchError("'end' takes no arguments", lineNo);
        if (!top) throw new PatchError("'end' with no matching 'config'", lineNo);
        if (top.kind !== 'block') {
          throw new PatchError(`unexpected 'end': ${describeOpen(top)}; close the entry with 'next' first`, lineNo);
        }
        stack.pop();
        break;
      }

      case 'edit': {
        countOperation();
        if (!top) {
          throw new PatchError("'edit' must be inside a 'config <path>' block", lineNo);
        }
        if (top.kind !== 'block') {
          throw new PatchError(`unexpected 'edit': ${describeOpen(top)}; close the entry with 'next' first`, lineNo);
        }
        const name = entryName('edit', args, lineNo, top.node);
        // The staged result is an end state that is diffed against the device
        // entry, not a transcript. 'delete X' followed by 'edit X' would be
        // typed as an in-place modify: unsets for every setting not restated,
        // and no removal of the old entry's nested config, while the staged
        // view shows a fresh entry. Refuse instead of staging something that
        // does not do what it shows.
        if (deleted.get(top.node)?.has(name)) {
          throw new PatchError(
            `entry ${JSON.stringify(name)} was deleted earlier in this patch: delete and re-create of the same entry cannot be staged in one patch: ` +
              'change it in place with set/unset; nested config of the old entry would silently survive on the device. ' +
              "Remove the 'delete' and keep only the 'edit' with the settings that change",
            lineNo,
          );
        }
        let entry = top.node.entries.get(name);
        if (!entry) {
          entry = newEntry(name);
          top.node.entries.set(name, entry);
        }
        stack.push({ kind: 'entry', node: entry, block: top.node, line: lineNo });
        break;
      }

      case 'next': {
        if (args.length > 0) throw new PatchError("'next' takes no arguments", lineNo);
        if (!top) throw new PatchError("'next' with no matching 'edit'", lineNo);
        if (top.kind !== 'entry') {
          throw new PatchError(
            `unexpected 'next': it closes an 'edit <name>' entry, but the open scope is 'config ${pathKey(top.node.path)}' (line ${top.line}); close that with 'end'`,
            lineNo,
          );
        }
        stack.pop();
        break;
      }

      case 'delete': {
        countOperation();
        if (!top) {
          throw new PatchError("'delete' must be inside a 'config <path>' block", lineNo);
        }
        if (top.kind !== 'block') {
          throw new PatchError(
            `'delete' is not valid inside 'edit ${top.node.name}': close the entry with 'next' first, then delete entries at the table level`,
            lineNo,
          );
        }
        const name = entryName('delete', args, lineNo, top.node);
        if (!top.node.entries.delete(name)) {
          throw new PatchError(
            `cannot delete ${JSON.stringify(name)}: no such entry in 'config ${pathKey(top.node.path)}'. Read the section again to get the current entry names`,
            lineNo,
          );
        }
        let gone = deleted.get(top.node);
        if (!gone) {
          gone = new Set();
          deleted.set(top.node, gone);
        }
        gone.add(name);
        warn(
          `${where()}: deleting entry ${JSON.stringify(name)}; references to it elsewhere in the configuration are not checked, the device rejects the delete at apply time if it is still in use`,
        );
        break;
      }

      case 'set': {
        countOperation();
        if (!top) {
          throw new PatchError("'set' must be inside a 'config <path>' block", lineNo);
        }
        if (args.length === 0) throw new PatchError("'set' requires a key and a value", lineNo);
        const [key, ...values] = args;
        checkKey(key, lineNo);
        if (values.length === 0) {
          throw new PatchError(
            `'set ${key}' has no value. To restore the default use 'unset ${key}'; to set an empty string use 'set ${key} ""'`,
            lineNo,
          );
        }
        checkValues(key, values, lineNo);
        if (isSecretKey(key)) {
          warn(
            `${where()}: '${key}' is a secret set in plaintext; the value will be visible in the pending-changes preview`,
          );
        }
        // Replacing the Setting keeps its position in the map when the key
        // exists, which keeps the staged text close to the device's ordering.
        top.node.settings.set(key, { key, values });
        break;
      }

      case 'unset': {
        countOperation();
        if (!top) {
          throw new PatchError("'unset' must be inside a 'config <path>' block", lineNo);
        }
        if (args.length !== 1) {
          throw new PatchError("'unset' takes exactly one key, e.g. 'unset comments'", lineNo);
        }
        const key = args[0];
        checkKey(key, lineNo);
        // An explicit unset marker is a staged `unset <key>` (the human
        // editor keeps one to force a default). Deleting it would cancel
        // that pending unset, the opposite of what was asked: leave it.
        if (top.node.settings.get(key)?.unset) {
          warn(`${where()}: 'unset ${key}' is already staged`);
          break;
        }
        // Removing the setting from the merged document is what makes the
        // diff engine emit `unset <key>` at apply time.
        if (!top.node.settings.delete(key)) {
          warn(
            `${where()}: 'unset ${key}' has no effect, the setting is not present (already at its default)`,
          );
        }
        break;
      }

      default:
        throw new PatchError(unsupportedVerb(verb), lineNo);
    }
  }

  const unclosed = stack[stack.length - 1];
  if (unclosed) {
    throw new PatchError(`unexpected end of patch: ${describeOpen(unclosed)}`, lines.length);
  }

  // Work out what actually changed, block by block.
  const touched: TouchedBlock[] = [];
  const kept: ConfigBlock[] = [];
  for (const block of doc.blocks) {
    const original = findBlock(base, block.path);
    const before = original ?? newBlock(block.path);
    const settingsChanged =
      !sameSettings(before.settings, block.settings) || !sameChildren(before.children, block.children);
    const entries: TouchedEntry[] = [];
    for (const [name, entry] of block.entries) {
      const old = before.entries.get(name);
      if (!old) entries.push({ name, change: 'added' });
      else if (!sameEntry(old, entry)) entries.push({ name, change: 'modified' });
    }
    for (const name of before.entries.keys()) {
      if (!block.entries.has(name)) entries.push({ name, change: 'deleted' });
    }
    const changed = settingsChanged || entries.length > 0;
    // A section the patch opened but put nothing into is not a change; do not
    // leave an empty block behind in the merged document.
    if (!original && !changed) continue;
    kept.push(block);
    if (!changed) continue;
    if (!original) {
      warn(
        `${pathKey(block.path)}: section does not exist on the device; the device may reject it at apply time`,
      );
    }
    touched.push({ path: block.path.slice(), isNew: !original, settingsChanged, entries });
  }
  doc.blocks = kept;

  if (touched.length === 0) {
    warn('the patch changes nothing: the configuration already has these values');
  }

  return { document: doc, touched, warnings };
}

/**
 * Map a patch result to staging overrides.
 *
 * An existing table where entries were only added or modified becomes one
 * 'entry' override per entry, which keeps the blast radius small: a later
 * human edit of another entry in the same table is not overwritten, and the
 * review shows exactly the entries the agent touched. Deletions, block-level
 * settings (singletons) and new sections can only be expressed as a 'block'
 * override carrying the fully merged block.
 */
export function toOverrides(result: PatchResult): StagedOverride[] {
  const out: StagedOverride[] = [];
  for (const t of result.touched) {
    const block = findBlock(result.document, t.path);
    if (!block) continue;
    const entryOnly = !t.isNew && !t.settingsChanged && !t.entries.some((e) => e.change === 'deleted');
    if (!entryOnly) {
      out.push({ kind: 'block', path: block.path.slice(), block: copyBlock(block) });
      continue;
    }
    for (const e of t.entries) {
      const entry = block.entries.get(e.name);
      if (!entry) continue;
      out.push({ kind: 'entry', path: block.path.slice(), name: e.name, entry: copyEntry(entry) });
    }
  }
  return out;
}

function unsupportedVerb(verb: string): string {
  const allowed = "Only 'config', 'edit', 'set', 'unset', 'delete', 'next' and 'end' can be staged.";
  if (ORDERING_VERBS.has(verb)) {
    return (
      `'${verb}' is not supported: ordering and in-place list edits are not expressible through staging. ` +
      "To change a multi-value setting, restate its full value with 'set <key> <all values>'. " +
      'Entry order (for example firewall policy sequence) cannot be changed through staging: ask the administrator to move the entry ' +
      '(deleting an entry and creating it again under the same name does not move it and is refused). ' +
      allowed
    );
  }
  if (verb === 'get' || verb === 'show' || verb === 'diagnose' || verb === 'execute') {
    return (
      `'${verb}' is a command, not a configuration change, and cannot be part of a patch. ` +
      `Use the read and diagnostic tools for that. ${allowed}`
    );
  }
  if (verb === 'purge') {
    return (
      "'purge' is not supported: it would delete every entry of the table. " +
      `Delete the specific entries with 'delete <name>' instead. ${allowed}`
    );
  }
  if (verb === 'rename' || verb === 'clone') {
    // Worded with two distinct names on purpose: 'delete X' plus 'edit X' of
    // the same name in one patch is refused (see the 'edit' case).
    const dropOld =
      verb === 'rename'
        ? " (the old entry has a different name: remove it with 'delete <old-name>' once nothing references it)"
        : '';
    return (
      `'${verb}' is not supported: create the entry under its new name with 'edit <new-name>' and its full settings instead` +
      `${dropOld}. ${allowed}`
    );
  }
  if (verb === 'abort' || verb === 'exit' || verb === 'quit') {
    return `'${verb}' is not supported: a patch is staged, not typed into a session. Close blocks with 'end' and entries with 'next'. ${allowed}`;
  }
  const shown = verb.length > 40 ? `${verb.slice(0, 40)}...` : verb;
  return (
    `unsupported command ${JSON.stringify(shown)}. ${allowed} ` +
    'Commands are case-sensitive and must be written in full (no abbreviations).'
  );
}

/**
 * Validate the name of an `edit`/`delete`. `block` is the table it addresses:
 * a name that already exists there came from the device's own output, so the
 * numeric-alias checks only apply to names that do not exist yet.
 */
function entryName(verb: 'edit' | 'delete', args: string[], lineNo: number, block: ConfigBlock): string {
  if (args.length !== 1) {
    throw new PatchError(
      `'${verb}' takes exactly one entry name; quote a name that contains spaces, e.g. ${verb} "my entry"`,
      lineNo,
    );
  }
  const name = args[0];
  if (name === '') throw new PatchError(`'${verb}' requires a non-empty entry name`, lineNo);
  if (name.length > MAX_NAME_CHARS) {
    throw new PatchError(`entry name is longer than ${MAX_NAME_CHARS} characters`, lineNo);
  }
  if (name !== name.trim()) {
    throw new PatchError(
      `entry name ${JSON.stringify(name)} starts or ends with whitespace: in the review it looks identical to the name without it; remove the surrounding spaces`,
      lineNo,
    );
  }
  if (!roundTrips(quoteEditName(name), name)) {
    throw new PatchError(
      `entry name ${JSON.stringify(name)} cannot be represented safely on the CLI; avoid double quotes and backslashes in it`,
      lineNo,
    );
  }
  // Entries are matched here by exact string, but an integer-keyed table on
  // the device parses the id as a number: 'edit 01' would be staged, shown and
  // diffed as a new entry "01" while the device edits existing entry 1.
  // Refused rather than canonicalised, so the agent states the id it means.
  if (!block.entries.has(name)) {
    if (/^0[0-9]+$/.test(name)) {
      const canonical = name.replace(/^0+(?=[0-9])/, '');
      throw new PatchError(
        `'${verb} ${name}' is refused: on the device a numeric id with leading zeros addresses the same entry as the id without them, ` +
          `but it would be staged and reviewed as a different entry; use the canonical id ('${verb} ${canonical}')`,
        lineNo,
      );
    }
    if (verb === 'edit' && name === '0') {
      throw new PatchError(
        "'edit 0' is refused: FortiOS auto-assigns the next free id for 0, so the entry that would be created cannot be reviewed or verified. " +
          'Pick an explicit unused id (list the ids in use with fortigate_list_config entries=true)',
        lineNo,
      );
    }
  }
  return name;
}

function checkKey(key: string, lineNo: number): void {
  if (!IDENTIFIER.test(key)) {
    throw new PatchError(
      `invalid setting name ${JSON.stringify(key)}: setting names may only contain letters, digits, '_', '.' and '-'`,
      lineNo,
    );
  }
}

function checkValues(key: string, values: string[], lineNo: number): void {
  if (values[0] === 'ENC') {
    throw new PatchError(
      `'set ${key} ENC ...' is refused: device-encrypted values cannot be written by an agent. ` +
        'Leave the setting out to keep its current value, or set a new plaintext value',
      lineNo,
    );
  }
  const marker = REDACTED.toLowerCase();
  for (const value of values) {
    if (value.toLowerCase().includes(marker)) {
      throw new PatchError(
        `'set ${key}' contains the redaction marker ${REDACTED}: you cannot write back a redacted secret; ` +
          'leave the setting out to keep its current value',
        lineNo,
      );
    }
    if (value.length > MAX_VALUE_CHARS) {
      throw new PatchError(
        `a value of '${key}' is longer than ${MAX_VALUE_CHARS} characters; values this large cannot be staged by an agent`,
        lineNo,
      );
    }
    if (!roundTrips(quoteIfNeeded(value), value)) {
      throw new PatchError(
        `a value of '${key}' cannot be represented safely on the CLI; avoid double quotes and backslashes in it`,
        lineNo,
      );
    }
  }
  if (values.length > MAX_SET_VALUES) {
    throw new PatchError(
      `'set ${key}' has ${values.length} values, more than ${MAX_SET_VALUES}: ${UNREVIEWABLE_LINE_HELP}`,
      lineNo,
    );
  }
  // Exactly the line the diff engine types (renderSet), without indentation.
  const rendered = `set ${key} ${values.map(quoteIfNeeded).join(' ')}`;
  if (rendered.length > MAX_SET_LINE_CHARS) {
    throw new PatchError(
      `'set ${key}' would be typed as a line of ${rendered.length} characters, more than ${MAX_SET_LINE_CHARS}: ${UNREVIEWABLE_LINE_HELP}`,
      lineNo,
    );
  }
}

const UNREVIEWABLE_LINE_HELP =
  'the administrator must be able to review the whole line in the pending-changes preview, and a line this long ' +
  'runs out of view. Split the objects into groups (for example address or service groups) and reference the groups, ' +
  'or ask the administrator to enter the value';

/**
 * True if `rendered` (what the diff engine will emit for `value`) is read back
 * as exactly that one token, both by the tokenizer and by the logical-line
 * splitter. Guards against a value whose quoting would spill into, or swallow,
 * a neighbouring token or line.
 */
function roundTrips(rendered: string, value: string): boolean {
  const tokens = tokenizeValues(rendered);
  if (tokens.length !== 1 || tokens[0] !== value) return false;
  return splitLogicalLines(`${rendered}\nend`).length === 2;
}

function sameSetting(a: Setting, b: Setting): boolean {
  if ((a.unset ?? false) !== (b.unset ?? false)) return false;
  if (a.values.length !== b.values.length) return false;
  return a.values.every((v, i) => v === b.values[i]);
}

/** Key order is irrelevant on the device; value order is not (e.g. `set member a b`). */
function sameSettings(a: Map<string, Setting>, b: Map<string, Setting>): boolean {
  if (a.size !== b.size) return false;
  for (const [key, setting] of a) {
    const other = b.get(key);
    if (!other || !sameSetting(setting, other)) return false;
  }
  return true;
}

/**
 * Nested blocks are matched by path. A missing nested block equals an empty
 * one: the diff engine emits nothing for either, so `config x` / `end` with
 * no content is not a change.
 */
function sameChildren(a: ConfigBlock[], b: ConfigBlock[]): boolean {
  const left = new Map(a.map((c) => [pathKey(c.path), c]));
  const right = new Map(b.map((c) => [pathKey(c.path), c]));
  for (const [key, child] of left) {
    if (!sameBlock(child, right.get(key) ?? newBlock(child.path))) return false;
  }
  for (const [key, child] of right) {
    if (!left.has(key) && !sameBlock(newBlock(child.path), child)) return false;
  }
  return true;
}

function sameEntry(a: ConfigEntry, b: ConfigEntry): boolean {
  return sameSettings(a.settings, b.settings) && sameChildren(a.children, b.children);
}

function sameBlock(a: ConfigBlock, b: ConfigBlock): boolean {
  if (!sameSettings(a.settings, b.settings) || !sameChildren(a.children, b.children)) return false;
  if (a.entries.size !== b.entries.size) return false;
  for (const [name, entry] of a.entries) {
    const other = b.entries.get(name);
    if (!other || !sameEntry(entry, other)) return false;
  }
  return true;
}

// Local deep copies, equivalent to cloneBlock/cloneEntry in stagedChanges.ts,
// which cannot be imported here without pulling in 'vscode'.
function copySettings(settings: Map<string, Setting>): Map<string, Setting> {
  return new Map(Array.from(settings, ([k, s]) => [k, { ...s, values: s.values.slice() }]));
}

function copyBlock(block: ConfigBlock): ConfigBlock {
  return {
    path: block.path.slice(),
    entries: new Map(Array.from(block.entries, ([k, e]) => [k, copyEntry(e)])),
    settings: copySettings(block.settings),
    children: block.children.map(copyBlock),
  };
}

function copyEntry(entry: ConfigEntry): ConfigEntry {
  return {
    name: entry.name,
    settings: copySettings(entry.settings),
    children: entry.children.map(copyBlock),
  };
}
