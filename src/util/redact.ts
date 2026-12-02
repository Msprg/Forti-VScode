import { ConfigBlock, ConfigEntry, Document, Setting } from '../parser/ast';

/**
 * Helpers for keeping credentials out of logs and error messages.
 *
 * FortiOS spells secret-bearing settings in many ways (`password`, `passwd`,
 * `psksecret`, `auth-pwd`, `private-key`, `key`, ...). We match on the setting
 * name and additionally treat any `ENC ...` value as secret.
 *
 * The name rule is the only protection for values the device prints in clear,
 * so it errs towards matching. It also decides which settings are verified by
 * presence only after an apply (`compareForVerify`), so every alternative is
 * anchored as far as the FortiOS names allow:
 *
 *  - `key` counts as a whole word at the end (`key`, `api-key`, `md5-key`,
 *    `key-string` of router key chains) or glued to a known prefix
 *    (`authkey`/`enckey` of `vpn ipsec manualkey`, `apikey`, `sharedkey`,
 *    ...). `keylife`, `keepalive`, `keyword`, `key-type` do not match.
 *  - `keytab` matches only as the full name: `kerberos-keytab` is a reference
 *    to a `user krb-keytab` object, not key material.
 *  - `community` matches bare or as `snmp-community`/`trap-community`. BGP
 *    settings such as `send-community` or `set-community` are routing policy.
 *  - `seed`, `pin`/`pin-code` and `pw` (`bind-pw`) match as whole words at the
 *    end.
 *
 * Secrets stored under a name that says nothing (`name` of an SNMP community,
 * webhook headers) are handled by the path-aware rule in `isContextSecret`.
 */
const SECRET_KEY = new RegExp(
  [
    'passw|pwd|psk|secret|passphrase|passcode|token|credential',
    'private-key|^keytab$|(^|-)key(-string)?$|md5-keys$',
    '(auth|enc|api|shared|host|local|priv)key$',
    'auth-string|activation-code|pac-data',
    '^(snmp-|trap-)?community$|(^|-)seed$|(^|-)pin(-code)?$|(^|-)pw$',
  ].join('|'),
  'i',
);

/** True if a setting with this name is expected to hold credential material. */
export function isSecretKey(key: string): boolean {
  return SECRET_KEY.test(key);
}

/** True if any of the parsed value tokens is a FortiOS encrypted-value marker. */
export function isEncryptedValue(values: readonly string[]): boolean {
  return values.length > 0 && values[0] === 'ENC';
}

/**
 * Credentials embedded in a URL (`https://user:pass@host/...`). Only the
 * authority part is looked at, and only when it holds both a `:` and an `@`:
 * `http://host:8080/a@b` and `ftp://user@host` are left alone. The match runs
 * to the last `@` of the authority, so a password containing `@` goes too.
 */
const URL_USERINFO = /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/?#"']*:[^\s/?#"']*@/gi;

/**
 * Replace `user:pass@` in every URL inside `text` with `<redacted>@`. Text
 * without such a URL is returned unchanged. The user name goes as well: it is
 * half of the credential, and `user:pass` cannot be split reliably when either
 * part contains a colon.
 */
export function stripUrlUserinfo(text: string): string {
  return text.includes('://') ? text.replace(URL_USERINFO, '$1<redacted>@') : text;
}

/**
 * Replace the value of a secret `set <key> <value...>` CLI line with a
 * placeholder, and credentials embedded in a URL on any line. Lines that do
 * not carry a secret are returned unchanged.
 *
 * This judges one line with no knowledge of the block it sits in, so the
 * path-aware rules (`isContextSecret`) do not apply. Use `redactCliText` on
 * the joined script when the `config ...` lines are available.
 */
export function redactCommand(line: string): string {
  const m = /^(\s*set\s+)(\S+)\s+([\s\S]+)$/.exec(line);
  if (m && (isSecretKey(m[2]) || /^"?ENC\s/.test(m[3]))) return `${m[1]}${m[2]} <redacted>`;
  return stripUrlUserinfo(line);
}

/** Apply `redactCommand` to every line of a multi-line text. */
export function redactText(text: string): string {
  return text.split('\n').map(redactCommand).join('\n');
}

/** Placeholder that replaces secret material in anything shown to an agent. */
export const REDACTED = '<redacted>';

/**
 * PEM armour of a private key (`RSA PRIVATE KEY`, `EC PRIVATE KEY`,
 * `ENCRYPTED PRIVATE KEY`, `OPENSSH PRIVATE KEY`, plain `PRIVATE KEY`).
 * Public material (`CERTIFICATE`, `PUBLIC KEY`) deliberately does not match.
 */
const PEM_PRIVATE_BEGIN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;

/**
 * A whole private-key block. An opening armour line without its `END` runs to
 * the end of the text: truncated output (pager, output cap) would otherwise
 * leak the part of the key that did arrive.
 */
const PEM_PRIVATE_BLOCK =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g;

/** True if any value carries PEM private-key material. */
export function hasPrivateKeyMaterial(values: readonly string[]): boolean {
  return values.some((v) => PEM_PRIVATE_BEGIN.test(v));
}

/** True if any value contains the redaction placeholder, i.e. is not the real value. */
export function hasRedactionMarker(values: readonly string[]): boolean {
  return values.some((v) => v.includes(REDACTED));
}

/**
 * Secrets that FortiOS stores under a name which says nothing about them, so
 * only the place they sit in gives them away. `context` is the path of the
 * enclosing block with the paths of all its ancestor blocks in front, one word
 * per element (`['system', 'snmp', 'community']`, or
 * `['system', 'automation-action', 'http-headers']` for a nested table).
 *
 *  - `name` in an SNMP community table is the SNMPv1/v2c community string
 *    itself: `system snmp community`, `switch-controller snmp-community`, and
 *    the nested `community` / `snmp-community` tables of
 *    `wireless-controller snmp` and managed switches.
 *  - Webhook headers of `system automation-action` routinely carry
 *    `Authorization: ...`: the `headers` / `http-headers` settings, and
 *    `value` inside the nested `http-headers` table of newer builds.
 *
 * This is deliberately not part of `isSecretKey`: `name` and `value` are
 * ordinary settings everywhere else and must stay verifiable after an apply.
 */
export function isContextSecret(context: readonly string[], key: string): boolean {
  const n = context.length;
  if (n === 0) return false;
  const last = context[n - 1];
  if (key === 'name') {
    return last === 'snmp-community' || (last === 'community' && n >= 2 && context[n - 2] === 'snmp');
  }
  if (context[0] === 'system' && context[1] === 'automation-action') {
    if (key === 'headers' || key === 'http-headers') return true;
    return key === 'value' && (last === 'http-headers' || last === 'headers');
  }
  return false;
}

function isSecretSetting(setting: Setting, context: readonly string[]): boolean {
  if (setting.values.length === 0) return false;
  return (
    isSecretKey(setting.key) ||
    isContextSecret(context, setting.key) ||
    isEncryptedValue(setting.values) ||
    hasPrivateKeyMaterial(setting.values)
  );
}

function redactSettings(settings: Map<string, Setting>, context: readonly string[]): Map<string, Setting> {
  const out = new Map<string, Setting>();
  for (const [k, s] of settings) {
    out.set(k, { ...s, values: isSecretSetting(s, context) ? [REDACTED] : s.values.map(stripUrlUserinfo) });
  }
  return out;
}

function redactEntry(entry: ConfigEntry, context: readonly string[]): ConfigEntry {
  return {
    name: entry.name,
    settings: redactSettings(entry.settings, context),
    children: entry.children.map((c) => redactBlock(c, context)),
  };
}

/** `parent` is the context of the enclosing block, empty for a top-level block. */
function redactBlock(block: ConfigBlock, parent: readonly string[]): ConfigBlock {
  const context = [...parent, ...block.path];
  return {
    path: block.path.slice(),
    entries: new Map(Array.from(block.entries, ([k, e]) => [k, redactEntry(e, context)])),
    settings: redactSettings(block.settings, context),
    children: block.children.map((c) => redactBlock(c, context)),
  };
}

/**
 * Deep copy of `doc` in which the values of every secret setting are replaced
 * by a single `<redacted>` token. The input is never mutated.
 *
 * Redaction happens on the AST rather than on text because `show` embeds
 * multi-line values in quotes (`set private-key "-----BEGIN ...`): a per-line
 * text filter redacts the first physical line and leaks the rest.
 *
 * A setting is secret when its name says so (`isSecretKey`), its place in the
 * configuration says so (`isContextSecret`), its value is an `ENC` blob, or a
 * value contains PEM private-key armour. Certificates are public and stay
 * readable. `unset` settings have no value and are kept as is.
 *
 * In every other value, credentials embedded in a URL (`https://user:pass@host`)
 * are replaced by `<redacted>@`; the rest of the value stays.
 *
 * Entry names (`edit <name>`) are never redacted: they are identifiers the
 * agent needs to address an entry.
 */
export function redactDocument(doc: Document): Document {
  return { blocks: doc.blocks.map((b) => redactBlock(b, [])) };
}

const SET_LINE = /^(\s*set\s+)(\S+)\s+(\S.*)$/;
const ENC_BLOB = /\bENC\s+[^\s"]+/g;
/**
 * IPsec SA keys as printed by `diagnose vpn tunnel list`
 * (`esp=aes key=16 0123abcd...`, `ah=sha1 key=20 ...`): live session keys.
 */
const SA_KEY = /\bkey=(\d+)\s+[0-9a-fA-F]{8,}/g;
/** `get`-style `key   : value` line; the key must be one token with no colon in it. */
const GET_LINE = /^(\s*)([^\s:]+)(\s*:[ \t]*)(\S.*)$/;

/** Whether a double quote is still open after scanning `text` (same escape rule as `splitLogicalLines`). */
function quoteOpenAfter(text: string, open: boolean): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (open && c === '\\') {
      i++;
      continue;
    }
    if (c === '"') open = !open;
  }
  return open;
}

/** `config <path...>` header and `end` as they appear in `show` output and in generated scripts. */
const CONFIG_LINE = /^\s*config\s+(\S.*?)\s*$/;
const END_LINE = /^\s*end\s*$/;

function flatten(paths: readonly string[][]): string[] {
  return ([] as string[]).concat(...paths);
}

/** True if `key` is context-secret under `path` or any leading part of it (the rest may be an entry name). */
function isSecretUnderCommandPath(path: readonly string[], key: string): boolean {
  for (let n = path.length; n > 0; n--) {
    if (isContextSecret(path.slice(0, n), key)) return true;
  }
  return false;
}

function redactOutputLine(line: string, commandPath: readonly string[]): string {
  let out = stripUrlUserinfo(line.replace(ENC_BLOB, `ENC ${REDACTED}`).replace(SA_KEY, `key=$1 ${REDACTED}`));
  const m = GET_LINE.exec(out);
  // A value the device already masked with asterisks tells the agent "a
  // password is set" without revealing it, so it may stay.
  if (m && (isSecretKey(m[2]) || isSecretUnderCommandPath(commandPath, m[2])) && !/^\*+\s*$/.test(m[4])) {
    out = `${m[1]}${m[2]}${m[3]}${REDACTED}`;
  }
  return out;
}

/**
 * Redact raw device output (`show ...` text, `get ...` tables, `diagnose`
 * output) before it is handed to an agent. Unlike `redactText` this follows
 * quoted values across physical lines.
 *
 * What is replaced:
 *  1. `set <secretKey> <value...>` becomes `set <secretKey> <redacted>` with
 *     its indentation kept. If the value opens a double quote that closes on
 *     a later physical line, all of those lines collapse into the one line.
 *  2. `ENC <blob>` anywhere becomes `ENC <redacted>`.
 *  3. A PEM private-key block anywhere becomes one `<redacted>` marker.
 *  4. `key   : value` lines whose key is one token naming a secret get the
 *     value replaced, unless the device already masked it with `*`.
 *  5. IPsec SA keys (`key=<len> <hex>`) in `diagnose vpn tunnel list` output.
 *  6. `user:pass@` in a URL anywhere becomes `<redacted>@`.
 *  7. `set` lines that are secret only because of the block they sit in
 *     (`isContextSecret`: SNMP community `name`, automation webhook headers),
 *     treated like case 1.
 *
 * Case 7 is best effort. It needs the enclosing `config ...` lines to be part
 * of the text, and follows them with a plain `config`/`end` stack. `show`
 * output and generated scripts qualify; `get` tables do not (see
 * `commandPath`). A header that never sees its `end` (cut output) stays in
 * force to the end of the text, which errs towards redacting.
 *
 * Quotes are only followed across lines for case 1. Diagnostic output is not
 * CLI syntax: a stray `"` in a log line must not swallow the text after it,
 * so every other line is judged on its own.
 *
 * Fails closed in two places: a secret `set` value or a PEM block that never
 * terminates (output cut by the pager or the size cap) is redacted through to
 * the end of the text.
 *
 * `commandPath` is for `get` output, which has no `config` line to go by: the
 * words after `get` in the command that produced the text (`['system',
 * 'snmp', 'community', '1']`). A `key : value` line is then also redacted when
 * the key is secret under that path or a leading part of it, so the `name` of
 * `get system snmp community 1` is hidden like the one in `show`.
 *
 * Text that is not redacted is returned byte-identical. Line terminators
 * (`\n`, `\r\n`, lone `\r`) are kept as they came; a collapsed multi-line
 * value keeps the terminator of its last physical line.
 */
export function redactCliText(text: string, commandPath: readonly string[] = []): string {
  const source = text.replace(PEM_PRIVATE_BLOCK, REDACTED);
  const lines: { text: string; eol: string }[] = [];
  const re = /([^\r\n]*)(\r\n|\r|\n|$)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(source)) !== null) {
    lines.push({ text: m[1], eol: m[2] });
    if (m[2] === '') break;
  }

  let out = '';
  // Words of the paths of the `config` blocks currently open, outermost first.
  const blocks: string[][] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const config = CONFIG_LINE.exec(line.text);
    if (config) blocks.push(config[1].split(/\s+/).map((w) => w.replace(/^"(.*)"$/, '$1')));
    else if (END_LINE.test(line.text)) blocks.pop();
    const set = SET_LINE.exec(line.text);
    if (set && (isSecretKey(set[2]) || isContextSecret(flatten(blocks), set[2]))) {
      let last = i;
      let open = quoteOpenAfter(set[3], false);
      while (open && last + 1 < lines.length) {
        last++;
        open = quoteOpenAfter(lines[last].text, true);
      }
      out += `${set[1]}${set[2]} ${REDACTED}${lines[last].eol}`;
      i = last;
      continue;
    }
    out += redactOutputLine(line.text, commandPath) + line.eol;
  }
  return out;
}
