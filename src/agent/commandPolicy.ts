/**
 * The policy that decides which CLI lines an AI agent may run on the device.
 *
 * Agent-issued diagnostic commands are typed, one line at a time, into an
 * interactive FortiOS shell at the top-level prompt. That shell is a full
 * administrator CLI, so this module is the ONLY barrier between the agent and
 * a command that changes the appliance. It is therefore written as:
 *
 *  - default-deny: a line is run only if a fully anchored rule matches it;
 *  - data first: the rules are the exported tables below, so an administrator
 *    or auditor can read exactly what is permitted without reading the code;
 *  - exact tokens: FortiOS accepts any unique abbreviation (`exe reb`,
 *    `diag sys kill`, `conf`). Rules match complete lower-case words only, so
 *    an abbreviation matches no allow rule, and the deny rules additionally
 *    recognise abbreviations where a human might otherwise be asked to approve
 *    one without noticing what it expands to;
 *  - the device never filters: a trailing `| grep` is validated here but is
 *    NOT part of the line typed on the device. The caller runs the bare
 *    command, redacts the whole output and only then applies the filter
 *    itself. A device-side grep would see the unredacted text, so it could
 *    cut away the lines redaction keys on, or serve as a match oracle on
 *    secrets.
 *
 * Nothing here talks to the device; the module is pure and vscode-free.
 */

/**
 * The validated `| grep` suffix of a command, to be applied by the caller on
 * the already redacted output. `pattern` is matched as a LITERAL substring of
 * a line, never as a regular expression.
 */
export interface GrepFilter {
  pattern: string;
  /** `-i` */
  ignoreCase: boolean;
  /** `-v` */
  invert: boolean;
  /** `-n` */
  lineNumbers: boolean;
  /** Context lines before a match (`-B n`, `-C n`). */
  before: number;
  /** Context lines after a match (`-A n`, `-C n`). */
  after: number;
}

/** What a runnable verdict carries besides its kind. */
export interface RunnableCommand {
  /** The full normalised line, including any `| grep` suffix. For display and audit only: never type this on the device. */
  command: string;
  /** The line to type on the device: `command` WITHOUT the grep suffix. */
  deviceCommand: string;
  /** The filter to apply locally, after redaction. Absent when the line has no `| grep`. */
  grep?: GrepFilter;
  /** Set for commands that legitimately run long. */
  timeoutMs?: number;
}

export type CommandVerdict =
  /** Run `deviceCommand`, then filter with `grep` locally. */
  | ({ kind: 'allow' } & RunnableCommand)
  /** Not allowlisted and not hard-denied: a human may approve this exact line. */
  | ({ kind: 'needs-approval'; reason: string } & RunnableCommand)
  /** Refused. `reason` is written for the agent and says what to do instead. */
  | { kind: 'deny'; reason: string };

export interface CommandPolicyOptions {
  /**
   * Admin-configured extra command prefixes, matched on whole tokens after
   * normalisation. They widen the allowlist only: every hard-deny rule still
   * applies, and a prefix that itself violates one is ignored.
   */
  extraAllowed?: string[];
}

/** Longest accepted line. Nothing on the allowlist comes close; a longer line is an attack or a mistake. */
export const MAX_COMMAND_LENGTH = 512;

/** The only words a command may start with. Everything else (config, edit, set, end, ...) is refused. */
export const ALLOWED_VERBS: readonly string[] = ['get', 'show', 'diagnose', 'execute'];

/**
 * Characters refused anywhere in the line, with the reason given to the agent.
 * `|` and `'` are handled separately because each has exactly one legal form.
 */
export const FORBIDDEN_CHARS: ReadonlyArray<{ char: string; reason: string }> = [
  { char: '?', reason: 'The character "?" triggers interactive CLI help and is not allowed. Send the complete command without it.' },
  { char: '\\', reason: 'Backslashes are not allowed in agent commands. Remove the escape; allowed commands never need one.' },
  { char: ';', reason: 'The character ";" is not allowed. Send exactly one command per call.' },
  { char: '`', reason: 'Backticks are not allowed in agent commands. Send a plain command.' },
  { char: '$', reason: 'The character "$" is not allowed in agent commands. Send literal values only.' },
  { char: '>', reason: 'The character ">" is not allowed. Output redirection is not available; in a sniffer filter write "and"/"or" and avoid comparisons.' },
  { char: '<', reason: 'The character "<" is not allowed. Replace placeholders such as <name> with the literal value.' },
  { char: '&', reason: 'The character "&" is not allowed. Send one command per call; in a sniffer filter write "and".' },
  { char: '"', reason: 'Double quotes are not allowed in agent commands. Names with spaces cannot be passed here; read such objects with the config tools instead.' },
];

/**
 * Words that make a command mutating or disruptive wherever they appear.
 * A command containing one of these as a complete token is refused outright
 * (compared case-insensitively), whatever else it says. For every command
 * outside the built-in allowlist, whatever its verb, abbreviations of these
 * words are refused as well, because FortiOS would expand them.
 *
 * The list cannot be complete: FortiOS has no naming rule for state-changing
 * subcommands. It catches the common ones; a line that passes is NOT thereby
 * known to be read-only, which is why the approval wording never says so.
 */
export const DENY_TOKENS: readonly string[] = [
  'clear', 'flush', 'reset', 'delete', 'delete-all', 'purge', 'kill', 'killall', 'restart',
  'restore', 'backup', 'reboot', 'shutdown', 'factoryreset', 'factoryreset2', 'format',
  'formatlogdisk', 'erase-disk', 'update-now', 'failover', 'set-next-reboot', 'batch',
  'enable', 'disable',
  'up', 'down', 'add', 'remove', 'set', 'unset', 'start', 'stop', 'block', 'unblock', 'recalculate',
  'set-as-master', 'set-as-primary', 'renew', 'release', 'logout', 'disconnect', 'del-all', 'del-tunnel', 'del-web',
];

/**
 * Complete FortiOS words that happen to be a prefix of a deny token and must
 * not be mistaken for its abbreviation. Honoured only as the word directly
 * after the verb, where it names a command family (`diagnose log ...`,
 * `get log ...`) and `logout` is not a subcommand; anywhere else `log` is
 * still treated as a possible abbreviation of `logout`.
 */
export const ABBREVIATION_EXEMPT_FAMILIES: readonly string[] = ['log'];

/**
 * The first-level words after `get` that are allowed without approval. `get`
 * is NOT read-only by construction: `get test <daemon> <level>` is the daemon
 * test interface (it can restart daemons), and nothing guarantees that other
 * families are harmless. So the families are enumerated, matched as exact
 * words, and any other `get` line goes to the administrator for approval.
 */
export const GET_FAMILIES: readonly string[] = [
  'system', 'router', 'vpn', 'firewall', 'hardware', 'user', 'log', 'switch-controller', 'wireless-controller',
  'webfilter', 'ips', 'antivirus', 'application', 'endpoint-control', 'extender-controller', 'report', 'dlp',
  'emailfilter', 'voip', 'waf', 'dnsfilter', 'icap', 'certificate', 'authentication', 'web-proxy', 'wanopt',
  'ipsec', 'videofilter', 'file-filter', 'ssh-filter', 'casb', 'ztna', 'sctp-filter', 'virtual-patch',
  'automation', 'nsxt', 'extension-controller',
];

/** The only commands in which a deny token is tolerated: they reset per-session ping options, nothing else. */
export const DENY_TOKEN_EXCEPTIONS: readonly string[] = ['execute ping-options reset', 'execute ping6-options reset'];

/** Argument atom: one token of harmless characters (names, numbers, addresses, key=value). */
const A = '[A-Za-z0-9_.:/@=-]+';

/** What a sniffer filter may contain. No quotes, pipes or comparison operators: write `and` / `or` / `not`. */
const SNIFFER_FILTER = "[A-Za-z0-9 .:/()!=\\[\\]-]{0,200}";

const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
/** A dotted-quad IPv4 literal, nothing else. */
const IPV4 = `(?:${OCTET}\\.){3}${OCTET}`;
const H16 = '[0-9A-Fa-f]{1,4}';
/** An IPv6 literal (no zone id, no embedded IPv4). Every alternative contains "::" or seven colons, so no hostname matches. */
const IPV6 = '(?:' + [
  `(?:${H16}:){7}${H16}`,
  `(?:${H16}:){1,7}:`,
  `(?:${H16}:){1,6}:${H16}`,
  `(?:${H16}:){1,5}(?::${H16}){1,2}`,
  `(?:${H16}:){1,4}(?::${H16}){1,3}`,
  `(?:${H16}:){1,3}(?::${H16}){1,4}`,
  `(?:${H16}:){1,2}(?::${H16}){1,5}`,
  `${H16}:(?::${H16}){1,6}`,
  `:(?::${H16}){1,7}`,
  '::',
].join('|') + ')';

const TRACEROUTE_TIMEOUT_MS = 90000;

/** Placeholder token standing in for the quoted sniffer filter, so its words are never read as command tokens. */
const FILTER_TOKEN = "'filter'";

export interface AllowRule {
  /** Short stable identifier, used in tests and audit output. */
  id: string;
  /** Fully anchored pattern over the normalised command (without `sudo` prefix and grep suffix). */
  pattern: RegExp;
  /** Whether a trailing `| grep ...` (applied locally by the caller, see `GrepFilter`) is accepted on this command. */
  grep: boolean;
  /** Longer default timeout for commands that legitimately take a while. */
  timeoutMs?: number | ((match: RegExpExecArray) => number);
  /** Why the rule exists / what bounds it, for the human reading this table. */
  note: string;
}

function rule(id: string, source: string, grep: boolean, note: string, timeoutMs?: AllowRule['timeoutMs']): AllowRule {
  return { id, pattern: new RegExp(`^${source}$`), grep, timeoutMs, note };
}

/**
 * The built-in allowlist. A command is allowed when one of these patterns
 * matches the whole line. Every pattern is anchored at both ends and built
 * from literal words plus the argument atom `A`, so nothing can be appended.
 */
export const ALLOW_RULES: readonly AllowRule[] = [
  rule('show', `(?:show|show full-configuration)(?: ${A}){0,12}`, true,
    'Read-only by construction: show prints configuration.'),
  rule('get', `get (?:${GET_FAMILIES.join('|')})(?: ${A}){0,11}`, true,
    'State and configuration of the enumerated families (GET_FAMILIES). Any other "get" line needs approval; "get test" is denied.'),
  rule('sys-session', 'diagnose sys session (?:list|stat)', true,
    'Session table listing and counters. "clear" is a deny token.'),
  rule('sys-ha', 'diagnose sys ha (?:status|checksum show)', true,
    'HA state and config checksums; no failover or reset-uptime.'),
  rule('sys-flash', 'diagnose sys flash list', true,
    'Firmware partitions.'),
  rule('sys-top', 'diagnose sys top ([1-9]\\d?) ([1-9]\\d?) ([1-5])', false,
    'Process list. Delay, lines and iterations are all mandatory so the command ends by itself.',
    (m) => Math.min(60000, Number(m[1]) * Number(m[3]) * 1000 + 15000)),
  rule('vpn', `diagnose vpn (?:tunnel list(?: name ${A})?|ike gateway list(?: name ${A})?)`, true,
    'IPsec tunnel and IKE gateway state.'),
  rule('ip-list', 'diagnose ip (?:route|address|arp) list', true,
    'Kernel routing table, addresses and ARP cache (list only).'),
  rule('netlink', `diagnose netlink interface list(?: ${A})?`, true,
    'Interface counters.'),
  rule('hardware', `diagnose hardware (?:deviceinfo nic ${A}|sysinfo memory)`, true,
    'NIC details and memory statistics.'),
  rule('iprope-lookup', `diagnose firewall iprope lookup(?: ${A}){4,7}`, true,
    'Policy lookup for a hypothetical packet; evaluates, changes nothing.'),
  rule('misc-read', 'diagnose (?:autoupdate versions|debug crashlog read)', true,
    'Signature versions and the crash log. The config error log is denied: it quotes rejected config lines, secrets included.'),
  rule('sniffer', `diagnose sniffer packet (${A}) '(${SNIFFER_FILTER})' ([14]) (100|[1-9]\\d?)(?: [al])?`, false,
    'Packet headers only (verbosity 1 or 4) and a mandatory packet count of 1-100, so the capture ends by itself and never dumps payload.',
    60000),
  rule('ping', `execute (?:ping ${IPV4}|ping6 ${IPV6})`, false,
    'Reachability test from the appliance. IP literals only: a hostname makes the firewall resolve an agent-chosen name (see PING_HOSTNAME).'),
  rule('traceroute', `execute (?:traceroute ${IPV4}|tracert6 ${IPV6})`, false,
    'Path trace from the appliance. IP literals only, as for ping.', TRACEROUTE_TIMEOUT_MS),
  rule('ping-options',
    `execute ping6?-options (?:repeat-count (?:20|1\\d|[1-9])|source ${A}|timeout \\d{1,2}|data-size \\d{1,4}|df-bit (?:yes|no)|view-settings|reset)`,
    false, 'Per-session ping parameters; not stored in the configuration.'),
  rule('log', `execute log (?:display|filter (?:category|device|field|start-line|view-lines|max-checklines|dump)(?: ${A}){0,4})`, false,
    'Log viewing and its per-session filter. Deleting logs is not included.'),
  rule('clock', 'execute (?:time|date)', false,
    'Bare form prints the clock. With an argument it SETS the clock and is denied.'),
  rule('dhcp-leases', `execute dhcp lease-list(?: ${A})?`, false,
    'DHCP leases (list only).'),
];

export interface DenyPrefix {
  /** Leading command words. The verb is matched exactly, later words also match their abbreviations. */
  words: string[];
  /** Exact forms that are tolerated despite the prefix (anchored). */
  except?: RegExp;
  /** Reason given to the agent. */
  reason: string;
}

/**
 * Command families refused outright. Not overridable by `extraAllowed` and
 * never offered to a human for approval.
 *
 * Words after the verb match abbreviations too (`diagnose deb app ike -1`):
 * no legitimate full word is a prefix of one of these, so the looser match
 * only ever catches a line FortiOS would expand into the denied command.
 */
export const DENY_PREFIXES: readonly DenyPrefix[] = [
  {
    // Listed before 'diagnose debug' so that this more specific reason is the one given.
    words: ['diagnose', 'debug', 'config-error-log'],
    reason: '"diagnose debug config-error-log" is not available to agents: it prints rejected configuration lines, including ' +
      'passwords and keys, in a format that secret redaction cannot parse. Ask the administrator to read it and share the relevant lines.',
  },
  {
    words: ['diagnose', 'debug'],
    except: /^diagnose debug crashlog read$/,
    reason: 'The "diagnose debug" family changes debug state on the appliance and is not available to agents; only ' +
      '"diagnose debug crashlog read" is allowed. Ask the administrator to run debug traces.',
  },
  {
    words: ['diagnose', 'test'],
    reason: '"diagnose test" commands can restart daemons and change runtime state, so they are not available to agents. ' +
      'Ask the administrator to run it and share the output.',
  },
  {
    words: ['get', 'test'],
    reason: '"get test" is the same daemon test interface as "diagnose test": it can restart daemons and change runtime state, ' +
      'so it is not available to agents. Ask the administrator to run it and share the output.',
  },
  {
    words: ['diagnose', 'sys', 'kill'],
    reason: '"diagnose sys kill" terminates processes and is never allowed. Ask the administrator if a process needs restarting.',
  },
  {
    words: ['diagnose', 'sys', 'csum'],
    reason: '"diagnose sys csum" is not available to agents. Use "diagnose sys ha checksum show" to compare configuration checksums.',
  },
  {
    words: ['diagnose', 'sys', 'ha', 'reset-uptime'],
    reason: '"diagnose sys ha reset-uptime" can trigger an HA failover and is never allowed. Use "diagnose sys ha status" to inspect HA.',
  },
  {
    words: ['get', 'system', 'performance', 'top'],
    reason: '"get system performance top" refreshes interactively and never ends. Use "diagnose sys top <delay> <lines> <iterations>" ' +
      '(for example "diagnose sys top 2 30 1") or "get system performance status".',
  },
  {
    words: ['diagnose', 'sys', 'top'],
    except: /^diagnose sys top [1-9]\d? [1-9]\d? [1-5]$/,
    reason: '"diagnose sys top" must be bounded so it ends by itself: use full words and give all three numbers, ' +
      '"diagnose sys top <delay 1-99> <lines 1-99> <iterations 1-5>", for example "diagnose sys top 2 30 1".',
  },
  {
    words: ['diagnose', 'sniffer'],
    // The real check is the anchored allow rule; see snifferReason() for the specific explanation.
    except: new RegExp(`^diagnose sniffer packet ${A} '${SNIFFER_FILTER}' [14] (?:100|[1-9]\\d?)(?: [al])?$`),
    reason: 'The packet sniffer is only available in its bounded form: diagnose sniffer packet <interface> \'<filter>\' <1|4> <count 1-100> [a|l].',
  },
  {
    words: ['execute', 'time'],
    except: /^execute time$/,
    reason: '"execute time" with an argument sets the system clock and is never allowed. Use the bare "execute time" to read it.',
  },
  {
    words: ['execute', 'date'],
    except: /^execute date$/,
    reason: '"execute date" with an argument sets the system date and is never allowed. Use the bare "execute date" to read it.',
  },
];

/** Words that start a configuration change; used only to give the agent a pointed hint. */
const CONFIG_WORDS = [
  'config', 'edit', 'set', 'unset', 'delete', 'purge', 'rename', 'clone', 'move', 'append', 'select',
  'unselect', 'clear', 'end', 'next', 'abort',
];

/**
 * The one accepted pipe. `-f` (FortiOS: show the config context of a match)
 * is not accepted: the filter runs in the extension on plain lines, where it
 * has no meaning. The pattern alphabet has no quote, space or shell character;
 * it is matched literally, so `.` is a dot and not a wildcard.
 */
const GREP_SUFFIX = /^\| grep((?: -[inv]| -[ABC] \d{1,3})*) ([A-Za-z0-9_.:/@=][A-Za-z0-9_.:/@=-]{0,63})$/;

/**
 * `execute ping|ping6|traceroute|tracert6 <name>` where the argument is not
 * an IP literal of the right family (those match the allow rules first). The
 * firewall would resolve the name through its own DNS servers, which lets an
 * agent steered by injected device text leak what it has read, encoded in the
 * labels of an attacker-controlled domain, even when the agent host itself
 * has no network access. It is the only `execute` form a human may approve.
 */
const PING_HOSTNAME = /^execute (ping|ping6|traceroute|tracert6) ([A-Za-z0-9.:-]{1,253})$/;
const SUDO_PREFIX = /^(sudo (?:global|[A-Za-z0-9_-]{1,31}) )(.*)$/;

interface ParsedCommand {
  /** `sudo <vdom> ` including the trailing space, or ''. */
  sudo: string;
  /** The command proper: no sudo prefix, no grep suffix. */
  body: string;
  /** ` | grep ...` including the leading space, or ''. Never sent to the device. */
  grep: string;
  /** The parsed form of `grep`; undefined when there is no pipe. */
  grepFilter?: GrepFilter;
  /** Tokens of `body`; a quoted sniffer filter is one placeholder token. */
  tokens: string[];
}

function deny(reason: string): { kind: 'deny'; reason: string } {
  return { kind: 'deny', reason };
}

/** Read the flags captured by GREP_SUFFIX. A later flag overrides an earlier one; `-C n` sets both sides. */
function parseGrep(flags: string, pattern: string): GrepFilter {
  const filter: GrepFilter = { pattern, ignoreCase: false, invert: false, lineNumbers: false, before: 0, after: 0 };
  const words = flags.split(' ').filter((w) => w.length > 0);
  for (let i = 0; i < words.length; i++) {
    const flag = words[i];
    if (flag === '-i') filter.ignoreCase = true;
    else if (flag === '-v') filter.invert = true;
    else if (flag === '-n') filter.lineNumbers = true;
    else {
      const n = Number(words[++i]);
      if (flag !== '-A') filter.before = n;
      if (flag !== '-B') filter.after = n;
    }
  }
  return filter;
}

/** True when `tokens` start with `words`: the verb exactly, later words by full word or abbreviation. */
function matchesDenyPrefix(tokens: readonly string[], words: readonly string[]): boolean {
  if (tokens.length < words.length || tokens[0] !== words[0]) return false;
  for (let i = 1; i < words.length; i++) {
    const t = tokens[i].toLowerCase();
    if (t.length === 0 || !words[i].startsWith(t)) return false;
  }
  return true;
}

/** Say precisely which bound a sniffer command broke; the generic rule text is the fallback. */
function snifferReason(body: string, fallback: string): string {
  const form = "diagnose sniffer packet <interface> '<filter>' <1|4> <count 1-100> [a|l]";
  const m = /^diagnose sniffer packet (\S+) '([^']*)'(?: (\S+))?(?: (\S+))?(?: (\S+))?$/.exec(body);
  if (!m) {
    return `The packet sniffer is only available as: ${form}. Use full command words and put the filter in single quotes ` +
      "(use '' for no filter); abbreviations, an unquoted filter and extra arguments are refused.";
  }
  const [, , filter, verbosity, count] = m;
  if (!new RegExp(`^${SNIFFER_FILTER}$`).test(filter)) {
    return 'The sniffer filter may only contain letters, digits, spaces and . : / ( ) ! = [ ] - and at most 200 characters. ' +
      'Write "and", "or", "not" instead of symbols.';
  }
  if (verbosity === undefined) {
    return `The sniffer needs a verbosity and a packet count so it ends by itself: ${form}.`;
  }
  if (!/^[14]$/.test(verbosity)) {
    return `Sniffer verbosity ${verbosity} is not allowed: levels 2, 3, 5 and 6 dump packet payload, which may contain credentials or user data. ` +
      'Use 1 (headers) or 4 (headers with interface names).';
  }
  if (count === undefined) {
    return `The sniffer packet count is mandatory, otherwise the capture never ends: ${form}.`;
  }
  if (!/^(?:100|[1-9]\d?)$/.test(count)) {
    return `The sniffer packet count must be between 1 and 100 (got "${count}").`;
  }
  return fallback;
}

/**
 * Normalise a line and apply every rule that refuses it regardless of
 * allowlists: character set, length, pipes, sudo, verb, deny tokens and deny
 * prefixes. Used for agent commands and, identically, to vet admin-configured
 * extra prefixes.
 */
function parseCommand(raw: unknown): ParsedCommand | { kind: 'deny'; reason: string } {
  if (typeof raw !== 'string') return deny('The command must be a string containing one CLI line.');
  // Checked on the raw text, before trimming, so a trailing newline or tab cannot slip through as "whitespace".
  if (/[^\x20-\x7e]/.test(raw)) {
    return deny('The command contains a control or non-ASCII character (newline, tab, escape, ...). ' +
      'Send exactly one line of printable ASCII, with no trailing newline.');
  }
  const line = raw.trim().replace(/ {2,}/g, ' ');
  if (line.length === 0) return deny('The command is empty. Send one get, show, diagnose or execute command.');
  if (line.length > MAX_COMMAND_LENGTH) {
    return deny(`The command is longer than ${MAX_COMMAND_LENGTH} characters. Send a shorter, single command.`);
  }
  for (const f of FORBIDDEN_CHARS) {
    if (line.includes(f.char)) return deny(f.reason);
  }

  let rest = line;
  let grep = '';
  let grepFilter: GrepFilter | undefined;
  const pipe = rest.indexOf('|');
  if (pipe >= 0) {
    const tail = rest.slice(pipe);
    const m = pipe === 0 || rest[pipe - 1] !== ' ' ? null : GREP_SUFFIX.exec(tail);
    if (!m) {
      return deny('The only pipe allowed is one trailing " | grep [flags] <text>" with flags from -i -n -v and -A/-B/-C <number>, ' +
        'and an unquoted text of letters, digits and _ . : / @ = - (at most 64 characters, not starting with "-"). The text is matched ' +
        'literally (no regular expressions) by the extension, after secrets were redacted. Drop the pipe and filter the output yourself.');
    }
    grep = ` ${tail}`;
    grepFilter = parseGrep(m[1], m[2]);
    rest = rest.slice(0, pipe - 1);
  }

  let sudo = '';
  if (rest === 'sudo' || rest.startsWith('sudo ')) {
    const m = SUDO_PREFIX.exec(rest);
    if (!m) {
      return deny('Malformed sudo prefix. The only accepted form is "sudo global <command>" or "sudo <vdom-name> <command>".');
    }
    sudo = m[1];
    rest = m[2];
    // 'sudo sudo get ...' would otherwise parse as a VDOM called 'sudo'; no real VDOM is worth that ambiguity.
    if (sudo === 'sudo sudo ' || rest === 'sudo' || rest.startsWith('sudo ')) {
      return deny('Only one "sudo <vdom>" prefix is allowed. Send "sudo global <command>" or "sudo <vdom-name> <command>".');
    }
  }
  const body = rest;

  const verb = body.split(' ', 1)[0];
  if (!ALLOWED_VERBS.includes(verb)) {
    const lower = verb.toLowerCase();
    const isConfig = CONFIG_WORDS.some((w) => w.startsWith(lower));
    return deny(`Commands must start with exactly one of: ${ALLOWED_VERBS.join(', ')} (full lower-case command words; abbreviations such as "diag" or "exe" are refused). ` +
      (isConfig
        ? 'Configuration changes are never typed into the CLI by the agent: propose them with fortigate_stage_changes so the administrator can review and apply them.'
        : 'Configuration changes go through fortigate_stage_changes.'));
  }

  let tokens: string[];
  const firstQuote = body.indexOf("'");
  if (firstQuote >= 0) {
    const lastQuote = body.lastIndexOf("'");
    const quoteCount = body.split("'").length - 1;
    if (quoteCount !== 2 || !body.startsWith('diagnose sniffer packet ')) {
      return deny('Single quotes are only allowed as one pair around the filter of "diagnose sniffer packet <interface> \'<filter>\' <1|4> <count>". Remove the quotes.');
    }
    // The filter legitimately contains words; it is validated by its own character class, not as command tokens.
    tokens = [
      ...body.slice(0, firstQuote).split(' '),
      FILTER_TOKEN,
      ...body.slice(lastQuote + 1).split(' '),
    ].filter((t) => t.length > 0);
  } else {
    tokens = body.split(' ');
  }

  if (!DENY_TOKEN_EXCEPTIONS.includes(body)) {
    const hit = tokens.find((t) => DENY_TOKENS.includes(t.toLowerCase()));
    if (hit !== undefined) {
      return deny(`The word "${hit}" marks a command that changes or disrupts the appliance, and such commands are never run for an agent. ` +
        'Use a read-only form (list, show, status), or stage a configuration change with fortigate_stage_changes for the administrator to apply.');
    }
  }

  for (const p of DENY_PREFIXES) {
    if (!matchesDenyPrefix(tokens, p.words)) continue;
    if (p.except && p.except.test(body)) continue;
    return deny(p.words[1] === 'sniffer' ? snifferReason(body, p.reason) : p.reason);
  }

  return grepFilter ? { sudo, body, grep, grepFilter, tokens } : { sudo, body, grep, tokens };
}

/** An abbreviation of a deny token that FortiOS could expand (`cle` -> `clear`), or undefined. */
function abbreviatedDenyToken(tokens: readonly string[]): string | undefined {
  for (let i = 1; i < tokens.length; i++) {
    const t = tokens[i].toLowerCase();
    if (t === FILTER_TOKEN || !/^[a-z]/.test(t)) continue;
    if (i === 1 && ABBREVIATION_EXEMPT_FAMILIES.includes(t)) continue;
    if (DENY_TOKENS.some((w) => w.startsWith(t))) return tokens[i];
  }
  return undefined;
}

/**
 * Token lists of the usable extra prefixes. A configured prefix is dropped
 * when it breaks a hard-deny rule, carries a sudo prefix, a pipe or a quote,
 * or is a bare verb (which would allow a whole command family at once).
 */
function usableExtraPrefixes(extra: readonly string[] | undefined): string[][] {
  const out: string[][] = [];
  for (const raw of extra ?? []) {
    const parsed = parseCommand(raw);
    if ('kind' in parsed) continue;
    if (parsed.sudo || parsed.grep || parsed.tokens.includes(FILTER_TOKEN) || parsed.tokens.length < 2) continue;
    out.push(parsed.tokens);
  }
  return out;
}

/**
 * Decide what happens to one agent-issued CLI line.
 *
 * Order matters and is fixed: hard-deny rules first (nothing overrides them),
 * then the built-in allowlist, then admin-configured extra prefixes, and only
 * then the question of whether a human may approve the line. `execute`
 * commands are never offered for approval, with one exception: a ping or
 * traceroute to a hostname (see PING_HOSTNAME).
 *
 * A runnable verdict separates what is typed on the device (`deviceCommand`)
 * from the filter the caller applies afterwards (`grep`); `command` is the
 * whole line, for display and audit.
 */
export function evaluateCommand(raw: string, options: CommandPolicyOptions = {}): CommandVerdict {
  const parsed = parseCommand(raw);
  if ('kind' in parsed) return parsed;
  const { sudo, body, grep, grepFilter, tokens } = parsed;
  const runnable: RunnableCommand = { command: `${sudo}${body}${grep}`, deviceCommand: `${sudo}${body}` };
  if (grepFilter) runnable.grep = grepFilter;
  const verb = tokens[0];
  const noGrep = 'This command does not accept a "| grep" filter. Send it without the pipe and filter the output yourself.';

  for (const r of ALLOW_RULES) {
    const m = r.pattern.exec(body);
    if (!m) continue;
    if (grep && !r.grep) return deny(noGrep);
    const timeoutMs = typeof r.timeoutMs === 'function' ? r.timeoutMs(m) : r.timeoutMs;
    return timeoutMs === undefined ? { kind: 'allow', ...runnable } : { kind: 'allow', ...runnable, timeoutMs };
  }

  // The argument of a ping/traceroute is a literal name, not a command word, so it is not read as an abbreviation.
  const pingHost = PING_HOSTNAME.exec(body);

  // Outside the anchored allowlist a human may be asked to approve the line, or an admin prefix may match it with
  // arbitrary trailing words. Either way FortiOS would expand `cle` to `clear`, so abbreviations are refused here,
  // for every verb: an admin prefix such as `execute router` must not open `execute router clea bgp all`.
  if (!pingHost) {
    const abbreviated = abbreviatedDenyToken(tokens);
    if (abbreviated !== undefined) {
      return deny(`"${abbreviated}" could be read by FortiOS as an abbreviation of a mutating word (clear, reset, kill, set, ...). ` +
        'Use full command words; commands that change or disrupt the appliance are never run for an agent.');
    }
  }

  for (const prefix of usableExtraPrefixes(options.extraAllowed)) {
    if (tokens.length >= prefix.length && prefix.every((t, i) => tokens[i] === t)) {
      return { kind: 'allow', ...runnable };
    }
  }

  if (pingHost) {
    if (grep) return deny(noGrep);
    const [, tool, host] = pingHost;
    const family = tool === 'ping' || tool === 'traceroute' ? 'IPv4' : 'IPv6';
    const reason = `"${host}" is not an ${family} address, so the FortiGate would look the name up through its own DNS servers. ` +
      'A DNS lookup from the firewall can carry data out (encoded in the name), so only IP addresses run without approval. ' +
      `Use the ${family} address instead; with a hostname the administrator has to approve this exact line.`;
    return tool === 'ping' || tool === 'ping6'
      ? { kind: 'needs-approval', ...runnable, reason }
      : { kind: 'needs-approval', ...runnable, reason, timeoutMs: TRACEROUTE_TIMEOUT_MS };
  }

  if (verb === 'execute') {
    return deny('This "execute" command is not on the allowlist, and execute commands cannot be approved interactively. Allowed: ' +
      'execute ping|traceroute <IPv4 address>, execute ping6|tracert6 <IPv6 address>, execute ping-options|ping6-options ..., ' +
      'execute log display, execute log filter ..., execute time, execute date, execute dhcp lease-list. Otherwise ask the administrator to run it.');
  }

  // Deliberately neutral: passing the deny rules does not make a command read-only, and the administrator who
  // reads this in the approval dialog must not be told otherwise.
  return {
    kind: 'needs-approval',
    ...runnable,
    reason: `"${body}" is not on the read-only allowlist; the extension cannot tell whether this command changes the device — review it carefully.`,
  };
}

/** Compact summary of the default policy, for a tool description read by the agent. */
export function describePolicy(): string {
  return [
    'One CLI line per call, printable ASCII, full lower-case command words (no abbreviations). Optional prefix "sudo global|<vdom> ".',
    'Allowed by default:',
    '- show ... / show full-configuration ... (up to 12 plain arguments)',
    `- get <family> ... with family one of: ${GET_FAMILIES.join(' ')}`,
    '- diagnose sys session list|stat; sys ha status|checksum show; sys flash list; sys top <delay> <lines> <iterations 1-5>',
    '- diagnose vpn tunnel list [name X]; vpn ike gateway list [name X]',
    '- diagnose ip route|address|arp list; netlink interface list [X]; hardware deviceinfo nic X; hardware sysinfo memory',
    '- diagnose firewall iprope lookup ...; autoupdate versions; debug crashlog read',
    "- diagnose sniffer packet <if> '<filter>' <1|4> <count 1-100> [a|l] (headers only; filter uses and/or/not)",
    '- execute ping|traceroute <IPv4>; ping6|tracert6 <IPv6> (a hostname needs approval: DNS lookups from the firewall can leak data)',
    '- execute ping-options ...; log display; log filter ...; time; date; dhcp lease-list',
    'get/show/diagnose (not sniffer, sys top) may end with " | grep [flags] <text>". | grep is applied by the extension after ' +
      'redaction, as a literal substring match, flags -i -v -n -A -B -C; it is never sent to the device and is not a regex.',
    'Other get/show/diagnose lines run only if the administrator approves them. Never allowed: config/edit/set/end and other ' +
      'config words, ? \\ ; ` $ < > & ", any word such as clear, reset, delete, kill, restart, reboot, restore, backup, enable, disable, ' +
      'set, add, remove, up, down, start, stop, diagnose debug/test, get test, and unlisted execute commands. Config changes go ' +
      'through fortigate_stage_changes.',
  ].join('\n');
}
