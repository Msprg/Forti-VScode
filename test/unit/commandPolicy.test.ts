import * as assert from 'assert';
import {
  ALLOW_RULES,
  ALLOWED_VERBS,
  CommandVerdict,
  ABBREVIATION_EXEMPT_FAMILIES,
  DENY_PREFIXES,
  DENY_TOKENS,
  FORBIDDEN_CHARS,
  GET_FAMILIES,
  MAX_COMMAND_LENGTH,
  describePolicy,
  evaluateCommand,
} from '../../src/agent/commandPolicy';

function expectAllow(raw: string, command: string = raw, extraAllowed?: string[]): Extract<CommandVerdict, { kind: 'allow' }> {
  const v = evaluateCommand(raw, { extraAllowed });
  assert.deepStrictEqual({ kind: v.kind, command: v.kind === 'allow' ? v.command : undefined }, { kind: 'allow', command },
    `expected allow for ${JSON.stringify(raw)}, got ${JSON.stringify(v)}`);
  if (v.kind === 'allow') assertDeviceCommand(v);
  return v as Extract<CommandVerdict, { kind: 'allow' }>;
}

/** Whatever is typed on the device is the command without its grep suffix: a pipe never reaches the device. */
function assertDeviceCommand(v: Exclude<CommandVerdict, { kind: 'deny' }>): void {
  assert.strictEqual(v.deviceCommand, v.command.split(' | ')[0], 'deviceCommand is the line without the grep suffix');
  assert.ok(!v.deviceCommand.includes('|'), 'no pipe is ever typed on the device');
  assert.strictEqual(v.grep !== undefined, v.command.includes(' | grep '), 'grep is set exactly when the line has a pipe');
}

function expectDeny(raw: string, reasonPattern?: RegExp, extraAllowed?: string[]): void {
  const v = evaluateCommand(raw, { extraAllowed });
  assert.strictEqual(v.kind, 'deny', `expected deny for ${JSON.stringify(raw)}, got ${JSON.stringify(v)}`);
  if (v.kind === 'deny') {
    assert.ok(v.reason.length > 20, 'deny reason must be explanatory');
    if (reasonPattern) assert.match(v.reason, reasonPattern);
  }
}

function expectApproval(raw: string, command: string = raw): void {
  const v = evaluateCommand(raw);
  assert.strictEqual(v.kind, 'needs-approval', `expected needs-approval for ${JSON.stringify(raw)}, got ${JSON.stringify(v)}`);
  if (v.kind === 'needs-approval') {
    assert.strictEqual(v.command, command);
    assert.ok(v.reason.length > 20);
    assertDeviceCommand(v);
  }
}

describe('commandPolicy', () => {
  describe('built-in allowlist', () => {
    // One or more positive samples per rule id; the final test checks that no rule is left uncovered.
    const samples: Record<string, string[]> = {
      show: [
        'show',
        'show firewall policy 12',
        'show full-configuration system interface port1',
        'show full-configuration',
        'show firewall address | grep -i -A 3 10.0.0.0/8',
        'show a b c d e f g h i j k l',
      ],
      get: [
        'get system status',
        'get system',
        'get router info routing-table all',
        'get system interface physical',
        'get vpn ipsec tunnel summary',
        'get hardware nic port1',
        'get log disk setting',
        'get system status | grep Version',
        'get system b c d e f g h i j k l',
        ...GET_FAMILIES.map((family) => `get ${family} x1`),
      ],
      'sys-session': ['diagnose sys session list', 'diagnose sys session stat', 'diagnose sys session stat | grep -n -v setup'],
      'sys-ha': ['diagnose sys ha status', 'diagnose sys ha checksum show', 'diagnose sys ha status | grep -i Master'],
      'sys-flash': ['diagnose sys flash list'],
      'sys-top': ['diagnose sys top 2 30 1', 'diagnose sys top 99 99 5', 'diagnose sys top 1 1 1'],
      vpn: [
        'diagnose vpn tunnel list',
        'diagnose vpn tunnel list name to-hq_1',
        'diagnose vpn ike gateway list',
        'diagnose vpn ike gateway list name to-hq | grep -B 2 established',
      ],
      'ip-list': ['diagnose ip route list', 'diagnose ip address list', 'diagnose ip arp list | grep 10.1.1.1'],
      netlink: ['diagnose netlink interface list', 'diagnose netlink interface list port1'],
      hardware: ['diagnose hardware deviceinfo nic port1', 'diagnose hardware sysinfo memory | grep -i MemFree'],
      'iprope-lookup': [
        'diagnose firewall iprope lookup 10.0.0.1 1234 8.8.8.8 53',
        'diagnose firewall iprope lookup 10.0.0.1 1234 8.8.8.8 53 udp port1',
        'diagnose firewall iprope lookup 10.0.0.1 1234 8.8.8.8 53 17 port1 x',
      ],
      'misc-read': [
        'diagnose autoupdate versions',
        'diagnose autoupdate versions | grep -A 6 Virus',
        'diagnose debug crashlog read',
      ],
      sniffer: [
        "diagnose sniffer packet any 'host 1.1.1.1 and port 443' 4 10",
        "diagnose sniffer packet port1 '' 1 1",
        "diagnose sniffer packet any 'icmp' 4 100 a",
        "diagnose sniffer packet wan1 '(tcp[13] = 2) and not host 10.0.0.1' 1 5 l",
        "diagnose sniffer packet any 'net 10.0.0.0/8 or ip6' 4 99",
      ],
      ping: [
        'execute ping 8.8.8.8', 'execute ping 0.0.0.0', 'execute ping 255.255.255.255', 'execute ping6 2001:db8::1',
        'execute ping6 ::1', 'execute ping6 ::', 'execute ping6 fe80::', 'execute ping6 2001:db8:0:0:0:0:0:1', 'execute ping6 2001:DB8::a:1',
      ],
      traceroute: ['execute traceroute 8.8.8.8', 'execute tracert6 2001:db8::1'],
      'ping-options': [
        'execute ping-options repeat-count 1',
        'execute ping-options repeat-count 20',
        'execute ping-options source 10.0.0.1',
        'execute ping-options timeout 5',
        'execute ping-options data-size 1400',
        'execute ping-options df-bit yes',
        'execute ping-options view-settings',
        'execute ping-options reset',
        'execute ping6-options reset',
        'execute ping6-options repeat-count 3',
      ],
      log: [
        'execute log display',
        'execute log filter category 1',
        'execute log filter device 0',
        'execute log filter field srcip 10.0.0.1',
        'execute log filter start-line 1',
        'execute log filter view-lines 50',
        'execute log filter max-checklines 1000',
        'execute log filter dump',
      ],
      clock: ['execute time', 'execute date'],
      'dhcp-leases': ['execute dhcp lease-list', 'execute dhcp lease-list port2'],
    };

    for (const [id, commands] of Object.entries(samples)) {
      for (const command of commands) {
        it(`${id}: allows ${command}`, () => {
          expectAllow(command);
          const body = command.split(' | ')[0];
          const matching = ALLOW_RULES.filter((r) => r.pattern.test(body)).map((r) => r.id);
          assert.ok(matching.includes(id), `rule ${id} should match; matched ${matching.join(',')}`);
        });
      }
    }

    it('has a positive sample for every rule', () => {
      assert.deepStrictEqual(Object.keys(samples).sort(), ALLOW_RULES.map((r) => r.id).sort());
    });

    it('anchors every rule at both ends', () => {
      for (const r of ALLOW_RULES) {
        assert.ok(r.pattern.source.startsWith('^') && r.pattern.source.endsWith('$'), r.id);
        assert.ok(!r.pattern.flags.includes('i') && !r.pattern.flags.includes('m'), r.id);
        assert.ok(r.note.length > 0, r.id);
      }
    });

    it('sets longer timeouts where commands run long', () => {
      assert.strictEqual(expectAllow('execute traceroute 8.8.8.8').timeoutMs, 90000);
      assert.strictEqual(expectAllow('execute tracert6 2001:db8::1').timeoutMs, 90000);
      assert.strictEqual(expectAllow("diagnose sniffer packet any 'icmp' 4 10").timeoutMs, 60000);
      assert.strictEqual(expectAllow('diagnose sys top 2 30 1').timeoutMs, 17000);
      assert.strictEqual(expectAllow('diagnose sys top 5 20 3').timeoutMs, 30000);
      assert.strictEqual(expectAllow('diagnose sys top 99 20 5').timeoutMs, 60000);
      assert.strictEqual(expectAllow('get system status').timeoutMs, undefined);
      assert.ok(!('timeoutMs' in expectAllow('execute ping 8.8.8.8')));
    });
  });

  describe('normalisation', () => {
    it('trims and collapses spaces and returns the normalised line', () => {
      expectAllow('   get   system    status  ', 'get system status');
      expectAllow('get system status   |   grep   -i   version', 'get system status | grep -i version');
      expectAllow("diagnose sniffer packet any  'host 1.1.1.1   and port 443'  4  10", "diagnose sniffer packet any 'host 1.1.1.1 and port 443' 4 10");
      expectApproval('  diagnose   wad  stats list ', 'diagnose wad stats list');
    });

    it('rejects empty input and non-strings', () => {
      expectDeny('');
      expectDeny('    ');
      expectDeny(undefined as unknown as string);
      expectDeny(42 as unknown as string);
    });

    it('enforces the length limit on the normalised line', () => {
      const prefix = 'get system status ';
      expectAllow(`show ${'a'.repeat(MAX_COMMAND_LENGTH - 5)}`);
      expectDeny(`show ${'a'.repeat(MAX_COMMAND_LENGTH - 4)}`, /longer than 512/);
      expectDeny(prefix + 'x'.repeat(2000), /longer than/);
      // Padding that normalises away does not count.
      expectAllow(`get system status${' '.repeat(1000)}`, 'get system status');
    });
  });

  describe('character rules', () => {
    const controls: Array<[string, string]> = [
      ['newline', 'get system status\nexecute reboot'],
      ['trailing newline', 'get system status\n'],
      ['carriage return', 'get system status\rexecute reboot'],
      ['CRLF', 'get system status\r\n'],
      ['tab (completion)', 'get sys\t'],
      ['leading tab', '\tget system status'],
      ['ESC', 'get system status\x1b[A'],
      ['Ctrl-C', 'get system status\x03'],
      ['Ctrl-Z', 'get system status\x1a'],
      ['Ctrl-V', 'get system \x16status'],
      ['NUL', 'get system status\x00'],
      ['DEL', 'get system status\x7f'],
      ['backspace', 'get system statusx\x08'],
      ['non-ASCII letter', 'get system stätus'],
      ['non-breaking space', 'get system status'],
      ['unicode line separator', 'get system status execute reboot'],
      ['fullwidth pipe', 'get system status ｜ grep x'],
    ];
    for (const [name, command] of controls) {
      it(`denies ${name}`, () => expectDeny(command, /control or non-ASCII/));
    }

    const forbidden: Array<[string, string]> = [
      ['?', 'get system ?'],
      ['?', 'get system clear?'],
      ['?', 'diagnose sys ?'],
      ['\\', 'get system status\\'],
      ['\\', 'show firewall address a\\ b'],
      [';', 'get system status; execute reboot'],
      [';', 'get system status;'],
      ['`', 'get system `execute reboot`'],
      ['$', 'get system $HOME'],
      ['>', 'get system status > /tmp/x'],
      ['<', 'get system status < x'],
      ['&', 'get system status & execute reboot'],
      ['&', 'get system status && get system performance status'],
      ['"', 'show firewall address "my host"'],
      ['"', 'get system status | grep "Version"'],
    ];
    for (const [char, command] of forbidden) {
      it(`denies ${JSON.stringify(char)} in ${command}`, () => {
        expectDeny(command);
        // Not overridable by an admin prefix either.
        expectDeny(command, undefined, ['get system', 'show firewall', 'diagnose sys']);
      });
    }

    it('has a reason for every forbidden character', () => {
      assert.deepStrictEqual(FORBIDDEN_CHARS.map((f) => f.char).sort(), ['?', '\\', ';', '`', '$', '>', '<', '&', '"'].sort());
      for (const f of FORBIDDEN_CHARS) expectDeny(`get system ${f.char} status`);
    });

    it('denies single quotes outside the sniffer filter', () => {
      expectDeny("show firewall address 'my host'", /Single quotes/);
      expectDeny("get system status | grep 'Version'");
      expectDeny("get 'system' status", /Single quotes/);
      expectDeny("diagnose sys session list 'x'", /Single quotes/);
      expectDeny("execute ping '8.8.8.8'");
      expectDeny("get system status '", /Single quotes/);
    });
  });

  describe('pipes', () => {
    const ok = [
      'get system status | grep Version',
      'get system status | grep -i version',
      'get system status | grep -n -i -v version',
      'show | grep -A 3 edit',
      'show | grep -B 10 -C 999 -A 0 srcaddr',
      'diagnose sys session list | grep 10.0.0.1:443',
      'get router info routing-table all | grep 0.0.0.0/0',
      'show system interface | grep a_b.c:d/e@f=g-h',
      `show | grep ${'x'.repeat(64)}`,
    ];
    for (const command of ok) it(`allows ${command}`, () => expectAllow(command));

    const bad = [
      'get system status | grep',
      'get system status | grep -i',
      'get system status | grep -x version',
      'show firewall policy | grep -f port1',
      'get system status | grep -i -f version',
      'get system status | grep -E version',
      'get system status | grep -iv version',
      'get system status | grep -A version',
      'get system status | grep -A 1000 version',
      'get system status | grep -A 3',
      'get system status | grep two words',
      'get system status | grep a*',
      'get system status | grep a.*b',
      'get system status | grep ^Version',
      'get system status | grep [a]',
      `show | grep ${'x'.repeat(65)}`,
      'get system status | grep a | grep b',
      'get system status | grep a |',
      'get system status || grep a',
      'get system status | more',
      'get system status | execute reboot',
      'get system status | tee x',
      'get system status |grep Version',
      'get system status| grep Version',
      'get system status | Grep Version',
      '| grep Version',
      'get system status |',
      'get | grep a b',
    ];
    for (const command of bad) it(`denies ${command}`, () => expectDeny(command, /only pipe allowed/));

    // Findings 4/16/17: a device-side grep sees unredacted text, so the pipe is validated here but never typed.
    it('separates the grep suffix from the line typed on the device', () => {
      const v = expectAllow('sudo root  show full-configuration vpn certificate local | grep -v BEGIN', 'sudo root show full-configuration vpn certificate local | grep -v BEGIN');
      assert.strictEqual(v.deviceCommand, 'sudo root show full-configuration vpn certificate local');
      assert.deepStrictEqual(v.grep, { pattern: 'BEGIN', ignoreCase: false, invert: true, lineNumbers: false, before: 0, after: 0 });

      assert.strictEqual(expectAllow('get system status').grep, undefined);
      assert.strictEqual(expectAllow('get system status').deviceCommand, 'get system status');

      const approval = evaluateCommand('diagnose wad stats list | grep -i worker');
      assert.ok(approval.kind === 'needs-approval');
      assert.strictEqual(approval.deviceCommand, 'diagnose wad stats list');
      assert.strictEqual(approval.grep?.pattern, 'worker');

      const extra = evaluateCommand('diagnose wad stats list | grep -n worker', { extraAllowed: ['diagnose wad'] });
      assert.ok(extra.kind === 'allow');
      assert.strictEqual(extra.deviceCommand, 'diagnose wad stats list');
      assert.strictEqual(extra.grep?.lineNumbers, true);
    });

    it('parses the grep flags', () => {
      const grep = (line: string) => expectAllow(line).grep;
      assert.deepStrictEqual(grep('show | grep -i -n -v Edit'), { pattern: 'Edit', ignoreCase: true, invert: true, lineNumbers: true, before: 0, after: 0 });
      assert.deepStrictEqual(grep('show | grep -A 3 edit'), { pattern: 'edit', ignoreCase: false, invert: false, lineNumbers: false, before: 0, after: 3 });
      assert.deepStrictEqual(grep('show | grep -B 2 edit'), { pattern: 'edit', ignoreCase: false, invert: false, lineNumbers: false, before: 2, after: 0 });
      assert.deepStrictEqual(grep('show | grep -C 5 edit'), { pattern: 'edit', ignoreCase: false, invert: false, lineNumbers: false, before: 5, after: 5 });
      // A later flag overrides an earlier one.
      assert.deepStrictEqual(grep('show | grep -B 10 -C 999 -A 0 srcaddr'), { pattern: 'srcaddr', ignoreCase: false, invert: false, lineNumbers: false, before: 999, after: 0 });
      // The pattern is literal text: a dot stays a dot for whoever applies the filter.
      assert.strictEqual(grep('show | grep ENC.abc')?.pattern, 'ENC.abc');
    });

    it('says in the refusal that the filter is literal and applied by the extension', () => {
      expectDeny('get system status | grep a.*b', /matched\s+literally .*by the extension, after secrets were redacted/);
      expectDeny('show | grep -f port1', /flags from -i -n -v and -A\/-B\/-C/);
    });

    it('does not let grep ride on commands that do not accept it', () => {
      expectDeny('execute ping 8.8.8.8 | grep ttl', /grep/);
      expectDeny('diagnose sys top 2 30 1 | grep ips', /grep/);
      expectDeny("diagnose sniffer packet any 'icmp' 4 10 | grep 10.0.0.1", /grep/);
      expectDeny('execute date | grep 20', /grep/);
      expectDeny('execute ping example.com | grep ttl', /grep/);
    });

    it('never treats the grep pattern as a command token', () => {
      expectAllow('show firewall policy | grep clear');
      expectAllow('get system status | grep -i reset');
    });

    it('still applies deny rules to a piped command', () => {
      expectDeny('execute reboot | grep x');
      expectDeny('diagnose sys session clear | grep x');
      expectDeny('config system global | grep x');
    });
  });

  describe('sudo prefix', () => {
    it('accepts one sudo global / sudo <vdom> and keeps it in the output', () => {
      expectAllow('sudo global get system status');
      expectAllow('sudo root show firewall policy');
      expectAllow('sudo  my-vdom_1   diagnose   sys session stat | grep -i tcp', 'sudo my-vdom_1 diagnose sys session stat | grep -i tcp');
      expectAllow('sudo global execute ping 8.8.8.8');
      assert.strictEqual(expectAllow('sudo global execute traceroute 8.8.8.8').timeoutMs, 90000);
      expectApproval('sudo root diagnose wad stats list');
    });

    const bad = [
      'sudo root config system global',
      'sudo global config vdom',
      'sudo sudo get system status',
      'sudo global sudo root get system status',
      'sudo sudo global get system status',
      'sudo',
      'sudo global',
      'sudo get',
      'sudo root execute reboot',
      'sudo global diagnose debug enable',
      'sudo root diag sys kill 9 1',
      'sudo root.x get system status',
      `sudo ${'v'.repeat(32)} get system status`,
      'Sudo global get system status',
      'sudo global edit 1',
    ];
    for (const command of bad) it(`denies ${command}`, () => expectDeny(command));

    it('explains the double sudo', () => {
      expectDeny('sudo global sudo root get system status', /Only one "sudo/);
    });
  });

  describe('verbs and abbreviations', () => {
    const bad = [
      // Abbreviations FortiOS would expand.
      'exe reboot', 'exec reboot', 'exe reb', 'execut ping 8.8.8.8',
      'diag sys kill 11 123', 'diag sys session list', 'dia sys top 1 1 1', 'diagnos sys ha status',
      'conf sys global', 'conf', 'c sys global',
      'g sys status', 'ge system status', 'sh firewall policy', 'sho', 's', 'd', 'e',
      // Config-mode and shell words.
      'config system global', 'config', 'edit 1', 'set hostname pwned', 'unset hostname', 'delete 1', 'purge',
      'rename a to b', 'clone a to b', 'move 1 before 2', 'append member x', 'select member x', 'unselect member x',
      'clear member', 'end', 'next', 'abort', 'exit', 'quit', 'alias reboot', 'fnsysctl ls', 'fnsysctl cat /etc/passwd',
      // Case: FortiOS words are lower-case; anything else matches no rule.
      'GET system status', 'Get system status', 'SHOW', 'Show firewall policy', 'DIAGNOSE sys session list',
      'Execute ping 8.8.8.8', 'EXECUTE REBOOT', 'CONFIG system global',
      // Other oddities.
      '#get system status', '-get', 'get. system', 'getsystem status', 'show-full', '0',
    ];
    for (const command of bad) {
      it(`denies ${command}`, () => {
        expectDeny(command, /must start with exactly one of/);
        expectDeny(command, undefined, ['config system', 'exe reboot', 'diag sys', command]);
      });
    }

    it('points configuration attempts at staging', () => {
      expectDeny('config system global', /fortigate_stage_changes/);
      expectDeny('conf sys global', /fortigate_stage_changes/);
      expectDeny('set hostname x', /fortigate_stage_changes/);
      expectDeny('exe reboot', /full lower-case command words/);
    });

    it('lists exactly the four read verbs', () => {
      assert.deepStrictEqual([...ALLOWED_VERBS].sort(), ['diagnose', 'execute', 'get', 'show']);
    });

    it('does not allow upper-case words inside allowlisted diagnose/execute commands', () => {
      expectDeny('execute PING 8.8.8.8');
      expectApproval('diagnose SYS session list');
      expectDeny('diagnose sys session CLEAR');
      expectDeny('execute Reboot');
    });
  });

  describe('deny tokens', () => {
    it('contains the mandated words', () => {
      const required = [
        'up', 'down', 'add', 'remove', 'set', 'unset', 'start', 'stop', 'block', 'unblock', 'recalculate',
        'set-as-master', 'set-as-primary', 'renew', 'release', 'logout', 'disconnect',
        'clear', 'flush', 'reset', 'delete', 'delete-all', 'purge', 'kill', 'restart', 'restore', 'backup', 'reboot',
        'shutdown', 'factoryreset', 'factoryreset2', 'format', 'formatlogdisk', 'erase-disk', 'update-now', 'failover',
        'set-next-reboot', 'batch', 'enable', 'disable',
      ];
      for (const w of required) assert.ok(DENY_TOKENS.includes(w), w);
    });

    for (const token of DENY_TOKENS) {
      it(`denies "${token}" under every verb, also with an admin prefix`, () => {
        for (const verb of ALLOWED_VERBS) {
          expectDeny(`${verb} system ${token}`);
          expectDeny(`${verb} system ${token} now`, undefined, [`${verb} system`, `${verb} system ${token}`]);
          expectDeny(`sudo global ${verb} ${token}`);
        }
        expectDeny(`diagnose system ${token.toUpperCase()}`);
      });
    }

    const bad = [
      'get system clear',
      'show firewall policy delete',
      'execute reboot',
      'execute shutdown',
      'execute factoryreset',
      'execute factoryreset2',
      'execute backup config tftp fgt.conf 10.0.0.1',
      'execute restore config tftp fgt.conf 10.0.0.1',
      'execute restore image tftp image.out 10.0.0.1',
      'execute formatlogdisk',
      'execute erase-disk SYSTEM',
      'execute update-now',
      'execute ha failover set 1',
      'execute set-next-reboot secondary',
      'execute batch start',
      'execute log delete-all',
      'execute log filter reset',
      'execute router clear bgp all',
      'execute router restart',
      'execute disk format 16',
      'execute dhcp lease-clear all',
      'diagnose sys session clear',
      'diagnose sys session6 clear',
      'diagnose sys session filter clear',
      'diagnose ip arp flush port1',
      'diagnose ip arp delete port1 10.0.0.1',
      'diagnose firewall iprope clear 100004',
      'diagnose firewall iprope flush',
      'diagnose sys killall httpsd',
      'diagnose sys ha failover set 1',
      'diagnose user device clear',
      'diagnose vpn tunnel flush',
      'diagnose vpn tunnel reset',
      'diagnose vpn ike gateway clear',
      'diagnose vpn ike restart',
      'diagnose wad restart',
      'diagnose ips anomaly clear',
      'diagnose hardware deviceinfo nic reset',
      'diagnose netlink interface clear port1',
      'diagnose autoupdate versions clear',
      'diagnose npu np6 fastpath disable 0',
      // Finding 3: common state-changing subcommands that contain none of the original words.
      'diagnose vpn tunnel down to-hq',
      'diagnose vpn tunnel up to-hq',
      'diagnose sys ha set-as-master enable',
      'diagnose sys ha set-as-primary',
      'diagnose firewall auth logout',
      'diagnose user quarantine add src4 10.0.0.1',
      'diagnose user quarantine remove src4 10.0.0.1',
      'diagnose user banned-ip unblock 10.0.0.1',
      'diagnose ips anomaly block 10.0.0.1',
      'diagnose sys ha checksum recalculate',
      'diagnose sys sdwan service set 1',
      'diagnose ip address unset port1',
      'diagnose traffictest client-intf start',
      'diagnose sys process stop 12',
      'diagnose dhcp client renew port1',
      'diagnose dhcp client release port1',
      'diagnose wireless-controller wlac sta disconnect 00:11:22:33:44:55',
      'get vpn ipsec tunnel down',
      'show system interface up',
    ];
    for (const command of bad) it(`denies ${command}`, () => expectDeny(command));

    it('tolerates only the ping-options reset exception', () => {
      expectAllow('execute ping-options reset');
      expectAllow('execute ping6-options reset');
      expectDeny('execute ping-options reset now');
      expectDeny('execute ping-options reset reset');
      expectDeny('execute ping-options  reset | grep x');
      expectDeny('execute log filter reset');
      expectDeny('execute ping reset');
    });

    it('does not mistake longer words for deny tokens', () => {
      expectAllow('get system reset-status');
      expectAllow('show system clearpass');
      expectAllow('get system enabled');
    });

    it('keeps the allowlisted words that resemble the added deny words working', () => {
      // 'stat', 'status', 'list', 'start-line', 'setting' are complete words of their own, not deny words.
      expectAllow('diagnose sys session stat');
      expectAllow('diagnose sys session list');
      expectAllow('diagnose sys ha status');
      expectAllow('get system status');
      expectAllow('get system ha status');
      expectAllow('get log disk setting');
      expectAllow('get system startup-error-log');
      expectAllow('execute log filter start-line 1');
      expectAllow('execute log display');
      expectAllow('show system settings');
      expectAllow('show system interface | grep -i up');
      // Outside the allowlist the same words are not mistaken for abbreviations either.
      expectApproval('diagnose vpn tunnel stat');
      expectApproval('diagnose wad stats list');
      expectApproval('diagnose sys sdwan health-check status');
      expectApproval('diagnose firewall statistic show');
      // 'log' is a prefix of 'logout' but a command family of its own directly after the verb, and only there.
      assert.deepStrictEqual([...ABBREVIATION_EXEMPT_FAMILIES], ['log']);
      expectApproval('diagnose log device');
      expectDeny('diagnose firewall auth log', /abbreviation/);
      expectDeny('diagnose firewall auth logo', /abbreviation/);
      // Abbreviations of the added words are refused like the old ones.
      expectDeny('diagnose vpn tunnel dow to-hq', /abbreviation/);
      expectDeny('diagnose vpn tunnel sta', /abbreviation/);
      expectDeny('diagnose sys ha set-as-m', /abbreviation/);
      expectDeny('diagnose user quarantine ad src4 10.0.0.1', /abbreviation/);
      expectDeny('diagnose dhcp client rel port1', /abbreviation/);
    });

    // Finding 2: the check used to run for `diagnose` only, so an admin prefix starting with another verb opened
    // the mutating subcommands beneath it to anyone who truncated the deny word.
    it('refuses abbreviated deny words under every verb, also beneath an admin prefix', () => {
      expectDeny('execute router clea bgp all', /abbreviation/, ['execute router']);
      expectDeny('execute router cle bgp all', /abbreviation/, ['execute router']);
      expectDeny('execute router rest', /abbreviation/, ['execute router']);
      expectDeny('execute ha failov 1', /abbreviation/, ['execute ha']);
      expectDeny('execute ha fail 1', /abbreviation/, ['execute ha']);
      expectDeny('execute log del', /abbreviation/, ['execute log']);
      expectDeny('execute vpn sslvpn del-all', undefined, ['execute vpn']);
      expectDeny('get foo cle', /abbreviation/, ['get foo']);
      expectDeny('get system foo cle x y z a b c d e f g h', /abbreviation/, ['get system foo']);
      expectDeny('show firewall (x) dele', /abbreviation/, ['show firewall']);
      expectDeny('sudo root execute router clea bgp all', /abbreviation/, ['execute router']);
      // The full words under the same prefixes still run: the prefix itself is not what is refused.
      expectAllow('execute router show bgp', 'execute router show bgp', ['execute router']);
      expectAllow('execute ha manage 1 admin', 'execute ha manage 1 admin', ['execute ha']);
      // Without a prefix they are refused as well (execute is closed), and never offered for approval.
      expectDeny('execute router clea bgp all');
      expectDeny('get foo cle');
    });

    it('refuses abbreviated deny words in diagnose commands outside the allowlist', () => {
      expectDeny('diagnose sys session cle', /abbreviation/);
      expectDeny('diagnose sys session c', /abbreviation/);
      expectDeny('diagnose ip arp fl port1', /abbreviation/);
      expectDeny('diagnose vpn tunnel res', /abbreviation/);
      expectDeny('diagnose sys killa httpsd', /abbreviation/);
      expectDeny('diagnose wad rest', /abbreviation/);
      expectDeny('diagnose npu np6 fastpath dis 0', /abbreviation/);
      expectDeny('diagnose wireless-controller wlac -c vap cl', /abbreviation/, ['diagnose wireless-controller wlac -c vap']);
      // Names inside anchored allowlist rules are literal arguments, not abbreviations.
      expectAllow('diagnose vpn tunnel list name b');
      expectAllow('diagnose netlink interface list re');
      expectAllow('diagnose hardware deviceinfo nic f');
    });
  });

  describe('deny prefixes', () => {
    const bad = [
      'diagnose debug enable',
      'diagnose debug disable',
      'diagnose debug reset',
      'diagnose debug application ike -1',
      'diagnose debug application sslvpn 255',
      'diagnose debug flow trace start 10',
      'diagnose debug flow filter addr 10.0.0.1',
      'diagnose debug console timestamp en',
      'diagnose debug info',
      'diagnose debug report',
      'diagnose debug',
      'diagnose debug crashlog',
      'diagnose debug crashlog read x',
      'diagnose debug crashlog clear',
      'diagnose debug crashlog history',
      'diagnose debug config-error-log',
      'diagnose debug config-error-log clear',
      'diagnose debug config-error-log read',
      'diagnose debug config-error-log read | grep -i psk',
      'diagnose debug config-err read',
      'diagnose deb config-error-log read',
      'sudo global diagnose debug config-error-log read',
      'get test wad 99',
      'get test ipsmonitor 99',
      'get tes wad 99',
      'get te wad 99',
      'get t wad 99',
      'get test',
      'sudo global get test wad 99',
      'sudo root get tes sslvpnd 99',
      'diagnose deb application ike -1',
      'diagnose de app ike -1',
      'diagnose d a ike -1',
      'diagnose deb crashlog read',
      'diagnose test application ipsmonitor 99',
      'diagnose test application ipsmonitor 1',
      'diagnose test authserver ldap srv user pass',
      'diagnose test',
      'diagnose tes application dnsproxy 1',
      'diagnose t application wad 99',
      'diagnose sys kill 11 123',
      'diagnose sys kill',
      'diagnose sys kil 9 1',
      'diagnose sy k 9 1',
      'diagnose sys csum',
      'diagnose sys csum /bin/init',
      'diagnose sys cs x',
      'diagnose sys ha reset-uptime',
      'diagnose sys ha reset-up',
      'diagnose sys h r',
      'get system performance top',
      'get system performance top 5 20',
      'get sys perf top',
      'get system performance t',
      'execute time 12:00:00',
      'execute date 2020-01-01',
      'execute time x y',
    ];
    for (const command of bad) {
      it(`denies ${command}`, () => {
        expectDeny(command);
        // Neither an admin prefix nor any other option turns a hard deny into anything else.
        expectDeny(command, undefined, [
          'diagnose debug', 'diagnose deb', 'diagnose test', 'diagnose sys', 'diagnose sys kill', 'diagnose sys csum', 'diagnose sys ha',
          'get system performance', 'get system performance top', 'get sys perf', 'execute time', 'execute date', command,
          'get test', 'get tes', 'get test wad', 'diagnose debug config-error-log', 'diagnose debug config-error-log read',
        ]);
      });
    }

    it('gives pointed reasons', () => {
      expectDeny('diagnose debug application ike -1', /diagnose debug/);
      expectDeny('diagnose test application ipsmonitor 99', /diagnose test/);
      expectDeny('diagnose sys kil 11 123', /terminates processes/);
      expectDeny('execute date 2020-01-01', /sets the system date/);
      expectDeny('execute time 12:00:00', /sets the system clock/);
      expectDeny('get system performance top', /diagnose sys top/);
      // Finding 1: the same daemon test interface as "diagnose test".
      expectDeny('get test wad 99', /daemon test interface.*restart daemons/);
      expectDeny('get tes wad 99', /daemon test interface/);
      // Finding 18: its output quotes rejected config lines in a form redaction cannot parse.
      expectDeny('diagnose debug config-error-log read', /secret redaction cannot parse/);
      expectDeny('diagnose debug config-error-log read', /passwords and keys/);
    });

    it('keeps the crash log and the bare clock commands', () => {
      expectAllow('diagnose debug crashlog read');
      expectAllow('diagnose debug crashlog read | grep -i signal');
      expectAllow('execute date');
      expectAllow('execute time');
      expectAllow('get system performance status');
    });

    it('has a reason for every prefix and exact verbs', () => {
      for (const p of DENY_PREFIXES) {
        assert.ok(ALLOWED_VERBS.includes(p.words[0]), p.words.join(' '));
        assert.ok(p.words.length >= 2);
        assert.ok(p.reason.length > 30);
      }
    });
  });

  describe('bounded commands', () => {
    it('requires all three numbers for diagnose sys top', () => {
      expectDeny('diagnose sys top', /iterations/);
      expectDeny('diagnose sys top 2', /iterations/);
      expectDeny('diagnose sys top 2 30', /iterations/);
      expectDeny('diagnose sys top 2 30 0');
      expectDeny('diagnose sys top 2 30 6');
      expectDeny('diagnose sys top 0 30 1');
      expectDeny('diagnose sys top 100 30 1');
      expectDeny('diagnose sys top 2 100 1');
      expectDeny('diagnose sys top 2 30 1 1');
      expectDeny('diagnose sys top 02 30 1');
      expectDeny('diagnose sys top -1 30 1');
      expectDeny('diagnose sys to 2 30 1');
      expectDeny('diagnose sys t');
      expectDeny('diagnose sys top 2 30', undefined, ['diagnose sys top', 'diagnose sys']);
      // A different word, not an abbreviation of "top": left to the administrator.
      expectApproval('diagnose sys top-summary');
    });

    it('bounds the sniffer', () => {
      expectDeny("diagnose sniffer packet any 'icmp' 4", /count is mandatory/);
      expectDeny("diagnose sniffer packet any 'icmp'", /verbosity and a packet count/);
      expectDeny("diagnose sniffer packet any 'icmp' 4 0", /between 1 and 100/);
      expectDeny("diagnose sniffer packet any 'icmp' 4 101", /between 1 and 100/);
      expectDeny("diagnose sniffer packet any 'icmp' 4 1000", /between 1 and 100/);
      expectDeny("diagnose sniffer packet any 'icmp' 4 010");
      expectDeny("diagnose sniffer packet any 'icmp' 4 -1");
      for (const level of ['2', '3', '5', '6', '0', '7', '44']) {
        expectDeny(`diagnose sniffer packet any 'icmp' ${level} 10`, /payload/);
      }
      expectDeny("diagnose sniffer packet any 'icmp' 4 10 x");
      expectDeny("diagnose sniffer packet any 'icmp' 4 10 a l");
      expectDeny("diagnose sniffer packet any 'icmp' 4 10 a 5");
      expectDeny('diagnose sniffer packet any none 4 10', /single quotes/);
      expectDeny('diagnose sniffer packet any icmp 6', /single quotes/);
      expectDeny('diagnose sniffer packet any');
      expectDeny('diagnose sniffer packet');
      expectDeny('diagnose sniffer');
      expectDeny("diagnose sniffer packet 'icmp' 4 10");
      expectDeny("diagnose sniffer packet any any 'icmp' 4 10");
      expectDeny("diagnose sniffer packet any'icmp' 4 10");
      expectDeny("diagnose sniffer packet any 'icmp'4 10");
    });

    it('refuses abbreviated sniffer commands instead of asking for approval', () => {
      expectDeny('diagnose sniff packet any none 6');
      expectDeny('diagnose sni packet any icmp 6 0');
      expectDeny("diagnose sniff packet any 'icmp' 4 10");
      expectDeny("diagnose sniffer pack any 'icmp' 4 10");
      expectDeny('diagnose sniffer packet any none 6', undefined, ['diagnose sniffer packet', 'diagnose sniffer']);
    });

    it('validates the sniffer filter by its own character class only', () => {
      // Words that are deny tokens or operators elsewhere are fine inside the filter.
      expectAllow("diagnose sniffer packet any 'host 1.1.1.1 and port 443' 4 10");
      expectAllow("diagnose sniffer packet any 'not port 22 and (host 10.0.0.1 or host 10.0.0.2)' 4 10");
      expectAllow("diagnose sniffer packet any 'tcp[13] = 18 and port 443' 1 3");
      expectAllow("diagnose sniffer packet any 'host reset or host clear' 4 1");
      expectAllow("diagnose sniffer packet any 'ether host 00:11:22:33:44:55' 4 2 l");
      // Injection attempts.
      expectDeny("diagnose sniffer packet any 'icmp' 4 10 'x'");
      expectDeny("diagnose sniffer packet any 'icmp'' 4 10");
      expectDeny("diagnose sniffer packet any 'host 1.1.1.1' and port 443' 4 10");
      expectDeny("diagnose sniffer packet any 'icmp 4 10");
      expectDeny("diagnose sniffer packet any icmp' 4 10");
      expectDeny("diagnose sniffer packet any 'a | grep b' 4 10");
      expectDeny("diagnose sniffer packet any 'tcp[13] & 2 != 0' 4 10");
      expectDeny("diagnose sniffer packet any 'len > 100' 4 10");
      expectDeny("diagnose sniffer packet any 'len < 100' 4 10");
      expectDeny("diagnose sniffer packet any 'host a;b' 4 10");
      expectDeny('diagnose sniffer packet any "icmp" 4 10');
      expectDeny("diagnose sniffer packet any 'host a,b' 4 10", /filter may only contain/);
      expectDeny("diagnose sniffer packet any 'host a_b' 4 10", /filter may only contain/);
      expectDeny(`diagnose sniffer packet any '${'a'.repeat(201)}' 4 10`, /filter may only contain/);
      expectAllow(`diagnose sniffer packet any '${'a'.repeat(200)}' 4 10`);
      // Deny tokens outside the quotes still count.
      expectDeny("diagnose sniffer packet reset 'icmp' 4 10");
      expectDeny("diagnose sniffer packet any 'icmp' 4 10 clear");
    });
  });

  describe('execute is closed', () => {
    const bad = [
      'execute',
      'execute ssh admin@10.0.0.1',
      'execute telnet 10.0.0.1',
      'execute ping',
      'execute ping 8.8.8.8 extra',
      'execute ping host_name',
      'execute ping example.com extra',
      'execute ping exam$ple.com',
      'execute ping6 fe80::1%port1',
      'execute ping 8.8.8.8/24',
      `execute ping ${'a'.repeat(254)}`,
      'execute traceroute',
      'execute traceroute-options source 10.0.0.1',
      'execute ping-options',
      'execute ping-options repeat-count 0',
      'execute ping-options repeat-count 21',
      'execute ping-options repeat-count 100',
      'execute ping-options timeout 100',
      'execute ping-options data-size 65500',
      'execute ping-options df-bit maybe',
      'execute ping-options interface port1',
      'execute ping-options pattern ff',
      'execute log filter',
      'execute log filter free-style x',
      'execute log filter field a b c d e',
      'execute log roll',
      'execute log upload',
      'execute dhcp lease-list a b',
      'execute dhcp',
      'execute upgrade',
      'execute cfg save',
      'execute cfg reload',
      'execute vpn certificate local generate rsa x',
      'execute fctems verify x',
      'execute usb-device eject',
      'execute tac report',
      'execute central-mgmt register-device x y',
      'execute interface dhcpclient-renew port1',
      'execute ha manage 1 admin',
      'execute ha synchronize start',
      'execute wireless-controller reset-wtp all',
      'execute router clear-bgp all',
      'execute auto-script start x',
      'execute revision list config',
    ];
    for (const command of bad) {
      it(`denies ${command}`, () => {
        const v = evaluateCommand(command);
        assert.strictEqual(v.kind, 'deny', JSON.stringify(v));
      });
    }

    // Finding 5: a name makes the firewall resolve it, which is a way out for data even from an isolated agent host.
    describe('ping and traceroute targets', () => {
      const hostnames = [
        'execute ping example.com',
        'execute ping c2VjcmV0.attacker.example',
        'execute ping localhost',
        'execute ping6 example.com',
        'execute traceroute example.com',
        'execute tracert6 host.example',
        // Not an address of the family the command resolves, so it would be looked up as a name.
        'execute ping 2001:db8::1',
        'execute ping 256.1.1.1',
        'execute ping 1.2.3',
        'execute ping 1.2.3.4.5',
        'execute ping 01.2.3.4',
        'execute ping dead:beef',
        'execute ping6 8.8.8.8',
        'execute ping6 2001:db8:::1',
        'execute ping6 1:2:3:4:5:6:7:8:9',
        'execute ping6 12345::1',
        'execute ping6 dead:beef',
        'execute traceroute ::1',
        'execute tracert6 8.8.8.8',
        'sudo global execute ping example.com',
      ];
      for (const command of hostnames) {
        it(`asks before running ${command}`, () => {
          const v = evaluateCommand(command);
          assert.strictEqual(v.kind, 'needs-approval', JSON.stringify(v));
          if (v.kind !== 'needs-approval') return;
          assert.strictEqual(v.command, command);
          assert.strictEqual(v.deviceCommand, command);
          assert.match(v.reason, /DNS/);
          assert.match(v.reason, /Use the IPv[46] address instead/);
          assert.strictEqual(v.timeoutMs, /tracer/.test(command) ? 90000 : undefined);
        });
      }

      it('names the address family the command needs', () => {
        const v4 = evaluateCommand('execute ping example.com');
        const v6 = evaluateCommand('execute tracert6 example.com');
        assert.ok(v4.kind === 'needs-approval' && /not an IPv4 address/.test(v4.reason));
        assert.ok(v6.kind === 'needs-approval' && /not an IPv6 address/.test(v6.reason));
      });

      it('runs IP literals without asking, and a hostname only when the administrator opened the prefix', () => {
        expectAllow('execute ping 192.0.2.1');
        expectAllow('execute ping6 2001:db8::1');
        expectAllow('execute ping example.com', 'execute ping example.com', ['execute ping']);
        assert.strictEqual(evaluateCommand('execute ping example.com', { extraAllowed: ['execute traceroute'] }).kind, 'needs-approval');
      });

      it('still refuses deny words and malformed targets outright', () => {
        expectDeny('execute ping reset');
        expectDeny('execute ping host_name');
        expectDeny('execute ping example.com 5');
        expectDeny(`execute ping ${'a'.repeat(254)}`);
      });
    });

    it('explains what execute offers', () => {
      expectDeny('execute ssh admin@10.0.0.1', /cannot be approved interactively/);
      expectDeny('execute telnet 10.0.0.1', /execute ping/);
    });
  });

  describe('extraAllowed', () => {
    const wlac = 'diagnose wireless-controller wlac -c vap';

    it('allows a configured prefix on whole tokens', () => {
      expectApproval(wlac);
      expectAllow(wlac, wlac, [wlac]);
      expectAllow(`${wlac} list`, `${wlac} list`, [wlac]);
      expectAllow(`  ${wlac}   | grep -i ssid`, `${wlac} | grep -i ssid`, [`  diagnose   wireless-controller wlac  -c vap `]);
      expectAllow(`sudo root ${wlac}`, `sudo root ${wlac}`, [wlac]);
      assert.ok(!('timeoutMs' in expectAllow(wlac, wlac, [wlac])));
    });

    it('does not match partial tokens or other commands', () => {
      const v1 = evaluateCommand('diagnose wireless-controller wlac -c vaps', { extraAllowed: [wlac] });
      assert.strictEqual(v1.kind, 'needs-approval');
      const v2 = evaluateCommand('diagnose wireless-controller wlac -c', { extraAllowed: [wlac] });
      assert.strictEqual(v2.kind, 'needs-approval');
      const v3 = evaluateCommand('diagnose wireless-controller WLAC -c vap', { extraAllowed: [wlac] });
      assert.strictEqual(v3.kind, 'needs-approval');
    });

    it('can open an execute command the admin chose', () => {
      expectDeny('execute ssh admin@10.0.0.1');
      expectAllow('execute ssh admin@10.0.0.1', 'execute ssh admin@10.0.0.1', ['execute ssh']);
      expectAllow('execute tac report', 'execute tac report', ['execute tac report']);
    });

    it('ignores prefixes that violate a hard-deny rule', () => {
      expectDeny('execute reboot', undefined, ['execute reboot']);
      expectDeny('execute reboot', undefined, ['execute']);
      expectDeny('config system global', undefined, ['config']);
      expectDeny('config system global', undefined, ['config system global']);
      expectDeny('diagnose debug enable', undefined, ['diagnose debug']);
      expectDeny('diagnose sys kill 11 1', undefined, ['diagnose sys kill']);
      expectDeny('execute backup config tftp a 10.0.0.1', undefined, ['execute backup']);
      expectDeny('execute date 2020-01-01', undefined, ['execute date']);
      expectDeny('diagnose sys session clear', undefined, ['diagnose sys session', 'diagnose sys session clear']);
      expectDeny('get system status; execute reboot', undefined, ['get system status; execute reboot', 'get system']);
    });

    it('ignores bare verbs, sudo, pipes, quotes and junk as prefixes', () => {
      expectDeny('execute ssh admin@10.0.0.1', undefined, ['execute']);
      expectApproval('diagnose wad stats list');
      for (const junk of ['diagnose', 'sudo root diagnose wad', 'diagnose wad | grep x', "diagnose wad 'x'", '', '   ', 'diag wad', 'diagnose wad\n']) {
        const v = evaluateCommand('diagnose wad stats list', { extraAllowed: [junk] });
        assert.strictEqual(v.kind, 'needs-approval', `prefix ${JSON.stringify(junk)} must be ignored`);
      }
      const v = evaluateCommand('diagnose wad stats list', { extraAllowed: [42 as unknown as string, 'diagnose wad'] });
      assert.strictEqual(v.kind, 'allow');
    });
  });

  describe('needs-approval', () => {
    const approvable = [
      'diagnose wad stats list',
      'diagnose sys session filter dport 443',
      'diagnose sys sdwan health-check',
      'diagnose ip rtcache list',
      'diagnose firewall fqdn list',
      'diagnose user device list',
      'diagnose hardware deviceinfo disk',
      'diagnose sys ha dump-by vcluster',
      'diagnose',
      'diagnose sys session list extra',
      'diagnose vpn tunnel list name',
      'diagnose firewall iprope lookup 1 2 3',
      'show x1 x2 x3 x4 x5 x6 x7 x8 x9 x10 x11 x12 x13',
      'get system x1 x2 x3 x4 x5 x6 x7 x8 x9 x10 x11 x12',
      'get system status,x',
      // Finding 1: `get` is not read-only by construction; only the enumerated families run unasked.
      'get',
      'get x1 x2',
      'get vdom-property',
      'get mgmt-data status',
      'get System status',
      'get systems',
      'get sys status',
      'get router-info',
      'get webfilterx status',
      'show firewall policy (1)',
      'diagnose wad stats list | grep -i worker',
    ];
    for (const command of approvable) it(`asks for ${command}`, () => expectApproval(command));

    // Finding 3: the dialog used to say "not a known mutating command", steering the administrator towards approving.
    it('words the reason neutrally and never vouches for the command', () => {
      for (const command of ['diagnose wad stats list', 'get vdom-property', 'diagnose sys session list extra']) {
        const v = evaluateCommand(command);
        assert.ok(v.kind === 'needs-approval');
        assert.match(v.reason, /not on the read-only allowlist; the extension cannot tell whether this command changes the device — review it carefully/);
        assert.doesNotMatch(v.reason, /not a known mutating|read-only command|safe|harmless/i);
      }
    });

    it('is never offered for execute (other than a ping or traceroute to a hostname) or non-read verbs', () => {
      for (const command of ['execute ssh x', 'execute foo', 'config system global', 'fnsysctl ls', 'exe ping 1.1.1.1']) {
        assert.strictEqual(evaluateCommand(command).kind, 'deny');
      }
    });
  });

  describe('describePolicy', () => {
    it('is compact and names the essentials', () => {
      const text = describePolicy();
      // The enumerated get families take about 400 characters of this.
      assert.ok(text.length <= 2200, `too long: ${text.length}`);
      for (const word of ['get', 'show', 'diagnose', 'execute', 'grep', 'sniffer', 'fortigate_stage_changes', 'sudo', ...GET_FAMILIES]) {
        assert.ok(text.includes(word), word);
      }
      assert.match(text, /\| grep is applied by the extension after redaction, as a literal substring match, flags -i -v -n -A -B -C/);
      assert.match(text, /hostname needs approval/);
      assert.doesNotMatch(text, /config-error-log/);
      assert.doesNotMatch(text, /-f\b/);
    });
  });

  describe('fuzz: no mutating shape gets through', () => {
    it('never allows a line containing a deny token or a forbidden character', () => {
      const verbs = ['get', 'show', 'diagnose', 'execute', 'sudo global get', 'sudo root diagnose'];
      const fillers = ['system', 'sys', 'session', 'ha', 'vpn', 'tunnel', 'list', 'name', 'x', '1', 'log', 'filter', 'ping-options', 'packet', 'any'];
      const poison = [...DENY_TOKENS, ...FORBIDDEN_CHARS.map((f) => f.char), '\n', '\t', '\x1b', '| more', '| grep a | grep b'];
      let seed = 12345;
      const rnd = (n: number): number => {
        seed = (seed * 1103515245 + 12345) & 0x7fffffff;
        return seed % n;
      };
      for (let i = 0; i < 4000; i++) {
        const parts = [verbs[rnd(verbs.length)]];
        const n = rnd(5);
        for (let j = 0; j < n; j++) parts.push(fillers[rnd(fillers.length)]);
        const bad = poison[rnd(poison.length)];
        parts.splice(1 + rnd(parts.length), 0, bad);
        const line = parts.join(' ');
        if (line === 'execute ping-options reset') continue;
        const v = evaluateCommand(line, { extraAllowed: ['diagnose sys', 'get system', 'execute log', 'show x'] });
        assert.strictEqual(v.kind, 'deny', `${JSON.stringify(line)} -> ${JSON.stringify(v)}`);
      }
    });
  });
});
