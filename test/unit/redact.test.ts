import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import { parse, serialize, findBlock } from '../../src/parser';
import {
  REDACTED,
  hasRedactionMarker,
  isContextSecret,
  isSecretKey,
  redactCliText,
  redactCommand,
  redactDocument,
  redactText,
  stripUrlUserinfo,
} from '../../src/util/redact';

const FIXTURES = path.resolve(__dirname, '..', 'fixtures');

/** Every value below that must never reach an agent contains the word LEAK. */
const SECRET_CONFIG = [
  'config system global',
  '    set hostname "fw-edge"',
  '    set admin-server-cert "Fortinet_Factory"',
  'end',
  'config system admin',
  '    edit "admin"',
  '        set accprofile "super_admin"',
  '        set password ENC LEAKadminhash==',
  '        config gui-dashboard',
  '            edit 1',
  '                set name "Status"',
  '                config widget',
  '                    edit 1',
  '                        set api-key "LEAK-nested-api-key"',
  '                        set type sysinfo',
  '                    next',
  '                end',
  '            next',
  '        end',
  '    next',
  'end',
  'config vpn ipsec phase1-interface',
  '    edit "to-branch"',
  '        set interface "wan1"',
  '        set psksecret LEAKplainpsk',
  '        set remote-gw 198.51.100.7',
  '        unset ppk-secret',
  '    next',
  'end',
  'config user radius',
  '    edit "rad1"',
  '        set server "10.0.0.5"',
  '        set secret "LEAK radius secret"',
  '        set odd-blob ENC LEAKoddblob',
  '    next',
  'end',
  'config vpn certificate local',
  '    edit "site"',
  '        set comments "site cert"',
  '        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----',
  'LEAKkeyline1AAAA',
  'LEAKkeyline2BBBB',
  '-----END ENCRYPTED PRIVATE KEY-----"',
  '        set unusual-name "-----BEGIN EC PRIVATE KEY-----',
  'LEAKeckey',
  '-----END EC PRIVATE KEY-----"',
  '        set certificate "-----BEGIN CERTIFICATE-----',
  'PUBLICcertline1',
  '-----END CERTIFICATE-----"',
  '    next',
  'end',
  '',
].join('\n');

describe('isSecretKey', () => {
  it('knows the FortiOS spellings of secret settings', () => {
    for (const key of [
      'password',
      'passwd',
      'psksecret',
      'auth-pwd',
      'private-key',
      'key',
      'api-key',
      'ppk-secret',
      'passphrase',
      'key-string',
      'keytab',
    ]) {
      assert.strictEqual(isSecretKey(key), true, key);
    }
  });

  it('leaves ordinary settings alone', () => {
    for (const key of ['hostname', 'keepalive', 'keylife', 'keyword', 'certificate', 'ssh-public-key1', 'monkey1']) {
      assert.strictEqual(isSecretKey(key), false, key);
    }
  });

  // One row per name. A secret name is redacted for agents and only checked
  // for presence after an apply; every other name keeps its value check.
  const NAMES: [string, boolean][] = [
    // `key` as a whole word at the end, with or without `-string`.
    ['key', true],
    ['md5-key', true],
    ['auth-key', true],
    ['enc-key', true],
    ['key-string', true],
    ['md5-key-string', true],
    // `key` glued to a known prefix (vpn ipsec manualkey and friends).
    ['authkey', true],
    ['enckey', true],
    ['apikey', true],
    ['sharedkey', true],
    ['hostkey', true],
    ['localkey', true],
    ['privkey', true],
    ['md5-keys', true],
    // Kerberos keytab: the material, not references to the object holding it.
    ['keytab', true],
    ['kerberos-keytab', false],
    ['krb-keytab', false],
    // Names without `key` in them.
    ['auth-string', true],
    ['community', true],
    ['snmp-community', true],
    ['trap-community', true],
    ['passcode', true],
    ['seed', true],
    ['token-seed', true],
    ['credential', true],
    ['credentials', true],
    ['client-credential', true],
    ['activation-code', true],
    ['pac-data', true],
    ['pin', true],
    ['pin-code', true],
    ['sim-pin', true],
    ['bind-pw', true],
    ['pw', true],
    ['pwm-mode', false],
    ['COMMUNITY', true],
    ['AuthKey', true],
    // Must stay readable and value-verified.
    ['keyword', false],
    ['keywords', false],
    ['keepalive', false],
    ['keylife', false],
    ['keylifeseconds', false],
    ['keylifekbs', false],
    ['key-type', false],
    ['key-size', false],
    ['keysize', false],
    ['key-outbound', false],
    ['key-inbound', false],
    ['key-string-type', false],
    ['monkey', false],
    ['hotkey', false],
    ['hostkey-algorithms', false],
    ['authkeys-file', false],
    ['send-community', false],
    ['set-community', false],
    ['match-community', false],
    ['community-list', false],
    ['set-community-additive', false],
    ['seeding', false],
    ['seed-interval', false],
    ['pinning', false],
    ['spin', false],
    ['pin-code-length', false],
    ['mapping', false],
    ['name', false],
    ['value', false],
    ['headers', false],
    ['http-headers', false],
    ['uri', false],
    ['auth-type', false],
    ['authentication', false],
    ['activation', false],
    ['pac-file', false],
    ['interface', false],
    ['comments', false],
  ];
  for (const [key, secret] of NAMES) {
    it(`${key} is ${secret ? 'secret' : 'not secret'}`, () => {
      assert.strictEqual(isSecretKey(key), secret);
    });
  }
});

describe('isContextSecret', () => {
  const CASES: [string, string, boolean][] = [
    ['system snmp community', 'name', true],
    ['switch-controller snmp-community', 'name', true],
    ['wireless-controller snmp community', 'name', true],
    ['switch-controller managed-switch snmp-community', 'name', true],
    ['system snmp community', 'status', false],
    ['system snmp community hosts', 'name', false],
    ['system snmp user', 'name', false],
    ['system snmp sysinfo', 'name', false],
    ['router community-list', 'name', false],
    ['router community', 'name', false],
    ['firewall address', 'name', false],
    ['system automation-action', 'headers', true],
    ['system automation-action', 'http-headers', true],
    ['system automation-action http-headers', 'value', true],
    ['system automation-action', 'value', false],
    ['system automation-action', 'name', false],
    ['system automation-action', 'uri', false],
    ['system automation-trigger', 'headers', false],
    ['firewall profile-protocol-options http-headers', 'value', false],
    ['', 'name', false],
  ];
  for (const [path, key, secret] of CASES) {
    it(`${key} under '${path}' is ${secret ? 'secret' : 'not secret'}`, () => {
      assert.strictEqual(isContextSecret(path === '' ? [] : path.split(' '), key), secret);
    });
  }
});

describe('stripUrlUserinfo', () => {
  const CASES: [string, string][] = [
    ['https://bob:LEAKpw@host.example/api', 'https://<redacted>@host.example/api'],
    ['ftp://bob:LEAKpw@10.0.0.1:21/backup.conf', 'ftp://<redacted>@10.0.0.1:21/backup.conf'],
    ['https://bob:LEAK@pw@host/x', 'https://<redacted>@host/x'],
    ['https://:LEAKtoken@host', 'https://<redacted>@host'],
    ['a http://u:LEAK1@h1/ b https://v:LEAK2@h2/ c', 'a http://<redacted>@h1/ b https://<redacted>@h2/ c'],
    // No credentials in the authority part: left alone, byte for byte.
    ['https://host.example:8443/path', 'https://host.example:8443/path'],
    ['http://host:8080/a@b', 'http://host:8080/a@b'],
    ['http://host:8080?mail=a:b@c', 'http://host:8080?mail=a:b@c'],
    ['http://[2001:db8::1]:8080/x', 'http://[2001:db8::1]:8080/x'],
    ['ftp://bob@host/file', 'ftp://bob@host/file'],
    ['admin@example.com', 'admin@example.com'],
    ['10:30 user@host', '10:30 user@host'],
    ['https://<redacted>@host/x', 'https://<redacted>@host/x'],
  ];
  for (const [input, expected] of CASES) {
    it(input, () => {
      assert.strictEqual(stripUrlUserinfo(input), expected);
      assert.strictEqual(stripUrlUserinfo(expected), expected);
    });
  }
});

/** Secrets that only their place in the configuration gives away. Every one contains LEAK. */
const CONTEXT_CONFIG = [
  'config system snmp community',
  '    edit 1',
  '        set name "LEAKcommunity"',
  '        set status enable',
  '        config hosts',
  '            edit 1',
  '                set name "kept-host-name"',
  '                set ip 10.0.0.9 255.255.255.255',
  '            next',
  '        end',
  '    next',
  'end',
  'config system snmp user',
  '    edit "kept-snmp-user"',
  '        set name "kept-user-name"',
  '    next',
  'end',
  'config wireless-controller snmp',
  '    set engine-id "kept-engine"',
  '    config community',
  '        edit 1',
  '            set name "LEAKwificommunity"',
  '        next',
  '    end',
  'end',
  'config switch-controller snmp-community',
  '    edit 1',
  '        set name "LEAKswitchcommunity"',
  '    next',
  'end',
  'config system automation-action',
  '    edit "hook-old"',
  '        set action-type webhook',
  '        set uri "https://hookuser:LEAKuripw@hooks.example/x?a=1"',
  '        set headers "Authorization: Bearer LEAKheader" "X-Kept: no LEAKsecond"',
  '    next',
  '    edit "hook-new"',
  '        set http-headers "Authorization: LEAKinline"',
  '        config http-headers',
  '            edit 1',
  '                set key "Authorization"',
  '                set value "Bearer LEAKnested"',
  '            next',
  '        end',
  '    next',
  'end',
  'config system automation-trigger',
  '    edit "trig"',
  '        set headers "kept-trigger-headers"',
  '    next',
  'end',
  'config system external-resource',
  '    edit "feed"',
  '        set resource "https://feeduser:LEAKfeedpw@feeds.example/list.txt"',
  '        set comments "see http://docs.example:8080/a@b"',
  '    next',
  'end',
  'config firewall address',
  '    edit "kept-address"',
  '        set name "kept-address-name"',
  '    next',
  'end',
  '',
].join('\n');

describe('path-aware redaction', () => {
  it('redactDocument hides the SNMP community string but keeps other names', () => {
    const doc = redactDocument(parse(CONTEXT_CONFIG));
    const community = findBlock(doc, ['system', 'snmp', 'community'])!.entries.get('1')!;
    assert.deepStrictEqual(community.settings.get('name')!.values, [REDACTED]);
    assert.deepStrictEqual(community.settings.get('status')!.values, ['enable']);
    assert.deepStrictEqual(community.children[0].entries.get('1')!.settings.get('name')!.values, ['kept-host-name']);
    const user = findBlock(doc, ['system', 'snmp', 'user'])!.entries.get('kept-snmp-user')!;
    assert.deepStrictEqual(user.settings.get('name')!.values, ['kept-user-name']);
    const wifi = findBlock(doc, ['wireless-controller', 'snmp'])!;
    assert.deepStrictEqual(wifi.settings.get('engine-id')!.values, ['kept-engine']);
    assert.deepStrictEqual(wifi.children[0].entries.get('1')!.settings.get('name')!.values, [REDACTED]);
    const sw = findBlock(doc, ['switch-controller', 'snmp-community'])!.entries.get('1')!;
    assert.deepStrictEqual(sw.settings.get('name')!.values, [REDACTED]);
    const addr = findBlock(doc, ['firewall', 'address'])!.entries.get('kept-address')!;
    assert.deepStrictEqual(addr.settings.get('name')!.values, ['kept-address-name']);
  });

  it('redactDocument hides automation webhook headers', () => {
    const doc = redactDocument(parse(CONTEXT_CONFIG));
    const actions = findBlock(doc, ['system', 'automation-action'])!;
    const old = actions.entries.get('hook-old')!;
    assert.deepStrictEqual(old.settings.get('headers')!.values, [REDACTED]);
    assert.deepStrictEqual(old.settings.get('action-type')!.values, ['webhook']);
    const recent = actions.entries.get('hook-new')!;
    assert.deepStrictEqual(recent.settings.get('http-headers')!.values, [REDACTED]);
    assert.deepStrictEqual(recent.children[0].entries.get('1')!.settings.get('value')!.values, [REDACTED]);
    const trigger = findBlock(doc, ['system', 'automation-trigger'])!.entries.get('trig')!;
    assert.deepStrictEqual(trigger.settings.get('headers')!.values, ['kept-trigger-headers']);
  });

  it('redactDocument strips URL credentials and keeps the rest of the value', () => {
    const source = parse(CONTEXT_CONFIG);
    const doc = redactDocument(source);
    const hook = findBlock(doc, ['system', 'automation-action'])!.entries.get('hook-old')!;
    assert.deepStrictEqual(hook.settings.get('uri')!.values, ['https://<redacted>@hooks.example/x?a=1']);
    const feed = findBlock(doc, ['system', 'external-resource'])!.entries.get('feed')!;
    assert.deepStrictEqual(feed.settings.get('resource')!.values, ['https://<redacted>@feeds.example/list.txt']);
    assert.deepStrictEqual(feed.settings.get('comments')!.values, ['see http://docs.example:8080/a@b']);
    assert.strictEqual(hasRedactionMarker(feed.settings.get('resource')!.values), true);
    // The input keeps the real value.
    const original = findBlock(source, ['system', 'external-resource'])!.entries.get('feed')!;
    assert.ok(original.settings.get('resource')!.values[0].includes('LEAKfeedpw'));
  });

  it('redactDocument output serialises without any of these secrets', () => {
    const text = serialize(redactDocument(parse(CONTEXT_CONFIG)));
    assert.ok(!text.includes('LEAK'), text);
    assert.ok(text.includes('kept-host-name'));
    assert.ok(text.includes('kept-trigger-headers'));
    assert.doesNotThrow(() => parse(text));
  });

  it('redactCliText applies the same rules when the config headers are in the text', () => {
    const out = redactCliText(CONTEXT_CONFIG);
    assert.ok(!out.includes('LEAK'), out);
    assert.ok(out.includes('        set name <redacted>\n        set status enable\n'));
    assert.ok(out.includes('                set name "kept-host-name"\n'));
    assert.ok(out.includes('        set name "kept-user-name"\n'));
    assert.ok(out.includes('            set name <redacted>\n'));
    assert.ok(out.includes('        set headers <redacted>\n'));
    assert.ok(out.includes('        set http-headers <redacted>\n'));
    assert.ok(out.includes('                set value <redacted>\n'));
    assert.ok(out.includes('        set headers "kept-trigger-headers"\n'));
    assert.ok(out.includes('        set uri "https://<redacted>@hooks.example/x?a=1"\n'));
    assert.ok(out.includes('        set resource "https://<redacted>@feeds.example/list.txt"\n'));
    assert.ok(out.includes('        set comments "see http://docs.example:8080/a@b"\n'));
    assert.ok(out.includes('        set name "kept-address-name"\n'));
    assert.strictEqual(redactCliText(out), out);
  });

  it('redactCliText leaves the context when the block ends', () => {
    const input = [
      'config system snmp community',
      '    edit 1',
      '        set name "LEAKa',
      'LEAKb"',
      '    next',
      'end',
      'set name "outside"',
      'config system interface',
      '    edit "port1"',
      '        set name "kept"',
      '    next',
      'end',
    ].join('\r\n');
    assert.strictEqual(
      redactCliText(input),
      [
        'config system snmp community',
        '    edit 1',
        '        set name <redacted>',
        '    next',
        'end',
        'set name "outside"',
        'config system interface',
        '    edit "port1"',
        '        set name "kept"',
        '    next',
        'end',
      ].join('\r\n'),
    );
  });

  it('redactCliText fails closed when the block is cut before its end', () => {
    const out = redactCliText('config system snmp community\n    edit 1\n        set name LEAKone\n    next\n    edit 2\n        set name "LEAKtwo');
    assert.ok(!out.includes('LEAK'), out);
  });

  it('redactCliText does not guess a context it cannot see', () => {
    // Without the header a `set name` line is an ordinary line.
    assert.strictEqual(redactCliText('    edit 1\n        set name "public"\n    next\n'), '    edit 1\n        set name "public"\n    next\n');
    // Stray `end` lines in diagnostic output are harmless.
    assert.strictEqual(redactCliText('end\nend\nset name x\n'), 'end\nend\nset name x\n');
  });

  it('redactCliText strips URL credentials in diagnostic output too', () => {
    assert.strictEqual(
      redactCliText('fetching https://u:LEAKp@feeds.example/a ok\nserver : ftp://bk:LEAKq@10.0.0.1/\n'),
      'fetching https://<redacted>@feeds.example/a ok\nserver : ftp://<redacted>@10.0.0.1/\n',
    );
  });

  it('redactCliText covers the new secret names in set and get form', () => {
    const input = [
      'config vpn ipsec manualkey',
      '    edit "m"',
      '        set authkey LEAKauth',
      '        set enckey LEAKenc',
      '        set kerberos-keytab "kept-keytab-ref"',
      '    next',
      'end',
      'community           : LEAKget',
      'send-community      : both',
      'pin-code: LEAKpin',
    ].join('\n');
    assert.strictEqual(
      redactCliText(input),
      [
        'config vpn ipsec manualkey',
        '    edit "m"',
        '        set authkey <redacted>',
        '        set enckey <redacted>',
        '        set kerberos-keytab "kept-keytab-ref"',
        '    next',
        'end',
        'community           : <redacted>',
        'send-community      : both',
        'pin-code: <redacted>',
      ].join('\n'),
    );
  });
});

describe('redactDocument', () => {
  it('redacts ENC values and secret keys but keeps the setting', () => {
    const doc = redactDocument(parse(SECRET_CONFIG));
    const admin = findBlock(doc, ['system', 'admin'])!.entries.get('admin')!;
    assert.deepStrictEqual(admin.settings.get('password')!.values, [REDACTED]);
    assert.deepStrictEqual(admin.settings.get('accprofile')!.values, ['super_admin']);
    const p1 = findBlock(doc, ['vpn', 'ipsec', 'phase1-interface'])!.entries.get('to-branch')!;
    assert.deepStrictEqual(p1.settings.get('psksecret')!.values, [REDACTED]);
    assert.deepStrictEqual(p1.settings.get('remote-gw')!.values, ['198.51.100.7']);
    const rad = findBlock(doc, ['user', 'radius'])!.entries.get('rad1')!;
    assert.deepStrictEqual(rad.settings.get('secret')!.values, [REDACTED]);
    // Not a secret name, but the value is an ENC blob.
    assert.deepStrictEqual(rad.settings.get('odd-blob')!.values, [REDACTED]);
  });

  it('leaves unset settings without a value', () => {
    const doc = redactDocument(parse(SECRET_CONFIG));
    const p1 = findBlock(doc, ['vpn', 'ipsec', 'phase1-interface'])!.entries.get('to-branch')!;
    const ppk = p1.settings.get('ppk-secret')!;
    assert.strictEqual(ppk.unset, true);
    assert.deepStrictEqual(ppk.values, []);
  });

  it('reaches child blocks nested inside entries at any depth', () => {
    const doc = redactDocument(parse(SECRET_CONFIG));
    const admin = findBlock(doc, ['system', 'admin'])!.entries.get('admin')!;
    const widget = admin.children[0].entries.get('1')!.children[0].entries.get('1')!;
    assert.deepStrictEqual(widget.settings.get('api-key')!.values, [REDACTED]);
    assert.deepStrictEqual(widget.settings.get('type')!.values, ['sysinfo']);
  });

  it('redacts block-level settings of singleton blocks', () => {
    const doc = redactDocument(parse('config system ha\n    set password ENC LEAKha\n    set mode a-p\nend\n'));
    const ha = findBlock(doc, ['system', 'ha'])!;
    assert.deepStrictEqual(ha.settings.get('password')!.values, [REDACTED]);
    assert.deepStrictEqual(ha.settings.get('mode')!.values, ['a-p']);
  });

  it('redacts multi-line private keys, by name and by PEM armour', () => {
    const doc = redactDocument(parse(SECRET_CONFIG));
    const cert = findBlock(doc, ['vpn', 'certificate', 'local'])!.entries.get('site')!;
    assert.deepStrictEqual(cert.settings.get('private-key')!.values, [REDACTED]);
    assert.deepStrictEqual(cert.settings.get('unusual-name')!.values, [REDACTED]);
  });

  it('keeps public certificates readable', () => {
    const doc = redactDocument(parse(SECRET_CONFIG));
    const cert = findBlock(doc, ['vpn', 'certificate', 'local'])!.entries.get('site')!;
    const value = cert.settings.get('certificate')!.values[0];
    assert.ok(value.startsWith('-----BEGIN CERTIFICATE-----'));
    assert.ok(value.includes('PUBLICcertline1'));
  });

  it('does not mutate its input', () => {
    const doc = parse(SECRET_CONFIG);
    const before = serialize(doc);
    const redacted = redactDocument(doc);
    assert.strictEqual(serialize(doc), before);
    // The copy shares no structure with the input: editing it leaves the input alone.
    const copy = findBlock(redacted, ['system', 'global'])!;
    copy.settings.get('hostname')!.values[0] = 'changed';
    copy.path[0] = 'changed';
    findBlock(redacted, ['system', 'admin'])!.entries.get('admin')!.children.length = 0;
    assert.strictEqual(serialize(doc), before);
  });

  it('serialises without any secret material', () => {
    const text = serialize(redactDocument(parse(SECRET_CONFIG)));
    assert.ok(!text.includes('LEAK'), text);
    assert.ok(!text.includes('PRIVATE KEY'), text);
    assert.ok(text.includes('set hostname fw-edge'));
    assert.ok(text.includes('set psksecret "<redacted>"'));
    // The result is still valid CLI for the parser.
    assert.doesNotThrow(() => parse(text));
  });

  it('strips the private key from the certificate fixture', () => {
    const source = fs.readFileSync(path.join(FIXTURES, 'certificate.conf'), 'utf8');
    const text = serialize(redactDocument(parse(source)));
    assert.ok(!text.includes('MIIEowIBAAKCAQEA'));
    assert.ok(!text.includes('abcdefghijklmnopqrstuvwxyz0123456789'));
    assert.ok(!text.includes('ENC abcdef'));
    assert.ok(text.includes('-----BEGIN CERTIFICATE-----'));
    assert.ok(text.includes('set comments Default'));
  });
});

describe('redactCliText', () => {
  it('redacts secret set lines and keeps their indentation', () => {
    const input = 'config user local\n    edit "bob"\n        set passwd hunter2\n        set type password\n    next\nend\n';
    assert.strictEqual(
      redactCliText(input),
      'config user local\n    edit "bob"\n        set passwd <redacted>\n        set type password\n    next\nend\n',
    );
  });

  it('collapses a multi-line quoted secret into one redacted line', () => {
    const input = [
      '    edit "site"',
      '        set password "two',
      'LEAKline with \\" an escaped quote',
      'LEAKlast" ',
      '        set comments "kept"',
      '    next',
    ].join('\n');
    assert.strictEqual(
      redactCliText(input),
      ['    edit "site"', '        set password <redacted>', '        set comments "kept"', '    next'].join('\n'),
    );
  });

  it('redacts the whole show output of the secret fixture', () => {
    const out = redactCliText(SECRET_CONFIG);
    assert.ok(!out.includes('LEAK'), out);
    assert.ok(out.includes('        set private-key <redacted>\n'));
    assert.ok(out.includes('        set unusual-name "<redacted>"\n'));
    assert.ok(out.includes('PUBLICcertline1'));
    assert.ok(out.includes('        set odd-blob ENC <redacted>\n'));
    assert.ok(out.includes('        unset ppk-secret\n'));
  });

  it('redacts ENC blobs anywhere on a line', () => {
    assert.strictEqual(
      redactCliText('peer bgp1 auth ENC LEAKabc== state up\nvalue "ENC LEAKdef" ok'),
      'peer bgp1 auth ENC <redacted> state up\nvalue "ENC <redacted>" ok',
    );
  });

  it('replaces PEM private key blocks with one marker', () => {
    const input = 'before\n-----BEGIN RSA PRIVATE KEY-----\nLEAK1\nLEAK2\n-----END RSA PRIVATE KEY-----\nafter\n';
    assert.strictEqual(redactCliText(input), 'before\n<redacted>\nafter\n');
  });

  it('redacts an unterminated private key block through to the end', () => {
    const out = redactCliText('head\n-----BEGIN PRIVATE KEY-----\nLEAK1\nLEAK2');
    assert.strictEqual(out, 'head\n<redacted>');
  });

  it('keeps public certificates in raw output', () => {
    const input = '-----BEGIN CERTIFICATE-----\nPUBLIC\n-----END CERTIFICATE-----\n';
    assert.strictEqual(redactCliText(input), input);
  });

  it('redacts get-style lines whose key is a secret', () => {
    const input = [
      'name                : admin',
      'password            : LEAKvalue with spaces',
      'psksecret: LEAKpsk',
      'passwd              : *',
      'api-key             : ******',
      'accprofile          : super_admin',
    ].join('\n');
    assert.strictEqual(
      redactCliText(input),
      [
        'name                : admin',
        'password            : <redacted>',
        'psksecret: <redacted>',
        'passwd              : *',
        'api-key             : ******',
        'accprofile          : super_admin',
      ].join('\n'),
    );
  });

  it('redacts IPsec SA keys in tunnel diagnostics', () => {
    const input = '  dec: spi=a1b2c3d4 esp=aes key=16 0123456789abcdef0123456789abcdef\n       ah=sha1 key=20 00112233445566778899aabbccddeeff00112233\n';
    assert.strictEqual(
      redactCliText(input),
      '  dec: spi=a1b2c3d4 esp=aes key=16 <redacted>\n       ah=sha1 key=20 <redacted>\n',
    );
  });

  it('returns ordinary output byte-identical', () => {
    const input = [
      'Version: FortiGate-60F v7.4.3,build2573,240201 (GA.F)',
      'key lifetime: 86400',
      'IKE SA: created 1/1  established 1/1  time 10/10/10 ms',
      'S*      0.0.0.0/0 [10/0] via 203.0.113.1, wan1, [1/0]',
      'C       10.0.0.0/24 is directly connected, port1',
      '   set hostname "fw"',
      '\tunset password',
      'edit "key"',
      'session info: proto=6 proto_state=01 duration=5 expire=3594 timeout=3600',
      'keepalive           : enable',
      '12:30:01 password: none shown here is a two-token-free line',
      '',
      '  trailing spaces   ',
      '',
    ].join('\n');
    const expected = input.replace('12:30:01 password: none shown', '12:30:01 password: none shown');
    assert.strictEqual(redactCliText(input), expected);
    assert.strictEqual(redactCliText(''), '');
    assert.strictEqual(redactCliText('no newline at end'), 'no newline at end');
  });

  it('does not let an unbalanced quote swallow later lines', () => {
    const input = [
      'date=2026-01-01 msg="user said 5" tall and never closed',
      'set comment "also never closed',
      'route 10.0.0.0/8 via 10.1.1.1',
      'set password LEAKpw',
      'last line',
    ].join('\n');
    assert.strictEqual(
      redactCliText(input),
      [
        'date=2026-01-01 msg="user said 5" tall and never closed',
        'set comment "also never closed',
        'route 10.0.0.0/8 via 10.1.1.1',
        'set password <redacted>',
        'last line',
      ].join('\n'),
    );
  });

  it('fails closed when a secret value never closes its quote', () => {
    assert.strictEqual(redactCliText('a\n  set psksecret "LEAK1\nLEAK2\nLEAK3'), 'a\n  set psksecret <redacted>');
  });

  it('handles CRLF input and keeps the terminators', () => {
    const input =
      'config vpn certificate local\r\n' +
      '    edit "x"\r\n' +
      '        set private-key "-----BEGIN RSA PRIVATE KEY-----\r\nLEAK\r\n-----END RSA PRIVATE KEY-----"\r\n' +
      '        set password "LEAKa\r\nLEAKb"\r\n' +
      '        set comments "c"\r\n' +
      'password : LEAKget\r\n' +
      'end\r\n';
    assert.strictEqual(
      redactCliText(input),
      'config vpn certificate local\r\n' +
        '    edit "x"\r\n' +
        '        set private-key <redacted>\r\n' +
        '        set password <redacted>\r\n' +
        '        set comments "c"\r\n' +
        'password : <redacted>\r\n' +
        'end\r\n',
    );
    const plain = 'a\r\nb\rc\r\r\nd\n';
    assert.strictEqual(redactCliText(plain), plain);
  });

  it('is idempotent', () => {
    const once = redactCliText(SECRET_CONFIG);
    assert.strictEqual(redactCliText(once), once);
  });
});

describe('hasRedactionMarker', () => {
  it('detects the placeholder inside any value', () => {
    assert.strictEqual(hasRedactionMarker([REDACTED]), true);
    assert.strictEqual(hasRedactionMarker(['ENC', 'x', `a${REDACTED}b`]), true);
    assert.strictEqual(hasRedactionMarker(['ENC', 'abc']), false);
    assert.strictEqual(hasRedactionMarker([]), false);
  });
});

describe('existing log redaction helpers', () => {
  it('still behave as before', () => {
    assert.strictEqual(redactCommand('set foo ENC AAAAbbbb'), 'set foo <redacted>');
    assert.strictEqual(redactCommand('set hostname "fw"'), 'set hostname "fw"');
    assert.strictEqual(redactText('set password a\nset hostname b'), 'set password <redacted>\nset hostname b');
  });

  it('keep URL credentials out of logs', () => {
    assert.strictEqual(
      redactCommand('set resource "https://u:LEAK@feeds.example/x"'),
      'set resource "https://<redacted>@feeds.example/x"',
    );
    assert.strictEqual(
      redactCommand('execute backup config ftp cfg 10.0.0.1'),
      'execute backup config ftp cfg 10.0.0.1',
    );
    assert.strictEqual(redactCommand('set authkey LEAK'), 'set authkey <redacted>');
    assert.strictEqual(redactCommand('set kerberos-keytab "ref"'), 'set kerberos-keytab "ref"');
  });

  it('redactCliText hides context secrets in get output when told which command produced it', () => {
    const out = 'id                  : 1\nname                : LEAKcommunity\nstatus              : enable\n';
    // Without the command path a get table gives no hint that "name" is a secret here.
    assert.ok(redactCliText(out).includes('LEAKcommunity'));
    for (const cmdPath of [['system', 'snmp', 'community'], ['system', 'snmp', 'community', '1'], ['switch-controller', 'snmp-community', '3']]) {
      const red = redactCliText(out, cmdPath);
      assert.ok(!red.includes('LEAKcommunity'), cmdPath.join(' '));
      assert.ok(red.includes('name                : <redacted>'));
      assert.ok(red.includes('status              : enable'));
    }
    // "name" stays readable everywhere else.
    assert.ok(redactCliText(out, ['firewall', 'address', 'x']).includes('LEAKcommunity'));
    assert.ok(redactCliText(out, ['system', 'snmp', 'user', 'u1']).includes('LEAKcommunity'));
    const hook = 'name                : hook\nheaders             : "Authorization: Bearer LEAK"\n';
    const red = redactCliText(hook, ['system', 'automation-action', 'hook']);
    assert.ok(!red.includes('LEAK'));
    assert.ok(red.includes('name                : hook'));
  });
});
