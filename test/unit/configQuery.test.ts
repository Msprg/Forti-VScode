import * as assert from 'assert';
import { parse } from '../../src/parser';
import {
  listEntries,
  listSections,
  paginateLines,
  parseConfigPath,
  renderConfig,
  searchConfig,
} from '../../src/agent/configQuery';

const CONFIG = [
  'config system global',
  '    set hostname "fw-edge"',
  '    set timezone 26',
  'end',
  'config system interface',
  '    edit "port1"',
  '        set ip 10.0.0.1 255.255.255.0',
  '        set allowaccess ping https ssh',
  '        config secondaryip',
  '            edit 1',
  '                set ip 10.9.9.1 255.255.255.0',
  '                set allowaccess ping',
  '            next',
  '        end',
  '    next',
  '    edit "wan1"',
  '        set mode dhcp',
  '        set description ""',
  '    next',
  'end',
  'config firewall address',
  '    edit "srv-web"',
  '        set subnet 10.0.0.10 255.255.255.255',
  '    next',
  'end',
  'config firewall policy',
  '    edit 1',
  '        set name "allow-web"',
  '        set srcintf "wan1"',
  '        set dstaddr "srv-web"',
  '        set service "HTTPS" "HTTP"',
  '    next',
  '    edit 2',
  '        set name "deny-all"',
  '        set srcintf "any"',
  '        unset service',
  '    next',
  'end',
  'config firewall6 policy',
  'end',
  '',
].join('\n');

const doc = parse(CONFIG);

describe('configQuery.listSections', () => {
  it('describes every top-level block', () => {
    assert.deepStrictEqual(listSections(doc), [
      { path: ['system', 'global'], kind: 'singleton', entries: 0, settings: 2, lines: 4 },
      { path: ['system', 'interface'], kind: 'table', entries: 2, settings: 0, lines: 16 },
      { path: ['firewall', 'address'], kind: 'table', entries: 1, settings: 0, lines: 5 },
      { path: ['firewall', 'policy'], kind: 'table', entries: 2, settings: 0, lines: 13 },
      { path: ['firewall6', 'policy'], kind: 'singleton', entries: 0, settings: 0, lines: 2 },
    ]);
  });

  it('filters by a token-wise prefix', () => {
    assert.deepStrictEqual(
      listSections(doc, ['firewall']).map((s) => s.path.join(' ')),
      ['firewall address', 'firewall policy'],
    );
    assert.deepStrictEqual(
      listSections(doc, ['firewall', 'policy']).map((s) => s.path.join(' ')),
      ['firewall policy'],
    );
    assert.deepStrictEqual(listSections(doc, ['firewall', 'policy', 'extra']), []);
    assert.deepStrictEqual(listSections(doc, ['fire']), []);
    assert.strictEqual(listSections(doc, []).length, 5);
  });

  it('returns copies of the paths', () => {
    listSections(doc)[0].path[0] = 'changed';
    assert.deepStrictEqual(doc.blocks[0].path, ['system', 'global']);
  });
});

describe('configQuery.listEntries', () => {
  it('lists entry names in config order', () => {
    assert.deepStrictEqual(listEntries(doc, ['firewall', 'policy']), [
      { name: '1', fields: {} },
      { name: '2', fields: {} },
    ]);
  });

  it('adds requested fields and omits the ones an entry lacks', () => {
    assert.deepStrictEqual(listEntries(doc, ['firewall', 'policy'], ['name', 'service', 'dstaddr', 'nope']), [
      { name: '1', fields: { name: 'allow-web', service: 'HTTPS HTTP', dstaddr: 'srv-web' } },
      // `unset service` is not a value.
      { name: '2', fields: { name: 'deny-all' } },
    ]);
  });

  it('keeps an explicitly empty value apart from a missing one', () => {
    assert.deepStrictEqual(listEntries(doc, ['system', 'interface'], ['description']), [
      { name: 'port1', fields: {} },
      { name: 'wan1', fields: { description: '' } },
    ]);
  });

  it('returns an empty list for a singleton and undefined for a missing block', () => {
    assert.deepStrictEqual(listEntries(doc, ['system', 'global']), []);
    assert.strictEqual(listEntries(doc, ['no', 'such']), undefined);
    // Exact match only: a prefix is not a block.
    assert.strictEqual(listEntries(doc, ['firewall']), undefined);
  });
});

describe('configQuery.renderConfig', () => {
  it('renders a whole block', () => {
    assert.deepStrictEqual(renderConfig(doc, ['system', 'global']), {
      lines: ['config system global', '    set hostname fw-edge', '    set timezone 26', 'end'],
      missingEntries: [],
    });
  });

  it('renders only the requested entries inside the config header', () => {
    assert.deepStrictEqual(renderConfig(doc, ['firewall', 'policy'], ['2']), {
      lines: [
        'config firewall policy',
        '    edit 2',
        '        set name deny-all',
        '        set srcintf any',
        '        unset service',
        '    next',
        'end',
      ],
      missingEntries: [],
    });
  });

  it('keeps config order, ignores duplicates and reports missing entries', () => {
    const result = renderConfig(doc, ['system', 'interface'], ['wan1', 'ghost', 'port1', 'wan1', 'ghost2'])!;
    assert.deepStrictEqual(result.missingEntries, ['ghost', 'ghost2']);
    const edits = result.lines.filter((l) => l.startsWith('    edit '));
    assert.deepStrictEqual(edits, ['    edit "port1"', '    edit "wan1"']);
    // Nested children of a selected entry come along.
    assert.ok(result.lines.includes('        config secondaryip'));
    assert.strictEqual(result.lines[result.lines.length - 1], 'end');
  });

  it('renders an empty wrapper when nothing matches', () => {
    assert.deepStrictEqual(renderConfig(doc, ['firewall', 'policy'], ['99']), {
      lines: ['config firewall policy', 'end'],
      missingEntries: ['99'],
    });
    assert.deepStrictEqual(renderConfig(doc, ['firewall', 'policy'], []), {
      lines: ['config firewall policy', 'end'],
      missingEntries: [],
    });
  });

  it('omits block-level settings when entries are selected', () => {
    const mixed = parse('config x y\n    set top 1\n    edit "a"\n        set v 1\n    next\nend\n');
    assert.deepStrictEqual(renderConfig(mixed, ['x', 'y'], ['a'])!.lines, [
      'config x y',
      '    edit "a"',
      '        set v 1',
      '    next',
      'end',
    ]);
  });

  it('returns undefined for a missing block', () => {
    assert.strictEqual(renderConfig(doc, ['no', 'such']), undefined);
    assert.strictEqual(renderConfig(doc, ['no', 'such'], ['1']), undefined);
  });
});

describe('configQuery.searchConfig', () => {
  it('matches case-insensitively and reports path, entry and trimmed line', () => {
    assert.deepStrictEqual(searchConfig(doc, 'SRV-WEB'), {
      hits: [
        { path: ['firewall', 'address'], entry: 'srv-web', line: 'edit "srv-web"' },
        { path: ['firewall', 'policy'], entry: '1', line: 'set dstaddr srv-web' },
      ],
      truncated: false,
    });
  });

  it('reports block-level hits without an entry', () => {
    assert.deepStrictEqual(searchConfig(doc, 'fw-edge').hits, [
      { path: ['system', 'global'], line: 'set hostname fw-edge' },
    ]);
  });

  it('matches config headers', () => {
    assert.deepStrictEqual(searchConfig(doc, 'config firewall6').hits, [
      { path: ['firewall6', 'policy'], line: 'config firewall6 policy' },
    ]);
  });

  it('attributes hits in nested children to the top-level entry', () => {
    assert.deepStrictEqual(searchConfig(doc, '10.9.9.1').hits, [
      { path: ['system', 'interface'], entry: 'port1', line: 'set ip 10.9.9.1 255.255.255.0' },
    ]);
    assert.deepStrictEqual(searchConfig(doc, 'secondaryip').hits, [
      { path: ['system', 'interface'], entry: 'port1', line: 'config secondaryip' },
    ]);
  });

  it('treats the query as a literal, not a pattern', () => {
    assert.deepStrictEqual(searchConfig(doc, '.*').hits, []);
    assert.deepStrictEqual(searchConfig(doc, '10.0.0.1 255').hits.length, 1);
    assert.doesNotThrow(() => searchConfig(doc, '([a-z'));
  });

  it('returns nothing for an empty or whitespace query', () => {
    assert.deepStrictEqual(searchConfig(doc, ''), { hits: [], truncated: false });
    assert.deepStrictEqual(searchConfig(doc, '  \t '), { hits: [], truncated: false });
  });

  it('honours the prefix filter', () => {
    const hits = searchConfig(doc, 'wan1', { prefix: ['firewall'] }).hits;
    assert.deepStrictEqual(hits, [{ path: ['firewall', 'policy'], entry: '1', line: 'set srcintf wan1' }]);
    assert.deepStrictEqual(searchConfig(doc, 'wan1', { prefix: ['router'] }).hits, []);
  });

  it('stops at the limit and flags truncation only when more existed', () => {
    const all = searchConfig(doc, 'set ');
    assert.strictEqual(all.truncated, false);
    const total = all.hits.length;
    assert.ok(total > 5);

    const some = searchConfig(doc, 'set ', { limit: 3 });
    assert.strictEqual(some.hits.length, 3);
    assert.strictEqual(some.truncated, true);
    assert.deepStrictEqual(some.hits, all.hits.slice(0, 3));

    const exact = searchConfig(doc, 'set ', { limit: total });
    assert.strictEqual(exact.hits.length, total);
    assert.strictEqual(exact.truncated, false);
  });

  it('defaults the limit to 50 and caps it at 200', () => {
    const lines = ['config big table'];
    for (let i = 1; i <= 260; i++) lines.push(`    edit ${i}`, '        set status enable', '    next');
    lines.push('end');
    const big = parse(lines.join('\n'));
    assert.strictEqual(searchConfig(big, 'status').hits.length, 50);
    assert.strictEqual(searchConfig(big, 'status').truncated, true);
    assert.strictEqual(searchConfig(big, 'status', { limit: 5000 }).hits.length, 200);
    assert.strictEqual(searchConfig(big, 'status', { limit: 0 }).hits.length, 1);
    assert.strictEqual(searchConfig(big, 'status', { limit: NaN }).hits.length, 50);
  });

  it('shortens very long matching lines', () => {
    const long = parse(`config system replacemsg\n    set buffer "needle ${'x'.repeat(2000)}"\nend\n`);
    const hit = searchConfig(long, 'needle').hits[0];
    assert.ok(hit.line.length < 400);
    assert.ok(hit.line.endsWith('[line truncated]'));
  });
});

describe('configQuery.paginateLines', () => {
  const lines = ['aaaa', 'bbbb', 'cccc', 'dddd', 'eeee'];

  it('returns the requested window', () => {
    assert.deepStrictEqual(paginateLines(lines, 0, 2, 1000), { text: 'aaaa\nbbbb', nextOffset: 2, total: 5 });
    assert.deepStrictEqual(paginateLines(lines, 2, 2, 1000), { text: 'cccc\ndddd', nextOffset: 4, total: 5 });
  });

  it('omits nextOffset on the last page', () => {
    assert.deepStrictEqual(paginateLines(lines, 4, 2, 1000), { text: 'eeee', total: 5 });
    assert.deepStrictEqual(paginateLines(lines, 0, 5, 1000), { text: 'aaaa\nbbbb\ncccc\ndddd\neeee', total: 5 });
    assert.deepStrictEqual(paginateLines(lines, 0, 99, 1000), { text: 'aaaa\nbbbb\ncccc\ndddd\neeee', total: 5 });
  });

  it('stops before exceeding maxChars, newlines included', () => {
    // 'aaaa\nbbbb' is 9 characters.
    assert.deepStrictEqual(paginateLines(lines, 0, 5, 9), { text: 'aaaa\nbbbb', nextOffset: 2, total: 5 });
    assert.deepStrictEqual(paginateLines(lines, 0, 5, 8), { text: 'aaaa', nextOffset: 1, total: 5 });
    assert.deepStrictEqual(paginateLines(lines, 0, 5, 4), { text: 'aaaa', nextOffset: 1, total: 5 });
  });

  it('cuts a single over-long line with a marker and still advances', () => {
    const long = ['x'.repeat(100), 'tail'];
    const page = paginateLines(long, 0, 10, 40);
    assert.strictEqual(page.text.length, 40);
    assert.ok(page.text.endsWith(' …[line truncated]'));
    assert.ok(page.text.startsWith('xxxx'));
    assert.strictEqual(page.nextOffset, 1);
    assert.deepStrictEqual(paginateLines(long, 1, 10, 40), { text: 'tail', total: 2 });
    // A budget smaller than the marker still yields the marker rather than nothing.
    assert.strictEqual(paginateLines(long, 0, 10, 3).text, ' …[line truncated]');
    // Only the first line of a page is ever cut; a later long line waits for the next page.
    assert.deepStrictEqual(paginateLines(['ab', 'y'.repeat(100)], 0, 10, 40), { text: 'ab', nextOffset: 1, total: 2 });
  });

  it('clamps bad offsets and limits', () => {
    assert.deepStrictEqual(paginateLines(lines, -3, 1, 1000), { text: 'aaaa', nextOffset: 1, total: 5 });
    assert.deepStrictEqual(paginateLines(lines, NaN, 1, 1000), { text: 'aaaa', nextOffset: 1, total: 5 });
    assert.deepStrictEqual(paginateLines(lines, 1.9, 1.9, 1000), { text: 'bbbb', nextOffset: 2, total: 5 });
    assert.deepStrictEqual(paginateLines(lines, 5, 2, 1000), { text: '', total: 5 });
    assert.deepStrictEqual(paginateLines(lines, 99, 2, 1000), { text: '', total: 5 });
    assert.strictEqual(paginateLines(lines, 0, 0, 1000).text, 'aaaa\nbbbb\ncccc\ndddd\neeee');
    assert.strictEqual(paginateLines(lines, 0, -1, 1000).text, 'aaaa\nbbbb\ncccc\ndddd\neeee');
    assert.strictEqual(paginateLines(lines, 0, 2, 0).text, 'aaaa\nbbbb');
    assert.deepStrictEqual(paginateLines([], 0, 10, 100), { text: '', total: 0 });
  });

  it('handles empty lines', () => {
    assert.deepStrictEqual(paginateLines(['', '', 'a'], 0, 10, 1), { text: '\n', nextOffset: 2, total: 3 });
  });
});

describe('configQuery.parseConfigPath', () => {
  it('splits a path into tokens', () => {
    assert.deepStrictEqual(parseConfigPath('firewall policy'), ['firewall', 'policy']);
    assert.deepStrictEqual(parseConfigPath('  vpn   ipsec\tphase1-interface \n'), ['vpn', 'ipsec', 'phase1-interface']);
  });

  it('tolerates a leading config word and quoted tokens', () => {
    assert.deepStrictEqual(parseConfigPath('config firewall policy'), ['firewall', 'policy']);
    assert.deepStrictEqual(parseConfigPath(' config system "global" '), ['system', 'global']);
  });

  it('returns no tokens for empty input', () => {
    assert.deepStrictEqual(parseConfigPath(''), []);
    assert.deepStrictEqual(parseConfigPath('   '), []);
    assert.deepStrictEqual(parseConfigPath('config'), []);
  });
});
