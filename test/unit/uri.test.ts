import * as assert from 'assert';
import { parse } from '../../src/parser';
import { makeBlockUri, makeEntryUri, makeGroupFileUri, parseUri } from '../../src/fs/uri';

const DOC = parse(`config firewall address
    edit "10.0.0.0/24"
        set subnet 10.0.0.0 255.255.255.0
    next
end
config system global
    set hostname "fw"
end
`);

describe('fortigate:// URIs', () => {
  it('round-trips a block URI', () => {
    const uri = makeBlockUri('fw-a', ['system', 'global']);
    assert.deepStrictEqual(parseUri(uri, DOC), {
      kind: 'block',
      profileId: 'fw-a',
      blockPath: ['system', 'global'],
    });
  });

  it('round-trips a group URI', () => {
    const uri = makeGroupFileUri('fw-a', ['system']);
    assert.deepStrictEqual(parseUri(uri, DOC), { kind: 'group', profileId: 'fw-a', groupPath: ['system'] });
  });

  for (const name of ['10.0.0.0/24', 'a/b/c', '50%', 'a%2Fb', '%25', 'two words', 'what?#x', 'plain']) {
    it(`round-trips entry name ${JSON.stringify(name)}`, () => {
      const uri = makeEntryUri('fw-a', ['firewall', 'address'], name);
      assert.deepStrictEqual(parseUri(uri, DOC), {
        kind: 'entry',
        profileId: 'fw-a',
        blockPath: ['firewall', 'address'],
        entryName: name,
      });
    });
  }
});
