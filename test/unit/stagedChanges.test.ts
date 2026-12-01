import * as assert from 'assert';
import { findBlock, parse } from '../../src/parser';
import { StagedChanges } from '../../src/staging/stagedChanges';

const PATH = ['firewall', 'policy'];

const PRISTINE = `config firewall policy
    edit 5
        set name "old"
    next
    edit 6
        set name "six"
    next
end
`;

function entryFrom(text: string, name: string) {
  return findBlock(parse(text), PATH)!.entries.get(name)!;
}

describe('staged changes', () => {
  it('a later whole-block save supersedes an earlier entry save', () => {
    const staged = new StagedChanges();
    // 1. Edit entry 5 on its own.
    staged.set({
      kind: 'entry',
      path: PATH,
      name: '5',
      entry: entryFrom('config firewall policy\n edit 5\n set name "edited"\n next\nend\n', '5'),
    });
    // 2. Open the whole table, delete entry 5, save.
    const block = findBlock(parse('config firewall policy\n edit 6\n set name "six"\n next\nend\n'), PATH)!;
    staged.set({ kind: 'block', path: PATH, block });

    const composed = findBlock(staged.compose(parse(PRISTINE)), PATH)!;
    assert.deepStrictEqual(Array.from(composed.entries.keys()), ['6']);
    assert.strictEqual(staged.count(), 1);
  });

  it('a later entry save still refines an earlier whole-block save', () => {
    const staged = new StagedChanges();
    const block = findBlock(parse(PRISTINE), PATH)!;
    staged.set({ kind: 'block', path: PATH, block });
    staged.set({
      kind: 'entry',
      path: PATH,
      name: '5',
      entry: entryFrom('config firewall policy\n edit 5\n set name "edited"\n next\nend\n', '5'),
    });

    const composed = findBlock(staged.compose(parse(PRISTINE)), PATH)!;
    assert.deepStrictEqual(composed.entries.get('5')!.settings.get('name')!.values, ['edited']);
    assert.deepStrictEqual(composed.entries.get('6')!.settings.get('name')!.values, ['six']);
  });

  it('leaves entry overrides of other blocks alone', () => {
    const staged = new StagedChanges();
    staged.set({
      kind: 'entry',
      path: ['firewall', 'address'],
      name: 'a',
      entry: entryFrom('config firewall policy\n edit a\n set subnet 10.0.0.0/24\n next\nend\n', 'a'),
    });
    staged.set({ kind: 'block', path: PATH, block: findBlock(parse(PRISTINE), PATH)! });
    assert.strictEqual(staged.count(), 2);
  });
});
