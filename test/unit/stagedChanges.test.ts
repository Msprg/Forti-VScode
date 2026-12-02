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

describe('staged changes: origin tracking', () => {
  const entry5 = (name = 'edited') =>
    ({
      kind: 'entry' as const,
      path: PATH,
      name: '5',
      entry: entryFrom(`config firewall policy\n edit 5\n set name "${name}"\n next\nend\n`, '5'),
    });
  const entry6 = () =>
    ({
      kind: 'entry' as const,
      path: PATH,
      name: '6',
      entry: entryFrom('config firewall policy\n edit 6\n set name "six-edited"\n next\nend\n', '6'),
    });
  const block = () => ({ kind: 'block' as const, path: PATH, block: findBlock(parse(PRISTINE), PATH)! });
  const E5 = { kind: 'entry' as const, path: PATH, name: '5' };
  const E6 = { kind: 'entry' as const, path: PATH, name: '6' };
  const B = { kind: 'block' as const, path: PATH };

  it('defaults to user and reports no origin for an unstaged target', () => {
    const staged = new StagedChanges();
    assert.strictEqual(staged.originOf(E5), undefined);
    staged.set(entry5());
    assert.strictEqual(staged.originOf(E5), 'user');
    assert.strictEqual(staged.originOf(B), undefined);
    assert.strictEqual(staged.hasAgentInvolvement(), false);
    assert.deepStrictEqual(staged.agentInvolved(), []);
  });

  it('records agent origin and note without touching the caller object', () => {
    const staged = new StagedChanges();
    const override = entry5();
    staged.set(override, 'agent', 'tighten policy 5');
    assert.strictEqual(staged.originOf(E5), 'agent');
    assert.strictEqual(staged.get(E5)!.note, 'tighten policy 5');
    assert.strictEqual('origin' in override, false);
    assert.strictEqual(staged.hasAgentInvolvement(), true);
    assert.deepStrictEqual(staged.agentInvolved().map((o) => o.kind), ['entry']);
  });

  it('a human save over an agent override becomes mixed and keeps the agent note', () => {
    const staged = new StagedChanges();
    staged.set(entry5('agent'), 'agent', 'why');
    staged.set(entry5('human'));
    assert.strictEqual(staged.originOf(E5), 'mixed');
    assert.strictEqual(staged.get(E5)!.note, 'why');
    assert.strictEqual(staged.hasAgentInvolvement(), true);
  });

  it('an agent override over a human save becomes mixed', () => {
    const staged = new StagedChanges();
    staged.set(entry5('human'));
    staged.set(entry5('agent'), 'agent', 'why');
    assert.strictEqual(staged.originOf(E5), 'mixed');
    assert.strictEqual(staged.get(E5)!.note, 'why');
  });

  it('replacing with the same origin keeps the origin', () => {
    const staged = new StagedChanges();
    staged.set(entry5('a'), 'agent', 'first');
    staged.set(entry5('b'), 'agent', 'second');
    assert.strictEqual(staged.originOf(E5), 'agent');
    assert.strictEqual(staged.get(E5)!.note, 'second');
    staged.set(block());
    staged.delete(E5);
    staged.set(block());
    assert.strictEqual(staged.originOf(B), 'mixed');
  });

  it('an agent block that swallows user entries becomes mixed', () => {
    const staged = new StagedChanges();
    staged.set(entry5());
    staged.set(block(), 'agent', 'rework table');
    assert.strictEqual(staged.count(), 1);
    assert.strictEqual(staged.originOf(B), 'mixed');
    assert.strictEqual(staged.originOf(E5), undefined);
  });

  it('a user block that swallows agent entries becomes mixed', () => {
    const staged = new StagedChanges();
    staged.set(entry5(), 'agent', 'why');
    staged.set(block());
    assert.strictEqual(staged.originOf(B), 'mixed');
    assert.strictEqual(staged.get(B)!.note, 'why');
  });

  it('a block replacing a block of a different origin becomes mixed', () => {
    const staged = new StagedChanges();
    staged.set(block());
    staged.set(block(), 'agent');
    assert.strictEqual(staged.originOf(B), 'mixed');
  });

  it('an agent entry over a user block keeps the block user and the entry agent', () => {
    const staged = new StagedChanges();
    staged.set(block());
    staged.set(entry5(), 'agent', 'why');
    assert.strictEqual(staged.originOf(B), 'user');
    assert.strictEqual(staged.originOf(E5), 'agent');
    assert.deepStrictEqual(staged.agentInvolved().map((o) => o.kind), ['entry']);
  });

  it('a human entry save over an agent block is mixed and outlives the block', () => {
    const staged = new StagedChanges();
    staged.set(block(), 'agent', 'rework table');
    // The entry editor showed the composed (agent-authored) entry; the admin saves it.
    staged.set(entry5('human'));
    assert.strictEqual(staged.originOf(E5), 'mixed');
    assert.strictEqual(staged.get(E5)!.note, 'rework table');
    assert.strictEqual(staged.originOf(B), 'agent');
    assert.strictEqual(staged.count(), 2);
    // The agent unstages its block (or the admin discards agent changes).
    staged.delete(B);
    assert.strictEqual(staged.originOf(E5), 'mixed');
    assert.strictEqual(staged.hasAgentInvolvement(), true);
    assert.deepStrictEqual(staged.agentInvolved().map((o) => o.kind), ['entry']);
    assert.strictEqual(staged.get(E5)!.note, 'rework table');
    // Later human saves of that entry do not launder it either.
    staged.set(entry5('human again'));
    assert.strictEqual(staged.originOf(E5), 'mixed');
    assert.strictEqual(staged.get(E5)!.note, 'rework table');
  });

  it('a human entry save over a mixed block is mixed, and keeps its own note', () => {
    const staged = new StagedChanges();
    staged.set(block(), 'agent', 'agent note');
    staged.set(block());
    assert.strictEqual(staged.originOf(B), 'mixed');
    staged.set(entry5(), 'user', 'my own note');
    assert.strictEqual(staged.originOf(E5), 'mixed');
    assert.strictEqual(staged.get(E5)!.note, 'my own note');
    staged.set(entry6());
    assert.strictEqual(staged.originOf(E6), 'mixed');
    assert.strictEqual(staged.get(E6)!.note, 'agent note');
    staged.delete(B);
    assert.strictEqual(staged.agentInvolved().length, 2);
  });

  it('a human entry save over an agent block of another path stays user', () => {
    const staged = new StagedChanges();
    const other = findBlock(parse('config firewall address\n edit a\n set subnet 10.0.0.0/24\n next\nend\n'), [
      'firewall',
      'address',
    ])!;
    staged.set({ kind: 'block', path: ['firewall', 'address'], block: other }, 'agent', 'addresses');
    staged.set(entry5());
    assert.strictEqual(staged.originOf(E5), 'user');
    assert.strictEqual(staged.get(E5)!.note, undefined);
    // And a human entry over a human block stays user.
    staged.set(block());
    staged.set(entry6());
    assert.strictEqual(staged.originOf(E6), 'user');
  });

  it('an agent entry over an agent block stays agent', () => {
    const staged = new StagedChanges();
    staged.set(block(), 'agent', 'first');
    staged.set(entry5(), 'agent');
    assert.strictEqual(staged.originOf(E5), 'agent');
    assert.strictEqual(staged.get(E5)!.note, undefined);
  });

  it('mixed is sticky', () => {
    const staged = new StagedChanges();
    staged.set(entry5('agent'), 'agent');
    staged.set(entry5('human'));
    staged.set(entry5('human again'));
    assert.strictEqual(staged.originOf(E5), 'mixed');
    staged.set(entry5('agent again'), 'agent');
    assert.strictEqual(staged.originOf(E5), 'mixed');
    // Swallowing a mixed entry taints the block too.
    staged.set(block());
    assert.strictEqual(staged.originOf(B), 'mixed');
    staged.set(block());
    assert.strictEqual(staged.originOf(B), 'mixed');
  });

  it('bumps the revision on every effective mutation only', () => {
    const staged = new StagedChanges();
    assert.strictEqual(staged.revision, 0);
    staged.set(entry5());
    const afterSet = staged.revision;
    assert.ok(afterSet > 0);
    staged.delete(E6);
    assert.strictEqual(staged.revision, afterSet);
    staged.delete(E5);
    const afterDelete = staged.revision;
    assert.ok(afterDelete > afterSet);
    staged.clear();
    assert.strictEqual(staged.revision, afterDelete);
    staged.setMany([], 'agent');
    assert.strictEqual(staged.revision, afterDelete);
    staged.setMany([entry5(), entry6()], 'agent');
    const afterMany = staged.revision;
    assert.ok(afterMany > afterDelete);
    staged.clear();
    assert.ok(staged.revision > afterMany);
    assert.strictEqual(staged.count(), 0);
  });

  it('setMany stages everything and fires a single change event', () => {
    const staged = new StagedChanges();
    let events = 0;
    staged.onDidChange(() => events++);
    staged.setMany([entry5(), entry6()], 'agent', 'batch');
    assert.strictEqual(events, 1);
    assert.strictEqual(staged.count(), 2);
    assert.strictEqual(staged.originOf(E5), 'agent');
    assert.strictEqual(staged.originOf(E6), 'agent');
    assert.strictEqual(staged.get(E6)!.note, 'batch');
    staged.setMany([], 'agent');
    assert.strictEqual(events, 1);

    const composed = findBlock(staged.compose(parse(PRISTINE)), PATH)!;
    assert.deepStrictEqual(composed.entries.get('5')!.settings.get('name')!.values, ['edited']);
    assert.deepStrictEqual(composed.entries.get('6')!.settings.get('name')!.values, ['six-edited']);
  });

  it('reviewLocked is a plain advisory flag', () => {
    const staged = new StagedChanges();
    assert.strictEqual(staged.reviewLocked, false);
    staged.reviewLocked = true;
    // Not enforced here: callers on the agent side check it.
    staged.set(entry5());
    assert.strictEqual(staged.count(), 1);
    staged.clear();
    assert.strictEqual(staged.reviewLocked, true);
  });
});
