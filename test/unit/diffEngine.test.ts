import * as assert from 'assert';
import { findBlock, parse } from '../../src/parser';
import { build, compareForVerify } from '../../src/commit/diffEngine';

function diff(pristineText: string, stagedText: string): string[] {
  const p = parse(pristineText);
  const s = parse(stagedText);
  const script = build(p, s);
  return script.allCommands();
}

describe('diff engine', () => {
  it('emits nothing when trees are identical', () => {
    const text = `config system global
    set hostname "fgt"
end
`;
    assert.deepStrictEqual(diff(text, text), []);
  });

  it('emits a single set for a changed value', () => {
    const p = `config system global
    set hostname "fgt"
end
`;
    const s = `config system global
    set hostname "fgt-new"
end
`;
    assert.deepStrictEqual(diff(p, s), [
      'config system global',
      '    set hostname fgt-new',
      'end',
    ]);
  });

  it('emits unset for a removed setting', () => {
    const p = `config system global
    set hostname "fgt"
    set admintimeout 60
end
`;
    const s = `config system global
    set hostname "fgt"
end
`;
    assert.deepStrictEqual(diff(p, s), [
      'config system global',
      '    unset admintimeout',
      'end',
    ]);
  });

  it('adds new entry with all its settings', () => {
    const p = `config firewall policy
    edit 1
        set name "a"
    next
end
`;
    const s = `config firewall policy
    edit 1
        set name "a"
    next
    edit 2
        set name "b"
        set action accept
    next
end
`;
    assert.deepStrictEqual(diff(p, s), [
      'config firewall policy',
      '    edit 2',
      '        set name b',
      '        set action accept',
      '    next',
      'end',
    ]);
  });

  it('deletes removed entries', () => {
    const p = `config firewall policy
    edit 1
        set name "a"
    next
    edit 2
        set name "b"
    next
end
`;
    const s = `config firewall policy
    edit 1
        set name "a"
    next
end
`;
    assert.deepStrictEqual(diff(p, s), [
      'config firewall policy',
      '    delete 2',
      'end',
    ]);
  });

  it('emits entry-scoped diff for modified entries only', () => {
    const p = `config firewall policy
    edit 1
        set name "a"
        set action accept
    next
    edit 2
        set name "b"
    next
end
`;
    const s = `config firewall policy
    edit 1
        set name "a"
        set action deny
    next
    edit 2
        set name "b"
    next
end
`;
    assert.deepStrictEqual(diff(p, s), [
      'config firewall policy',
      '    edit 1',
      '        set action deny',
      '    next',
      'end',
    ]);
  });

  it('compareForVerify returns no mismatches for a valid apply', () => {
    const expected = parse(`config firewall policy
    edit 1
        set name "a"
    next
end
`);
    const actual = parse(`config firewall policy
    edit 1
        set name "a"
        set action accept
    next
end
`);
    const expBlock = findBlock(expected, ['firewall', 'policy'])!;
    const actBlock = findBlock(actual, ['firewall', 'policy'])!;
    // Extra setting in actual is okay (could be a device default). Extra entry would not be.
    const mismatches = compareForVerify(['firewall', 'policy'], expBlock, actBlock);
    assert.deepStrictEqual(mismatches, []);
  });

  it('compareForVerify flags extra entries and missing values', () => {
    const expected = parse(`config firewall policy
    edit 1
        set name "a"
    next
end
`);
    const actual = parse(`config firewall policy
    edit 1
        set name "wrong"
    next
    edit 99
        set name "ghost"
    next
end
`);
    const mismatches = compareForVerify(
      ['firewall', 'policy'],
      findBlock(expected, ['firewall', 'policy'])!,
      findBlock(actual, ['firewall', 'policy'])!,
    );
    assert.strictEqual(
      mismatches.some((m) => m.includes('edit 99')),
      true,
    );
    assert.strictEqual(
      mismatches.some((m) => m.includes('set name')),
      true,
    );
  });

  function verify(expectedText: string, actualText: string, path: string[]): string[] {
    return compareForVerify(
      path,
      findBlock(parse(expectedText), path)!,
      findBlock(parse(actualText), path),
    );
  }

  it('compareForVerify accepts an applied unset', () => {
    const expected = `config firewall policy
    edit 1
        set name "a"
        unset comments
    next
end
`;
    const applied = `config firewall policy
    edit 1
        set name "a"
    next
end
`;
    const ignored = `config firewall policy
    edit 1
        set name "a"
        set comments "still here"
    next
end
`;
    assert.deepStrictEqual(verify(expected, applied, ['firewall', 'policy']), []);
    const mismatches = verify(expected, ignored, ['firewall', 'policy']);
    assert.strictEqual(mismatches.length, 1);
    assert.ok(mismatches[0].includes('unset comments did not take effect'));
  });

  it('compareForVerify does not compare secret values, and never prints them', () => {
    const expected = `config system admin
    edit "ops"
        set password hunter2
        set accprofile "super_admin"
    next
end
`;
    const actual = `config system admin
    edit "ops"
        set password ENC SH2abcdef
        set accprofile "super_admin"
    next
end
`;
    assert.deepStrictEqual(verify(expected, actual, ['system', 'admin']), []);

    const missing = `config system admin
    edit "ops"
        set accprofile "super_admin"
    next
end
`;
    const mismatches = verify(expected, missing, ['system', 'admin']);
    assert.strictEqual(mismatches.length, 1);
    assert.ok(mismatches[0].includes('set password was not persisted'));
    assert.ok(!mismatches.join('\n').includes('hunter2'));
  });

  it('compareForVerify checks nested config blocks of a block', () => {
    const expected = `config system settings
    set opmode nat
    config gui-default-policy-columns
        edit "name"
        next
        edit "srcintf"
        next
    end
end
`;
    const actual = `config system settings
    set opmode nat
    config gui-default-policy-columns
        edit "name"
        next
    end
end
`;
    assert.deepStrictEqual(verify(expected, expected, ['system', 'settings']), []);
    const mismatches = verify(expected, actual, ['system', 'settings']);
    assert.strictEqual(mismatches.length, 1);
    assert.ok(mismatches[0].includes('edit srcintf was not persisted'));
  });
});
