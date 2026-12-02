import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';

/**
 * Structural guard for the one hard requirement of the agent feature:
 * reviewing and applying changes to the appliance is the administrator's
 * task, never an agent's. The MCP server lives in `src/agent/`, so nothing in
 * that directory may be able to reach the code that writes to the device.
 * The check is on source text, so it also catches a call added "temporarily"
 * that no behavioural test happens to exercise.
 */

const AGENT_DIR = path.join(__dirname, '..', '..', 'src', 'agent');

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...sourceFiles(full));
    else if (entry.name.endsWith('.ts')) out.push(full);
  }
  return out.sort();
}

/** Module specifiers of every static import, re-export, dynamic import and require in `source`. */
function importedModules(source: string): string[] {
  const out: string[] = [];
  const patterns = [
    /\bfrom\s*['"]([^'"]+)['"]/g,
    /\bimport\s*['"]([^'"]+)['"]/g,
    /\b(?:import|require)\s*\(\s*['"`]([^'"`]+)['"`]/g,
  ];
  for (const re of patterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(source)) !== null) out.push(m[1]);
  }
  return out;
}

/**
 * Source text without comments. The identifier checks look at code only: a
 * doc comment that says "this module must never call X" states the rule, it
 * does not break it. Two slashes preceded by a colon are left alone so a URL
 * inside a string literal does not swallow the rest of its line.
 */
function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

/** Modules the contract declares free of the VS Code API, so they stay testable and reusable. */
const VSCODE_FREE = [
  'backend.ts',
  'commandPolicy.ts',
  'configPatch.ts',
  'configQuery.ts',
  'diagnosticsRunner.ts',
  'guards.ts',
  'httpTransport.ts',
  'mcpServer.ts',
  'tools.ts',
];

describe('agent boundary (applying changes is the administrator\'s task, not the agent\'s)', () => {
  const files = sourceFiles(AGENT_DIR);
  const rel = (file: string): string => path.relative(AGENT_DIR, file).replace(/\\/g, '/');

  it('finds the agent sources', () => {
    const names = files.map(rel);
    assert.ok(names.includes('tools.ts') && names.includes('backend.ts') && names.includes('mcpServer.ts'), names.join(', '));
  });

  it('no file under src/agent imports the apply runner, in any relative form: only the administrator applies', () => {
    for (const file of files) {
      const source = fs.readFileSync(file, 'utf8');
      for (const mod of importedModules(source)) {
        assert.doesNotMatch(mod, /applyRunner/i, `${rel(file)} imports ${mod}`);
      }
      // Belt and braces: a specifier assembled in a way the patterns above
      // miss would still have to spell the module name somewhere.
      assert.doesNotMatch(stripComments(source), /applyRunner/i, `${rel(file)} refers to the apply runner module`);
    }
  });

  for (const identifier of ['runScript', 'applyChanges']) {
    it(`no code under src/agent contains the identifier \`${identifier}\`: sending config to the device is reserved for the administrator's Apply`, () => {
      const re = new RegExp(`\\b${identifier}\\b`);
      for (const file of files) {
        const source = stripComments(fs.readFileSync(file, 'utf8'));
        const line = source.split(/\r?\n/).findIndex((l) => re.test(l));
        assert.strictEqual(line, -1, `${rel(file)} contains ${identifier} in code`);
      }
    });
  }

  it('the backend interface, which is all the tools can reach, has no apply, script, credential or connect member', () => {
    const source = fs.readFileSync(path.join(AGENT_DIR, 'backend.ts'), 'utf8');
    const body = source.slice(source.indexOf('export interface AgentBackend'));
    const members = Array.from(body.matchAll(/^ {2}(\w+)\(/gm), (m) => m[1]);
    assert.deepStrictEqual(members.sort(), [
      'deviceDocument',
      'pending',
      'refreshConfig',
      'requestCommandApproval',
      'reviewLocked',
      'runDiagnostic',
      'settings',
      'stage',
      'stagedDocument',
      'status',
      'unstage',
    ]);
  });

  it('the tools module depends on the diff engine only to preview, and on nothing that talks to the device', () => {
    const source = fs.readFileSync(path.join(AGENT_DIR, 'tools.ts'), 'utf8');
    const mods = importedModules(source).sort();
    assert.deepStrictEqual(mods, [
      '../commit/diffEngine',
      '../parser',
      '../staging/stagedChanges',
      '../util/redact',
      './backend',
      './commandPolicy',
      './configPatch',
      './configQuery',
      './mcpServer',
    ]);
    assert.match(source, /import type \{[^}]*\} from '\.\.\/staging\/stagedChanges'/, 'stagedChanges must be a type-only import (it loads vscode)');
  });

  for (const name of VSCODE_FREE) {
    it(`${name} does not import vscode`, () => {
      const file = path.join(AGENT_DIR, name);
      assert.ok(fs.existsSync(file), `${name} is missing`);
      assert.ok(!importedModules(fs.readFileSync(file, 'utf8')).includes('vscode'), `${name} imports vscode`);
    });
  }
});
