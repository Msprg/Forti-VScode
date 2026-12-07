// Runs the unit tests through Mocha's programmatic API.
//
// The `mocha` command line cannot start on current Node versions: it loads
// yargs 16, whose entry file newer Node releases refuse to `require`. The API
// does not go through yargs, so this works on every Node the project supports.
//
// usage: node test/run-unit.js [substring of a test file name]
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
process.chdir(root);
require('ts-node/register');
require('./setup.ts');
const Mocha = require('mocha');

const only = process.argv[2];
const dir = path.join(__dirname, 'unit');
const mocha = new Mocha({ timeout: 10000, ui: 'bdd' });
for (const file of fs.readdirSync(dir).sort()) {
  if (file.endsWith('.test.ts') && (!only || file.includes(only))) mocha.addFile(path.join(dir, file));
}
mocha.run((failures) => process.exit(failures ? 1 : 0));
