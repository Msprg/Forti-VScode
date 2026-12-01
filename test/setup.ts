/**
 * Mocha setup: unit tests run in plain Node, where the `vscode` module does not
 * exist. Redirect it to a minimal stub so modules that only need an
 * EventEmitter or a Disposable can be loaded and tested.
 */
import Module = require('module');
import * as path from 'path';

type Resolver = (request: string, ...rest: unknown[]) => string;
const mod = Module as unknown as { _resolveFilename: Resolver };
const original = mod._resolveFilename;
mod._resolveFilename = function (this: unknown, request: string, ...rest: unknown[]): string {
  if (request === 'vscode') return path.join(__dirname, 'stubs', 'vscode.ts');
  return original.call(this, request, ...rest);
};
