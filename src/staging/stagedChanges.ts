import * as vscode from 'vscode';
import { ConfigBlock, ConfigEntry, Document, findBlock, pathKey } from '../parser';

export type StagedTarget =
  | { kind: 'block'; path: string[] }
  | { kind: 'entry'; path: string[]; name: string };

/**
 * Who authored the content of a staged override. 'mixed' means the override
 * holds text from both the administrator and an AI agent (see `StagedChanges.set`).
 */
export type StagedOrigin = 'user' | 'agent' | 'mixed';

export interface StagedBlockOverride {
  kind: 'block';
  path: string[];
  /** The replacement block parsed from the saved buffer. Empty block means "all cleared". */
  block: ConfigBlock;
  /** Who staged this. Absent means 'user', so overrides built by the editor path need no change. */
  origin?: StagedOrigin;
  /** Free-text rationale supplied with the change (agents state why they staged it). */
  note?: string;
}

export interface StagedEntryOverride {
  kind: 'entry';
  path: string[];
  name: string;
  /** The replacement entry parsed from the saved buffer. */
  entry: ConfigEntry;
  /** Who staged this. Absent means 'user'. */
  origin?: StagedOrigin;
  /** Free-text rationale supplied with the change (agents state why they staged it). */
  note?: string;
}

export type StagedOverride = StagedBlockOverride | StagedEntryOverride;

export function targetKey(target: StagedTarget): string {
  if (target.kind === 'block') return `B|${pathKey(target.path)}`;
  return `E|${pathKey(target.path)}|${target.name}`;
}

/**
 * In-memory map of staged overrides keyed by their target. Writes fire `onDidChange`
 * so the tree, status bar, and decorations can react synchronously.
 */
export class StagedChanges implements vscode.Disposable {
  private readonly map = new Map<string, StagedOverride>();
  private readonly emitter = new vscode.EventEmitter<void>();
  readonly onDidChange = this.emitter.event;
  private rev = 0;

  /**
   * Advisory flag: true while the administrator is reviewing or applying the
   * staged changes. Agent-side callers must refuse to stage or unstage while it
   * is set, so what the admin approved is exactly what gets applied. It is not
   * enforced here: every agent write goes through one caller that checks it.
   * The human editor path is not blocked (the review of agent changes is
   * non-modal, so the administrator can still save an edit); Apply catches
   * that through `onDidChange`, `revision` and a digest of the script.
   */
  reviewLocked = false;

  /**
   * Counter that increments on every mutation that changed something. Lets a
   * caller detect that the staging area moved between two points in time
   * (e.g. between showing a review and acting on it).
   */
  get revision(): number {
    return this.rev;
  }

  dispose(): void {
    this.emitter.dispose();
    this.map.clear();
  }

  count(): number {
    return this.map.size;
  }

  list(): StagedOverride[] {
    return Array.from(this.map.values());
  }

  get(target: StagedTarget): StagedOverride | undefined {
    return this.map.get(targetKey(target));
  }

  /**
   * Stage an override. The most recent save wins: a whole-block override
   * replaces any entry overrides staged earlier for the same block, since the
   * saved block already shows (and may have changed or removed) those entries.
   * An entry staged after a block override is kept and refines that block.
   *
   * The stored origin is `origin`, except that it becomes 'mixed' when the new
   * override replaces one for the same target that had a different origin, or
   * when a block override swallows entry overrides of a different origin.
   * 'mixed' is sticky, and an override that turns 'mixed' keeps the note of the
   * override it absorbed when the new save brings none. The reason: a human save over agent content, or agent
   * content over a human save, leaves an override holding text the other party
   * authored. The Apply review must still flag it as agent-touched, and the
   * agent must not be able to unstage (and so discard) the human's work.
   *
   * An entry staged on top of a block override replaces nothing, so the rule
   * above does not see it. It is handled asymmetrically, by where the entry's
   * content comes from:
   *  - A 'user' entry over a block override that is 'agent' or 'mixed' is
   *    stored as 'mixed' and inherits the block's note when it brings none.
   *    The editor buffer the administrator saved was rendered from the composed
   *    document, so it carries the agent's content for that entry. Tagged
   *    'user', that content would outlive the block override (unstaged by the
   *    agent, or dropped by "discard agent changes") and be applied without the
   *    agent review. This is conservative: the entry is tagged even when the
   *    agent's block left that particular entry as it was.
   *  - An 'agent' entry over a 'user' block override stays a separate 'agent'
   *    entry override and the block keeps its own origin. An agent patch states
   *    its own settings, the entry is flagged for review as agent content, and
   *    unstaging it uncovers the administrator's block unchanged.
   */
  set(override: StagedOverride, origin: StagedOrigin = 'user', note?: string): void {
    this.store(override, origin, note);
    this.emitter.fire();
  }

  /**
   * Stage several overrides as one change: listeners see a single `onDidChange`
   * instead of a half-applied set. Overrides are staged in array order, with
   * the same origin rules as `set`.
   */
  setMany(overrides: StagedOverride[], origin: StagedOrigin, note?: string): void {
    if (overrides.length === 0) return;
    for (const override of overrides) this.store(override, origin, note);
    this.emitter.fire();
  }

  private store(override: StagedOverride, origin: StagedOrigin, note: string | undefined): void {
    const key = targetKey(override);
    // Everything this override replaces: the previous override for the same
    // target and, for a block, the entry overrides it swallows.
    const replaced: StagedOverride[] = [];
    const previous = this.map.get(key);
    if (previous) replaced.push(previous);
    if (override.kind === 'block') {
      const path = pathKey(override.path);
      for (const [k, existing] of this.map) {
        if (existing.kind === 'entry' && pathKey(existing.path) === path) {
          replaced.push(existing);
          this.map.delete(k);
        }
      }
    }
    // Overrides whose content ends up inside this one. Besides what it replaces,
    // that is an agent-touched block override underneath an entry the
    // administrator saved: the saved buffer was rendered from the composed
    // document, so it holds the agent's version of the entry. The block
    // override itself stays staged. See `set` for why the reverse case (agent
    // entry over a user block) is not treated the same way.
    const contributing = replaced.slice();
    if (override.kind === 'entry' && origin !== 'agent') {
      const under = this.map.get(targetKey({ kind: 'block', path: override.path }));
      if (under && (under.origin === 'agent' || under.origin === 'mixed')) contributing.push(under);
    }
    const mixed = origin === 'mixed' || contributing.some((r) => (r.origin ?? 'user') !== origin);
    // A mixed override still contains agent-authored text, so keep the agent's
    // stated rationale visible when the newer save did not bring its own.
    const keptNote = note ?? (mixed ? contributing.find((r) => r.note !== undefined)?.note : undefined);
    // Stored as a copy so the caller's object is never retagged behind its back.
    const stored: StagedOverride = { ...override, origin: mixed ? 'mixed' : origin };
    if (keptNote === undefined) delete stored.note;
    else stored.note = keptNote;
    this.map.set(key, stored);
    this.rev++;
  }

  delete(target: StagedTarget): void {
    if (!this.map.delete(targetKey(target))) return;
    this.rev++;
    this.emitter.fire();
  }

  clear(): void {
    if (this.map.size === 0) return;
    this.map.clear();
    this.rev++;
    this.emitter.fire();
  }

  /** Origin of the override staged for exactly this target, or undefined if there is none. */
  originOf(target: StagedTarget): StagedOrigin | undefined {
    const override = this.map.get(targetKey(target));
    return override ? override.origin ?? 'user' : undefined;
  }

  /** True if any staged override contains agent-authored content ('agent' or 'mixed'). */
  hasAgentInvolvement(): boolean {
    return this.agentInvolved().length > 0;
  }

  /** Every staged override that contains agent-authored content ('agent' or 'mixed'). */
  agentInvolved(): StagedOverride[] {
    return this.list().filter((o) => o.origin === 'agent' || o.origin === 'mixed');
  }

  /** Paths (as `a b c` joined strings) that have either block-level or any entry-level override. */
  touchedPaths(): string[] {
    const s = new Set<string>();
    for (const v of this.map.values()) s.add(pathKey(v.path));
    return Array.from(s);
  }

  /**
   * Returns true if the given top-level path (or any entry beneath it) has staged changes.
   */
  isPathModified(path: string[]): boolean {
    const k = pathKey(path);
    for (const v of this.map.values()) if (pathKey(v.path) === k) return true;
    return false;
  }

  isEntryModified(path: string[], name: string): boolean {
    return this.map.has(targetKey({ kind: 'entry', path, name }));
  }

  /**
   * Produce a new `Document` by applying every staged override onto the given pristine doc.
   * Block-level overrides replace the entire matching block. Entry-level overrides replace
   * a single entry inside the matching block, or insert it if absent.
   *
   * The returned Document is a shallow clone with modified blocks replaced wholesale.
   */
  compose(pristine: Document): Document {
    const blocks = pristine.blocks.map((b) => cloneBlock(b));
    const doc: Document = { blocks };

    // Block-level overrides first.
    for (const v of this.map.values()) {
      if (v.kind !== 'block') continue;
      const idx = doc.blocks.findIndex((b) => pathKey(b.path) === pathKey(v.path));
      if (idx >= 0) doc.blocks[idx] = cloneBlock(v.block);
      else doc.blocks.push(cloneBlock(v.block));
    }

    // Then entry-level overrides, which refine whichever block is now current.
    // `set()` guarantees these were all staged after the block override, if any.
    for (const v of this.map.values()) {
      if (v.kind !== 'entry') continue;
      let block = findBlock(doc, v.path);
      if (!block) {
        block = { path: v.path.slice(), entries: new Map(), settings: new Map(), children: [] };
        doc.blocks.push(block);
      }
      block.entries.set(v.name, cloneEntry(v.entry));
    }

    return doc;
  }
}

export function cloneBlock(block: ConfigBlock): ConfigBlock {
  return {
    path: block.path.slice(),
    entries: new Map(Array.from(block.entries, ([k, e]) => [k, cloneEntry(e)])),
    settings: new Map(Array.from(block.settings, ([k, s]) => [k, { ...s, values: s.values.slice() }])),
    children: block.children.map(cloneBlock),
  };
}

export function cloneEntry(entry: ConfigEntry): ConfigEntry {
  return {
    name: entry.name,
    settings: new Map(Array.from(entry.settings, ([k, s]) => [k, { ...s, values: s.values.slice() }])),
    children: entry.children.map(cloneBlock),
  };
}
