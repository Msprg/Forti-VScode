/**
 * Read-only views over a config `Document` for the agent tools.
 *
 * A FortiGate config easily runs to 20k+ lines. Handing all of it to an agent
 * wastes its context window, so the tools first list what exists (sections,
 * entry names), then fetch only the block or entries they need, page by page.
 *
 * Everything here is a pure function of the document. None of it redacts:
 * callers pass a document that already went through `redactDocument` whenever
 * the result leaves the machine.
 */
import {
  ConfigBlock,
  Document,
  findBlock,
  quoteIfNeeded,
  serializeBlock,
  serializeEntry,
  serializeSetting,
  tokenizeValues,
} from '../parser';

export interface SectionInfo {
  path: string[];
  kind: 'table' | 'singleton';
  entries: number;
  settings: number;
  lines: number;
}

export interface SearchHit {
  path: string[];
  entry?: string;
  line: string;
}

const DEFAULT_SEARCH_LIMIT = 50;
const MAX_SEARCH_LIMIT = 200;
/**
 * A serialised "line" can be a multi-line quoted value (a certificate, a
 * replacement message). A search hit only needs enough of it to be recognised.
 */
const MAX_HIT_CHARS = 300;
const TRUNCATION_MARKER = ' …[line truncated]';

function hasPrefix(path: string[], prefix: string[] | undefined): boolean {
  if (!prefix || prefix.length === 0) return true;
  if (path.length < prefix.length) return false;
  return prefix.every((token, i) => path[i] === token);
}

function blockLines(block: ConfigBlock): string[] {
  const out: string[] = [];
  serializeBlock(block, 0, out);
  return out;
}

/**
 * One record per top-level block whose path starts with `prefix` (compared
 * token by token, so `['firewall']` matches `firewall policy` but not
 * `firewall6 ...`). `lines` is the number of serialised lines, the unit
 * `paginateLines` counts in; a multi-line quoted value is one line.
 */
export function listSections(doc: Document, prefix?: string[]): SectionInfo[] {
  const out: SectionInfo[] = [];
  for (const block of doc.blocks) {
    if (!hasPrefix(block.path, prefix)) continue;
    out.push({
      path: block.path.slice(),
      kind: block.entries.size > 0 ? 'table' : 'singleton',
      entries: block.entries.size,
      settings: block.settings.size,
      lines: blockLines(block).length,
    });
  }
  return out;
}

/**
 * Entry names of a table in config order, each with the requested settings.
 * Values are the parsed tokens joined by a space. A field the entry does not
 * set (or has `unset`) is left out of its record rather than reported empty,
 * so "absent" and "set to an empty string" stay distinguishable.
 *
 * Returns undefined when there is no such top-level block. No cap is applied
 * here; the caller paginates.
 */
export function listEntries(
  doc: Document,
  path: string[],
  fields?: string[],
): { name: string; fields: Record<string, string> }[] | undefined {
  const block = findBlock(doc, path);
  if (!block) return undefined;
  const out: { name: string; fields: Record<string, string> }[] = [];
  for (const entry of block.entries.values()) {
    const record: Record<string, string> = {};
    for (const field of fields ?? []) {
      const setting = entry.settings.get(field);
      if (!setting || setting.unset) continue;
      record[field] = setting.values.join(' ');
    }
    out.push({ name: entry.name, fields: record });
  }
  return out;
}

/**
 * Serialised CLI lines for a top-level block (exact path match).
 *
 * With `entries`, only those entries are rendered, wrapped in the block's
 * `config ...` / `end` so the text is a valid snippet; block-level settings
 * and children are left out. Entries come out in config order, not in the
 * order they were asked for: order is meaningful in tables like
 * `firewall policy` and the agent should see it as the device has it.
 * Requested names that do not exist are returned in `missingEntries`.
 *
 * Returns undefined when there is no such block.
 */
export function renderConfig(
  doc: Document,
  path: string[],
  entries?: string[],
): { lines: string[]; missingEntries: string[] } | undefined {
  const block = findBlock(doc, path);
  if (!block) return undefined;
  if (entries === undefined) return { lines: blockLines(block), missingEntries: [] };

  const wanted = new Set(entries);
  const missingEntries = Array.from(wanted).filter((name) => !block.entries.has(name));
  const lines: string[] = [`config ${block.path.map((p) => quoteIfNeeded(p)).join(' ')}`];
  for (const entry of block.entries.values()) {
    if (wanted.has(entry.name)) serializeEntry(entry, 1, lines);
  }
  lines.push('end');
  return { lines, missingEntries };
}

/**
 * Case-insensitive literal substring search over the serialised lines of
 * every top-level block under `prefix`. The query is never interpreted as a
 * pattern: it comes from an agent, and a regex from an untrusted caller is a
 * denial-of-service vector.
 *
 * `config` headers and `edit "name"` lines are searched too, so a query for
 * an object name finds its definition as well as its uses. A hit inside an
 * entry (at any nesting depth) reports the enclosing top-level entry, which
 * is the unit the other tools address.
 *
 * `limit` defaults to 50 and is capped at 200. `truncated` is true when at
 * least one more hit existed. An empty or whitespace-only query matches
 * nothing. Callers pass an already-redacted document.
 */
export function searchConfig(
  doc: Document,
  query: string,
  opts: { prefix?: string[]; limit?: number } = {},
): { hits: SearchHit[]; truncated: boolean } {
  const hits: SearchHit[] = [];
  const needle = query.trim().toLowerCase();
  if (needle === '') return { hits, truncated: false };

  const requested = opts.limit;
  const limit =
    requested === undefined || !Number.isFinite(requested)
      ? DEFAULT_SEARCH_LIMIT
      : Math.min(MAX_SEARCH_LIMIT, Math.max(1, Math.floor(requested)));

  let truncated = false;
  /** Returns false once the limit is exceeded, which stops the walk. */
  const scan = (lines: string[], path: string[], entry?: string): boolean => {
    for (const raw of lines) {
      if (!raw.toLowerCase().includes(needle)) continue;
      if (hits.length >= limit) {
        truncated = true;
        return false;
      }
      const trimmed = raw.trim();
      const hit: SearchHit = {
        path: path.slice(),
        line: trimmed.length > MAX_HIT_CHARS ? trimmed.slice(0, MAX_HIT_CHARS) + TRUNCATION_MARKER : trimmed,
      };
      if (entry !== undefined) hit.entry = entry;
      hits.push(hit);
    }
    return true;
  };

  for (const block of doc.blocks) {
    if (!hasPrefix(block.path, opts.prefix)) continue;
    // Same order as serializeBlock, but walked piecewise so every line is
    // attributed to its entry without re-parsing the text.
    const head: string[] = [`config ${block.path.map((p) => quoteIfNeeded(p)).join(' ')}`];
    for (const setting of block.settings.values()) head.push(serializeSetting(setting, 1));
    for (const child of block.children) serializeBlock(child, 1, head);
    if (!scan(head, block.path)) return { hits, truncated };
    for (const entry of block.entries.values()) {
      const lines: string[] = [];
      serializeEntry(entry, 1, lines);
      // The closing `next` carries no information; `end` of the block is skipped likewise.
      lines.pop();
      if (!scan(lines, block.path, entry.name)) return { hits, truncated };
    }
  }
  return { hits, truncated };
}

/**
 * Join `lines[offset, offset + limit)` with newlines, stopping early so the
 * text never exceeds `maxChars` characters (newlines included).
 *
 * At least one line is always returned when any remain, otherwise a caller
 * following `nextOffset` could never get past a long line. A single line that
 * alone exceeds `maxChars` is cut and ends in ` …[line truncated]`; its tail
 * is not reachable through pagination, which the marker tells the reader.
 *
 * `nextOffset` is present when more lines remain. Bad input is clamped:
 * negative or non-finite offsets become 0, offsets past the end yield an
 * empty page, limits below 1 or non-finite mean "as many as fit".
 */
export function paginateLines(
  lines: string[],
  offset: number,
  limit: number,
  maxChars: number,
): { text: string; nextOffset?: number; total: number } {
  const total = lines.length;
  const start = Number.isFinite(offset) ? Math.min(total, Math.max(0, Math.floor(offset))) : 0;
  const count = Number.isFinite(limit) && limit >= 1 ? Math.floor(limit) : total;
  const budget = Number.isFinite(maxChars) && maxChars >= 1 ? Math.floor(maxChars) : Number.MAX_SAFE_INTEGER;
  const stop = Math.min(total, start + count);

  const taken: string[] = [];
  let used = 0;
  let next = start;
  while (next < stop) {
    const line = lines[next];
    const cost = line.length + (taken.length > 0 ? 1 : 0);
    if (used + cost > budget) {
      if (taken.length > 0) break;
      const keep = Math.max(0, budget - TRUNCATION_MARKER.length);
      taken.push(line.slice(0, keep) + TRUNCATION_MARKER);
      next++;
      break;
    }
    taken.push(line);
    used += cost;
    next++;
  }

  const result: { text: string; nextOffset?: number; total: number } = { text: taken.join('\n'), total };
  if (next < total) result.nextOffset = next;
  return result;
}

/**
 * Turn a path as an agent writes it (`firewall policy`, `config firewall
 * policy`, `vpn ipsec "phase1-interface"`) into path tokens, using the same
 * tokenizer as the parser so quoted tokens behave as they do in `show` output.
 */
export function parseConfigPath(text: string): string[] {
  const tokens = tokenizeValues(text.trim());
  // No FortiOS config path starts with the word `config`; it is the command.
  if (tokens[0] === 'config') tokens.shift();
  return tokens;
}
