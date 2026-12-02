/**
 * Pure helpers for the administrator's review of pending changes: the text of
 * the preview, a digest that identifies exactly what a preview showed, and the
 * fixed wording of the review notification. Free of `vscode`, so the rules
 * that bind "what was reviewed" to "what is applied" can be unit-tested.
 */
import { createHash } from 'crypto';

/** Command lines longer than this get a warning in the preview header. */
export const LONG_LINE_CHARS = 200;

/** SHA-256 (hex) of the exact script Apply would send. */
export function scriptDigest(commands: readonly string[]): string {
  return createHash('sha256').update(commands.join('\n'), 'utf8').digest('hex');
}

/**
 * What a preview shown to the human contained: the script, and the device
 * configuration (by object identity) it was computed against. The same script
 * against a re-read configuration is a different review.
 */
export interface ReviewedPreview {
  digest: string;
  pristine: object;
}

export type PreviewFreshness =
  /** The administrator already had a preview of exactly this script open. */
  | 'seen'
  /** A preview was opened before, but the script or the configuration behind it changed since. */
  | 'changed'
  /** No preview of the pending changes was opened before. */
  | 'never';

export function previewFreshness(
  last: ReviewedPreview | undefined,
  current: ReviewedPreview,
): PreviewFreshness {
  if (!last) return 'never';
  return last.digest === current.digest && last.pristine === current.pristine ? 'seen' : 'changed';
}

/**
 * Text of the non-modal review notification. Built from numbers and fixed
 * words only: a notification renders `[label](command:...)` as a clickable
 * link, so nothing an agent wrote (notes, entry names) may appear in it.
 */
export function reviewNoticeText(byAgent: number, total: number, freshness: PreviewFreshness): string {
  const tail =
    freshness === 'changed'
      ? '; they CHANGED since you last opened the preview'
      : freshness === 'never'
        ? '; you have not opened a preview of these changes before'
        : '';
  return (
    'FortiGate: review the pending changes in the preview. ' +
    `${byAgent} of ${total} change set(s) were proposed by an AI agent${tail}.`
  );
}

/** Text of the non-modal "an agent staged something" notification. Fixed words only, see `reviewNoticeText`. */
export function stagedNoticeText(count: number): string {
  return `An AI agent staged ${count} change set(s) for your review.`;
}

export interface PendingPreviewInput {
  /** `ChangeScript.allCommands()`. */
  commands: readonly string[];
  /** Number of staged change sets. */
  changeSets: number;
  /** One already single-line description per change set an agent proposed or had a hand in. */
  agentLines: readonly string[];
}

/**
 * The full text of the pending-changes preview: a comment header followed by
 * the script. The header states how much there is to read (so a script that
 * continues below the fold is not mistaken for a short one) and points at
 * every line too long to be seen without scrolling or wrapping: a dangerous
 * value could otherwise be parked far to the right of a plausible-looking
 * `set member ...` line.
 */
export function buildPendingPreview(input: PendingPreviewInput): string {
  const body = input.commands.join('\n');
  // A command may itself span lines (multi-line quoted values).
  const bodyLines = body === '' ? [] : body.split('\n');
  const header: string[] = [
    '# FortiGate pending-changes preview (generated).',
    '# This script is what "Apply Changes" will send over SSH.',
  ];
  if (bodyLines.length > 0) {
    const agentShare =
      input.agentLines.length > 0
        ? `; ${input.agentLines.length} of them proposed by an AI agent`
        : '';
    header.push(
      `# ${bodyLines.length} command line(s) in total, from ${input.changeSets} staged change set(s)${agentShare}.`,
    );
  }
  for (const line of input.agentLines) header.push(`# Proposed by an AI agent (unverified): ${line}`);

  const long = bodyLines
    .map((line, index) => ({ index, chars: Array.from(line).length }))
    .filter((l) => l.chars > LONG_LINE_CHARS);
  // Line numbers as the editor shows them: header, these notes, one separator line, then the body.
  const firstBodyLine = header.length + long.length + 1 + 1;
  for (const l of long) {
    header.push(
      `# NOTE: line ${firstBodyLine + l.index} is ${l.chars} characters long — scroll or enable word wrap to read all of it`,
    );
  }
  header.push(bodyLines.length === 0 ? '# No pending changes.' : '');
  return `${header.join('\n')}\n${body}${body ? '\n' : ''}`;
}
