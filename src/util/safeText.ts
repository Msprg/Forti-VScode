/**
 * Making untrusted text (written by an AI agent, sent by an MCP client or read
 * from the device) safe to show to the administrator. Free of `vscode`, so it
 * can be unit-tested and used from any layer.
 */

/**
 * True for code points that are invisible or that change how the text around
 * them is laid out: C0/C1 controls, soft hyphen, zero-width characters,
 * bidirectional marks, embeddings, overrides and isolates, line and paragraph
 * separators, and the byte-order mark.
 */
export function isControlOrFormatChar(codePoint: number): boolean {
  const c = codePoint;
  return (
    c < 0x20 ||
    (c >= 0x7f && c <= 0x9f) ||
    c === 0xad ||
    c === 0x61c ||
    (c >= 0x200b && c <= 0x200f) ||
    (c >= 0x2028 && c <= 0x202e) ||
    (c >= 0x2060 && c <= 0x2069) ||
    c === 0xfeff
  );
}

/**
 * Collapse agent-written (or otherwise untrusted) text to one printable line.
 * Notes and reasons end up in dialogs, the preview and the audit log; without
 * this a newline could forge extra lines there, and bidirectional control
 * characters could make a line read differently from what it contains.
 *
 * This is enough for modal dialog details, editor text and the log. It is NOT
 * enough for a non-modal notification: use `notificationSafe` there.
 */
export function singleLine(text: string, maxChars: number): string {
  let out = '';
  for (const ch of text) {
    out += isControlOrFormatChar(ch.codePointAt(0) ?? 0) ? ' ' : ch;
  }
  // `\s` also covers the non-ASCII spaces (NBSP, U+2000-200A, U+3000, ...).
  out = out.replace(/\s+/g, ' ').trim();
  return out.length > maxChars ? `${out.slice(0, maxChars)}...` : out;
}

/**
 * Untrusted text for a NON-modal notification (`showInformationMessage` and
 * friends without `modal: true`, progress titles).
 *
 * VS Code turns `[label](command:...)` in notification text into a clickable
 * link that runs the command, arguments included, with a label the author of
 * the text chose. Text an agent or the device supplied must therefore never
 * reach a notification with its brackets intact. All four bracket characters
 * are removed (not just one of each pair), and backticks with them, so no
 * rearrangement of what is left can form a link.
 *
 * Prefer fixed text; use this where a variable part (an error string, a
 * profile name) is worth showing.
 */
export function notificationSafe(text: string, maxChars = 300): string {
  return singleLine(text.replace(/[[\]()`]/g, ' '), maxChars);
}
