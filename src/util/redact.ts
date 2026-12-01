/**
 * Helpers for keeping credentials out of logs and error messages.
 *
 * FortiOS spells secret-bearing settings in many ways (`password`, `passwd`,
 * `psksecret`, `auth-pwd`, `private-key`, `key`, ...). We match on the setting
 * name and additionally treat any `ENC ...` value as secret.
 */
const SECRET_KEY = /(passw|pwd|psk|secret|passphrase|token|private-key|(^|-)key$)/i;

/** True if a setting with this name is expected to hold credential material. */
export function isSecretKey(key: string): boolean {
  return SECRET_KEY.test(key);
}

/** True if any of the parsed value tokens is a FortiOS encrypted-value marker. */
export function isEncryptedValue(values: readonly string[]): boolean {
  return values.length > 0 && values[0] === 'ENC';
}

/**
 * Replace the value of a secret `set <key> <value...>` CLI line with a
 * placeholder. Lines that do not carry a secret are returned unchanged.
 */
export function redactCommand(line: string): string {
  const m = /^(\s*set\s+)(\S+)\s+([\s\S]+)$/.exec(line);
  if (!m) return line;
  if (isSecretKey(m[2]) || /^"?ENC\s/.test(m[3])) return `${m[1]}${m[2]} <redacted>`;
  return line;
}

/** Apply `redactCommand` to every line of a multi-line text. */
export function redactText(text: string): string {
  return text.split('\n').map(redactCommand).join('\n');
}
