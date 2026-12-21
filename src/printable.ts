/**
 * Escapes control, bidi-override and line-separator characters as `\uXXXX`, so a hostile file
 * (an entry name, a checkpoint `day`, a JSON parse error quoting the input) cannot move the
 * cursor or rewrite the terminal line, e.g. to show a fake `OK` above a failure.
 */
export const printable = (s: string): string =>
  s.replace(/[\p{Cc}\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/gu, (c) => {
    return `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`;
  });
