// packages/providers/supabase/src/enforcement/pgRegex.ts

/**
 * @fileoverview JavaScript regex → PostgreSQL ARE
 * @description Translates the source of a JavaScript `RegExp` (as the client
 * validates with it) into a PostgreSQL Advanced Regular Expression with the same
 * matches, for `col ~ '…'` CHECK constraints. Syntax without an exact ARE twin
 * throws: a CHECK must never reject a value the client accepts, nor accept one it
 * rejects, so the generator fails loud instead of guessing.
 *
 * Exact rewrites: `\d` → `[0-9]`, `\w` → `[A-Za-z0-9_]` (ARE classes are
 * locale-aware), `.` → `[^\n\r  ]` (ARE `.` matches newlines),
 * `\b` → `\y`, `\B` → `\Y`, `\xHH` → `\u00HH`.
 *
 * @version 0.1.0
 * @since 0.2.5
 * @author AMBROISE PARK Consulting
 */

const DIGIT = '0-9';
const WORD = 'A-Za-z0-9_';
const NOT_LINE_TERMINATOR = '[^\\n\\r\\u2028\\u2029]';

/** Escapes passed through unchanged (same meaning in JS and ARE). */
const SAME_ESCAPES = new Set(['t', 'n', 'r', 'f', 'v', 's', 'S']);

/** Thrown when a JS regex has no exact PostgreSQL ARE equivalent. */
export class UnsupportedRegexError extends Error {
  constructor(source: string, reason: string) {
    super(`Regex /${source}/ cannot be translated to a PostgreSQL CHECK: ${reason}`);
    this.name = 'UnsupportedRegexError';
  }
}

/**
 * Translates a JavaScript regex to a PostgreSQL ARE (for `~`).
 *
 * @param regex - The regex, or its source string (`validation.pattern`)
 * @returns ARE source with the same matches (not SQL-quoted)
 * @throws UnsupportedRegexError on flags, backreferences, named groups, `\p{…}`,
 * `\c`, `\0`, unknown letter escapes, `\D` / `\W` / `\S` / `\b` inside a class,
 * empty classes, a `{` that is not a quantifier, or an invalid regex
 *
 * @example
 * ```typescript
 * toPostgresRegex('^\\d{5}$'); // '^[0-9]{5}$'
 * ```
 *
 * @version 0.1.0
 * @since 0.2.5
 * @author AMBROISE PARK Consulting
 */
export function toPostgresRegex(regex: RegExp | string): string {
  const source = typeof regex === 'string' ? regex : regex.source;
  if (typeof regex !== 'string' && regex.flags !== '') {
    throw new UnsupportedRegexError(source, `flags "${regex.flags}"`);
  }
  try {
    new RegExp(source);
  } catch (error) {
    throw new UnsupportedRegexError(source, error instanceof Error ? error.message : 'invalid regex');
  }

  const fail = (reason: string): never => {
    throw new UnsupportedRegexError(source, reason);
  };

  let out = '';
  let i = 0;

  /** Translates the escape at `source[i]` (the char after `\`); returns ARE text. */
  const escape = (inClass: boolean): string => {
    const c = source[i];
    if (c === undefined) return fail('trailing backslash');
    if (!/[A-Za-z0-9]/.test(c)) {
      i++;
      return `\\${c}`;
    }
    if (c === 'd') {
      i++;
      return inClass ? DIGIT : `[${DIGIT}]`;
    }
    if (c === 'w') {
      i++;
      return inClass ? WORD : `[${WORD}]`;
    }
    if (c === 'D' || c === 'W') {
      if (inClass) return fail(`\\${c} inside a character class`);
      i++;
      return `[^${c === 'D' ? DIGIT : WORD}]`;
    }
    if (c === 'S' && inClass) return fail('\\S inside a character class');
    if (c === 'b' || c === 'B') {
      if (inClass) return fail(`\\${c} inside a character class`);
      i++;
      return c === 'b' ? '\\y' : '\\Y';
    }
    if (SAME_ESCAPES.has(c)) {
      i++;
      return `\\${c}`;
    }
    if (c === 'x') {
      const hex = source.slice(i + 1, i + 3);
      if (!/^[0-9A-Fa-f]{2}$/.test(hex)) return fail('\\x without two hex digits');
      i += 3;
      return `\\u00${hex}`;
    }
    if (c === 'u') {
      const hex = source.slice(i + 1, i + 5);
      if (!/^[0-9A-Fa-f]{4}$/.test(hex)) return fail('\\u without four hex digits (\\u{…} needs the u flag)');
      i += 5;
      return `\\u${hex}`;
    }
    return fail(`escape \\${c}`);
  };

  /** Translates a character class starting at `source[i] === '['`. */
  const charClass = (): string => {
    i++; // [
    let body = '';
    if (source[i] === '^') {
      body += '^';
      i++;
    }
    if (source[i] === ']') fail('empty character class');
    while (i < source.length && source[i] !== ']') {
      const c = source[i]!;
      if (c === '\\') {
        i++;
        body += escape(true);
      } else if (c === '[') {
        // A literal `[` in a JS class; in an ARE class `[:`, `[.`, `[=` are special
        body += '\\[';
        i++;
      } else {
        body += c;
        i++;
      }
    }
    if (source[i] !== ']') fail('unterminated character class');
    i++; // ]
    return `[${body}]`;
  };

  while (i < source.length) {
    const c = source[i]!;
    if (c === '\\') {
      i++;
      out += escape(false);
    } else if (c === '[') {
      out += charClass();
    } else if (c === '.') {
      out += NOT_LINE_TERMINATOR;
      i++;
    } else if (c === '(') {
      if (source[i + 1] === '?') {
        const head = source.slice(i, i + 4);
        if (head.startsWith('(?:') || head.startsWith('(?=') || head.startsWith('(?!')) {
          out += source.slice(i, i + 3);
          i += 3;
        } else if (head === '(?<=' || head === '(?<!') {
          out += head;
          i += 4;
        } else {
          fail('named group');
        }
      } else {
        out += '(';
        i++;
      }
    } else if (c === '{') {
      const quantifier = /^\{\d+(,\d*)?\}\??/.exec(source.slice(i));
      if (!quantifier || out === '') fail('"{" that is not a quantifier');
      out += quantifier![0];
      i += quantifier![0].length;
    } else if (c === '}') {
      fail('unmatched "}"');
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

/**
 * SQL string literal of an ARE (single quotes doubled; `standard_conforming_strings`
 * keeps backslashes literal).
 *
 * @param are - ARE source from {@link toPostgresRegex}
 * @returns `'…'` literal
 *
 * @version 0.1.0
 * @since 0.2.5
 * @author AMBROISE PARK Consulting
 */
export function sqlRegexLiteral(are: string): string {
  return `'${are.replace(/'/g, "''")}'`;
}
