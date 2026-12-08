// packages/providers/supabase/src/enforcement/__tests__/pgRegex.test.ts

import { describe, expect, it } from 'vitest';

import { sqlRegexLiteral, toPostgresRegex, UnsupportedRegexError } from '../pgRegex';

describe('toPostgresRegex (JS → PostgreSQL ARE)', () => {
  it('rewrites classes whose ARE meaning differs', () => {
    expect(toPostgresRegex('^\\d{5}$')).toBe('^[0-9]{5}$');
    expect(toPostgresRegex('\\w+')).toBe('[A-Za-z0-9_]+');
    expect(toPostgresRegex('\\D\\W')).toBe('[^0-9][^A-Za-z0-9_]');
    expect(toPostgresRegex('[\\d\\w-]')).toBe('[0-9A-Za-z0-9_-]');
    expect(toPostgresRegex('a.b')).toBe('a[^\\n\\r\\u2028\\u2029]b');
    expect(toPostgresRegex('\\bword\\B')).toBe('\\yword\\Y');
    expect(toPostgresRegex('\\x41\\u00e9')).toBe('\\u0041\\u00e9');
  });

  it('keeps groups, alternation, quantifiers, lookarounds and escaped punctuation', () => {
    expect(toPostgresRegex('^(?:\\+33|0)[1-9](?: ?\\d{2}){4}$')).toBe('^(?:\\+33|0)[1-9](?: ?[0-9]{2}){4}$');
    expect(toPostgresRegex('^(?=.*[A-Z])a{2,}?\\.$')).toBe('^(?=[^\\n\\r\\u2028\\u2029]*[A-Z])a{2,}?\\.$');
    expect(toPostgresRegex('(?<!x)y')).toBe('(?<!x)y');
  });

  it('translates the built-in phone pattern', () => {
    const PHONE = /^(?:\+[1-9](?:[ .-]?\d){7,14}|0[1-9](?:[ .-]?\d{2}){4})$/;
    expect(toPostgresRegex(PHONE)).toBe('^(?:\\+[1-9](?:[ .-]?[0-9]){7,14}|0[1-9](?:[ .-]?[0-9]{2}){4})$');
  });

  it('throws on syntax without an exact ARE twin', () => {
    for (const bad of ['(a)\\1', '(?<name>a)', '\\p{L}', '\\cA', '\\0', '\\q', '[\\D]', '[\\b]', '[]', 'a}', 'a\\x4']) {
      expect(() => toPostgresRegex(bad), bad).toThrow(UnsupportedRegexError);
    }
    expect(() => toPostgresRegex(/a/i)).toThrow(/flags "i"/);
    expect(() => toPostgresRegex('(')).toThrow(UnsupportedRegexError);
  });

  it('quotes for SQL', () => {
    expect(sqlRegexLiteral("^it's$")).toBe("'^it''s$'");
  });
});
