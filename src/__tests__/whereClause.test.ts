// packages/providers/supabase/src/__tests__/whereClause.test.ts

import { describe, expect, it, vi } from 'vitest';

import { applyWhereClause } from '../common/whereClause';

function builder() {
  const b = {
    eq: vi.fn(() => b),
    neq: vi.fn(() => b),
    gt: vi.fn(() => b),
    gte: vi.fn(() => b),
    lt: vi.fn(() => b),
    lte: vi.fn(() => b),
    in: vi.fn(() => b),
    not: vi.fn(() => b),
    contains: vi.fn(() => b),
    overlaps: vi.fn(() => b),
  };
  return b;
}

describe('applyWhereClause', () => {
  it('maps comparison operators', () => {
    const b = builder();
    applyWhereClause(b, 'a', '==', 1);
    applyWhereClause(b, 'a', '!=', 2);
    applyWhereClause(b, 'a', '>', 3);
    applyWhereClause(b, 'a', '>=', 4);
    applyWhereClause(b, 'a', '<', 5);
    applyWhereClause(b, 'a', '<=', 6);
    expect(b.eq).toHaveBeenCalledWith('a', 1);
    expect(b.neq).toHaveBeenCalledWith('a', 2);
    expect(b.gt).toHaveBeenCalledWith('a', 3);
    expect(b.gte).toHaveBeenCalledWith('a', 4);
    expect(b.lt).toHaveBeenCalledWith('a', 5);
    expect(b.lte).toHaveBeenCalledWith('a', 6);
  });

  it('wraps a scalar in a list for in', () => {
    const b = builder();
    applyWhereClause(b, 'a', 'in', 'x');
    expect(b.in).toHaveBeenCalledWith('a', ['x']);
  });

  it('serializes not-in as a PostgREST list literal', () => {
    const b = builder();
    applyWhereClause(b, 'status', 'not-in', ['draft', 'a,b']);
    expect(b.not).toHaveBeenCalledWith('status', 'in', '("draft","a,b")');
    applyWhereClause(b, 'status', 'not-in', 'closed');
    expect(b.not).toHaveBeenLastCalledWith('status', 'in', '("closed")');
  });

  it('array-contains takes a scalar or a list', () => {
    const b = builder();
    applyWhereClause(b, 'tags', 'array-contains', 'x');
    expect(b.contains).toHaveBeenLastCalledWith('tags', ['x']);
    applyWhereClause(b, 'tags', 'array-contains', ['x', 'y']);
    expect(b.contains).toHaveBeenLastCalledWith('tags', ['x', 'y']);
  });

  it('array-contains-any matches any of the values (overlaps)', () => {
    const b = builder();
    applyWhereClause(b, 'tags', 'array-contains-any', ['x', 'y']);
    expect(b.overlaps).toHaveBeenCalledWith('tags', ['x', 'y']);
    expect(b.contains).not.toHaveBeenCalled();
  });

  it('array-contains-any refuses an empty list', () => {
    expect(() =>
      applyWhereClause(builder(), 'tags', 'array-contains-any', [])
    ).toThrow(/non-empty/);
  });

  it('throws on an unknown operator', () => {
    const b = builder();
    expect(() => applyWhereClause(b, 'a', 'like', 'x')).toThrow(
      /Unsupported where operator "like"/
    );
    expect(b.eq).not.toHaveBeenCalled();
  });
});
