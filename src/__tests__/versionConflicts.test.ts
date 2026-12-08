// packages/providers/supabase/src/__tests__/versionConflicts.test.ts

/**
 * @fileoverview Optimistic locking of bulk updates (`expectedUpdatedAt`)
 * @description Owner decision K5 (`docs/decisions/2026-12-04-crud-known-risks.html`).
 * An update sent with the version it was made from is written only where the stored
 * `updated_at` is that exact value (`.eq('updated_at', expected)`). When it writes no
 * row, the row's version is read again: readable and different → `conflict` (nothing
 * written); not readable → the usual refusal. Versions are the strings PostgREST
 * returns, microseconds included: never rounded through `Date`.
 *
 * @version 0.1.0
 * @since 0.3.8
 * @author AMBROISE PARK Consulting
 */

import type { SupabaseClient } from '@supabase/supabase-js';
import { describe, it, expect, vi } from 'vitest';

import { SupabaseCrudAdapter } from '../common/crudAdapter';

/** A timestamptz as PostgREST returns it: microseconds. */
const OPENED = '2026-12-04T10:11:12.123456+00:00';
const CHANGED = '2026-12-04T10:11:13.654321+00:00';

/**
 * Fake PostgREST over one table `products`. Updates honour `.in(id)` and
 * `.eq('updated_at', v)` and return the rows written; selects return the readable rows.
 */
function client(rows: Array<Record<string, unknown>>, readable = true) {
  const calls = {
    updateFilters: [] as Array<[string, unknown]>,
    selects: [] as string[],
  };
  const from = vi.fn(() => ({
    update: (patch: Record<string, unknown>) => {
      const filters: Array<[string, unknown]> = [];
      const chain = {
        in: (col: string, ids: unknown[]) => {
          filters.push([col, ids]);
          return chain;
        },
        eq: (col: string, value: unknown) => {
          filters.push([col, value]);
          calls.updateFilters.push([col, value]);
          return chain;
        },
        select: () => chain,
        then: (ok: (value: unknown) => unknown, ko?: (reason: unknown) => unknown) => {
          const hit = rows.filter((row) =>
            filters.every(([col, value]) =>
              Array.isArray(value) ? value.includes(row[col]) : row[col] === value
            )
          );
          for (const row of hit) Object.assign(row, patch, { updated_at: '2026-12-04T10:11:14.000001+00:00' });
          return Promise.resolve({ data: hit.map((row) => ({ ...row })), error: null }).then(ok, ko);
        },
      };
      return chain;
    },
    select: (cols: string) => {
      calls.selects.push(cols);
      const filters: Array<[string, unknown[]]> = [];
      const chain = {
        in: (col: string, ids: unknown[]) => {
          filters.push([col, ids]);
          return chain;
        },
        eq: (col: string, value: unknown) => {
          filters.push([col, [value]]);
          return chain;
        },
        maybeSingle: async () => ({ data: readable ? { ...rows[0] } : null, error: null }),
        then: (ok: (value: unknown) => unknown, ko?: (reason: unknown) => unknown) => {
          const hit = readable
            ? rows.filter((row) => filters.every(([col, ids]) => ids.includes(row[col])))
            : [];
          return Promise.resolve({ data: hit.map((row) => ({ ...row })), error: null }).then(ok, ko);
        },
      };
      return chain;
    },
  }));
  const auth = {
    // A signed-in admin: bulk needs a session.
    getSession: vi.fn(async () => ({ data: { session: { user: { id: 'admin-1' } } }, error: null })),
    onAuthStateChange: vi.fn(() => ({ data: { subscription: { unsubscribe: vi.fn() } } })),
  };
  return { calls, client: { from, auth } as unknown as SupabaseClient };
}

describe('SupabaseCrudAdapter.bulk — optimistic locking', () => {
  it('an expected version adds the version filter and writes the row it matches', async () => {
    const rows = [{ id: 'p1', title: 'Old', updated_at: OPENED }];
    const fake = client(rows);
    const adapter = new SupabaseCrudAdapter(fake.client);

    const result = await adapter.bulk('products', {
      updates: [{ id: 'p1', patch: { title: 'New' }, expectedUpdatedAt: OPENED }],
    });

    expect(fake.calls.updateFilters).toEqual([['updated_at', OPENED]]);
    expect(result.updatedIds).toEqual(['p1']);
    expect(result.failed).toEqual([]);
    expect(rows[0]).toMatchObject({ title: 'New' });
  });

  it('no row written and a readable different version: conflict, nothing written', async () => {
    const rows = [{ id: 'p1', title: 'Theirs', updated_at: CHANGED }];
    const fake = client(rows);
    const adapter = new SupabaseCrudAdapter(fake.client);

    const result = await adapter.bulk('products', {
      updates: [{ id: 'p1', patch: { title: 'Mine' }, expectedUpdatedAt: OPENED }],
    });

    expect(result.updatedIds).toEqual([]);
    expect(result.failed).toEqual([
      expect.objectContaining({ op: 'update', id: 'p1', code: 'conflict', i18nKey: 'crud:form.conflict' }),
    ]);
    expect(rows[0]).toMatchObject({ title: 'Theirs', updated_at: CHANGED });
    expect(fake.calls.selects).toEqual(['id,updated_at']);
  });

  it('no row written and the row not readable: the refusal of today (no conflict)', async () => {
    const rows = [{ id: 'p1', title: 'Theirs', updated_at: CHANGED }];
    const fake = client(rows, false);
    const adapter = new SupabaseCrudAdapter(fake.client);

    const result = await adapter.bulk('products', {
      updates: [{ id: 'p1', patch: { title: 'Mine' }, expectedUpdatedAt: OPENED }],
    });

    expect(result.failed).toEqual([
      { op: 'update', id: 'p1', error: 'Update affected 0 rows: entity not found or access denied' },
    ]);
  });

  it('without an expected version: no version filter, no re-read (as before)', async () => {
    const rows = [{ id: 'p1', title: 'Old', updated_at: CHANGED }];
    const fake = client(rows);
    const adapter = new SupabaseCrudAdapter(fake.client);

    const result = await adapter.bulk('products', { updates: [{ id: 'p1', patch: { title: 'New' } }] });

    expect(fake.calls.updateFilters).toEqual([]);
    expect(fake.calls.selects).toEqual([]);
    expect(result.updatedIds).toEqual(['p1']);
  });

  it('keeps microseconds end to end: the version read is the exact string sent back', async () => {
    const rows = [{ id: 'p1', title: 'Old', updated_at: OPENED }];
    const fake = client(rows);
    const adapter = new SupabaseCrudAdapter(fake.client);

    const read = await adapter.get<Record<string, unknown>>('products', 'p1');
    expect(read?.updatedAt).toBe(OPENED);
    // Through a Date it would be `…12.123Z`: a false conflict.
    expect(new Date(OPENED).toISOString()).not.toBe(OPENED);

    const result = await adapter.bulk('products', {
      updates: [{ id: 'p1', patch: { title: 'New' }, expectedUpdatedAt: String(read!.updatedAt) }],
    });
    expect(fake.calls.updateFilters).toEqual([['updated_at', OPENED]]);
    expect(result.updatedIds).toEqual(['p1']);
  });
});
