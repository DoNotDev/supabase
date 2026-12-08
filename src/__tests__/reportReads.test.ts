// packages/providers/supabase/src/__tests__/reportReads.test.ts

/**
 * @fileoverview Report reads: a view read as it is
 * @description A view (`useReport`, `report: true`) has neither `id` nor `status`: the
 * select is exactly the schema's visible columns, no default order (the database's
 * unless `orderBy` is given), rows returned without an added `id`, a cursor only with
 * an `orderBy`. Regression: every view read answered 42703 "column <view>.id does not
 * exist". Record reads keep `id,status` and the order by id. Without a limit the whole
 * view is read in pages of 1000 (`.range()`), until a page comes back short, in a stable
 * order: the caller's orderBy plus every selected column as tie-breakers; without
 * orderBy a full unordered first page restarts ordered by every selected column.
 *
 * @version 0.1.0
 * @since 0.3.14
 * @author AMBROISE PARK Consulting
 */

import type { SupabaseClient } from '@supabase/supabase-js';
import * as v from 'valibot';
import { describe, it, expect, vi } from 'vitest';

import { SupabaseCrudAdapter } from '../common/crudAdapter';

/** Read schema of a view: plain columns, no `id` / `status`. */
const viewSchema = v.object({
  product_id: v.string(),
  on_hand: v.number(),
  available: v.number(),
});

const ROWS = [
  { product_id: 'p2', on_hand: 4, available: 3 },
  { product_id: 'p1', on_hand: 9, available: 9 },
];

/** `n` rows of a view. */
function viewRows(n: number) {
  return Array.from({ length: n }, (_, i) => ({
    product_id: `p${i}`,
    on_hand: i,
    available: i,
  }));
}

/**
 * Fake PostgREST over `rows`: records the selects, orders, cursor filters, ranges and
 * limits, and answers each request with the rows its range and limit cover.
 */
function client(rows: Record<string, unknown>[] = ROWS) {
  const calls = {
    selects: [] as string[],
    selectOptions: [] as unknown[],
    orders: [] as string[],
    cursors: [] as string[],
    ranges: [] as Array<[number, number]>,
    limits: [] as number[],
    /** The order columns of each request, in request order. */
    requestOrders: [] as string[][],
    requests: 0,
  };
  const from = vi.fn(() => ({
    select: vi.fn((cols: string, options?: unknown) => {
      calls.selects.push(cols);
      calls.selectOptions.push(options);
      const window = { from: 0, to: Infinity, limit: Infinity };
      const order: Array<{ col: string; ascending: boolean }> = [];
      const chain = {
        order: (col: string, opts: { ascending: boolean }) => {
          calls.orders.push(col);
          order.push({ col, ascending: opts.ascending });
          return chain;
        },
        gt: (col: string) => {
          calls.cursors.push(col);
          return chain;
        },
        lt: (col: string) => {
          calls.cursors.push(col);
          return chain;
        },
        eq: () => chain,
        limit: (n: number) => {
          calls.limits.push(n);
          window.limit = n;
          return chain;
        },
        range: (start: number, end: number) => {
          calls.ranges.push([start, end]);
          window.from = start;
          window.to = end;
          return chain;
        },
        then: (ok: (value: unknown) => unknown) => {
          calls.requests += 1;
          calls.requestOrders.push(order.map((o) => o.col));
          // Ordered: sorted by the order columns; unordered: the view's own order.
          const sorted = order.length === 0 ? rows : [...rows].sort((a, b) => {
            for (const { col, ascending } of order) {
              const x = a[col] as string | number;
              const y = b[col] as string | number;
              if (x !== y) return (x < y ? -1 : 1) * (ascending ? 1 : -1);
            }
            return 0;
          });
          const end = Math.min(window.to + 1, window.from + window.limit);
          const data = sorted.slice(window.from, end);
          return Promise.resolve({ data, error: null, count: null }).then(ok);
        },
      };
      return chain;
    }),
  }));
  const auth = {
    getSession: vi.fn(async () => ({ data: { session: null }, error: null })),
    onAuthStateChange: vi.fn(() => ({
      data: { subscription: { unsubscribe: vi.fn() } },
    })),
  };
  return { calls, client: { from, auth } as unknown as SupabaseClient };
}

describe('SupabaseCrudAdapter report reads (views)', () => {
  it('selects exactly the visible columns, no default order, rows as the view gives them', async () => {
    const fake = client();
    const adapter = new SupabaseCrudAdapter(fake.client);

    const page = await adapter.query(
      'stock_availability',
      {},
      viewSchema,
      'list',
      { report: true }
    );

    expect(fake.calls.selects).toEqual(['product_id,on_hand,available']);
    expect(fake.calls.orders).toEqual([]);
    expect(page.items).toEqual(ROWS);
    expect(page.lastVisible).toBeNull();
  });

  it('orders by the given orderBy, then the other columns as tie-breakers; its first field is the cursor', async () => {
    const fake = client();
    const adapter = new SupabaseCrudAdapter(fake.client);

    const page = await adapter.query(
      'stock_availability',
      { orderBy: [{ field: 'available', direction: 'asc' }], startAfter: '1' },
      viewSchema,
      'list',
      { report: true }
    );

    expect(fake.calls.orders).toEqual(['available', 'product_id', 'on_hand']);
    expect(fake.calls.cursors).toEqual(['available']);
    expect(page.lastVisible).toBe('9');
    // No total: one select without `count`, no separate count query for the cursor.
    expect(fake.calls.selectOptions).toEqual([undefined]);
    expect(page.total).toBeUndefined();
    expect(fake.calls.selects.every((cols) => !cols.split(',').includes('id'))).toBe(true);
  });

  it('refuses a cursor without an orderBy (a view has no key to page on)', async () => {
    const fake = client();
    const adapter = new SupabaseCrudAdapter(fake.client);

    await expect(
      adapter.query('stock_availability', { startAfter: 'x' }, viewSchema, 'list', {
        report: true,
      })
    ).rejects.toThrow(/needs an orderBy/);
  });

  it('a record read is unchanged: id and status selected, ordered by id', async () => {
    const fake = client();
    const adapter = new SupabaseCrudAdapter(fake.client);

    await adapter.query('stock_availability', {}, viewSchema);

    expect(fake.calls.selects[0]!.split(',')).toEqual(
      expect.arrayContaining(['id', 'status'])
    );
    expect(fake.calls.orders).toEqual(['id']);
  });

  describe('without a limit: the whole view, page after page (PostgREST max_rows)', () => {
    const read = (rows: Record<string, unknown>[], limit?: number) => {
      const fake = client(rows);
      const adapter = new SupabaseCrudAdapter(fake.client);
      return {
        fake,
        page: adapter.query(
          'stock_availability',
          limit === undefined ? {} : { limit },
          viewSchema,
          'list',
          { report: true }
        ),
      };
    };

    it('1500 rows without orderBy: an unordered first request, then ordered pages, every row once', async () => {
      // The view's own order differs from the sorted one: the unordered page is discarded.
      const { fake, page } = read(viewRows(1500).reverse());
      const result = await page;
      const columns = ['product_id', 'on_hand', 'available'];
      expect(fake.calls.requestOrders).toEqual([[], columns, columns]);
      expect(fake.calls.ranges).toEqual([[0, 999], [0, 999], [1000, 1999]]);
      const ids = result.items.map((row) => (row as { product_id: string }).product_id);
      expect(ids).toHaveLength(1500);
      expect(new Set(ids).size).toBe(1500);
      expect(new Set(ids)).toEqual(new Set(viewRows(1500).map((row) => row.product_id)));
      expect(result.hasMore).toBe(false);
    });

    it('with an orderBy on a non-unique column: the other columns break ties on every page', async () => {
      // 1500 rows, 3 values of `available`: pages cut through ties.
      const rows = viewRows(1500).map((row, i) => ({ ...row, available: i % 3 }));
      const fake = client(rows);
      const adapter = new SupabaseCrudAdapter(fake.client);
      const result = await adapter.query(
        'stock_availability',
        { orderBy: [{ field: 'available', direction: 'desc' }] },
        viewSchema,
        'list',
        { report: true }
      );
      const ordered = ['available', 'product_id', 'on_hand'];
      expect(fake.calls.requestOrders).toEqual([ordered, ordered]);
      expect(fake.calls.ranges).toEqual([[0, 999], [1000, 1999]]);
      const ids = result.items.map((row) => (row as { product_id: string }).product_id);
      expect(new Set(ids).size).toBe(1500);
    });

    it('86 rows: 1 request', async () => {
      const { fake, page } = read(viewRows(86));
      expect((await page).items).toHaveLength(86);
      expect(fake.calls.requests).toBe(1);
    });

    it('exactly 1000 rows: the full unordered page restarts ordered, then an empty page', async () => {
      const { fake, page } = read(viewRows(1000));
      expect((await page).items).toHaveLength(1000);
      expect(fake.calls.ranges).toEqual([[0, 999], [0, 999], [1000, 1999]]);
      expect(fake.calls.requests).toBe(3);
    });

    it('an explicit limit 12: 1 request, cut as asked', async () => {
      const { fake, page } = read(viewRows(1500), 12);
      const result = await page;
      expect(fake.calls.requests).toBe(1);
      expect(fake.calls.ranges).toEqual([]);
      expect(fake.calls.limits).toEqual([13]);
      expect(result.items).toHaveLength(12);
      expect(result.hasMore).toBe(true);
    });
  });
});
