// packages/providers/supabase/src/__tests__/guestWrites.test.ts

/**
 * @fileoverview Guest creates and database write errors (SupabaseCrudAdapter)
 * @description Without a session, `add` and insert-only `bulk` reach the database
 * (row-level security decides: guest creates of `access.create: 'guest'` entities), with a
 * minted id and no read back; `set` / `update` / `delete` and bulk updates / deletes are
 * still refused before any request. A refused write (Postgres `42501`) is
 * `permission-denied`, the create rate limit (`PT429`) `rate-limit-exceeded`, by code,
 * the database error kept.
 */

import { describe, it, expect, vi } from 'vitest';

import type { SupabaseClient } from '@supabase/supabase-js';

import { createSchemas, DoNotDevError } from '@donotdev/core';

import { SupabaseCrudAdapter } from '../common/crudAdapter';
import { guestSubmissionEntity, uniqueCodeEntity } from '@dndev/test-entities';

const schemas = createSchemas(guestSubmissionEntity);
const codeSchemas = createSchemas(uniqueCodeEntity);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

interface Call {
  table: string;
  method: string;
  args: unknown[];
}

/**
 * Fake PostgREST recording every builder call. Writes answer `result`; `.select()` after a
 * write returns the written rows (as PostgREST with RETURNING).
 */
function fakeClient(options: { session: boolean; error?: unknown; role?: string }) {
  const calls: Call[] = [];
  const from = vi.fn((table: string) => {
    let written: unknown = null;
    // Returned rows carry a database id when the write sent none
    const result = () => ({
      data: options.error
        ? null
        : (Array.isArray(written) ? written : [written]).map((row: Record<string, unknown>, i: number) => ({
            id: `db${i + 1}`,
            ...row,
          })),
      error: options.error ?? null,
    });
    const chain: Record<string, unknown> = {};
    for (const method of ['insert', 'upsert', 'update', 'delete', 'select', 'eq', 'in']) {
      chain[method] = (...args: unknown[]) => {
        calls.push({ table, method, args });
        if (method === 'insert' || method === 'upsert') written = args[0];
        return chain;
      };
    }
    chain.single = async () => {
      const r = result();
      return { data: r.data?.[0] ?? null, error: r.error };
    };
    chain.then = (ok: (v: unknown) => unknown, ko?: (e: unknown) => unknown) =>
      Promise.resolve(result()).then(ok, ko);
    return chain;
  });
  const auth = {
    getSession: vi.fn(async () => ({
      data: {
        session: options.session
          ? { user: { id: 'u1', app_metadata: options.role ? { role: options.role } : {} } }
          : null,
      },
      error: null,
    })),
    onAuthStateChange: vi.fn(() => ({ data: { subscription: { unsubscribe: vi.fn() } } })),
  };
  return { calls, from, client: { from, auth } as unknown as SupabaseClient };
}

const submission = { email: 'guest@example.com', message: 'Hello', status: 'available' };

describe('SupabaseCrudAdapter.add without a session (guest create)', () => {
  it('reaches the database: one insert, a minted id, no audit ids, no read back', async () => {
    const fake = fakeClient({ session: false });
    const adapter = new SupabaseCrudAdapter(fake.client);

    const out = await adapter.add('guest_submissions', submission, schemas.create, {
      readSchema: schemas.get,
    });

    expect(fake.calls.map((c) => c.method)).toEqual(['insert']);
    const row = fake.calls[0]!.args[0] as Record<string, unknown>;
    expect(row.id).toMatch(UUID);
    expect(row).toMatchObject({ email: 'guest@example.com', message: 'Hello', status: 'available' });
    expect(row).not.toHaveProperty('created_by_id');
    expect(row).not.toHaveProperty('updated_by_id');
    expect(out.id).toBe(row.id);
    // Filtered for the guest role: the entity's fields and status are admin-only
    expect(out.data).toEqual({ id: row.id });
  });

  it('a refusal (row-level security, 42501) is permission-denied with the database error kept', async () => {
    const dbError = { code: '42501', message: 'new row violates row-level security policy for table "guest_submissions"' };
    const adapter = new SupabaseCrudAdapter(fakeClient({ session: false, error: dbError }).client);

    const err = await adapter.add('guest_submissions', submission, schemas.create).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(DoNotDevError);
    expect(err).toMatchObject({
      code: 'permission-denied',
      details: { originalError: dbError, originalMessage: dbError.message },
    });
  });

  it('the create rate limit (PT429) is rate-limit-exceeded, by code', async () => {
    const dbError = { code: 'PT429', message: 'guest_submissions_create_rate_limited: at most 3 creates per 60 seconds' };
    const adapter = new SupabaseCrudAdapter(fakeClient({ session: false, error: dbError }).client);

    const err = await adapter.add('guest_submissions', submission, schemas.create).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(DoNotDevError);
    expect(err).toMatchObject({ code: 'rate-limit-exceeded', details: { originalError: dbError } });
  });

  it('signed in below the read access (read admin): no read back, minted id, audit ids sent', async () => {
    const fake = fakeClient({ session: true });
    const adapter = new SupabaseCrudAdapter(fake.client);

    const out = await adapter.add('guest_submissions', submission, schemas.create);

    expect(fake.calls.map((c) => c.method)).toEqual(['insert']);
    const row = fake.calls[0]!.args[0] as Record<string, unknown>;
    expect(row).toMatchObject({ created_by_id: 'u1', updated_by_id: 'u1' });
    expect(row.id).toMatch(UUID);
    expect(out.id).toBe(row.id);
  });

  it('signed in and allowed to read the row (admin): read back as before', async () => {
    const fake = fakeClient({ session: true, role: 'admin' });
    const adapter = new SupabaseCrudAdapter(fake.client);

    await adapter.add('guest_submissions', submission, schemas.create);

    expect(fake.calls.map((c) => c.method)).toEqual(['insert', 'select']);
    expect(fake.calls[0]!.args[0]).toMatchObject({ created_by_id: 'u1', updated_by_id: 'u1' });
    expect(fake.calls[0]!.args[0]).not.toHaveProperty('id');
  });

  it('signed in on a readable entity: read back, except a row written in a hidden status', async () => {
    const fake = fakeClient({ session: true });
    const adapter = new SupabaseCrudAdapter(fake.client);

    await adapter.add('unique_codes', { code: 'A1', status: 'available' }, codeSchemas.create);
    expect(fake.calls.map((c) => c.method)).toEqual(['insert', 'select']);

    fake.calls.length = 0;
    await adapter.add('unique_codes', { code: 'A2', status: 'draft' }, codeSchemas.draft);
    expect(fake.calls.map((c) => c.method)).toEqual(['insert']);
    expect((fake.calls[0]!.args[0] as Record<string, unknown>).id).toMatch(UUID);
  });

  it('signed in, bulk inserts: minted ids without read back when the rows are unreadable, read back otherwise', async () => {
    const unreadable = fakeClient({ session: true });
    const ids = await new SupabaseCrudAdapter(unreadable.client).bulk(
      'guest_submissions',
      { inserts: [submission] },
      schemas.create
    );
    expect(unreadable.calls.map((c) => c.method)).toEqual(['insert']);
    expect(ids.insertedIds[0]).toMatch(UUID);

    const readable = fakeClient({ session: true });
    await new SupabaseCrudAdapter(readable.client).bulk('unique_codes', { inserts: [{ code: 'B1', status: 'available' }] }, codeSchemas.create);
    expect(readable.calls.map((c) => c.method)).toEqual(['insert', 'select']);
  });

  it('a duplicate unique key (23505) is already-exists, the database error kept', async () => {
    const dbError = {
      code: '23505',
      message: 'duplicate key value violates unique constraint "guest_submissions_email_unique"',
    };
    // An admin: the update below passes the client write check (access.update is admin)
    const fake = fakeClient({ session: true, error: dbError, role: 'admin' });
    const adapter = new SupabaseCrudAdapter(fake.client);

    await expect(adapter.add('guest_submissions', submission, schemas.create)).rejects.toMatchObject({
      code: 'already-exists',
      details: { originalError: dbError, originalMessage: dbError.message },
    });
    await expect(adapter.update('guest_submissions', 'g1', { email: 'x@example.com' })).rejects.toMatchObject({
      code: 'already-exists',
    });
    const bulk = await adapter.bulk('guest_submissions', { inserts: [submission] }, schemas.create);
    expect(bulk.failed).toEqual([expect.objectContaining({ op: 'insert', index: 0, code: 'already-exists' })]);
  });

  it('signed in: a rate-limited insert is rate-limit-exceeded too', async () => {
    const adapter = new SupabaseCrudAdapter(
      fakeClient({ session: true, error: { code: 'PT429', message: 'x_create_rate_limited' } }).client
    );
    await expect(adapter.add('guest_submissions', submission, schemas.create)).rejects.toMatchObject({
      code: 'rate-limit-exceeded',
    });
  });
});

describe('SupabaseCrudAdapter updates and deletes still need a session', () => {
  it('set, update and delete are refused before any request', async () => {
    const fake = fakeClient({ session: false });
    const adapter = new SupabaseCrudAdapter(fake.client);

    await expect(adapter.set('guest_submissions', 'g1', submission, schemas.create)).rejects.toBeInstanceOf(DoNotDevError);
    await expect(adapter.update('guest_submissions', 'g1', { message: 'x' })).rejects.toBeInstanceOf(DoNotDevError);
    await expect(adapter.delete('guest_submissions', 'g1')).rejects.toBeInstanceOf(DoNotDevError);
    expect(fake.from).not.toHaveBeenCalled();
  });

  it('bulk with updates or deletes is refused before any request', async () => {
    const fake = fakeClient({ session: false });
    const adapter = new SupabaseCrudAdapter(fake.client);

    await expect(
      adapter.bulk('guest_submissions', { inserts: [submission], deletes: ['g1'] }, schemas.create)
    ).rejects.toBeInstanceOf(DoNotDevError);
    await expect(
      adapter.bulk('guest_submissions', { updates: [{ id: 'g1', patch: { message: 'x' } }] })
    ).rejects.toBeInstanceOf(DoNotDevError);
    expect(fake.from).not.toHaveBeenCalled();
  });
});

describe('SupabaseCrudAdapter.bulk inserts without a session (guest creates)', () => {
  it('one insert per chunk with minted ids, no read back, ids in input order', async () => {
    const fake = fakeClient({ session: false });
    const adapter = new SupabaseCrudAdapter(fake.client);

    const result = await adapter.bulk(
      'guest_submissions',
      { inserts: [submission, { ...submission, email: 'two@example.com' }] },
      schemas.create
    );

    expect(fake.calls.map((c) => c.method)).toEqual(['insert']);
    const rows = fake.calls[0]!.args[0] as Array<Record<string, unknown>>;
    expect(rows.map((r) => r.id)).toEqual(result.insertedIds);
    expect(result.insertedIds).toHaveLength(2);
    result.insertedIds.forEach((id) => expect(id).toMatch(UUID));
    expect(rows[0]).not.toHaveProperty('created_by_id');
    expect(result.failed).toEqual([]);
  });

  it('a rate-limited chunk: its rows fail with code rate-limit-exceeded', async () => {
    const dbError = { code: 'PT429', message: 'guest_submissions_create_rate_limited: at most 3 creates per 60 seconds' };
    const adapter = new SupabaseCrudAdapter(fakeClient({ session: false, error: dbError }).client);

    const result = await adapter.bulk('guest_submissions', { inserts: [submission] }, schemas.create);

    expect(result.insertedIds).toEqual([]);
    expect(result.failed).toEqual([
      { op: 'insert', index: 0, error: dbError.message, code: 'rate-limit-exceeded' },
    ]);
  });

  it('a refused chunk: code permission-denied', async () => {
    const adapter = new SupabaseCrudAdapter(
      fakeClient({ session: false, error: { code: '42501', message: 'permission denied for table guest_submissions' } }).client
    );
    const result = await adapter.bulk('guest_submissions', { inserts: [submission] }, schemas.create);
    expect(result.failed).toEqual([
      expect.objectContaining({ op: 'insert', index: 0, code: 'permission-denied' }),
    ]);
  });
});
