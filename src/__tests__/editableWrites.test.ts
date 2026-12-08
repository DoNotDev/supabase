// packages/providers/supabase/src/__tests__/editableWrites.test.ts

/**
 * @fileoverview Client write check and the editable guard (SupabaseCrudAdapter)
 * @description Before a write, the adapter runs the shared write check (`assertCanWrite`,
 * the entity descriptor's rule) and throws `permission-denied` naming the field and the
 * rule, nothing sent; bulk rows refused that way are failures with the code and the field.
 * A write the database's editable guard refuses (SQLSTATE `DN403`) is `permission-denied`
 * with the entity field and the rule read from the error's details (by code, never the
 * message). Entity: `contractNoteEntity` (guests create, owners update and delete).
 */

import { describe, it, expect, vi } from 'vitest';

import type { SupabaseClient } from '@supabase/supabase-js';

import { DoNotDevError, EDITABLE_GUARD_SQLSTATE } from '@donotdev/core';

import { SupabaseCrudAdapter } from '../common/crudAdapter';
import { contractNoteEntity } from '@dndev/test-entities';

const TABLE = contractNoteEntity.collection;

/** Fake PostgREST recording the write methods called; every request answers `error`. */
function fakeClient(options: { session: boolean; role?: string; error?: unknown }) {
  const calls: string[] = [];
  const from = vi.fn(() => {
    let written: unknown = null;
    const result = () => ({
      data: options.error ? null : (Array.isArray(written) ? written : [written ?? { id: 'r1' }]).map((r) => ({ id: 'r1', ...(r as object) })),
      error: options.error ?? null,
    });
    const chain: Record<string, unknown> = {};
    for (const method of ['insert', 'upsert', 'update', 'delete', 'select', 'eq', 'in']) {
      chain[method] = (...args: unknown[]) => {
        if (method !== 'select' && method !== 'eq' && method !== 'in') calls.push(method);
        if (method === 'insert' || method === 'upsert' || method === 'update') written = args[0];
        return chain;
      };
    }
    chain.single = async () => {
      const r = result();
      return { data: r.data?.[0] ?? null, error: r.error };
    };
    chain.then = (ok: (v: unknown) => unknown, ko?: (e: unknown) => unknown) => Promise.resolve(result()).then(ok, ko);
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
  return { calls, client: { from, auth } as unknown as SupabaseClient };
}

describe('client write check (descriptor rule, before any request)', () => {
  it('a user setting an admin-editable field on update: permission-denied with field and rule, nothing sent', async () => {
    const fake = fakeClient({ session: true });
    const err = await new SupabaseCrudAdapter(fake.client)
      .update(TABLE, 'r1', { adminNote: 'x' })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DoNotDevError);
    expect(err).toMatchObject({
      code: 'permission-denied',
      details: { collection: TABLE, op: 'update', reason: 'field', field: 'adminNote', rule: 'admin' },
    });
    expect(fake.calls).toEqual([]);
  });

  it('a guest setting a program field on create is refused; guest-editable and create-only fields are sent', async () => {
    const refused = fakeClient({ session: false });
    await expect(new SupabaseCrudAdapter(refused.client).add(TABLE, { body: 'b', program: 'p' })).rejects.toMatchObject({
      code: 'permission-denied',
      details: { field: 'program', rule: 'program' },
    });
    expect(refused.calls).toEqual([]);
    const allowed = fakeClient({ session: false });
    await new SupabaseCrudAdapter(allowed.client).add(TABLE, { body: 'b', createOnly: 'c' });
    expect(allowed.calls).toEqual(['insert']);
  });

  it('create-only on update: refused for a user, written by an admin', async () => {
    await expect(
      new SupabaseCrudAdapter(fakeClient({ session: true }).client).update(TABLE, 'r1', { createOnly: 'c' })
    ).rejects.toMatchObject({ details: { field: 'createOnly', rule: 'create-only' } });
    const admin = fakeClient({ session: true, role: 'admin' });
    await new SupabaseCrudAdapter(admin.client).update(TABLE, 'r1', { createOnly: 'c', program: 'p' });
    expect(admin.calls).toEqual(['update']);
  });

  it('update with the stored row (CrudOperationOptions.stored): a locked value sent unchanged is sent, a changed one refused', async () => {
    const stored = { id: 'r1', body: 'b', createOnly: 'c' };
    const same = fakeClient({ session: true });
    await new SupabaseCrudAdapter(same.client).update(TABLE, 'r1', { body: 'n', createOnly: 'c' }, { stored });
    expect(same.calls).toEqual(['update']);
    const changed = fakeClient({ session: true });
    await expect(
      new SupabaseCrudAdapter(changed.client).update(TABLE, 'r1', { createOnly: 'other' }, { stored })
    ).rejects.toMatchObject({ details: { field: 'createOnly', rule: 'create-only' } });
    expect(changed.calls).toEqual([]);
  });

  it('update with a stored row carrying the owner: another owner is refused before sending', async () => {
    const fake = fakeClient({ session: true });
    await expect(
      new SupabaseCrudAdapter(fake.client).update(TABLE, 'r1', { body: 'n' }, { stored: { id: 'r1', createdById: 'u2', body: 'b' } })
    ).rejects.toMatchObject({ details: { reason: 'owner', rule: 'createdById' } });
    expect(fake.calls).toEqual([]);
  });

  it('delete by a user (access.delete user): sent, the row owner is checked by the database', async () => {
    const fake = fakeClient({ session: true });
    const adapter = new SupabaseCrudAdapter(fake.client);
    await adapter.delete(TABLE, 'r1');
    expect(fake.calls).toEqual(['delete']);
  });

  it('bulk: refused rows are failures with the code and the field, the others are written', async () => {
    const fake = fakeClient({ session: true });
    const out = await new SupabaseCrudAdapter(fake.client).bulk(TABLE, {
      inserts: [{ body: 'ok' }, { body: 'no', superNote: 's' }],
      updates: [{ id: 'u1', patch: { program: 'p' } }, { id: 'u2', patch: { derived: 'recomputed' } }],
    });
    expect(out.failed.filter((f) => f.code === 'permission-denied')).toEqual([
      expect.objectContaining({ op: 'insert', index: 1, field: 'superNote' }),
      expect.objectContaining({ op: 'update', id: 'u1', field: 'program' }),
    ]);
    // A derived field (computed by the app) is written by whoever writes the row: u2 is sent
    expect(fake.calls).toEqual(['insert', 'update']);
  });
});

describe('editable guard refusal (SQLSTATE DN403)', () => {
  const guardError = {
    code: EDITABLE_GUARD_SQLSTATE,
    message: 'contract_notes_admin_note_not_editable: role user may not write admin_note on UPDATE (rule: admin)',
    details: '{"column": "admin_note", "rule": "admin"}',
    hint: 'Declare the field editable for that role, or write it from server code.',
  };

  it('a single write: permission-denied with the entity field and the rule, the database error kept', async () => {
    // A user body update the client allows, refused by the database (e.g. an outdated entity in the client)
    const err = await new SupabaseCrudAdapter(fakeClient({ session: true, error: guardError }).client)
      .update(TABLE, 'r1', { body: 'x' })
      .catch((e: unknown) => e);
    expect(err).toMatchObject({
      code: 'permission-denied',
      details: { field: 'adminNote', rule: 'admin', originalError: guardError },
    });
  });

  it('a bulk row: a failure with the code and the field', async () => {
    const out = await new SupabaseCrudAdapter(fakeClient({ session: true, error: guardError }).client).bulk(TABLE, {
      updates: [{ id: 'u1', patch: { body: 'x' } }],
    });
    expect(out.failed).toEqual([expect.objectContaining({ op: 'update', id: 'u1', code: 'permission-denied', field: 'adminNote' })]);
  });
});
