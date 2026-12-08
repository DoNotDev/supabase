// packages/providers/supabase/src/common/crudAdapter.ts

/**
 * @fileoverview Supabase CRUD Adapter
 * @description ICrudAdapter implementation using Supabase PostgREST. Collection name = table name.
 *
 * **Caching contract:**
 * This adapter is unaware of caching — CrudService owns TanStack Query entirely.
 * The adapter only fetches/writes; CrudService updates GET + list caches after every mutation
 * so the UI never refetches. Default staleTime is Infinity.
 *
 * **Audit fields (`createdById` / `updatedById`):**
 * `add()` injects these from the active Supabase session (stored as created_by_id/updated_by_id in DB).
 * The adapter's field mapper converts app ↔ backend names at the boundary only.
 *
 * **Guest creates:** `add()` and insert-only `bulk()` run without a session: row-level security
 * and anon's privileges decide (generated SQL: only entities with `access.create: 'guest'`).
 * Ids are minted client-side and the rows are not read back. `set` / `update` / `delete` and
 * bulk updates / deletes still need a session. A refused write is `permission-denied`
 * (Postgres `42501`), the entity's create rate limit `rate-limit-exceeded` (`PT429`), a
 * duplicate unique key `already-exists` (`23505`).
 *
 * **No read-back of unreadable rows:** a signed-in `add()` / insert-only `bulk()` reads the
 * created row back only when the caller may read it (entity `access.read`, hidden statuses
 * and row access rule below admin); otherwise it inserts like a guest (minted id, written
 * values returned), since RETURNING a row the select policy hides fails the insert (`42501`).
 *
 * **Field mapping (single boundary):**
 * Write paths convert app field names to backend column names (snake_case) via blind camelToSnake.
 * Read paths use an entity-aware mapper that preserves entity field names as defined in the schema
 * (which may be snake_case or camelCase) so `filterVisibleFields` can match them.
 *
 * **Cursor pagination:**
 * `QueryOptions.startAfter` must be the value of the first `orderBy` field from the last row
 * of the previous page — i.e. pass `lastVisible` returned by `query()` directly as `startAfter`.
 *
 * **Multi-tenant subscriptions:**
 * `subscribeToCollection()` translates equality `where` clauses (e.g. scope filters) into
 * Supabase channel-level filters so only relevant tenant rows trigger the callback.
 * Each unique filter set gets its own named channel to prevent cross-tenant notifications.
 * Rapid table changes are debounced (100 ms) so bursts of writes coalesce into one re-fetch.
 *
 * @version 0.1.0
 * @since 0.0.1
 * @author AMBROISE PARK Consulting
 */

import type { SupabaseClient } from '@supabase/supabase-js';
import * as v from 'valibot';

import {
  assertCanWrite,
  describeEntity,
  EDITABLE_GUARD_SQLSTATE,
  writeAccessRefusal,
  BulkCollisionError,
  detectBulkCollisions,
  wrapCrudError,
  validateWithSchema,
  DoNotDevError,
  CRUD_OPERATORS,
  ERROR_CODES,
  filterVisibleFields,
  getEntityByCollection,
  getVisibleFields,
  hasRoleAccess,
  DEFAULT_STATUS_VALUE,
  HIDDEN_STATUSES,
  USER_ROLES,
} from '@donotdev/core';
import type {
  BulkFailure,
  BulkOperations,
  BulkResult,
  ICrudAdapter,
  QueryOptions,
  QueryWhereClause,
  PaginatedQueryResult,
  DocumentSubscriptionCallback,
  CollectionSubscriptionCallback,
  CrudOperationOptions,
  QueryOperationOptions,
  dndevSchema,
  EntityDescriptor,
  ErrorCode,
  WriteAccessCheck,
} from '@donotdev/core';
import type { UserRole } from '@donotdev/core';

import { mapAppRuleReason, mapCheckViolation } from './checkConstraints';
import type { CheckViolation } from './checkConstraints';
import {
  createEntityAwareMapper,
  defaultFieldMapper,
  getEntityFieldNames,
} from './fieldMapper';
import { applyWhereClause } from './whereClause';

const DEFAULT_ID_COLUMN = 'id';

/** Rows a write returns with `.select(idColumn)` (null when the request failed). */
const RETURNED_ROWS_SCHEMA = v.nullable(v.array(v.record(v.string(), v.unknown())));
/** A returned row's id column value. */
const ROW_ID_SCHEMA = v.union([v.string(), v.number()]);
/** One PostgREST row: the select string is built at runtime, so the SDK cannot type it. */
const ROW_SCHEMA = v.record(v.string(), v.unknown());
/** Rows of a query (null when the request failed). */
const QUERY_ROWS_SCHEMA = v.nullable(v.array(ROW_SCHEMA));
/** JWT claims read for column choice (other claims are ignored). */
const JWT_CLAIMS_SCHEMA = v.object({
  app_metadata: v.optional(v.record(v.string(), v.unknown())),
});

/** Ids (or rows) per bulk request: keeps `in.(…)` filters well under URL limits. */
const BULK_CHUNK_SIZE = 100;
/** The version column of every generated table (optimistic locking: `expectedUpdatedAt`). */
const UPDATED_AT_COLUMN = 'updated_at';
/** i18n key of the message of a version conflict (`code: 'conflict'`). */
const CONFLICT_I18N_KEY = 'crud:form.conflict';
/**
 * Rows per request of a report read without limit (PostgREST's default `max_rows`): the
 * view is read page after page until a page comes back short.
 */
const REPORT_PAGE_SIZE = 1000;
/** Bulk requests in flight at once. */
const BULK_CONCURRENCY = 6;

/** Split `items` into consecutive chunks of at most `size`. */
function chunked<I>(items: I[], size: number): I[][] {
  const chunks: I[][] = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

/** Run `tasks` with at most `limit` in flight; resolves when all have settled. */
async function runConcurrently(
  tasks: Array<() => Promise<void>>,
  limit: number
): Promise<void> {
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) {
      const task = tasks[next++]!;
      await task();
    }
  };
  await Promise.all(
    Array.from({ length: Math.min(limit, tasks.length) }, worker)
  );
}

/** Message of a thrown value or a PostgREST error object. */
function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err && typeof err === 'object' && 'message' in err) {
    return String(err.message);
  }
  return String(err);
}

/**
 * Postgres / PostgREST error codes the adapter maps to a framework code (read from the
 * error's `code`, never its message): `42501` insufficient privilege (row-level security
 * refused the row, or a table / column privilege, e.g. a guest write the entity does not
 * allow); `PT429` the generated create rate limit (`Entity.rateLimit.create`, PostgREST
 * HTTP 429); `23505` unique violation (a generated `uniqueKeys` index, or any unique
 * constraint) → `already-exists`, the code the CRUD functions' unique-key check throws.
 */
const MAPPED_DB_ERROR_CODES: Readonly<Record<string, ErrorCode>> = {
  '42501': ERROR_CODES.PERMISSION_DENIED,
  PT429: ERROR_CODES.RATE_LIMIT_EXCEEDED,
  '23505': ERROR_CODES.ALREADY_EXISTS,
};

/**
 * A write the generated editable guard refused (SQLSTATE {@link EDITABLE_GUARD_SQLSTATE},
 * read from the error's `code`): the column and the rule, from the error's `details`
 * (`{"column": …, "rule": …}`), else null.
 */
function editableGuardViolation(err: unknown): { column: string; rule: string } | null {
  if (!err || typeof err !== 'object' || !('code' in err) || err.code !== EDITABLE_GUARD_SQLSTATE) return null;
  const details = 'details' in err && typeof err.details === 'string' ? err.details : '';
  try {
    const parsed: unknown = JSON.parse(details);
    if (parsed && typeof parsed === 'object' && 'column' in parsed && 'rule' in parsed) {
      return { column: String(parsed.column), rule: String(parsed.rule) };
    }
  } catch {
    // Not the guard's JSON: the code alone is mapped (below)
  }
  return { column: '', rule: '' };
}

/** Entity descriptor per registered entity (`describeEntity`, built once). */
const DESCRIPTORS = new WeakMap<object, EntityDescriptor>();

/**
 * Descriptor of the entity registered for `collection` (`getEntityByCollection`), null when
 * none is registered (the database alone decides).
 */
function descriptorOf(collection: string): EntityDescriptor | null {
  const entity = getEntityByCollection(collection);
  if (!entity) return null;
  let descriptor = DESCRIPTORS.get(entity);
  if (!descriptor) {
    descriptor = describeEntity(entity);
    DESCRIPTORS.set(entity, descriptor);
  }
  return descriptor;
}

/** Framework code of a write error per {@link MAPPED_DB_ERROR_CODES}, else null. */
function mappedErrorCode(err: unknown): ErrorCode | null {
  if (!err || typeof err !== 'object' || !('code' in err)) return null;
  const code = err.code;
  return typeof code === 'string' ? (MAPPED_DB_ERROR_CODES[code] ?? null) : null;
}

/** Strip timestamp fields so the DB sets them (DEFAULT now() / trigger). */
/**
 * Entity data (`T`) as a row record.
 * why: ICrudAdapter's `T` is unconstrained, so TS cannot prove an entity is a record.
 */
function entityRecord<T>(data: T): Record<string, unknown> {
  return data as Record<string, unknown>;
}

/**
 * A normalized row as the caller's entity type.
 * why: ICrudAdapter's `T` is caller-asserted; rows are mapped and visibility-filtered, not validated against `T`.
 */
function asEntity<T>(row: Record<string, unknown>): T {
  return row as T;
}

/**
 * The SDK builder as the structural filter chain used by query().
 * why: supabase-js types a runtime select string as a parser error type; the chain methods used are the same.
 */
function toFilterBuilder<B>(builder: B): SbFilterBuilder {
  return builder as unknown as SbFilterBuilder;
}

function stripTimestampFields(
  payload: Record<string, unknown>
): Record<string, unknown> {
  const {
    createdAt: _createdAt,
    updatedAt: _updatedAt,
    created_at: _ca,
    updated_at: _ua,
    ...rest
  } = payload;
  return rest;
}

/** Supabase PostgREST filter/query builder chain */
type SbFilterBuilder = {
  eq(column: string, value: unknown): SbFilterBuilder;
  neq(column: string, value: unknown): SbFilterBuilder;
  lt(column: string, value: unknown): SbFilterBuilder;
  lte(column: string, value: unknown): SbFilterBuilder;
  gt(column: string, value: unknown): SbFilterBuilder;
  gte(column: string, value: unknown): SbFilterBuilder;
  in(column: string, values: unknown[]): SbFilterBuilder;
  contains(column: string, value: unknown): SbFilterBuilder;
  /** PostgREST `&&` — array overlaps (contains any of the given values) */
  overlaps(column: string, value: unknown[]): SbFilterBuilder;
  not(column: string, op: string, value: unknown): SbFilterBuilder;
  order(column: string, opts: { ascending: boolean }): SbFilterBuilder;
  limit(n: number): SbFilterBuilder;
  /** Rows `from` to `to` (inclusive, 0-based): one page of a read. */
  range(from: number, to: number): SbFilterBuilder;
  then<T>(
    onfulfilled?: (value: {
      data: unknown;
      error: unknown;
      count?: number;
    }) => T | PromiseLike<T>
  ): Promise<T>;
};

/**
 * Validates that a value is safe for use in PostgREST filter expressions.
 * PostgREST operators use dots, parentheses, and commas — reject values containing these
 * to prevent filter injection (e.g. `id=eq.foo.or(admin=eq.true)`).
 */
function sanitizePostgrestFilterValue(value: string): string {
  // Allow dots (valid in string IDs, emails, etc.) — only reject parentheses and commas
  // which are PostgREST operator characters (e.g. `or(...)`, `in(a,b)`).
  if (/[(),]/.test(value)) {
    throw new Error(
      '[crudAdapter] Invalid filter value: contains PostgREST operator characters'
    );
  }
  return value;
}

/** Ensure field is a string before mapper (framework must never pass schema/object as field). */
function ensureStringField(field: unknown, context: string): string {
  if (typeof field === 'string') return field;
  console.warn(
    `[SupabaseCrudAdapter] ${context}.field was not a string (got ${typeof field}). ` +
      'Coercing to string. Check framework code that builds orderBy/where — use field name string, not schema or config object.'
  );
  return String(field);
}

function applyWhere(
  q: SbFilterBuilder,
  clause: QueryWhereClause,
  toBackendField: (appField: string) => string
): SbFilterBuilder {
  const { field, operator, value } = clause;
  const col = toBackendField(ensureStringField(field, 'where'));
  return applyWhereClause(q, col, operator, value);
}

// =============================================================================
// SupabaseCrudAdapter
// =============================================================================

/**
 * Supabase CRUD adapter. Uses entity collection name as table name.
 * Tables must have an `id` column (text or uuid).
 *
 * @param client - Supabase client instance
 * @param idColumn - Primary key column name (default: `'id'`)
 *
 * @version 0.1.0
 * @since 0.0.1
 */
/**
 * Framework role from Supabase `app_metadata` (JWT claims or session user).
 * Signed in without an explicit role = 'user'; no session = 'guest'.
 */
function roleFromAppMetadata(
  signedIn: boolean,
  meta: Record<string, unknown> | undefined | null
): UserRole {
  if (!signedIn) return 'guest';
  if (meta) {
    if (meta.role === 'super' || meta.isSuper === true) return 'super';
    if (meta.role === 'admin' || meta.isAdmin === true) return 'admin';
    if (typeof meta.role === 'string' && meta.role) return meta.role;
  }
  return 'user';
}

/** Claims of a JWT (payload only, not verified: column choice, never authorisation). */
function decodeJwtPayload(
  token: string
): { app_metadata?: Record<string, unknown> } | null {
  const payload = token.split('.')[1];
  if (!payload) return null;
  try {
    const base64 = payload.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
    return v.parse(
      JWT_CLAIMS_SCHEMA,
      JSON.parse(
        new TextDecoder().decode(
          Uint8Array.from(atob(padded), (c) => c.charCodeAt(0))
        )
      )
    );
  } catch {
    return null;
  }
}

/**
 * Base columns a signed-out visitor's read selects besides the guest fields: `updated_at`
 * (sitemap `lastmod`). `id` and `status` come with every select. Within the `anon` column
 * privileges of the SQL generator (`ANON_BASE_COLUMNS`, ../enforcement/sql-generator.ts),
 * which also grant `created_at`: guests order by it, the reader never selects it.
 */
const PUBLIC_READER_BASE_COLUMNS = ['updated_at'] as const;

/** Short-lived role cache (30s) — avoids a getSession() call on every read/query. */
interface RoleCache {
  role: UserRole;
  expiresAt: number;
}

export class SupabaseCrudAdapter implements ICrudAdapter {
  /**
   * The database decides what leaves Postgres, so the framework visibility gate is
   * bypassed. What the generated SQL (`dndev setup supabase`) enforces, exactly:
   * - **Rows:** RLS on every table (access roles, hidden statuses for non-admins, the row
   *   access rule `access.rowAuth`: below admin, only rows whose page-access rule the caller
   *   passes; the read conditions `access.readWhen`, on the database clock, mirror fields kept
   *   by triggers). Reads add no filter of their own: the policy is the filter, and it lets
   *   owners read their rows.
   * - **Guest inserts:** `anon` inserts only into `access.create: 'guest'` entities, only the
   *   id and the writable columns; a create rate limit (`rateLimit.create`) is a trigger.
   * - **Columns for `anon`:** on a guest-readable entity, `anon` selects only `id`,
   *   `status`, `created_at` (the default order), `updated_at` and the `guest` fields
   *   (column privileges).
   * - **Columns for `authenticated`: not restricted.** Users and admins share that role:
   *   a caller who can read a row through PostgREST can select every column of it,
   *   `admin` / `technical` / `hidden` fields included. The column choice this adapter
   *   makes per role (`buildSelectColumns`) is a projection, not a protection; the
   *   generator warns about such fields. Keep secrets in a table the caller cannot read.
   *
   * **Required:** RLS must be enabled on every table this adapter accesses.
   * Without RLS, authenticated users can read all rows and columns.
   *
   * ```sql
   * ALTER TABLE your_table ENABLE ROW LEVEL SECURITY;
   * -- Row-level: users see only their own rows
   * CREATE POLICY "read_own" ON your_table FOR SELECT USING (auth.uid() = user_id);
   * -- Columns for anon (generated for guest-readable entities)
   * REVOKE SELECT ON your_table FROM anon;
   * GRANT SELECT (id, status, created_at, updated_at, public_col) ON your_table TO anon;
   * ```
   */
  readonly dbLevelSecurity = true;
  private readonly mapper: typeof defaultFieldMapper;
  private _roleCache: RoleCache | null = null;
  /**
   * Translation columns (`<column>_i18n`, fields defined with `i18n: true`) the database
   * does not have yet, per table. Left out of selects: reads serve the default language
   * until the migration adds them. Shared with forAccessToken views (prototype).
   */
  private readonly missingTranslationColumns = new Map<string, Set<string>>();
  private readonly _unsubscribeAuthState: () => void;

  constructor(
    private readonly client: SupabaseClient,
    private readonly idColumn: string = DEFAULT_ID_COLUMN
  ) {
    this.mapper = defaultFieldMapper;

    // Invalidate the role cache on every auth state change so a signed-out user never
    // inherits the previous user's cached role (e.g., admin → guest on shared device).
    const {
      data: { subscription },
    } = this.client.auth.onAuthStateChange(() => {
      this._roleCache = null;
    });
    this._unsubscribeAuthState = () => subscription.unsubscribe();
  }

  /**
   * Request-scoped view (ICrudAdapter.forAccessToken): reads send the visitor's access
   * token, and columns are chosen for the role in its claims. Shares the client and
   * mapper; registers no auth listener. Postgres (PostgREST) verifies the token, so a
   * forged or expired one only gets an error, never someone else's rows.
   */
  forAccessToken(accessToken: string): SupabaseCrudAdapter {
    const claims = decodeJwtPayload(accessToken);
    // why: Object.create returns any; the view is a prototype child of this adapter
    const view = Object.create(this) as SupabaseCrudAdapter;
    Object.defineProperties(view, {
      requestToken: { value: accessToken },
      requestRole: {
        value: roleFromAppMetadata(true, claims?.app_metadata),
      },
    });
    return view;
  }

  /** Request-scoped token (forAccessToken view), else unset. */
  private readonly requestToken?: string;
  /** Role of the request-scoped token, else unset. */
  private readonly requestRole?: UserRole;

  /** Sends the request-scoped token on a read, when this is a forAccessToken view. */
  private asRequester<B extends { setHeader(name: string, value: string): B }>(
    builder: B
  ): B {
    return this.requestToken
      ? builder.setHeader('Authorization', `Bearer ${this.requestToken}`)
      : builder;
  }

  /**
   * Invalidate the role cache immediately.
   * Call this when you know the session has changed (e.g., after sign-out) and cannot
   * wait for the auth state listener to fire.
   */
  invalidateRoleCache(): void {
    this._roleCache = null;
  }

  /**
   * Remove the auth state listener. Call when the adapter is no longer needed
   * to prevent memory leaks in long-running server processes.
   */
  dispose(): void {
    this._unsubscribeAuthState();
  }

  /**
   * Error of a failed single-row write. A Postgres `23514` violation of a generated
   * CHECK constraint (`<table>_<column>_<rule>`) becomes a `validation-failed`
   * error naming the entity field and the i18n key of the client message
   * (`details: { field, rule, constraint, i18nKey }`). Postgres `42501` (row-level security
   * or a privilege refused the write) becomes `permission-denied`, `PT429` (create rate
   * limit) `rate-limit-exceeded`, `23505` (unique key) `already-exists`
   * ({@link MAPPED_DB_ERROR_CODES}), the database error kept in
   * `details.originalError` / `originalMessage`; anything else is wrapped as usual.
   */
  private writeError(
    error: unknown,
    operation: 'add' | 'set' | 'update',
    collection: string,
    schema?: dndevSchema<unknown>,
    id?: string
  ): DoNotDevError {
    const guarded = this.guardViolation(error, collection, schema);
    if (guarded) {
      return new DoNotDevError('Request failed.', ERROR_CODES.PERMISSION_DENIED, {
        source: 'api',
        details: {
          ...guarded,
          context: `SupabaseCrudAdapter.${operation}(${collection}${id ? `, ${id}` : ''})`,
          originalMessage: errorMessage(error),
          originalError: error,
        },
      });
    }
    const violation = this.checkViolation(error, collection, schema);
    if (!violation) {
      const code = mappedErrorCode(error);
      if (!code) return wrapCrudError(error, 'SupabaseCrudAdapter', operation, collection, id);
      return new DoNotDevError('Request failed.', code, {
        source: 'api',
        details: {
          context: `SupabaseCrudAdapter.${operation}(${collection}${id ? `, ${id}` : ''})`,
          originalMessage: errorMessage(error),
          originalError: error,
        },
      });
    }
    return new DoNotDevError('Validation failed.', ERROR_CODES.VALIDATION_FAILED, {
      source: 'validation',
      details: {
        field: violation.field,
        rule: violation.rule,
        constraint: violation.constraint,
        i18nKey: violation.i18nKey,
        context: `SupabaseCrudAdapter.${operation}(${collection}${id ? `, ${id}` : ''})`,
      },
    });
  }

  /**
   * A write the generated editable guard refused ({@link EDITABLE_GUARD_SQLSTATE}): the
   * entity field of the column and the rule (`null` for any other error).
   */
  private guardViolation(
    error: unknown,
    collection: string,
    schema?: dndevSchema<unknown>
  ): { field?: string; rule?: string } | null {
    const guarded = editableGuardViolation(error);
    if (!guarded) return null;
    if (!guarded.column) return {};
    const mapper = this.createEntityMapper(schema);
    const field = Object.keys(mapper.fromBackendRow({ [guarded.column]: null }))[0]!;
    return { field, rule: guarded.rule };
  }

  /**
   * The shared write check (`assertCanWrite`, the rule of the generated policies and the
   * editable guard) before a client write: the caller's role reaches the operation, and
   * every field written is one the role may write (`editable`). Refused: throws
   * `permission-denied` naming the field and the rule, nothing sent. An update compares with
   * the stored row the caller passes (`CrudOperationOptions.stored`: the CRUD service's):
   * unchanged values pass, owner fields it carries are checked (hand-off included); without
   * it a sent locked field counts as a change and the row owner is left to the database
   * (row-level security). No entity registered for `collection`: the database alone decides.
   */
  private async checkWrite(
    collection: string,
    check: Omit<WriteAccessCheck, 'role' | 'uid'>,
    uid: string | undefined
  ): Promise<void> {
    const descriptor = descriptorOf(collection);
    if (!descriptor) return;
    assertCanWrite(descriptor, { ...check, role: await this.getUserRole(), uid: uid ?? null });
  }

  /** {@link checkWrite} of one bulk row: the refusal as a bulk failure, else null. */
  private async bulkRefusal(
    collection: string,
    failure: Omit<BulkFailure, 'error' | 'field' | 'i18nKey' | 'code'>,
    check: Omit<WriteAccessCheck, 'role' | 'uid'>,
    uid: string | undefined
  ): Promise<BulkFailure | null> {
    const descriptor = descriptorOf(collection);
    if (!descriptor) return null;
    const refusal = writeAccessRefusal(descriptor, { ...check, role: await this.getUserRole(), uid: uid ?? null });
    if (!refusal) return null;
    return {
      ...failure,
      error: refusal.message,
      code: ERROR_CODES.PERMISSION_DENIED,
      ...(refusal.field !== undefined && { field: refusal.field }),
    };
  }

  /**
   * A Postgres `23514` violation of a generated CHECK constraint of `collection`,
   * mapped to its entity field (`null` for any other error).
   */
  private checkViolation(
    error: unknown,
    collection: string,
    schema?: dndevSchema<unknown>
  ): CheckViolation | null {
    const mapper = this.createEntityMapper(schema);
    // One column in, one field name out (the mapper maps every key)
    return mapCheckViolation(
      error,
      collection,
      (column) => Object.keys(mapper.fromBackendRow({ [column]: null }))[0]!
    );
  }

  /**
   * A bulk row that was not written because of `error`: a generated CHECK violation
   * also names the entity field and the i18n key of the client message; a refused write
   * (`42501`), the create rate limit (`PT429`) or a duplicate unique key (`23505`) carries its
   * framework `code`; an app rule (`publish_blocked:image`, {@link mapAppRuleReason}) its
   * `reason`.
   */
  private bulkFailure(
    failure: Omit<BulkFailure, 'error' | 'field' | 'i18nKey' | 'code'>,
    error: unknown,
    collection: string,
    schema?: dndevSchema<unknown>
  ): BulkFailure {
    const guarded = this.guardViolation(error, collection, schema);
    if (guarded) {
      return {
        ...failure,
        error: errorMessage(error),
        code: ERROR_CODES.PERMISSION_DENIED,
        ...(guarded.field !== undefined && { field: guarded.field }),
      };
    }
    const violation = this.checkViolation(error, collection, schema);
    if (violation) {
      return { ...failure, error: errorMessage(error), field: violation.field, i18nKey: violation.i18nKey };
    }
    const code = mappedErrorCode(error);
    if (code) return { ...failure, error: errorMessage(error), code };
    const reason = mapAppRuleReason(error);
    return reason ? { ...failure, error: errorMessage(error), reason } : { ...failure, error: errorMessage(error) };
  }

  /**
   * Build an entity-aware mapper when schema is available.
   * Returns entity field names from `fromBackendRow` so `filterVisibleFields` can match them.
   * No schema → default mapper. A schema without object entries throws.
   */
  private createEntityMapper(
    schema?: dndevSchema<unknown>
  ): typeof defaultFieldMapper {
    if (!schema) return this.mapper;
    const fieldNames = getEntityFieldNames(schema);
    if (fieldNames.length === 0) {
      throw new Error(
        'SupabaseCrudAdapter: schema has no object entries, so rows cannot be mapped back to entity field names. Pass the object schema generated for the entity.'
      );
    }
    return createEntityAwareMapper(fieldNames);
  }

  /**
   * Resolve the current user's role from the Supabase JWT app_metadata.
   * Result is cached for 30 seconds to avoid a getSession() call on every read/query.
   * Falls back to 'guest' when no session exists.
   */
  private async getUserRole(): Promise<UserRole> {
    if (this.requestRole) return this.requestRole;
    const now = Date.now();
    if (this._roleCache && now < this._roleCache.expiresAt) {
      return this._roleCache.role;
    }
    try {
      const { data } = await this.client.auth.getSession();
      const role = roleFromAppMetadata(
        !!data?.session,
        data?.session?.user?.app_metadata
      );
      this._roleCache = { role, expiresAt: now + 30_000 };
      return role;
    } catch {
      return 'guest';
    }
  }

  /**
   * Build a PostgREST select string from visible fields for the current role.
   * Always includes idColumn and status (needed for hidden-status logic), so a role that
   * sees no field still selects `id,status`: never `*`, which a role with column
   * privileges (`anon` on a guest-readable generated table) may not select.
   * `*` only without a schema (no visibility to project from): the database then decides.
   * A report read (`report`: a view) selects exactly the visible fields, nothing added: a
   * view has no `id` / `status` of its own.
   */
  private buildSelectColumns(
    collection: string,
    schema: dndevSchema<unknown> | undefined,
    role: UserRole,
    report = false
  ): string {
    if (!schema) return '*';
    const appFields = getVisibleFields(schema, role);
    // Map app-level field names to backend column names
    const cols = new Set(appFields.map((f) => this.mapper.toBackendField(f)));
    if (!report) {
      // Always include id + status (required for framework logic)
      cols.add(this.idColumn);
      cols.add('status');
    }
    const missing = this.missingTranslationColumns.get(collection);
    if (missing) for (const col of missing) cols.delete(col);
    if (cols.size === 0) {
      // Only a report can get here: an empty select would read every column.
      throw new Error(
        `[dndev] Report "${collection}": no field of its schema is visible to role "${role}".`
      );
    }
    return Array.from(cols).join(',');
  }

  /**
   * True when `error` is Postgres 42703 (undefined column) on a translation column not
   * yet known missing: the column is recorded so the retried select leaves it out.
   * Any other error returns false and is thrown as usual.
   */
  private noteMissingTranslationColumn(
    collection: string,
    error: { code?: string; message?: string }
  ): boolean {
    if (error.code !== '42703') return false;
    const column = /column \S+?\.(\w+) does not exist/.exec(
      error.message ?? ''
    )?.[1];
    if (!column?.endsWith('_i18n')) return false;
    const missing = this.missingTranslationColumns.get(collection) ?? new Set();
    if (missing.has(column)) return false;
    missing.add(column);
    this.missingTranslationColumns.set(collection, missing);
    console.warn(
      `[SupabaseCrudAdapter] ${collection}.${column} does not exist: serving the default language for that field. Apply the migration that adds it.`
    );
    return true;
  }

  /**
   * A written row as `get` returns it: entity keys, filtered with the collection's
   * read schema for the requester's role (no schema: every returned column).
   */
  private async storedRow(
    raw: unknown,
    readSchema: dndevSchema<unknown> | undefined
  ): Promise<Record<string, unknown>> {
    const record = v.parse(ROW_SCHEMA, raw);
    const id = String(record[this.idColumn]);
    const normalized = this.createEntityMapper(readSchema).fromBackendRow({ ...record, id });
    if (!readSchema) return { ...normalized, id };
    const role = await this.getUserRole();
    return { ...filterVisibleFields(normalized, readSchema, role), id };
  }

  /** Columns a write returns: the requester's readable columns of the read schema (as `get` selects). */
  private async writeSelect(
    collection: string,
    readSchema: dndevSchema<unknown> | undefined
  ): Promise<string> {
    if (!readSchema) return '*';
    return this.buildSelectColumns(collection, readSchema, await this.getUserRole());
  }

  async get<T>(
    collection: string,
    id: string,
    schema?: dndevSchema<unknown>,
    options?: CrudOperationOptions
  ): Promise<T | null> {
    if (options?.signal?.aborted) {
      throw new Error('Operation cancelled');
    }
    const role: UserRole = schema ? await this.getUserRole() : 'guest';
    const selectCols = this.buildSelectColumns(collection, schema, role);

    const { data, error } = await this.asRequester(
      this.client.from(collection).select(selectCols)
    )
      .eq(this.idColumn, id)
      .maybeSingle();

    if (error) {
      if (this.noteMissingTranslationColumn(collection, error))
        return this.get<T>(collection, id, schema, options);
      // PGRST116 = no rows returned — not found, return null
      if (error.code === 'PGRST116' || error.message?.includes('No rows'))
        return null;
      throw wrapCrudError(error, 'SupabaseCrudAdapter', 'get', collection, id);
    }
    if (!data) return null;

    const record = v.parse(ROW_SCHEMA, data);
    // Use the actual DB id value, not the caller-supplied parameter, to prevent stale ID injection.
    const docId = String(record[this.idColumn] ?? id);
    const row = { ...record, id: docId };
    // Normalize with entity-aware mapper so keys match schema entries, then filter.
    const entityMapper = this.createEntityMapper(schema);
    const normalized = entityMapper.fromBackendRow(row);
    if (schema) {
      const filtered = filterVisibleFields(normalized, schema, role);
      return asEntity<T>({ ...filtered, id: docId });
    }
    return asEntity<T>({ ...normalized, id: docId });
  }

  async add<T>(
    collection: string,
    data: T,
    schema?: dndevSchema<T>,
    options?: CrudOperationOptions
  ): Promise<{ id: string; data: Record<string, unknown> }> {
    if (options?.signal?.aborted) {
      throw new Error('Operation cancelled');
    }
    const validated = schema
      ? validateWithSchema(schema, data, 'SupabaseCrudAdapter.add')
      : data;
    const payload = stripTimestampFields(entityRecord(validated));

    // No session: a guest create. The database decides (dbLevelSecurity): the generated
    // insert policy and anon's insert privileges allow it only when access.create is guest.
    const userId = await this.sessionUserId('add', collection);
    await this.checkWrite(collection, { op: 'create', values: payload }, userId);
    if (!userId) return this.addWithoutReadBack(collection, payload, schema, options);
    const payloadWithMeta = {
      ...payload,
      createdById: userId,
      updatedById: userId,
    };
    // A row the caller may not read cannot be read back (RETURNING needs the select policy)
    if (!(await this.readsBackCreated(collection, [payload]))) {
      return this.addWithoutReadBack(collection, payloadWithMeta, schema, options);
    }
    const insertPayload = this.mapper.toBackendKeys(payloadWithMeta);

    const { data: inserted, error } = await this.client
      .from(collection)
      .insert(insertPayload)
      .select(await this.writeSelect(collection, options?.readSchema))
      .single();

    if (error) {
      // A translation column not migrated yet: the insert did not run, retry without it.
      if (this.noteMissingTranslationColumn(collection, error))
        return this.add<T>(collection, data, schema, options);
      throw this.writeError(error, 'add', collection, schema);
    }
    if (!inserted)
      throw wrapCrudError(
        new Error('Insert returned no data'),
        'SupabaseCrudAdapter',
        'add',
        collection
      );

    const out = await this.storedRow(inserted, options?.readSchema);
    return { id: String(out.id), data: out };
  }

  /**
   * True when the caller may read the rows they create, so the insert can return them
   * (RETURNING must pass the select policy, else Postgres refuses the whole insert with
   * `42501`). Read from the descriptor of the entity registered for `collection`
   * (`describeEntity(entity).access`): false when the caller's role is below the read role,
   * or, below admin, when a row is written in a hidden status (draft / deleted) or the entity
   * has a row access rule or read conditions (`readWhen`: the generated select policy may
   * filter it, e.g. a product of a hidden brand). No registered entity: true (unchanged
   * behaviour).
   */
  private async readsBackCreated(
    collection: string,
    rows: ReadonlyArray<Record<string, unknown>>
  ): Promise<boolean> {
    const descriptor = descriptorOf(collection);
    if (!descriptor) return true;
    const role = await this.getUserRole();
    if (!hasRoleAccess(role, descriptor.access.roles.read)) return false;
    if (hasRoleAccess(role, USER_ROLES.ADMIN)) return true;
    if (descriptor.access.rowAuth || descriptor.access.readWhen.length > 0) return false;
    const hidden: readonly string[] = HIDDEN_STATUSES;
    return rows.every((row) => !hidden.includes(String(row.status ?? DEFAULT_STATUS_VALUE)));
  }

  /**
   * `add` without reading the row back: without a session (guest create), or when the caller
   * may not read what they create ({@link readsBackCreated}). Row-level security and the
   * privileges decide (the generated SQL lets anon insert only into entities whose
   * `access.create` is `guest`, only the id and the writable columns); a refusal is a
   * `permission-denied` error, the create rate limit a `rate-limit-exceeded` one
   * ({@link writeError}). The id is minted here and the result is the written values (no
   * database defaults), filtered for the caller's role. A guest sends no `createdById`: the
   * audit trigger leaves it NULL for anon.
   */
  private async addWithoutReadBack(
    collection: string,
    payload: Record<string, unknown>,
    schema: dndevSchema<unknown> | undefined,
    options: CrudOperationOptions | undefined
  ): Promise<{ id: string; data: Record<string, unknown> }> {
    const id = crypto.randomUUID();
    const row = { ...this.mapper.toBackendKeys(payload), [this.idColumn]: id };
    const { error } = await this.client.from(collection).insert(row);
    if (error) throw this.writeError(error, 'add', collection, schema);
    return { id, data: await this.storedRow(row, options?.readSchema) };
  }

  async set<T>(
    collection: string,
    id: string,
    data: T,
    schema?: dndevSchema<T>,
    options?: CrudOperationOptions
  ): Promise<Record<string, unknown>> {
    if (options?.signal?.aborted) {
      throw new Error('Operation cancelled');
    }
    const validated = schema
      ? validateWithSchema(schema, data, 'SupabaseCrudAdapter.set')
      : data;
    // Require authenticated session for writes — same as Firebase.
    let userId: string | undefined;
    try {
      const { data: sessionData } = await this.client.auth.getSession();
      userId = sessionData?.session?.user?.id;
    } catch (err) {
      throw wrapCrudError(
        err instanceof Error ? err : new Error(String(err)),
        'SupabaseCrudAdapter',
        'set',
        collection,
        id
      );
    }
    if (!userId) {
      throw wrapCrudError(
        new Error('Authentication required for this operation'),
        'SupabaseCrudAdapter',
        'set',
        collection,
        id
      );
    }
    const payload = stripTimestampFields({
      ...entityRecord(validated),
      [this.idColumn]: id,
      updatedById: userId,
    });
    // An upsert writes the whole row: checked with the create rules (the insert the database
    // runs first); a change of a create-only field of a stored row is refused by the guard.
    await this.checkWrite(collection, { op: 'create', values: payload }, userId);
    const { data: upserted, error } = await this.client
      .from(collection)
      .upsert(this.mapper.toBackendKeys(payload), {
        onConflict: this.idColumn,
      })
      .select(await this.writeSelect(collection, options?.readSchema));

    if (error) {
      // A translation column not migrated yet: the upsert did not run, retry without it.
      if (this.noteMissingTranslationColumn(collection, error))
        return this.set<T>(collection, id, data, schema, options);
      throw this.writeError(error, 'set', collection, schema, id);
    }

    if (!upserted || upserted.length === 0) {
      throw wrapCrudError(
        new Error('Upsert affected 0 rows: access denied'),
        'SupabaseCrudAdapter',
        'set',
        collection,
        id
      );
    }
    return this.storedRow(upserted[0], options?.readSchema);
  }

  async update<T>(
    collection: string,
    id: string,
    data: Partial<T>,
    options?: CrudOperationOptions
  ): Promise<Record<string, unknown>> {
    if (options?.signal?.aborted) {
      throw new Error('Operation cancelled');
    }
    // Require authenticated session for writes — same security boundary as add() and set().
    let userId: string | undefined;
    try {
      const { data: sessionData } = await this.client.auth.getSession();
      userId = sessionData?.session?.user?.id;
    } catch (err) {
      throw wrapCrudError(
        err instanceof Error ? err : new Error(String(err)),
        'SupabaseCrudAdapter',
        'update',
        collection,
        id
      );
    }
    if (!userId) {
      throw wrapCrudError(
        new Error('Authentication required for this operation'),
        'SupabaseCrudAdapter',
        'update',
        collection,
        id
      );
    }

    const payload = stripTimestampFields({
      ...entityRecord(data),
      updatedById: userId,
    });
    await this.checkWrite(collection, { op: 'update', values: payload, stored: options?.stored }, userId);
    const { data: updated, error } = await this.client
      .from(collection)
      .update(this.mapper.toBackendKeys(payload))
      .eq(this.idColumn, id)
      .select(await this.writeSelect(collection, options?.readSchema));

    if (error) {
      // A translation column not migrated yet: the update did not run, retry without it.
      if (this.noteMissingTranslationColumn(collection, error))
        return this.update<T>(collection, id, data, options);
      throw this.writeError(error, 'update', collection, undefined, id);
    }

    if (!updated || updated.length === 0) {
      throw wrapCrudError(
        new Error('Update affected 0 rows: entity not found or access denied'),
        'SupabaseCrudAdapter',
        'update',
        collection,
        id
      );
    }
    return this.storedRow(updated[0], options?.readSchema);
  }

  async delete(
    collection: string,
    id: string,
    options?: CrudOperationOptions
  ): Promise<void> {
    if (options?.signal?.aborted) {
      throw new Error('Operation cancelled');
    }
    // Require authenticated session for writes — same security boundary as add(), set(), and update().
    let userId: string | undefined;
    try {
      const { data: sessionData } = await this.client.auth.getSession();
      userId = sessionData?.session?.user?.id;
    } catch (err) {
      throw wrapCrudError(
        err instanceof Error ? err : new Error(String(err)),
        'SupabaseCrudAdapter',
        'delete',
        collection,
        id
      );
    }
    if (!userId) {
      throw wrapCrudError(
        new Error('Authentication required for this operation'),
        'SupabaseCrudAdapter',
        'delete',
        collection,
        id
      );
    }

    await this.checkWrite(collection, { op: 'delete' }, userId);
    const { data: deleted, error } = await this.client
      .from(collection)
      .delete()
      .eq(this.idColumn, id)
      .select(this.idColumn);

    if (error)
      throw wrapCrudError(
        error,
        'SupabaseCrudAdapter',
        'delete',
        collection,
        id
      );

    if (!deleted || deleted.length === 0) {
      throw wrapCrudError(
        new Error('Delete affected 0 rows: entity not found or access denied'),
        'SupabaseCrudAdapter',
        'delete',
        collection,
        id
      );
    }
  }

  /**
   * Bulk write on one collection: direct PostgREST calls under RLS, the same path
   * as {@link add} / {@link update} / {@link delete} (no edge function).
   *
   * Partial success: rows that are written stay written; rows that are not are
   * returned in `failed` with the reason. Requests:
   * - inserts: one array insert per chunk (a chunk is one statement, it succeeds
   *   or fails as a whole); a row failing schema validation fails alone;
   * - updates: grouped by identical patch, one `.update(patch).in(id, ids)` per
   *   group chunk (the bulk-bar case of one value on N rows is one request);
   * - deletes: one `.delete().in(id, ids)` per chunk.
   * Rows RLS skips or that do not exist are not returned by the write and are
   * reported failed ("affected 0 rows"), like `update()` / `delete()`.
   * An update with `expectedUpdatedAt` (optimistic locking) also filters on
   * `updated_at = expectedUpdatedAt` (the exact string read, microseconds kept); a row it
   * does not write whose `updated_at` the requester can read and that differs fails with
   * `code: 'conflict'` (`i18nKey: 'crud:form.conflict'`), nothing written; a row not
   * readable keeps the refusal above.
   * Requests run with bounded concurrency.
   *
   * Field mapping (camelCase → snake_case), timestamp stripping and
   * `createdById` / `updatedById` stamping match the single-row methods.
   *
   * @throws {BulkCollisionError} an id in two buckets — before any network call.
   * Without a session, inserts alone run as guest creates (ids minted here, rows not read
   * back, the database decides; a refused chunk's rows carry `code: 'permission-denied'`, the
   * create rate limit `code: 'rate-limit-exceeded'`). Signed in, inserted rows are read back
   * for their ids only when the caller may read them (`readsBackCreated`); else ids are
   * minted here, as for guests.
   *
   * @throws {DoNotDevError} no authenticated session with updates or deletes (nothing attempted).
   *
   * @example
   * ```typescript
   * const r = await adapter.bulk<Product>('products', {
   *   updates: [{ id: 'p1', patch: { size: '50 ml' } }, { id: 'p2', patch: { size: '50 ml' } }],
   *   deletes: ['p3'],
   * });
   * r.updatedIds; // ['p1', 'p2']
   * r.failed;     // [{ op: 'delete', id: 'p3', error: 'Delete affected 0 rows: …' }]
   * ```
   */
  async bulk<T extends Record<string, unknown>>(
    collection: string,
    ops: BulkOperations<T>,
    schema?: dndevSchema<T>,
    options?: CrudOperationOptions
  ): Promise<BulkResult> {
    if (options?.signal?.aborted) {
      throw new Error('Operation cancelled');
    }

    // 1. Collision detection before any I/O; BulkCollisionError re-thrown unwrapped.
    const collision = detectBulkCollisions(ops);
    if (collision.where !== null) {
      throw new BulkCollisionError(collision.collisions, collision.where);
    }

    const inserts = ops.inserts ?? [];
    const updates = ops.updates ?? [];
    const deletes = ops.deletes ?? [];

    // 2. Empty short-circuit — no network call.
    if (inserts.length === 0 && updates.length === 0 && deletes.length === 0) {
      return { insertedIds: [], updatedIds: [], deletedIds: [], failed: [] };
    }

    // 3. Same security boundary as the single-row writes: updates and deletes need a
    // session; inserts alone may run without one (guest creates, like add(): the database
    // decides, ids minted here, rows not read back).
    const userId =
      updates.length === 0 && deletes.length === 0
        ? await this.sessionUserId('bulk', collection)
        : await this.requireSessionUserId('bulk', collection);

    const failed: BulkFailure[] = [];
    const tasks: Array<() => Promise<void>> = [];
    // Inserted rows are read back (their ids) only when the caller may read them; else ids
    // are minted here (RETURNING needs the select policy, see readsBackCreated)
    const readBack =
      userId !== undefined && inserts.length > 0 && (await this.readsBackCreated(collection, inserts));
    // Updates and inserts return the stored rows in the same request (RETURNING), shaped as get() returns them
    const writeColumns = await this.writeSelect(collection, options?.readSchema);

    // 4. Inserts — validate per row, then one array insert per chunk.
    const insertRows: Array<{ index: number; row: Record<string, unknown> }> = [];
    for (const [index, row] of inserts.entries()) {
      try {
        const validated = schema
          ? validateWithSchema(schema, row, 'SupabaseCrudAdapter.bulk')
          : row;
        const refused = await this.bulkRefusal(
          collection,
          { op: 'insert', index },
          { op: 'create', values: entityRecord(validated) },
          userId
        );
        if (refused) {
          failed.push(refused);
          continue;
        }
        insertRows.push({
          index,
          row: {
            ...this.mapper.toBackendKeys({
              ...stripTimestampFields(validated),
              ...(userId && { createdById: userId, updatedById: userId }),
            }),
            ...(!readBack && { [this.idColumn]: crypto.randomUUID() }),
          },
        });
      } catch (err) {
        failed.push({ op: 'insert', index, error: errorMessage(err) });
      }
    }
    const insertedByIndex = new Map<number, string>();
    const insertedRowByIndex = new Map<number, Record<string, unknown>>();
    for (const chunk of chunked(insertRows, BULK_CHUNK_SIZE)) {
      if (!readBack) {
        // No RETURNING (guest, or rows the caller may not read): the minted ids
        tasks.push(async () => {
          const { error } = await this.client
            .from(collection)
            .insert(chunk.map((c) => c.row))
            .then(
              (res) => res,
              (thrown: unknown) => ({ error: thrown })
            );
          if (error) {
            chunk.forEach((c) =>
              failed.push(this.bulkFailure({ op: 'insert', index: c.index }, error, collection, schema))
            );
            return;
          }
          chunk.forEach((c) => insertedByIndex.set(c.index, String(c.row[this.idColumn])));
        });
        continue;
      }
      tasks.push(async () => {
        const { data, error } = await this.client
          .from(collection)
          .insert(chunk.map((c) => c.row))
          .select(writeColumns)
          .then(
            (res) => res,
            (thrown: unknown) => ({ data: null, error: thrown })
          );
        if (error) {
          chunk.forEach((c) =>
            failed.push(this.bulkFailure({ op: 'insert', index: c.index }, error, collection, schema))
          );
          return;
        }
        const rows = await this.storedRows(data, options?.readSchema);
        if (rows.length !== chunk.length) {
          chunk.forEach((c) =>
            failed.push({ op: 'insert', index: c.index, error: 'Insert returned no data: access denied' })
          );
          return;
        }
        // PostgREST returns inserted rows in input order
        chunk.forEach((c, i) => {
          insertedByIndex.set(c.index, String(rows[i]!.id));
          insertedRowByIndex.set(c.index, rows[i]!);
        });
      });
    }

    // 5. Updates — group ids by identical (mapped) patch and expected version.
    const groups = new Map<
      string,
      { patch: Record<string, unknown>; ids: string[]; expected: string | undefined }
    >();
    for (const { id, patch, expectedUpdatedAt } of updates) {
      const refused = await this.bulkRefusal(collection, { op: 'update', id }, { op: 'update', values: patch }, userId);
      if (refused) {
        failed.push(refused);
        continue;
      }
      const mapped = this.mapper.toBackendKeys(
        stripTimestampFields({
          ...patch,
          updatedById: userId,
        })
      );
      const key = JSON.stringify([mapped, expectedUpdatedAt ?? null]);
      const group = groups.get(key);
      if (group) group.ids.push(id);
      else groups.set(key, { patch: mapped, ids: [id], expected: expectedUpdatedAt });
    }
    const updated = new Set<string>();
    const updatedRowById = new Map<string, Record<string, unknown>>();
    for (const { patch, ids, expected } of groups.values()) {
      for (const chunk of chunked(ids, BULK_CHUNK_SIZE)) {
        tasks.push(async () => {
          const target = this.client.from(collection).update(patch).in(this.idColumn, chunk);
          // Optimistic locking: written only where the stored version is the one read
          // (the exact string, microseconds included: a timestamptz comparison).
          const { data, error } = await (
            expected === undefined ? target : target.eq(UPDATED_AT_COLUMN, expected)
          )
            .select(writeColumns)
            .then(
              (res) => res,
              (thrown: unknown) => ({ data: null, error: thrown })
            );
          const conflicts =
            expected === undefined || error
              ? undefined
              : await this.versionConflicts(collection, chunk, data, expected);
          this.collectWritten('update', chunk, data, error, updated, failed, collection, schema, conflicts);
          for (const row of await this.storedRows(data, options?.readSchema)) {
            updatedRowById.set(String(row.id), row);
          }
        });
      }
    }

    // 6. Deletes.
    const deleted = new Set<string>();
    const allowedDeletes: string[] = [];
    for (const id of deletes) {
      const refused = await this.bulkRefusal(collection, { op: 'delete', id }, { op: 'delete' }, userId);
      if (refused) failed.push(refused);
      else allowedDeletes.push(id);
    }
    for (const chunk of chunked(allowedDeletes, BULK_CHUNK_SIZE)) {
      tasks.push(async () => {
        const { data, error } = await this.client
          .from(collection)
          .delete()
          .in(this.idColumn, chunk)
          .select(this.idColumn)
          .then(
            (res) => res,
            (thrown: unknown) => ({ data: null, error: thrown })
          );
        this.collectWritten('delete', chunk, data, error, deleted, failed, collection, schema);
      });
    }

    await runConcurrently(tasks, BULK_CONCURRENCY);

    const updatedIds = updates.map((u) => u.id).filter((id) => updated.has(id));
    return {
      insertedIds: inserts
        .map((_, index) => insertedByIndex.get(index))
        .filter((id): id is string => id !== undefined),
      updatedIds,
      deletedIds: deletes.filter((id) => deleted.has(id)),
      failed,
      // Stored rows, aligned with the id arrays; inserted rows only when they could be read back
      ...(readBack && {
        insertedRows: inserts
          .map((_, index) => insertedRowByIndex.get(index))
          .filter((row): row is Record<string, unknown> => row !== undefined),
      }),
      ...(updates.length > 0 && {
        updatedRows: updatedIds.map((id) => updatedRowById.get(id)!),
      }),
    };
  }

  /**
   * Record which ids an update/delete chunk actually wrote. Ids the write did not
   * return (RLS skipped them, or they do not exist) and ids of a failed request
   * are added to `failed` (a CHECK violation with its field and i18n key).
   */
  private collectWritten(
    op: 'update' | 'delete',
    ids: string[],
    data: unknown,
    error: unknown,
    written: Set<string>,
    failed: BulkFailure[],
    collection: string,
    schema?: dndevSchema<unknown>,
    conflicts?: ReadonlySet<string>
  ): void {
    if (error) {
      ids.forEach((id) => failed.push(this.bulkFailure({ op, id }, error, collection, schema)));
      return;
    }
    const returned = new Set(this.returnedIds(data));
    const label = op === 'update' ? 'Update' : 'Delete';
    for (const id of ids) {
      if (returned.has(id)) written.add(id);
      else if (conflicts?.has(id))
        failed.push({
          op,
          id,
          error: 'Update refused: the row was changed since it was read',
          code: ERROR_CODES.CONFLICT,
          i18nKey: CONFLICT_I18N_KEY,
        });
      else
        failed.push({
          op,
          id,
          error: `${label} affected 0 rows: entity not found or access denied`,
        });
    }
  }

  /**
   * Version conflicts of an update sent with an expected version (`expectedUpdatedAt`):
   * among the ids it did not write, those whose stored `updated_at` the requester can read
   * and that differs from `expected`. A row not readable (RLS, column privileges) or a
   * failed read is not a conflict: its refusal stays the access / not-found one.
   */
  private async versionConflicts(
    collection: string,
    ids: string[],
    data: unknown,
    expected: string
  ): Promise<Set<string>> {
    const returned = new Set(this.returnedIds(data));
    const missing = ids.filter((id) => !returned.has(id));
    if (missing.length === 0) return new Set();
    // Read as the write was made (same client).
    const { data: rows, error } = await this.client
      .from(collection)
      .select(`${this.idColumn},${UPDATED_AT_COLUMN}`)
      .in(this.idColumn, missing)
      .then(
        (res) => res,
        (thrown: unknown) => ({ data: null, error: thrown })
      );
    if (error) return new Set();
    const conflicts = new Set<string>();
    for (const row of v.parse(RETURNED_ROWS_SCHEMA, rows) ?? []) {
      const stored = row[UPDATED_AT_COLUMN];
      if (typeof stored === 'string' && stored !== expected) {
        conflicts.add(String(v.parse(ROW_ID_SCHEMA, row[this.idColumn])));
      }
    }
    return conflicts;
  }

  /** Rows a write returned, as `get` returns them (see {@link storedRow}), in returned order. */
  private async storedRows(
    data: unknown,
    readSchema: dndevSchema<unknown> | undefined
  ): Promise<Record<string, unknown>[]> {
    const rows = v.parse(RETURNED_ROWS_SCHEMA, data) ?? [];
    return Promise.all(rows.map((row) => this.storedRow(row, readSchema)));
  }

  /** Ids of the rows a write returned (`.select(idColumn)`), in returned order. */
  private returnedIds(data: unknown): string[] {
    // Validated, not cast: a malformed PostgREST response fails loud
    const rows = v.parse(RETURNED_ROWS_SCHEMA, data) ?? [];
    return rows.map((row) => String(v.parse(ROW_ID_SCHEMA, row[this.idColumn])));
  }

  /** Authenticated user id, or a wrapped error (no session: nothing is written). */
  private async requireSessionUserId(
    operation: string,
    collection: string
  ): Promise<string> {
    const userId = await this.sessionUserId(operation, collection);
    if (!userId) {
      throw wrapCrudError(
        new Error('Authentication required for this operation'),
        'SupabaseCrudAdapter',
        operation,
        collection
      );
    }
    return userId;
  }

  /** Session user id, undefined without a session; a failing session read is a wrapped error. */
  private async sessionUserId(
    operation: string,
    collection: string
  ): Promise<string | undefined> {
    try {
      const { data: sessionData } = await this.client.auth.getSession();
      return sessionData?.session?.user?.id;
    } catch (err) {
      throw wrapCrudError(
        err instanceof Error ? err : new Error(String(err)),
        'SupabaseCrudAdapter',
        operation,
        collection
      );
    }
  }

  async query<T>(
    collection: string,
    options: QueryOptions,
    schema?: dndevSchema<unknown>,
    _schemaType?: 'list' | 'listCard',
    operationOptions?: QueryOperationOptions
  ): Promise<PaginatedQueryResult<T>> {
    if (operationOptions?.signal?.aborted) {
      throw new Error('Operation cancelled');
    }
    const role = schema ? await this.getUserRole() : null;
    return this.queryAs<T>(role, collection, options, schema, operationOptions);
  }

  /**
   * {@link query} for a resolved requester role. With a role (and a schema): the columns
   * that role may read are selected and each row is filtered by field visibility. Without
   * one (`null`, `SupabasePublicReader`): a signed-out visitor's columns (the guest fields,
   * `id`, `status`, `updated_at`: the `anon` column privileges the SQL generator grants),
   * unfiltered, keyed by the schema's entity field names; without a schema every column
   * (`select=*`), camelCased.
   *
   * A report read (`operationOptions.report`: a view, `useReport`) is the view's rows as
   * they are: exactly the visible fields (no `id` / `status` added, no base columns for
   * the public reader), no default order (the database's unless `orderBy` is given), no
   * `id` per row, a cursor only with an `orderBy` (`lastVisible` from its first field),
   * no count (no `total`: neither `count: 'exact'` nor the cursor's count query).
   * Without `limit` a report is the whole view: read in pages of 1000 rows
   * (`.range()`, PostgREST `max_rows` cuts one request silently) until a page comes back
   * short; with a `limit`, one request cut as asked (as a record read). The pages are
   * stable: the caller's `orderBy` gets every other selected column appended as
   * ascending tie-breakers, in select order. Without `orderBy` the first request is
   * unordered; under 1000 rows that is the whole view (one request, no sort), else the
   * read restarts from row 0 ordered by every selected column.
   *
   * @param queryRole - Requester role deciding columns and visibility; `null`: none
   * @param collection - Table
   * @param options - Filters, order, cursor and page size
   * @param schema - Entity schema: field names of the rows (and visibility, with a role)
   * @param operationOptions - Abort signal; `report`: a view read as a report
   * @returns Page of rows with their `id` (a report: the rows as the view gives them)
   * @since 0.3.2
   * @version 0.3.14 report reads
   */
  protected async queryAs<T>(
    queryRole: UserRole | null,
    collection: string,
    options: QueryOptions,
    schema: dndevSchema<unknown> | undefined,
    operationOptions?: QueryOperationOptions
  ): Promise<PaginatedQueryResult<T>> {
    if (operationOptions?.signal?.aborted) {
      throw new Error('Operation cancelled');
    }
    const report = operationOptions?.report === true;
    // No role (SupabasePublicReader): a signed-out visitor's columns, never `*` (`anon` has
    // column privileges on generated guest-readable tables).
    const selectCols = !schema
      ? '*'
      : report
        ? this.buildSelectColumns(collection, schema, queryRole ?? 'guest', true)
        : queryRole
          ? this.buildSelectColumns(collection, schema, queryRole)
          : [this.buildSelectColumns(collection, schema, 'guest'), ...PUBLIC_READER_BASE_COLUMNS].join(',');

    const toBackendField = (appField: string) =>
      this.mapper.toBackendField(appField);
    const firstOrder = options.orderBy?.[0];
    const limit = options.limit ?? 1000;
    const cursor = options.startAfter ?? null;
    if (report && cursor && !firstOrder) {
      // A view has no key to page on: the cursor is the first orderBy field's value.
      throw new Error(`[dndev] Report "${collection}": a cursor (startAfter) needs an orderBy.`);
    }
    // A report without orderBy keeps the database's order: no field to page on.
    const orderFieldApp =
      report && !firstOrder
        ? undefined
        : ensureStringField(firstOrder?.field ?? this.idColumn, 'orderBy');
    const orderFieldBackend =
      orderFieldApp === undefined ? undefined : toBackendField(orderFieldApp);
    const orderDirection = firstOrder?.direction ?? 'asc';

    // The read: select, filters, order and cursor (a report: no count). Built anew for
    // each request (a report without limit reads page after page). `tieBreak`: every
    // selected column not already in the order is appended, ascending, in select order,
    // so the pages of a report are stable (identical rows are interchangeable).
    const buildRead = (tieBreak = false): SbFilterBuilder => {
      // A report has no total (useReport shows rows only): no count is asked.
      let q = toFilterBuilder(
        this.asRequester(
          report
            ? this.client.from(collection).select(selectCols)
            : this.client.from(collection).select(selectCols, { count: 'exact' })
        )
      );
      if (options.where) {
        for (const clause of options.where) {
          q = applyWhere(q, clause, toBackendField);
        }
      }
      const ordered = new Set<string>();
      if (options.orderBy && options.orderBy.length > 0) {
        for (const ob of options.orderBy) {
          const col = toBackendField(ensureStringField(ob.field, 'orderBy'));
          ordered.add(col);
          q = q.order(col, { ascending: (ob.direction ?? 'asc') === 'asc' });
        }
      } else if (!report) {
        q = q.order(this.idColumn, { ascending: true });
      }
      if (tieBreak) {
        if (selectCols === '*') {
          throw new Error(
            `[dndev] Report "${collection}": more than ${REPORT_PAGE_SIZE} rows without a schema: pass a schema (its columns order the pages) or a limit.`
          );
        }
        for (const col of selectCols.split(',')) {
          if (!ordered.has(col)) q = q.order(col, { ascending: true });
        }
      }
      if (cursor) {
        // A cursor always has an order field (a report without orderBy was refused above).
        const cursorField = orderFieldBackend!;
        q = orderDirection === 'asc' ? q.gt(cursorField, cursor) : q.lt(cursorField, cursor);
      }
      return q;
    };
    // A failed read: retried without a missing translation column, else thrown wrapped.
    const failure = (error: unknown): Promise<PaginatedQueryResult<T>> => {
      if (
        typeof error === 'object' &&
        error !== null &&
        this.noteMissingTranslationColumn(collection, error)
      )
        return this.queryAs<T>(queryRole, collection, options, schema, operationOptions);
      const message =
        typeof error === 'object' && error !== null && 'message' in error ? error.message : '';
      throw wrapCrudError(
        error instanceof Error
          ? error
          : new Error((typeof message === 'string' && message) || String(error)),
        'SupabaseCrudAdapter',
        'query',
        collection
      );
    };
    const entityMapper = this.createEntityMapper(schema);
    const role = queryRole;
    // The view's rows as they are: entity field names, visibility filter, no id.
    const reportItems = (rows: Record<string, unknown>[]): T[] =>
      rows.map((row) => {
        const normalized = entityMapper.fromBackendRow(row);
        return asEntity<T>(
          schema && role ? filterVisibleFields(normalized, schema, role) : normalized
        );
      });
    const reportCursor = (lastRow: Record<string, unknown> | undefined): string | null =>
      lastRow != null && orderFieldBackend !== undefined
        ? String(lastRow[orderFieldBackend] ?? '')
        : null;

    if (report && options.limit === undefined) {
      // A report without limit is the whole view: pages of REPORT_PAGE_SIZE rows (PostgREST
      // `max_rows` would cut one request silently) until a page comes back short. Pages
      // need a stable order: the caller's orderBy plus every selected column as
      // tie-breakers. Without orderBy the first request goes unordered (a short view: one
      // request, no sort); a full one restarts from row 0 ordered by every selected column.
      const readPage = async (from: number, tieBreak: boolean) => {
        const { data, error } = await buildRead(tieBreak).range(from, from + REPORT_PAGE_SIZE - 1);
        return error ? { error } : { rows: v.parse(QUERY_ROWS_SCHEMA, data) ?? [] };
      };
      const hasOrder = firstOrder !== undefined;
      const first = await readPage(0, hasOrder);
      if ('error' in first) return failure(first.error);
      let all: Record<string, unknown>[] = first.rows;
      if (all.length === REPORT_PAGE_SIZE) {
        // Unordered, page 1 was any 1000 rows: start again, ordered.
        if (!hasOrder) all = [];
        for (let from = all.length; ; from += REPORT_PAGE_SIZE) {
          const page = await readPage(from, true);
          if ('error' in page) return failure(page.error);
          all.push(...page.rows);
          if (page.rows.length < REPORT_PAGE_SIZE) break;
        }
      }
      return {
        items: reportItems(all),
        hasMore: false,
        lastVisible: reportCursor(all[all.length - 1]),
      };
    }

    // When using cursor pagination, the count from the main query only reflects rows
    // after/before the cursor. Run a separate count query (without cursor filter) for
    // the true total count.
    let totalCount: number | undefined;
    if (cursor && !report) {
      // Separate count query: same where/order filters but NO cursor filter
      let countQ = toFilterBuilder(
        this.asRequester(
          this.client.from(collection).select(selectCols, {
            count: 'exact',
            head: true,
          })
        )
      );
      if (options.where) {
        for (const clause of options.where) {
          countQ = applyWhere(countQ, clause, toBackendField);
        }
      }
      const { count: totalFromCount } = await countQ;
      totalCount = totalFromCount ?? undefined;
    }

    const { data, error, count } = await buildRead().limit(limit + 1);

    if (error) return failure(error);

    const rows = v.parse(QUERY_ROWS_SCHEMA, data) ?? [];
    const hasMore = rows.length > limit;
    const items = hasMore ? rows.slice(0, limit) : rows;
    const lastRow = items[items.length - 1];
    if (report) {
      return { items: reportItems(items), hasMore, lastVisible: reportCursor(lastRow) };
    }
    const lastVisible =
      lastRow != null
        ? String(
            lastRow[orderFieldBackend!] ??
              lastRow[this.idColumn] ??
              lastRow.id ??
              ''
          )
        : null;

    const resultItems: T[] = [];
    for (const row of items) {
      // Derive docId from the raw row before normalization to avoid id loss
      // when idColumn differs from 'id' (e.g. 'userId' normalized to 'userId').
      const docId = String(row[this.idColumn] ?? row.id ?? '');
      const withId = { ...row, id: docId };
      // Normalize with entity-aware mapper so keys match schema entries, then filter.
      const normalized = entityMapper.fromBackendRow(withId);
      const filtered =
        schema && role
          ? filterVisibleFields(normalized, schema, role)
          : normalized;
      resultItems.push(asEntity<T>({ ...filtered, id: docId }));
    }

    return {
      items: resultItems,
      total: totalCount ?? count ?? undefined,
      hasMore,
      lastVisible,
    };
  }

  subscribe?<T>(
    collection: string,
    id: string,
    callback: DocumentSubscriptionCallback<T>,
    schema?: dndevSchema<unknown>
  ): () => void {
    // Encode collection and id so colons and other special chars don't produce ambiguous
    // or colliding channel names (e.g. collection="user:data", id="a:b" → "doc:user:data:a:b"
    // is indistinguishable from collection="user", id="data:a:b").
    const channel = this.client.channel(
      `doc:${encodeURIComponent(collection)}:${encodeURIComponent(id)}`
    );
    // Create mapper once (schema doesn't change during subscription lifetime).
    const entityMapper = this.createEntityMapper(schema);

    channel
      .on(
        'postgres_changes',
        {
          event: '*',
          schema: 'public',
          table: collection,
          filter: `${this.idColumn}=eq.${sanitizePostgrestFilterValue(id)}`,
        },
        (payload: {
          new?: Record<string, unknown>;
          old?: Record<string, unknown>;
        }) => {
          const row = payload.new;
          if (!row) {
            // Document deleted
            callback(null);
            return;
          }
          const withId = { ...row, id: row[this.idColumn] ?? id };
          if (schema) {
            this.getUserRole().then(
              (role) => {
                const normalized = entityMapper.fromBackendRow(withId);
                const filtered = filterVisibleFields(normalized, schema, role);
                callback(asEntity<T>({ ...filtered, id }));
              },
              () => {
                const normalized = entityMapper.fromBackendRow(withId);
                const filtered = filterVisibleFields(
                  normalized,
                  schema,
                  'guest'
                );
                callback(asEntity<T>({ ...filtered, id }));
              }
            );
          } else {
            const normalized = entityMapper.fromBackendRow(withId);
            callback(asEntity<T>({ ...normalized, id }));
          }
        }
      )
      .subscribe((status) => {
        if (status === 'CHANNEL_ERROR' || status === 'TIMED_OUT') {
          callback(
            null,
            wrapCrudError(
              new Error(`Subscription error: ${status}`),
              'SupabaseCrudAdapter',
              'subscribe',
              collection,
              id
            )
          );
        }
      });

    return () => {
      this.client.removeChannel(channel);
    };
  }

  subscribeToCollection?<T>(
    collection: string,
    options: QueryOptions,
    callback: CollectionSubscriptionCallback<T>,
    schema?: dndevSchema<unknown>
  ): () => void {
    // Translate equality where clauses into a Supabase channel filter.
    // This prevents cross-tenant notifications in scoped (multi-tenant) apps.
    // Non-equality operators are skipped — they are applied server-side in the re-fetch.
    //
    // IMPORTANT: Two separate representations are derived from the equality clauses:
    //
    // 1. `postgrestFilter` — raw (unencoded) values for the actual PostgREST channel filter.
    //    PostgREST filter syntax is NOT URL-encoded: `field=eq.value` with literal characters.
    //    Passing percent-encoded values here would cause filters to never match.
    //
    // 2. `channelName` — uses percent-encoded values so special chars (colons, ampersands,
    //    spaces) in field values cannot produce ambiguous or colliding channel identifiers.
    const equalityWhereClauses = (options.where ?? []).filter(
      (c) => c.operator === CRUD_OPERATORS.EQ && c.value != null
    );
    const toBackendField = (appField: string) =>
      this.mapper.toBackendField(appField);

    // WARNING: Supabase Realtime only supports a SINGLE filter per channel subscription.
    // When multiple equality clauses are passed, only the first is used as the realtime filter.
    // The full query (with all filters) is still applied when re-fetching data on change events.
    if (equalityWhereClauses.length > 1) {
      console.warn(
        `[SupabaseCrudAdapter] subscribeToCollection("${collection}"): ${equalityWhereClauses.length} equality filters provided, ` +
          'but Supabase Realtime only supports one filter per channel. Only the first filter will be used for realtime; ' +
          'all filters are applied when re-querying. You may receive extra change notifications that are filtered out on re-fetch.'
      );
    }

    // Raw PostgREST filter — used as the actual Supabase realtime filter (backend column names)
    // Only the first filter is passed to the channel (Supabase Realtime limitation).
    const firstClause = equalityWhereClauses[0];
    const postgrestFilter = firstClause
      ? `${toBackendField(ensureStringField(firstClause.field, 'subscribeToCollection.where'))}=eq.${sanitizePostgrestFilterValue(String(firstClause.value))}`
      : undefined;

    // Encoded filter — used only to build a collision-safe channel name
    const encodedFilterForName =
      equalityWhereClauses.length > 0
        ? equalityWhereClauses
            .map(
              (c) =>
                `${toBackendField(ensureStringField(c.field, 'subscribeToCollection.where'))}=eq.${encodeURIComponent(String(c.value))}`
            )
            .join('&')
        : undefined;

    // Encode the collection name itself to prevent colon-based ambiguity in channel names.
    const channelName = encodedFilterForName
      ? `col:${encodeURIComponent(collection)}:${encodedFilterForName}`
      : `col:${encodeURIComponent(collection)}`;
    const channel = this.client.channel(channelName);

    // Debounce re-queries: rapid table writes (burst INSERT/UPDATE/DELETE) coalesce into one fetch.
    let debounceTimer: ReturnType<typeof setTimeout> | null = null;
    const debouncedQuery = (): void => {
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        this.query<T>(collection, options, schema).then(
          (r) => callback(r.items),
          (err) => {
            const error = err instanceof Error ? err : new Error(String(err));
            callback(
              [],
              wrapCrudError(
                error,
                'SupabaseCrudAdapter',
                'subscribeToCollection',
                collection
              )
            );
          }
        );
      }, 100);
    };

    channel
      .on(
        'postgres_changes',
        {
          event: '*',
          schema: 'public',
          table: collection,
          // Use raw (unencoded) PostgREST filter — NOT the encoded channel-name version.
          ...(postgrestFilter ? { filter: postgrestFilter } : {}),
        },
        debouncedQuery
      )
      .subscribe((status) => {
        if (status === 'CHANNEL_ERROR' || status === 'TIMED_OUT') {
          callback(
            [],
            wrapCrudError(
              new Error(`Subscription error: ${status}`),
              'SupabaseCrudAdapter',
              'subscribeToCollection',
              collection
            )
          );
        }
      });

    return () => {
      if (debounceTimer) clearTimeout(debounceTimer);
      this.client.removeChannel(channel);
    };
  }
}
